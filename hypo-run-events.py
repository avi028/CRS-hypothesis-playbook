#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
hypo-run-events — run citi-hypothesis labs on a live Qualys CRS cluster
WITHOUT deploying policies.

Policies are owned by crs-policy.py: they are expected to have been applied
earlier via `python3 crs-policy.py apply <lab>/policy-v2.yaml`. This runner
only checks that the lab's policy exists on the CMS (listPolicy, matched by
policy name), then applies the lab's pod.yaml to generate the events and
greps the sensor logs for evidence.

USAGE
-----
    sudo python3 hypo-run-events.py --image registry/access/tools:latest
    sudo python3 hypo-run-events.py --image myimg --labs 1,3-5
    sudo python3 hypo-run-events.py --image myimg --labs all --dry-run

PHASES
    1. preflight     docker, kubectl cluster, CMS config (config.yaml), PyYAML
    2. image check   run the user image ONCE; verify every tool each lab's
                     pod.yaml invokes exists in it. Labs whose tools are
                     missing are reported as "not supported by this image"
                     and excluded from selection.
    3. policy check  the lab's policy-v2 metadata.name must exist on the CMS
                     (applied earlier via crs-policy.py); missing -> skipped.
    4. selection     hypothesis numbers; single / range / comma-list / all.
    5. execution     per lab: patch pod image -> kubectl apply -> settle ->
                     evidence grep -> verdict -> delete pod (policy untouched)
    6. summary       consolidated report (json + md)

OPTIONS
    --image IMG         pod image supplied by the user (required; prompted
                        if absent on a TTY). Overrides the image in pod.yaml.
    --labs SEL          selection: 1,3-5,7 or all (prompted if absent on a TTY)
    --labs-dir DIR      lab directory (default: dir of this script)
    --events-file FILE  capture file fallback (default: $RUN_DIR/events.jsonl)
    --run-dir DIR       scratch dir (default: /tmp/citi-labs)
    --log-file FILE     tee output to FILE
    --settle SECS       wait after workload (default 5)
    --timeout-cmd SECS  per-command timeout (default 30)
    --timeout-poll SECS pod-ready poll budget (default 60)
    --yes/--no-prompt   no interactive confirmations
    --fail-fast         stop on first lab failure
    --keep              leave pods running after each lab
    --dry-run           plan only — no docker/kubectl/CMS side effects
    --debug             echo every command
    --no-color          disable ANSI colors
    --version           print version and exit

EXIT CODES
    0 all labs done | 1 preflight/env failure | 2 usage error | 130 interrupted

DESIGN
------
Reuses hypo-run.py (importlib) for output, subprocess, k8s, evidence and
report plumbing, and crs-policy.py for config.yaml + the CMS HTTP layer —
the tricky logic stays single-source. Patched pod manifests (user image
substituted for every container) are written to the run dir.
"""

import argparse
import importlib.util
import json
import os
import re
import signal
import sys
import time
from types import SimpleNamespace

__version__ = "1.0.0"

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))


def _load_module(alias, filename):
    """Import a sibling script with a hyphenated filename."""
    saved = sys.argv
    sys.argv = [filename]          # hypo-run parses argv at import time
    try:
        spec = importlib.util.spec_from_file_location(
            alias, os.path.join(SCRIPT_DIR, filename))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        sys.argv = saved


hr = _load_module("hypo_run_lib", "hypo-run.py")       # lab/k8s/evidence engine
crsp = _load_module("crs_policy_lib", "crs-policy.py")  # config.yaml + CMS http

log = hr.log
logerr = hr.logerr
run = hr.run
prompt = hr.prompt
has_tty = hr.has_tty
trim_line = hr.trim_line
sleep_check = hr.sleep_check
interrupted = hr.interrupted
Abort = hr.Abort

RUN_DIR_DEFAULT = "/tmp/citi-labs"

# --------------------------------------------------------------------------
# config
# --------------------------------------------------------------------------

def build_cfg(argv=None):
    p = argparse.ArgumentParser(
        prog="hypo-run-events",
        description="run citi-hypothesis labs against pre-applied CRS policies "
                    "(no policy deployment; image + policy checks first)")
    p.add_argument("--image", default=None,
                   help="pod image supplied by the user (prompted if absent)")
    p.add_argument("--labs", default=None)
    p.add_argument("--labs-dir", default=None)
    p.add_argument("--events-file", default=None)
    p.add_argument("--run-dir", default=None)
    p.add_argument("--log-file", default=None)
    p.add_argument("--settle", type=int, default=None)
    p.add_argument("--timeout-cmd", type=int, default=None)
    p.add_argument("--timeout-poll", type=int, default=None)
    p.add_argument("--max-events", type=int, default=None)
    p.add_argument("--yes", action="store_true")
    p.add_argument("--no-prompt", action="store_true")
    p.add_argument("--fail-fast", action="store_true")
    p.add_argument("--keep", action="store_true")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--debug", action="store_true")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("--version", action="version",
                   version="hypo-run-events " + __version__)
    args = p.parse_args(argv)

    cfg = SimpleNamespace()
    cfg.image = args.image or os.environ.get("HYPO_RUN_IMAGE")
    cfg.labs = args.labs or os.environ.get("HYPO_RUN_LABS")
    cfg.labs_dir = (args.labs_dir or os.environ.get("HYPO_RUN_LABS_DIR")
                    or SCRIPT_DIR)
    cfg.run_dir = args.run_dir or os.environ.get("RUN_DIR", RUN_DIR_DEFAULT)
    cfg.events_file = (args.events_file
                       or os.environ.get("HYPO_RUN_EVENTS_FILE")
                       or os.path.join(cfg.run_dir, "events.jsonl"))
    cfg.log_file = args.log_file or os.environ.get("HYPO_RUN_LOG_FILE")
    cfg.settle = (args.settle if args.settle is not None
                  else int(os.environ.get("HYPO_RUN_SETTLE", 5)))
    cfg.timeout_cmd = args.timeout_cmd or int(
        os.environ.get("HYPO_RUN_TIMEOUT_CMD", 30))
    cfg.timeout_poll = args.timeout_poll or int(
        os.environ.get("HYPO_RUN_TIMEOUT_POLL", 60))
    cfg.max_events = args.max_events or int(
        os.environ.get("HYPO_RUN_MAX_EVENTS", 20))
    cfg.yes = args.yes or args.no_prompt or hr.env_bool("HYPO_RUN_YES")
    cfg.fail_fast = args.fail_fast or hr.env_bool("HYPO_RUN_FAIL_FAST")
    cfg.keep = args.keep or hr.env_bool("HYPO_RUN_KEEP")
    cfg.dry_run = args.dry_run or hr.env_bool("HYPO_RUN_DRY_RUN")
    cfg.debug = args.debug or hr.env_bool("HYPO_RUN_DEBUG")
    cfg.no_color = (args.no_color or hr.env_bool("HYPO_RUN_NO_COLOR")
                    or os.environ.get("NO_COLOR") is not None)
    return cfg


CFG = build_cfg()


def sync_hr_cfg():
    """Push our settings into the reused hypo-run module (its helpers read
    hr.CFG). Backend is always k8s; evidence grep always on (that is the
    point of this runner)."""
    hr.CFG.backend = "k8s"
    hr.CFG.debug = CFG.debug            # command echo only
    hr.CFG.run_dir = CFG.run_dir
    hr.CFG.events_file = CFG.events_file
    hr.CFG.settle = CFG.settle
    hr.CFG.timeout_cmd = CFG.timeout_cmd
    hr.CFG.timeout_poll = CFG.timeout_poll
    hr.CFG.max_events = CFG.max_events
    hr.CFG.keep = CFG.keep
    hr.CFG.fail_fast = CFG.fail_fast
    hr.CFG.yes = CFG.yes
    hr.CFG.no_color = CFG.no_color
    hr.CFG.dry_run = CFG.dry_run
    hr.CFG.policy_mode = "v2"
    hr.CFG.repo_root = SCRIPT_DIR


# --------------------------------------------------------------------------
# labs
# --------------------------------------------------------------------------

NATURAL_RE = re.compile(r"QCS-H(\d+)")


def lab_sort_key(name):
    m = NATURAL_RE.search(name)
    return (int(m.group(1)) if m else 1 << 30, name)


def scan_labs(labs_dir):
    """v2-only lab scan: policy-v2.yaml + pod.yaml must exist and parse."""
    labs = []
    for entry in sorted(os.listdir(labs_dir), key=lab_sort_key):
        d = os.path.join(labs_dir, entry)
        if not os.path.isdir(d) or not NATURAL_RE.match(entry):
            continue
        lab = {
            "name": entry,
            "hnum": int(NATURAL_RE.search(entry).group(1)),
            "dir": d,
            "policy_path": os.path.join(d, "policy-v2.yaml"),
            "pod_path": os.path.join(d, "pod.yaml"),
            "result_path": os.path.join(d, "RESULT.md"),
            "tracing_path": "",
            "mode": "v2",
            "runnable": True,
            "reason": "",
            "required_tools": set(),
            "image_supported": True,
            "policy_applied": False,
            "policy_name": "",
            "policy": None,
            "pod": None,
        }
        lab["verdict"] = hr.result_verdict(lab["result_path"])
        lab["crs_version"] = hr.crs_version(lab["result_path"], lab["pod_path"])
        problems = []
        if not os.path.isfile(lab["policy_path"]):
            problems.append("missing policy-v2.yaml")
        if not os.path.isfile(lab["pod_path"]):
            problems.append("missing pod.yaml")
        if problems:
            lab["runnable"] = False
            lab["reason"] = "; ".join(problems)
        else:
            try:
                lab["policy"] = hr.parse_policy_yaml(lab["policy_path"])
                lab["pod"] = hr.parse_pod_yaml(lab["pod_path"])
                lab["policy_name"] = (lab["policy"].get("name") or "").strip()
                if not lab["policy_name"]:
                    lab["runnable"] = False
                    lab["reason"] = "policy-v2.yaml has no metadata.name"
                else:
                    lab["required_tools"] = extract_tools(lab["pod"])
            except Exception as e:
                lab["runnable"] = False
                lab["reason"] = "malformed YAML: %s" % e
        labs.append(lab)
    return labs


# --------------------------------------------------------------------------
# image tool check
# --------------------------------------------------------------------------

SHELL_KEYWORDS = {
    "if", "then", "else", "elif", "fi", "do", "done", "while", "until", "for",
    "in", "case", "esac", "function", "select", "time", "coproc", "{", "}",
    "!", "true", "false", "return", "exit", "break", "continue",
}
# where real image binaries live — pod-created scripts (/tmp, /var...) are
# workload artifacts, not image tools
SYS_BIN_PREFIXES = ("/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/",
                    "/usr/local/bin/", "/usr/local/sbin/")


def extract_tools(pod):
    """Executable names a lab's pod commands invoke (image must provide).

    First token of every statement in every container's command/args; shell
    keywords, assignments, variables, comments and pod-created file paths are
    filtered out.
    """
    tools = set()
    commands = list(pod.get("command") or [])
    # catch EVERY container/initContainer's command+args in every workload
    # doc (multi-pod labs run clients/servers in parallel containers)
    try:
        for d in hr.yaml_load_multi(pod.get("text") or ""):
            if not isinstance(d, dict):
                continue
            spec = d.get("spec") or {}
            template = (spec.get("template") or {}).get("spec") or {}
            for s in (spec, template):
                for group in ("containers", "initContainers"):
                    for c in s.get(group) or []:
                        if not isinstance(c, dict):
                            continue
                        for f in ("command", "args"):
                            v = c.get(f)
                            if isinstance(v, list):
                                commands.extend(str(x) for x in v)
                            elif v:
                                commands.append(str(v))
            commands.extend(str(c) for c in (d.get("command") or []))
    except Exception:
        pass
    # strip comments first: '#' to end-of-line (comment prose — words,
    # parenthetical remarks — must never reach the separator split)
    text = re.sub(r"#.*$", "",
                  "\n".join(str(c) for c in commands), flags=re.M)

    # `sh -c "..."` / `bash -c '...'` bodies are code — harvest them so
    # quoted-script tools are still found when quotes are stripped below
    pool = [text]
    for m in re.finditer(r"\b(?:sh|bash|dash|ash)\s+-c\s+(['\"])(.*?)\1",
                         text, re.DOTALL):
        pool.append(m.group(2))

    for chunk in pool:
        # quoted literal spans (echo strings, globs, awk programs, curl -w
        # formats): separators inside don't split, words inside aren't
        # tools — drop them. Spans containing $(...) keep their content so
        # embedded substitutions (date, seq, cat ...) are still found.
        def _q(m):
            inner = m.group(0)
            return inner[1:-1] if ("$" in inner or "`" in inner) else ""
        chunk = re.sub(r'"[^"\n]*"', _q, chunk)
        chunk = re.sub(r"'[^'\n]*'", _q, chunk)
        # split statements on ; | & ( ) and newlines; { } are NOT separators
        for seg in re.split(r"[;&|()\n]", chunk):
            seg = seg.strip()
            if not seg:
                continue
            tok = seg.split()[0].strip("'\"`")
            if not tok:
                continue
            if "=" in tok or "%" in tok:  # assignment / curl %{var}
                continue
            if "$" in tok or tok.startswith("-"):  # var ref / flag
                continue
            if tok in SHELL_KEYWORDS:
                continue
            if re.fullmatch(r"[0-9]+", tok):        # stray numbers
                continue
            if re.fullmatch(r"[A-Z][A-Z0-9_]*", tok):  # heredoc delims
                continue
            if tok.startswith("/"):
                if tok.startswith(SYS_BIN_PREFIXES):
                    tools.add(tok)
                continue                        # /tmp & friends: pod-created
            if not re.fullmatch(r"[A-Za-z0-9_+.-]*[A-Za-z_][A-Za-z0-9_+.-]*",
                                tok):
                continue
            tools.add(tok)
    return tools


def docker_missing_tools(image, tools, dry_run=False):
    """Run the image once; return the subset of `tools` absent from it.

    Returns (missing_set, error). error is set when the image itself cannot
    be executed (no sh/bash, pull failure).
    """
    if not tools:
        return set(), ""
    if dry_run:
        log("[dry-run] docker run --rm --entrypoint sh %s -c '<command -v "
            "on %d tools>'" % (image, len(tools)))
        return set(), ""
    rc, out, _ = run(["docker", "image", "inspect", image], quiet=True)
    if rc != 0:
        log("  image not local - pulling %s" % image)
        rc, out, err = run(["docker", "pull", image], timeout=600)
        if rc != 0:
            return set(), "docker pull %s failed: %s" % (image,
                                                       trim_line(err or out))
    tlist = " ".join(sorted(tools))
    check = ("for t in %s; do command -v $t >/dev/null 2>&1 || "
             "echo MISSING:$t; done") % tlist
    for shell in ("sh", "bash"):
        rc, out, err = run(["docker", "run", "--rm", "--entrypoint", shell,
                            image, "-c", check], timeout=120)
        if rc == 0:
            return {l.split(":", 1)[1].strip() for l in out.splitlines()
                    if l.startswith("MISSING:")}, ""
        if "executable file not found" not in (err or "") and rc != 127:
            break
    return set(), ("image %s cannot run a shell: %s"
                   % (image, trim_line(err or out)))


def patch_pod_image(lab, image, run_dir):
    """Write a copy of pod.yaml with the user image swapped into every
    container that has an explicit command/args (the workloads). Containers
    that rely on their image's entrypoint (no command — e.g. the httpd
    receivers in H05/H07/H08/H17/H18) keep their original image, because the
    user image would run a different entrypoint and silently break them.
    Returns the patched file path."""
    docs = hr.yaml_load_multi(open(lab["pod_path"], encoding="utf-8",
                                   errors="replace").read())
    kinds = ("Pod", "Job", "Deployment", "CronJob", "StatefulSet",
             "DaemonSet", "ReplicaSet")
    swapped, kept = [], []
    for d in docs:
        if not isinstance(d, dict) or d.get("kind") not in kinds:
            continue
        spec = d.get("spec") or {}
        specs = [spec]
        tmpl = spec.get("template")
        if isinstance(tmpl, dict) and isinstance(tmpl.get("spec"), dict):
            specs.append(tmpl["spec"])
        for s in specs:
            for group in ("containers", "initContainers"):
                for c in s.get(group) or []:
                    if not isinstance(c, dict) or not c.get("image"):
                        continue
                    if c.get("command") or c.get("args"):
                        c["image"] = image
                        swapped.append(c.get("name") or "?")
                    else:
                        kept.append("%s (%s)"
                                    % (c.get("name") or "?", c["image"]))
    if kept:
        log("  image kept for entrypoint-only container(s): %s"
            % ", ".join(kept))
    import yaml as _y
    out_path = os.path.join(run_dir, "pod-%s-%s.yaml"
                            % (lab["name"], os.getpid()))
    with open(out_path, "w", encoding="utf-8") as fh:
        _y.safe_dump_all(docs, fh, default_flow_style=False, sort_keys=False)
    return out_path


# --------------------------------------------------------------------------
# CMS policy check (policies applied earlier via crs-policy.py)
# --------------------------------------------------------------------------

def cms_policy_names(cfg, http):
    """policyName set on the CMS for this customer (limit pages as needed)."""
    names = set()
    page = 1
    while True:
        url = cfg.api("crs-policy") + "?pageSize=200&pageNumber=%d" % page
        status, body = http.get(url)
        if not crsp.ok(status):
            raise crsp.CrsError("listPolicy failed: HTTP %s %s"
                                % (status, (body or "")[:300]))
        try:
            parsed = json.loads(body)
        except ValueError:
            return names
        items = (parsed.get("data") or parsed.get("items")
                 or parsed.get("content") or []) \
            if isinstance(parsed, dict) else parsed
        if not items:
            break
        for it in items:
            if isinstance(it, dict) and it.get("policyName"):
                names.add(it["policyName"])
        if len(items) < 200:
            break
        page += 1
    return names


def build_cms():
    """Config + Http from config.yaml (same file crs-policy.py uses)."""
    cfg_path = crsp.config_file_path()
    file_cfg = crsp.load_config_file(cfg_path)
    cfg = crsp.Config(SimpleNamespace(dry_run=False), file_cfg)
    if not cfg.customer_id:
        raise crsp.CrsError("customer_id not set in config.yaml")
    return cfg, crsp.Http(cfg)


# --------------------------------------------------------------------------
# execution
# --------------------------------------------------------------------------

def run_lab(lab, ctx):
    lr = hr.LabResult(lab)
    t0 = time.time()
    try:
        hr.briefing(lab, ctx)
        # policy gate (checked in phase 3, rechecked cheaply here)
        if not lab["policy_applied"]:
            lr.verdict = "SKIPPED"
            lr.note("policy '%s' not applied on CMS - run "
                    "crs-policy.py apply %s first"
                    % (lab["policy_name"], lab["policy_path"]))
            log("[WARN] policy '%s' not applied earlier - skipping pod run"
                % lab["policy_name"])
            return lr
        if interrupted():
            lr.verdict = "ABORTED"
            return lr

        # workload: patched manifest carries the user image
        patched = patch_pod_image(lab, CFG.image, CFG.run_dir)
        log("")
        log("applying workload (image %s): %s" % (CFG.image, patched))
        ef_lab = dict(lab)
        ef_lab["pod_path"] = patched
        hr.apply_pod(ef_lab, None, lr)
        if interrupted():
            lr.verdict = "ABORTED"
            return lr

        log("")
        log("waiting %ds for events to settle..." % CFG.settle)
        sleep_check(CFG.settle)

        log("grepping evidence (policy '%s')..." % lab["policy_name"])
        evidence, ev_counts = hr.grep_evidence(ef_lab, ctx, lr, since=t0)
        lr.evidence_count = len(evidence)
        lr.state["evidence_seen"] = len(evidence) > 0
        lr.state["policy_evidence"] = ev_counts.get("policy", 0)
        lr.state["activity_evidence"] = ev_counts.get("activity", 0)
        if evidence:
            lr.verdict = "PROVEN"
            log("  evidence: %d matching event(s) (policy-name/rule-id: %d, "
                "activity/process_exec: %d)"
                % (len(evidence), ev_counts.get("policy", 0),
                   ev_counts.get("activity", 0)))
            hr.print_evidence(evidence, policy_hint=lab["policy_name"])
        else:
            lr.verdict = "NOT-PROVEN"
            log("[NOT-PROVEN] hypothesis not verified by events "
                "(may be disproven)")

        # cleanup: pod only — the policy is owned by crs-policy.py
        if CFG.keep:
            lr.note("--keep: pod left running; policy untouched")
        else:
            log("  cleanup: deleting pod (policy left in place)")
            hr.k8s_delete_manifest(patched, lr)
    except Abort:
        lr.verdict = "ABORTED"
        lr.note("aborted at prompt")
    except Exception as e:
        lr.verdict = "SKIPPED"
        lr.note("unexpected error: %s" % e)
        log("[WARN] lab failed with unexpected error: %s" % e)
    finally:
        lr.duration_s = round(time.time() - t0, 1)
    return lr


# --------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------

def main():
    for _s in (sys.stdout, sys.stderr):
        try:
            _s.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    if os.name == "nt":
        try:
            os.system("")
        except Exception:
            pass
    started_at = time.time()

    if CFG.log_file:
        try:
            hr.LOG_FH = open(CFG.log_file, "a", encoding="utf-8")
        except OSError as e:
            logerr("[FAIL] cannot open --log-file %s: %s" % (CFG.log_file, e))
            return 2

    signal.signal(signal.SIGINT, hr.on_signal)
    signal.signal(signal.SIGTERM, hr.on_signal)

    log("hypo-run-events %s - %s" % (__version__,
                                   time.strftime("%Y-%m-%d %H:%M:%S")))
    log("labs dir: %s | run dir: %s | events: %s"
        % (CFG.labs_dir, CFG.run_dir, CFG.events_file))
    sync_hr_cfg()

    if hr._yaml is None:
        logerr("[FAIL] %s" % hr.YAML_HINT)
        return 1

    results, selected, not_runnable = [], [], []
    pf = hr.Preflight()
    exit_reason = "completed"
    left_installed = []

    try:
        # ---- phase 1: preflight -------------------------------------------
        log("")
        log("== PHASE 1: PREFLIGHT ==")
        if hr.shutil.which("docker"):
            rc, _, _ = run(["docker", "ps"], quiet=True)
            pf.add("OK" if rc == 0 else "FAIL", "docker daemon responding"
                   if rc == 0 else "docker daemon not responding")
        else:
            pf.add("FAIL", "docker not installed",
                   "needed for the image tool check")
        rc, out, err = run(["kubectl", "get", "nodes",
                            "--request-timeout=10s"], quiet=True)
        pf.add("OK" if rc == 0 else "FAIL",
               "kubectl cluster reachable" if rc == 0
               else "kubectl cluster not reachable", trim_line(err or out))
        pods = hr.k8s_sensor_pods()
        pf.add("OK" if pods else "WARN",
               "sensor pod(s): %s" % ", ".join(pods) if pods
               else "no qualys-runtime-sensor pod found in qualys ns")
        try:
            cms_cfg, cms_http = build_cms()
            pf.add("OK", "CMS config loaded (%s)" % crsp.config_file_path())
            pf.facts["cms_base"] = cms_cfg.base_url
        except crsp.CrsError as e:
            cms_cfg = cms_http = None
            pf.add("FAIL", "CMS config unusable", str(e))
        if not CFG.dry_run and pf.fatal:
            pf.print_table()
            logerr("[FAIL] preflight failed - aborting")
            exit_reason = "preflight-failed"
            return 1

        labs = scan_labs(CFG.labs_dir)
        if not labs:
            logerr("[FAIL] no labs found under %s" % CFG.labs_dir)
            exit_reason = "no-labs"
            return 1

        # ---- phase 2: image check -----------------------------------------
        log("")
        log("== PHASE 2: IMAGE CHECK ==")
        if not CFG.image:
            if has_tty():
                CFG.image = prompt("pod image to run the labs on > ").strip()
            if not CFG.image:
                logerr("[FAIL] --image is required (or answer the prompt)")
                exit_reason = "usage-error"
                return 2
        log("user image: %s" % CFG.image)
        union = set()
        for lab in labs:
            if lab["runnable"]:
                union |= lab["required_tools"]
        log("tools required across all labs: %s" % (", ".join(sorted(union))
                                                  or "none"))
        missing, img_err = docker_missing_tools(CFG.image, union,
                                                dry_run=CFG.dry_run)
        if img_err:
            pf.add("FAIL" if not CFG.dry_run else "WARN",
                   "image check failed", img_err)
            if not CFG.dry_run:
                pf.print_table()
                exit_reason = "image-unusable"
                return 1
        supported, unsupported = [], []
        for lab in labs:
            if not lab["runnable"]:
                continue
            missing_for_lab = lab["required_tools"] & missing
            if missing_for_lab:
                lab["image_supported"] = False
                lab["reason"] = ("not supported by this image - missing: %s"
                                 % ", ".join(sorted(missing_for_lab)))
                unsupported.append(lab)
            else:
                supported.append(lab)
        if unsupported:
            log("")
            log("[WARN] these hypos are NOT SUPPORTED by image %s:" % CFG.image)
            for lab in unsupported:
                log("  - %s (%s)" % (lab["name"], lab["reason"]))
        log("[INFO] %d lab(s) supported by this image" % len(supported))
        if not supported:
            logerr("[FAIL] no lab can run on image %s" % CFG.image)
            exit_reason = "image-unsupported-all"
            return 1

        # ---- phase 3: policy check ----------------------------------------
        log("")
        log("== PHASE 3: POLICY CHECK ==")
        if CFG.dry_run:
            log("[dry-run] would listPolicy on CMS and match each lab's "
                "policy name")
            applied_names = set()
            for lab in supported:
                lab["policy_applied"] = False
        else:
            applied_names = cms_policy_names(cms_cfg, cms_http)
            log("CMS reports %d polic(ies) for this customer"
                % len(applied_names))
        for lab in supported:
            if CFG.dry_run or lab["policy_name"] in applied_names:
                lab["policy_applied"] = True
            else:
                lab["reason"] = ("policy '%s' not applied - run: "
                                 "python3 crs-policy.py apply %s"
                                 % (lab["policy_name"], lab["policy_path"]))
        ready = [l for l in supported if l["policy_applied"] or CFG.dry_run]
        unapplied = [l for l in supported if l not in ready]
        for lab in unapplied:
            log("[WARN] %s: %s" % (lab["name"], lab["reason"]))
        not_runnable = [l for l in labs if not l["runnable"]] + unsupported + unapplied
        if not ready:
            logerr("[FAIL] no lab has its policy applied on the CMS")
            exit_reason = "no-applied-policies"
            return 1

        # sensor DEBUG logging (payloads only appear at DEBUG) - warn only;
        # the events-file fallback may still carry evidence
        if not CFG.dry_run:
            dstate = hr.sensor_debug_state()
            if dstate == "off":
                log("[WARN] sensor has no DEBUG records - log-based evidence "
                    "may be empty; check the Qualys UI for events")
            elif dstate == "unknown":
                log("[WARN] could not read the sensor log")

        # ---- phase 4: selection -------------------------------------------
        log("")
        log("== PHASE 4: SELECTION ==")
        by_hnum = {l["hnum"]: l for l in ready}
        log("ready labs (%d):" % len(ready))
        for lab in ready:
            log("  %2d. %-32s policy=%s" % (lab["hnum"], lab["name"],
                                            lab["policy_name"]))
        max_hnum = max(by_hnum)
        if CFG.dry_run and not CFG.labs:
            selected = sorted(by_hnum)
            log("dry-run: planning all %d ready labs" % len(selected))
        elif CFG.labs:
            try:
                selected = hr.parse_selection(CFG.labs.strip(), max_hnum)
            except hr.SelectionError as e:
                logerr("[FAIL] bad --labs value: %s" % e)
                exit_reason = "usage-error"
                return 2
        elif CFG.yes or not has_tty():
            selected = sorted(by_hnum)
            log("--yes/non-tty: selecting all %d ready labs" % len(selected))
        else:
            while True:
                try:
                    text = input("select hypos to run (e.g. 1,3-5,7 / all / "
                                 "Enter=all) > ")
                except (EOFError, KeyboardInterrupt):
                    raise Abort()
                try:
                    selected = hr.parse_selection(text.strip(), max_hnum)
                    break
                except hr.SelectionError as e:
                    log("[WARN] %s - try e.g. 1,3-5,7 or all" % e)
        dropped = [n for n in selected if n not in by_hnum]
        for n in dropped:
            lab = next((l for l in labs if l["hnum"] == n), None)
            why = (lab or {}).get("reason") or "not ready"
            log("[WARN] hypo %d excluded from selection: %s" % (n, why))
        selected = [n for n in selected if n in by_hnum]
        if not selected:
            logerr("[FAIL] selection contained no ready lab")
            exit_reason = "usage-error"
            return 2
        log("selected %d lab(s): %s"
            % (len(selected), ", ".join("%d=%s" % (n, by_hnum[n]["name"])
                                        for n in selected)))
        for n in selected:
            by_hnum[n]["_index"] = n

        if CFG.dry_run:
            log("")
            log("== DRY-RUN PLAN ==")
            for n in selected:
                lab = by_hnum[n]
                log("  %2d. %s policy=%s tools=%s" % (
                    n, lab["name"], lab["policy_name"],
                    ",".join(sorted(lab["required_tools"])) or "none"))
            log("dry-run complete - no side effects performed")
            exit_reason = "dry-run"
            return 0

        # ---- phase 5: execution -------------------------------------------
        log("")
        log("== PHASE 5: EXECUTION ==")
        for gi, n in enumerate(selected, 1):
            if interrupted():
                exit_reason = "interrupted"
                break
            lab = by_hnum[n]
            log("")
            log(">>> [%d/%d] lab %d: %s" % (gi, len(selected), n, lab["name"]))
            lr = run_lab(lab, None)
            results.append(lr)
            left_installed.extend(lr.left_installed)
            log("<<< lab %d done: %s - %d evidence, %.1fs"
                % (n, lr.verdict, lr.evidence_count, lr.duration_s))
            if CFG.fail_fast and lr.verdict in ("SKIPPED", "NOT-PROVEN"):
                log("[WARN] --fail-fast: stopping after lab %s (%s)"
                    % (lab["name"], lr.verdict))
                exit_reason = "fail-fast"
                break
    except Abort:
        exit_reason = "interrupted"
    except KeyboardInterrupt:
        exit_reason = "interrupted"
    except Exception as e:
        logerr("[FAIL] unexpected error: %s" % e)
        exit_reason = "env-error" if exit_reason == "completed" else exit_reason
    finally:
        finished_at = time.time()
        if interrupted():
            exit_reason = "interrupted"
        report = hr.build_report(results, started_at, finished_at,
                                 exit_reason, pf, selected, not_runnable,
                                 left_installed)
        report["tool"] = "hypo-run-events"
        report["version"] = __version__
        ts = time.strftime("%Y%m%d-%H%M%S")
        base = os.path.join(CFG.run_dir, "hypo-run-events-%s" % ts)
        try:
            os.makedirs(CFG.run_dir, exist_ok=True)
            hr.write_report_atomic(report, base + ".json")
            hr.write_md_atomic(report, base + ".md")
            log("")
            log("report written: %s.json / %s.md" % (base, base))
        except OSError as e:
            logerr("[WARN] could not write report: %s" % e)
        hr.print_summary(results, not_runnable, exit_reason)
        if hr.LOG_FH is not None:
            try:
                hr.LOG_FH.close()
            except Exception:
                pass
        if exit_reason == "interrupted":
            return 130
        if exit_reason in ("preflight-failed", "no-labs", "env-error",
                           "image-unusable", "image-unsupported-all",
                           "no-applied-policies"):
            return 1
        if exit_reason == "usage-error":
            return 2
        return 0


if __name__ == "__main__":
    sys.exit(main())
