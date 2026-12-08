#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
crs-policy — apply / remove RuntimePolicy YAMLs via the Qualys CMS
Front-Office CRS APIs (crs-rule + crs-policy controllers).

WHAT IT DOES
------------
apply <policy.yaml>
    1. Parse the YAML and extract every rule (RuntimePolicy v2 `spec.rules[]`,
       or a multi-document v1 file where each document is one rule).
    2. Upload each rule as a CRS rule   -> POST /crs-rule   (multipart file)
    3. Create a CRS policy that references the new rule UUIDs
                                         -> POST /crs-policy (CrsPolicyRequest)
    4. Record the created policy/rule UUIDs in a state file so `remove`
       can tear the whole thing down cleanly.

remove <policy.yaml>
    Delete the CRS policy (DELETE /crs-policy/{id}) and then each CRS rule
    (DELETE /crs-rule/{id}). Uses the state file written by `apply`; if that
    is missing it falls back to matching by name via listPolicy / listRule.

API base (overridable):
    https://kubeingress.p04.eng.sjc01.qualys.com/cms
    /v1.1/customer/{customerId}/user/{userId}/crs-rule
    /v1.1/customer/{customerId}/user/{userId}/crs-policy

DEPENDENCIES
------------
Python 3 standard library + PyYAML (python3-yaml), matching hypo-run.py.
No `requests`/pip install — HTTP is done with urllib.

COMMAND LINE
------------
    crs-policy.py <apply|remove> <policy.yaml> [--dry-run]
    crs-policy.py <apply|remove> --all      [--dry-run]

With --all, every <lab>/policy-v2.yaml next to this script is processed in
order; failures are reported per policy and the batch continues, ending with a
summary. The ONLY command-line inputs are the action, the policy file (or
--all) and --dry-run. Every other detail is read from config.yaml.

CONFIG (config.yaml only — read from next to this script; no other file is used)
--------------------------------------------------------------------------------
    base_url       CMS API base incl. the /cms context path
    customer_id    tenant UUID; userId is set to this same value (required)
    created_by     audit metadata (default "citi-hypothesis")
    token          optional Authorization: Bearer <token> (blank = no auth)
    state_dir      apply/remove state files (blank -> <policy dir>/.crs-state)
    cluster_uuid   cluster UUID for the policy's clustersUuidSet
                   (blank -> empty clustersUuidSet)
    insecure       skip TLS verification for internal/self-signed certs
Policy mode (audit/enforce) is NOT configured — it is derived from the input
policy's rule actions. The URL API version is fixed at v1.1.

RULE TRANSLATION
----------------
createRule takes two parts:
  * `request` query param — the rule bookkeeping fields as JSON (ruleType,
    ruleCategory=CUSTOM, ruleName, ruleDescription, createdBy, updatedBy).
    See build_rule_wrapper().
  * multipart `file` (.yaml) — ONLY the rule logic / ruleMetadata body:
    matchFilePaths/matchBinaries, fileOperation, action. See
    build_rule_metadata().
createRule returns {"uuid": "..."}.
"""

from __future__ import annotations

import argparse
import json
import os
import ssl
import sys
import uuid as uuidlib
from urllib import request as urlrequest
from urllib import parse as urlparse
from urllib.error import HTTPError, URLError

try:
    import yaml
except ImportError:  # pragma: no cover - environment guard
    sys.stderr.write(
        "error: PyYAML is required (install python3-yaml on the host).\n"
    )
    sys.exit(1)

DEFAULT_BASE_URL = "https://kubeingress.p04.eng.sjc01.qualys.com/cms"
# CMS Front-Office URL API version (the /v1.1/ path segment). This is the API
# contract version and is constant; it is NOT the policy's apiVersion field.
URL_API_VERSION = "v1.1"
DEFAULT_CREATED_BY = "citi-hypothesis"


# --------------------------------------------------------------------------- #
# config
# --------------------------------------------------------------------------- #
CONFIG_FILE_NAME = "config.yaml"


def config_file_path():
    """The one and only config file: config.yaml next to this script."""
    return os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        CONFIG_FILE_NAME)


def load_config_file(path):
    """Load the YAML config file into a dict (empty dict if it is absent)."""
    if not os.path.exists(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)
    except (OSError, yaml.YAMLError) as e:
        die(f"could not read config file {path}: {e}")
    if data is None:
        return {}
    if not isinstance(data, dict):
        die(f"config file {path} must contain a mapping at the top level")
    return data


class Config:
    def __init__(self, args, file_cfg=None):
        fc = file_cfg or {}

        def pick(keys, default=None):
            # Every config detail comes from config.yaml only. The command line
            # carries just the action and the policy file.
            for k in keys:
                if k in fc and fc[k] is not None:
                    return fc[k]
            return default

        self.base_url = str(pick(("base_url", "baseUrl"),
                                 DEFAULT_BASE_URL)).rstrip("/")
        self.url_api_version = URL_API_VERSION
        self.customer_id = pick(("customer_id", "customerId"))
        # userId is always the same as customerId.
        self.user_id = self.customer_id
        self.created_by = pick(("created_by", "createdBy"), DEFAULT_CREATED_BY)
        self.token = pick(("token",))
        self.state_dir = pick(("state_dir", "stateDir"))
        self.cluster_uuid = pick(("cluster_uuid", "clusterUuid"))

        # policy mode is NOT configured here — it is derived from the input
        # policy's rule actions (see derive_policy_mode).
        self.insecure = _as_bool(fc.get("insecure"), False)
        self.dry_run = args.dry_run

    def require_ids(self):
        if not self.customer_id:
            die("missing required config: customer_id (set it in config.yaml)")

    def api(self, suffix):
        return (f"{self.base_url}/{self.url_api_version}/customer/{self.customer_id}"
                f"/user/{self.user_id}/{suffix.lstrip('/')}")


def _as_bool(val, default=False):
    if val is None:
        return default
    if isinstance(val, bool):
        return val
    s = str(val).strip().lower()
    if s in ("1", "true", "yes", "on", "enforce"):
        return True
    if s in ("0", "false", "no", "off", "audit", ""):
        return False
    return default


class CrsError(Exception):
    """A recoverable error for one operation; caught per-policy in batch mode."""


def die(msg, code=1):
    raise CrsError(msg)


def log(msg):
    sys.stdout.write(msg + "\n")
    sys.stdout.flush()


# --------------------------------------------------------------------------- #
# http
# --------------------------------------------------------------------------- #
class Http:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        if cfg.insecure:
            self.ctx = ssl.create_default_context()
            self.ctx.check_hostname = False
            self.ctx.verify_mode = ssl.CERT_NONE
        else:
            self.ctx = None

    def _headers(self, extra=None):
        h = {"Accept": "application/json"}
        if self.cfg.token:
            h["Authorization"] = f"Bearer {self.cfg.token}"
        if extra:
            h.update(extra)
        return h

    def _send(self, method, url, data=None, headers=None):
        if self.cfg.dry_run:
            log(f"[dry-run] {method} {url}")
            return 200, ""
        req = urlrequest.Request(url, data=data, method=method,
                                 headers=self._headers(headers))
        try:
            with urlrequest.urlopen(req, context=self.ctx, timeout=60) as resp:
                return resp.status, resp.read().decode("utf-8", "replace")
        except HTTPError as e:
            body = e.read().decode("utf-8", "replace") if e.fp else ""
            return e.code, body
        except URLError as e:
            die(f"{method} {url} failed: {e.reason}")

    def get(self, url):
        return self._send("GET", url)

    def delete(self, url):
        return self._send("DELETE", url)

    def post_json(self, url, obj):
        body = json.dumps(obj).encode("utf-8")
        return self._send("POST", url, data=body,
                          headers={"Content-Type": "application/json"})

    def post_multipart(self, url, filename, file_bytes):
        boundary = "----crspolicy" + uuidlib.uuid4().hex
        pre = (f"--{boundary}\r\n"
               f'Content-Disposition: form-data; name="file"; '
               f'filename="{filename}"\r\n'
               "Content-Type: application/octet-stream\r\n\r\n").encode("utf-8")
        post = f"\r\n--{boundary}--\r\n".encode("utf-8")
        body = pre + file_bytes + post
        ctype = f"multipart/form-data; boundary={boundary}"
        return self._send("POST", url, data=body,
                          headers={"Content-Type": ctype})


def ok(status):
    return 200 <= status < 300


def extract_uuid(body):
    """Best-effort pull of a UUID from a CMS 200 body (opaque JSON string)."""
    body = (body or "").strip()
    if not body:
        return None
    # try json first
    try:
        parsed = json.loads(body)
    except ValueError:
        parsed = body
    if isinstance(parsed, str):
        return _find_uuid_in_str(parsed)
    if isinstance(parsed, dict):
        for key in ("uuid", "id", "ruleUuid", "policyUuid", "ruleId",
                    "policyId", "data"):
            v = parsed.get(key)
            if isinstance(v, str) and _is_uuid(v):
                return v
            if isinstance(v, dict):
                inner = extract_uuid(json.dumps(v))
                if inner:
                    return inner
    return _find_uuid_in_str(body)


def _is_uuid(s):
    try:
        uuidlib.UUID(str(s))
        return True
    except (ValueError, AttributeError, TypeError):
        return False


def _find_uuid_in_str(s):
    import re
    m = re.search(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}"
                  r"-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", s or "")
    return m.group(0) if m else None


# --------------------------------------------------------------------------- #
# yaml / rule extraction
# --------------------------------------------------------------------------- #
def load_policy(path):
    with open(path, "r", encoding="utf-8") as f:
        docs = [d for d in yaml.safe_load_all(f) if d]
    if not docs:
        die(f"{path}: no YAML documents found")
    return docs


def policy_name(docs, path):
    for d in docs:
        meta = d.get("metadata") or {}
        spec = d.get("spec") or {}
        if spec.get("rules"):
            return meta.get("name") or _stem(path)
    # v1 multi-doc: derive a shared name from the file
    return _stem(path)


def _stem(path):
    return os.path.splitext(os.path.basename(path))[0]


def extract_rules(docs):
    """Return a list of (rule_name, rule_dict) pairs.

    v2: one entry per element of spec.rules[].
    v1: one entry per document (each doc is a standalone base-policy rule).
    """
    rules = []
    for d in docs:
        spec = d.get("spec") or {}
        meta = d.get("metadata") or {}
        if isinstance(spec.get("rules"), list):          # v2
            for r in spec["rules"]:
                name = r.get("name") or r.get("id") or f"rule-{len(rules)}"
                rules.append((str(name), r))
        else:                                            # v1 (doc == rule)
            name = meta.get("name") or f"rule-{len(rules)}"
            rules.append((str(name), d))
    if not rules:
        die("no rules found in policy (expected spec.rules[] or v1 docs)")
    return rules


ENFORCE_ACTIONS = {"block", "kill", "enforce", "deny", "prevent", "sigkill"}


def _rule_action(rule_dict):
    """Pull the action from a v2 rule dict or a v1 policy doc."""
    if "action" in rule_dict:
        return rule_dict.get("action")
    spec = rule_dict.get("spec") or {}
    return spec.get("action")


def derive_policy_mode(rules):
    """Enforce (True) if any rule uses a blocking action, else audit (False).

    Mode is a property of the input policy, not of the config: a policy is in
    enforce mode as soon as one of its rules blocks/kills; otherwise it audits.
    """
    for _, rd in rules:
        act = _rule_action(rd)
        if act and str(act).strip().lower() in ENFORCE_ACTIONS:
            return True
    return False


def _coerce_matches(items):
    """Normalise matchFilePaths / matchBinaries entries to {values, operator}."""
    out = []
    for it in items or []:
        if not isinstance(it, dict):
            continue
        out.append({
            "values": it.get("values") or [],
            "operator": it.get("operator"),
        })
    return out


def build_rule_wrapper(rule_name, rule_dict, created_by):
    """The CRS rule bookkeeping fields, sent as the `request` query param.

    The rule logic itself (matchFilePaths/matchBinaries, fileOperation,
    action) is NOT included here — it travels in the uploaded file; see
    build_rule_metadata().
    """
    rtype = rule_dict.get("type")
    if not rtype:
        die(f"rule '{rule_name}': missing 'type' (file/process) — cannot "
            "translate to a CRS rule")
    return {
        "ruleType": rtype,
        "ruleCategory": "CUSTOM",
        "ruleName": rule_name,
        "ruleDescription": rule_dict.get("description", ""),
        "createdBy": created_by,
        "updatedBy": created_by,
    }


def build_rule_metadata(rule_dict):
    """The rule logic (ruleMetadata body), uploaded as the multipart file.

    Contains only matchFilePaths/matchBinaries, fileOperation and action, e.g.:
        matchFilePaths:
        - values: [/QCS-H01/canary.txt]
          operator: Postfix
        fileOperation: read
        action: audit
    """
    meta = {}
    if rule_dict.get("matchFilePaths"):
        meta["matchFilePaths"] = _coerce_matches(rule_dict["matchFilePaths"])
    if rule_dict.get("matchBinaries"):
        meta["matchBinaries"] = _coerce_matches(rule_dict["matchBinaries"])
    if rule_dict.get("fileOperation"):
        meta["fileOperation"] = rule_dict["fileOperation"]
    if rule_dict.get("action"):
        meta["action"] = rule_dict["action"]
    return meta


# --------------------------------------------------------------------------- #
# state file
# --------------------------------------------------------------------------- #
def state_path(cfg: Config, src_path, name):
    base = cfg.state_dir or os.path.join(os.path.dirname(os.path.abspath(src_path)),
                                         ".crs-state")
    return os.path.join(base, f"{name}.json")


def write_state(path, state):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2)
    log(f"state written: {path}")


def read_state(path):
    if not os.path.exists(path):
        return None
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


# --------------------------------------------------------------------------- #
# commands
# --------------------------------------------------------------------------- #
def cmd_apply(cfg: Config, http: Http, src_path):
    docs = load_policy(src_path)
    name = policy_name(docs, src_path)
    rules = extract_rules(docs)
    policy_mode = derive_policy_mode(rules)
    log(f"applying policy '{name}' with {len(rules)} rule(s) from {src_path} "
        f"(mode={'enforce' if policy_mode else 'audit'}, derived from rule actions)")

    created_rules = []
    rule_uuids = []
    for rule_name, rule_dict in rules:
        wrapper = build_rule_wrapper(rule_name, rule_dict, cfg.created_by)
        metadata = build_rule_metadata(rule_dict)
        metadata_yaml = yaml.safe_dump(metadata, default_flow_style=False,
                                       sort_keys=False)
        q = urlparse.urlencode({"request": json.dumps(wrapper)})
        url = cfg.api("crs-rule") + "?" + q
        status, body = http.post_multipart(url, f"{rule_name}.yaml",
                                           metadata_yaml.encode("utf-8"))
        if not ok(status):
            rollback_rules(cfg, http, created_rules)
            die(f"create rule '{rule_name}' failed: HTTP {status} {body[:400]}")
        ruid = extract_uuid(body) or (f"dry-{rule_name}" if cfg.dry_run else None)
        if not ruid:
            rollback_rules(cfg, http, created_rules)
            die(f"create rule '{rule_name}': could not read UUID from: {body[:400]}")
        log(f"  rule '{rule_name}' -> {ruid}")
        created_rules.append({"name": rule_name, "uuid": ruid})
        rule_uuids.append(ruid)

    clusters = [cfg.cluster_uuid] if cfg.cluster_uuid else []
    req = {
        "policyName": name,
        "policyDescription": f"citi-hypothesis policy from {os.path.basename(src_path)}",
        "createdBy": cfg.created_by,
        "updatedBy": cfg.created_by,
        "policyMode": policy_mode,
        "rulesUuidSet": rule_uuids,
        "clustersUuidSet": clusters,
    }
    status, body = http.post_json(cfg.api("crs-policy"), req)
    if not ok(status):
        rollback_rules(cfg, http, created_rules)
        die(f"create policy '{name}' failed: HTTP {status} {body[:400]}")
    puid = extract_uuid(body) or ("dry-policy" if cfg.dry_run else None)
    log(f"policy '{name}' -> {puid}  (mode={'enforce' if policy_mode else 'audit'})")

    state = {
        "policyName": name,
        "policyUuid": puid,
        "rules": created_rules,
        "source": os.path.abspath(src_path),
    }
    if cfg.dry_run:
        log(f"[dry-run] would write state: {state_path(cfg, src_path, name)}")
    else:
        write_state(state_path(cfg, src_path, name), state)
    log("apply complete.")


def rollback_rules(cfg: Config, http: Http, created_rules):
    if not created_rules:
        return
    log("rolling back created rules...")
    for r in reversed(created_rules):
        http.delete(cfg.api(f"crs-rule/{r['uuid']}"))
        log(f"  deleted rule {r['uuid']}")


def cmd_remove(cfg: Config, http: Http, src_path):
    docs = load_policy(src_path)
    name = policy_name(docs, src_path)
    sp = state_path(cfg, src_path, name)
    state = read_state(sp)

    if state:
        policy_uuid = state.get("policyUuid")
        rule_uuids = [r["uuid"] for r in state.get("rules", [])]
        log(f"removing policy '{name}' from state file {sp}")
    else:
        log(f"no state file at {sp}; resolving '{name}' by name via the API")
        policy_uuid = resolve_policy_by_name(cfg, http, name)
        rule_uuids = resolve_rules_by_names(
            cfg, http, [rn for rn, _ in extract_rules(docs)])

    # policy first, then its rules
    if policy_uuid:
        status, body = http.delete(cfg.api(f"crs-policy/{policy_uuid}"))
        log(f"  policy {policy_uuid}: HTTP {status}"
            + ("" if ok(status) else f" {body[:200]}"))
    else:
        log("  no policy UUID resolved; skipping policy delete")

    for ruid in rule_uuids:
        status, body = http.delete(cfg.api(f"crs-rule/{ruid}"))
        log(f"  rule {ruid}: HTTP {status}"
            + ("" if ok(status) else f" {body[:200]}"))

    if state and not cfg.dry_run:
        try:
            os.remove(sp)
            log(f"state removed: {sp}")
        except OSError:
            pass
    log("remove complete.")


def _list_items(cfg: Config, http: Http, suffix):
    status, body = http.get(cfg.api(suffix) + "?limit=1000")
    if not ok(status):
        die(f"list {suffix} failed: HTTP {status} {body[:300]}")
    try:
        parsed = json.loads(body)
    except ValueError:
        return []
    if isinstance(parsed, dict):
        for key in ("data", "items", "content", "results"):
            if isinstance(parsed.get(key), list):
                return parsed[key]
        return [parsed]
    return parsed if isinstance(parsed, list) else []


def _item_name(item):
    if not isinstance(item, dict):
        return None
    return item.get("policyName") or item.get("name") or item.get("ruleName")


def _item_uuid(item):
    if not isinstance(item, dict):
        return None
    for k in ("uuid", "id", "policyUuid", "ruleUuid", "policyId", "ruleId"):
        if item.get(k):
            return item[k]
    return None


def resolve_policy_by_name(cfg, http, name):
    for it in _list_items(cfg, http, "crs-policy"):
        if _item_name(it) == name:
            return _item_uuid(it)
    return None


def resolve_rules_by_names(cfg, http, names):
    wanted = set(names)
    out = []
    for it in _list_items(cfg, http, "crs-rule"):
        if _item_name(it) in wanted:
            u = _item_uuid(it)
            if u:
                out.append(u)
    return out


# --------------------------------------------------------------------------- #
# cli
# --------------------------------------------------------------------------- #
def build_parser():
    p = argparse.ArgumentParser(
        prog="crs-policy",
        description="Apply / remove RuntimePolicy YAMLs via the Qualys CMS CRS APIs.")
    p.add_argument("action", choices=["apply", "remove"])
    p.add_argument("policy", nargs="?",
                   help="path to the RuntimePolicy YAML "
                        "(omit when using --all)")
    p.add_argument("--all", action="store_true",
                   help="apply/remove every */policy-v2.yaml under the labs "
                        "directory (the script's directory)")
    p.add_argument("--dry-run", action="store_true",
                   help="print the calls, make no changes")
    return p


def discover_v2_policies():
    """All <lab>/policy-v2.yaml next to this script (excluding TEMPLATE)."""
    root = os.path.dirname(os.path.abspath(__file__))
    import glob
    found = glob.glob(os.path.join(root, "*", "policy-v2.yaml"))
    return sorted(p for p in found
                  if os.path.basename(os.path.dirname(p)) != "TEMPLATE")


def run_one(cfg, http, action, path):
    if action == "apply":
        cmd_apply(cfg, http, path)
    else:
        cmd_remove(cfg, http, path)


def main(argv=None):
    args = build_parser().parse_args(argv)
    cfg_path = config_file_path()
    file_cfg = load_config_file(cfg_path)
    if file_cfg:
        log(f"using config file: {cfg_path}")
    cfg = Config(args, file_cfg)
    cfg.require_ids()
    http = Http(cfg)

    if args.all:
        if args.policy:
            die("give either a policy file or --all, not both")
        policies = discover_v2_policies()
        if not policies:
            die("no */policy-v2.yaml files found next to crs-policy.py")
        total = len(policies)
        log(f"{args.action}: {total} v2 policies discovered")
        results = []
        for i, path in enumerate(policies, 1):
            rel = os.path.relpath(path, os.path.dirname(os.path.abspath(__file__)))
            log(f"\n===== [{i}/{total}] {args.action} {rel} =====")
            try:
                run_one(cfg, http, args.action, path)
                results.append((rel, True))
                log(f"----- [{i}/{total}] OK: {rel} -----")
            except CrsError as e:
                results.append((rel, False))
                sys.stderr.write(f"error: {e}\n")
                log(f"----- [{i}/{total}] FAILED: {rel} -----")
        ok_n = sum(1 for _, good in results if good)
        log(f"\n===== summary: {ok_n}/{total} {args.action} OK =====")
        for rel, good in results:
            log(f"  {'OK    ' if good else 'FAILED'}  {rel}")
        if ok_n != total:
            sys.exit(1)
        return

    if not args.policy:
        die("a policy file is required (or pass --all)")
    if not os.path.exists(args.policy):
        die(f"policy file not found: {args.policy}")
    run_one(cfg, http, args.action, args.policy)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
    except CrsError as e:
        sys.stderr.write(f"error: {e}\n")
        sys.exit(1)
