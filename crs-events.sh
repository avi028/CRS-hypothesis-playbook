#!/usr/bin/env bash
# -*- shell-script -*-
#
# crs-events.sh — pure-shell (bash + awk + sed + grep) port of
# crs-events.py. Runs citi-hypothesis labs on a live Qualys CRS cluster
# WITHOUT deploying policies: crs-policy.py owns them. This runner only
# verifies the lab's policy exists on the CMS (listPolicy, matched by
# policy name), then applies the lab's pod.yaml to generate events and
# greps the sensor logs for evidence.
#
# No YAML/JSON libraries — pod.yaml / policy-v2.yaml / config.yaml /
# listPolicy responses are parsed with awk/grep/sed state machines.
#
# USAGE
# -----
#     sudo ./crs-events.sh --image registry/access/tools:latest
#     sudo ./crs-events.sh --image myimg --labs 1,3-5
#     sudo ./crs-events.sh --image myimg --labs all --dry-run
#
# PHASES (same as the Python version)
#     1. preflight     docker, kubectl cluster, CMS config (config.yaml)
#     2. image check   run the user image ONCE; verify every tool each lab's
#                      pod.yaml invokes exists in it (labs missing tools are
#                      reported "not supported by this image")
#     3. policy check  policy-v2 metadata.name must exist on the CMS
#     4. selection     hypothesis numbers; single / range / comma-list / all
#     5. execution     per lab: patch pod image -> kubectl apply -> settle ->
#                      evidence grep -> verdict -> delete pod (policy untouched)
#     6. summary       consolidated report (json + md)
#
# OPTIONS: --image --labs --labs-dir --events-file --run-dir --log-file
#          --settle --timeout-cmd --timeout-poll --max-events
#          --yes/--no-prompt --fail-fast --keep --dry-run --debug
#          --no-color --version  (all also settable via CRS_RUN_* env vars)
#
# EXIT CODES: 0 done | 1 preflight/env failure | 2 usage | 130 interrupted

set -u
VERSION="1.0.0"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUN_DIR_DEFAULT="/tmp/citi-labs"

# --------------------------------------------------------------------------
# config (CLI > env > default), mirroring crs-events.py's build_cfg
# --------------------------------------------------------------------------

# legacy env-var prefix kept working after the hypo-run -> crs rename
for _k in $(compgen -e HYPO_RUN_); do
    _n="CRS_RUN_${_k#HYPO_RUN_}"
    eval "export $_n=\"\${$_n:-\$$_k}\""
done
unset _k _n

IMAGE="${CRS_RUN_IMAGE:-}"
LABS_SEL="${CRS_RUN_LABS:-}"
LABS_DIR="${CRS_RUN_LABS_DIR:-$SCRIPT_DIR}"
RUN_DIR="${RUN_DIR:-$RUN_DIR_DEFAULT}"
EVENTS_FILE="${CRS_RUN_EVENTS_FILE:-$RUN_DIR/events.jsonl}"
LOG_FILE="${CRS_RUN_LOG_FILE:-}"
SETTLE="${CRS_RUN_SETTLE:-5}"
TIMEOUT_CMD="${CRS_RUN_TIMEOUT_CMD:-30}"
TIMEOUT_POLL="${CRS_RUN_TIMEOUT_POLL:-60}"
MAX_EVENTS="${CRS_RUN_MAX_EVENTS:-20}"
MAX_LOG_BYTES="${CRS_RUN_MAX_LOG_BYTES:-20971520}"
YES=0; FAIL_FAST=0; KEEP=0; DRY_RUN=0; DEBUG=0; NO_COLOR=0
env_bool() { [ "${1:-}" = "1" ] || [ "${1:-}" = "true" ] || [ "${1:-}" = "yes" ]; }
env_bool "${CRS_RUN_YES:-}"       && YES=1
env_bool "${CRS_RUN_FAIL_FAST:-}" && FAIL_FAST=1
env_bool "${CRS_RUN_KEEP:-}"      && KEEP=1
env_bool "${CRS_RUN_DRY_RUN:-}"   && DRY_RUN=1
env_bool "${CRS_RUN_DEBUG:-}"     && DEBUG=1
env_bool "${CRS_RUN_NO_COLOR:-}${NO_COLOR:-}" && NO_COLOR=1

usage() {
    cat <<'USAGE'
usage: crs-events.sh --image IMG [--labs SEL] [options]

  --image IMG        pod image (required; prompted on a TTY)
  --labs SEL         selection: 1,3-5,7 or all (prompted on a TTY)
  --labs-dir DIR     lab directory (default: dir of this script)
  --events-file F    capture file fallback (default: $RUN_DIR/events.jsonl)
  --run-dir DIR      scratch dir (default: /tmp/citi-labs)
  --log-file F       tee output to F
  --settle S         wait after workload (default 5)
  --timeout-cmd S    per-command timeout (default 30)
  --timeout-poll S   pod-ready poll budget (default 60)
  --max-events N     evidence lines printed per lab (default 20)
  --yes, --no-prompt no interactive confirmations (selects all)
  --fail-fast        stop on first lab failure
  --keep             leave pods running after each lab
  --dry-run          plan only — no docker/kubectl/CMS side effects
  --debug            echo every command
  --no-color         disable ANSI colors
  --version          print version and exit
USAGE
}

while [ $# -gt 0 ]; do
    case "$1" in
        --image)        IMAGE="${2:?}"; shift 2 ;;
        --labs)         LABS_SEL="${2:?}"; shift 2 ;;
        --labs-dir)     LABS_DIR="${2:?}"; shift 2 ;;
        --events-file)  EVENTS_FILE="${2:?}"; shift 2 ;;
        --run-dir)      RUN_DIR="${2:?}"; shift 2 ;;
        --log-file)     LOG_FILE="${2:?}"; shift 2 ;;
        --settle)       SETTLE="${2:?}"; shift 2 ;;
        --timeout-cmd)  TIMEOUT_CMD="${2:?}"; shift 2 ;;
        --timeout-poll) TIMEOUT_POLL="${2:?}"; shift 2 ;;
        --max-events)   MAX_EVENTS="${2:?}"; shift 2 ;;
        --yes|--no-prompt) YES=1; shift ;;
        --fail-fast)    FAIL_FAST=1; shift ;;
        --keep)         KEEP=1; shift ;;
        --dry-run)      DRY_RUN=1; shift ;;
        --debug)        DEBUG=1; shift ;;
        --no-color)     NO_COLOR=1; shift ;;
        --version)      echo "crs-events.sh $VERSION"; exit 0 ;;
        -h|--help)      usage; exit 0 ;;
        *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

# --------------------------------------------------------------------------
# output / process helpers
# --------------------------------------------------------------------------

if [ "$NO_COLOR" -eq 0 ] && [ -t 1 ]; then
    C_RED=$'\033[31m'; C_GRN=$'\033[32m'; C_YEL=$'\033[33m'
    C_DIM=$'\033[2m';  C_RST=$'\033[0m'
else
    C_RED=""; C_GRN=""; C_YEL=""; C_DIM=""; C_RST=""
fi

log() {
    if [ -n "$LOG_FILE" ]; then printf '%s\n' "$*" | tee -a "$LOG_FILE"
    else printf '%s\n' "$*"; fi
}
logerr() {
    if [ -n "$LOG_FILE" ]; then printf '%s\n' "$*" | tee -a "$LOG_FILE" >&2
    else printf '%s\n' "$*" >&2; fi
}
logf() {  # printf-style log: logf FMT args...
    local fmt="$1"; shift
    if [ -n "$LOG_FILE" ]; then printf "$fmt\n" "$@" | tee -a "$LOG_FILE"
    else printf "$fmt\n" "$@"; fi
}
trim_line() { printf '%s' "${1:-}" | head -1 | cut -c1-"${2:-200}"; }

INTERRUPTED=0
on_signal() { INTERRUPTED=1; }
trap on_signal INT TERM
interrupted() { [ "$INTERRUPTED" -ne 0 ]; }
sleep_check() {
    local end=$(( $(date +%s) + ${1:-0} ))
    while [ "$(date +%s)" -lt "$end" ]; do
        interrupted && return 1
        sleep 1
    done
    return 0
}

has_tty() { [ -t 0 ]; }
RUN_ERR=""
run() {
    # run CMD... -> stdout on stdout, RUN_ERR=stderr, rc returned
    local ef; ef="$(mktemp)"; local out rc
    [ "$DEBUG" -eq 1 ] && log "${C_DIM}+ $*${C_RST}"
    if command -v timeout >/dev/null 2>&1; then
        out=$(timeout "$TIMEOUT_CMD" "$@" 2>"$ef"); rc=$?
    else
        out=$("$@" 2>"$ef"); rc=$?
    fi
    RUN_ERR="$(cat "$ef")"; rm -f "$ef"
    printf '%s' "$out"
    return $rc
}
run_to() {
    # run_to SECONDS CMD... (explicit timeout)
    local t=$1; shift; local ef out rc; ef="$(mktemp)"
    [ "$DEBUG" -eq 1 ] && log "${C_DIM}+ $*${C_RST}"
    if command -v timeout >/dev/null 2>&1; then
        out=$(timeout "$t" "$@" 2>"$ef"); rc=$?
    else
        out=$("$@" 2>"$ef"); rc=$?
    fi
    RUN_ERR="$(cat "$ef")"; rm -f "$ef"
    printf '%s' "$out"
    return $rc
}

# --------------------------------------------------------------------------
# YAML/awk helpers — the pure-shell parsing layer
# --------------------------------------------------------------------------

# Tool extraction: one awk program per pod.yaml.
#   stage 1 — pull every command:/args: item out of the YAML (flow lists,
#             block lists, and | / > block scalars, across all containers,
#             initContainers, and pod template specs)
#   stage 2 — the crs-events token pipeline: strip comments, harvest
#             sh -c '...' / "..." bodies, drop quoted literals (keep spans
#             containing $ or ` so $(...) still parses), split on ; & | ( )
#             and newlines, first-token-of-statement with the keyword /
#             assignment / variable / path filters.
read -r -d '' EXTRACT_TOOLS_AWK <<'AWKEOF' || true
function ind(s,   i) { i = 0; while (substr(s, i+1, 1) == " " || substr(s, i+1, 1) == "\t") i++; return i }
function emit(t)   { cmdtext = cmdtext t "\n" }
BEGIN {
    split("if then else elif fi do done while until for in case esac function select time coproc { } ! true false return exit break continue", kws, " ")
    for (x in kws) kw[kws[x]] = 1
    S = -1; K = -1; I = -1; infl = 0
}

# split the inside of a [a, "b", 'c'] flow list into unquoted items
function split_flow(s,   i,n,c,q,item) {
    n = length(s); item = ""; q = ""
    for (i = 1; i <= n; i++) {
        c = substr(s, i, 1)
        if (q == "" && c == ",") { emit_item(item); item = ""; continue }
        item = item c
        if (q != "" && q == "\"" && c == "\\") { item = item substr(s, i+1, 1); i++; continue }
        if (q == "" && (c == "\"" || c == "'")) q = c
        else if (c == q) q = ""
    }
    emit_item(item)
}
function emit_item(it) {
    gsub(/^[ \t\r\n]+|[ \t\r\n]+$/, "", it)
    if (it == "") return
    if ((substr(it,1,1) == "\"" && substr(it,length(it),1) == "\"") ||
        (substr(it,1,1) == "'"  && substr(it,length(it),1) == "'"))
        it = substr(it, 2, length(it)-2)
    gsub(/\\"/, "\"", it); gsub(/\\\\/, "\\", it)
    emit(it)
}

{ line = $0; li = ind(line) }

# inside a | or > block scalar: content while deeper than the dash indent
S >= 0 {
    if (line ~ /^[ \t]*$/ || li > S) { emit(line); next }
    S = -1
}

# inside a block list (command:/args: followed by "- item" lines)
K >= 0 {
    if (line ~ /^[ \t]*$/)        { next }          # blank between items
    if (line ~ /^[ \t]*#/)        { next }          # yaml comment between items
    if (line ~ /^[ \t]*-[ \t-]/) {                  # a "- ..." line
        if (I < 0) I = li                          # lock item indent on first
        if (li == I) {                             # item boundary
            item = line; sub(/^[ \t]*-[ \t]?/, "", item)
            if (item ~ /^[|>][+-]?[ \t]*$/) { S = li; next }
            emit_item(item); next
        }
        if (li < I) { K = -1; I = -1 }             # shallower dash: list over
        else { emit(line); next }                  # deeper dash: item content
    }
    else if (li <= K || (I >= 0 && li <= I)) { K = -1; I = -1 }   # dedent: over
    else { emit(line); next }                      # continuation line
}

# a new command:/args: key (optionally a list item: "- command:")
{
    rest = line
    sub(/^[ \t]*-[ \t]+/, "", rest)                  # "- command:" form
    if (rest ~ /^[ \t]*(command|args):/) {
        sub(/^[ \t]*(command|args):[ \t]*/, "", rest)
        if (rest ~ /^\[/) {
            # flow list — accumulate until ']' outside quotes (check the
            # buffer BEFORE pulling more lines: a one-line list must not
            # swallow the next yaml line)
            flbuf = rest
            while (1) {
                q = ""; done = 0
                for (i = 1; i <= length(flbuf); i++) {
                    c = substr(flbuf, i, 1)
                    if (q != "" && q == "\"" && c == "\\") { i++; continue }
                    if (q == "" && (c == "\"" || c == "'")) q = c
                    else if (c == q) q = ""
                    else if (q == "" && c == "]") { done = i; break }
                }
                if (done || getline nl <= 0) break
                flbuf = flbuf "\n" nl
            }
            inner = flbuf
            sub(/^[ \t]*\[/, "", inner)
            q = ""; cut = length(inner)
            for (i = 1; i <= length(inner); i++) {
                c = substr(inner, i, 1)
                if (q != "" && q == "\"" && c == "\\") { i++; continue }
                if (q == "" && (c == "\"" || c == "'")) q = c
                else if (c == q) q = ""
                else if (q == "" && c == "]") { cut = i - 1; break }
            }
            split_flow(substr(inner, 1, cut))
            next
        }
        if (rest ~ /^[|>][+-]?[ \t]*$/) { S = ind(line); next }
        if (rest ~ /^[ \t]*$/)          { K = ind(line); I = -1; next }
        emit_item(rest)                              # scalar on the key line
        next
    }
    # any other line: outside command/args blocks
    next
}

END {
    # ---- stage 2: the token pipeline (same as extract_tools in the .py) ----
    gsub(/#[^\n]*/, "", cmdtext)                     # comments to EOL

    # harvest `sh|bash|dash|ash -c "..."` / `'...'` bodies into the pool
    npool = 1; pool[1] = cmdtext
    s = cmdtext
    while (match(s, /(^|[^A-Za-z0-9_])(sh|bash|dash|ash)[ \t]+-c[ \t]+["']/)) {
        pre = substr(s, RSTART, RLENGTH)
        q = substr(pre, RLENGTH, 1)
        rest = substr(s, RSTART + RLENGTH)
        end = 0; i = 1; n = length(rest)
        while (i <= n) {
            c = substr(rest, i, 1)
            if (q == "\"" && c == "\\") { i += 2; continue }
            if (c == q) { end = i; break }
            i++
        }
        if (end == 0) { pool[++npool] = rest; break }
        pool[++npool] = substr(rest, 1, end - 1)
        s = substr(rest, end + 1)
    }

    for (p = 1; p <= npool; p++) {
        chunk = dequote(pool[p])
        nseg = split(chunk, segs, /[;&|()\n]/)
        for (i = 1; i <= nseg; i++) {
            seg = segs[i]
            gsub(/^[ \t\r]+|[ \t\r]+$/, "", seg)
            if (seg == "") continue
            split(seg, w, "[ \t]+")
            tok = w[1]
            gsub(/^["'`]+|["'`]+$/, "", tok)
            if (tok == "") continue
            if (index(tok, "=") || index(tok, "%")) continue
            if (index(tok, "$") || substr(tok,1,1) == "-") continue
            if (tok in kw) continue
            if (tok ~ /^[0-9]+$/) continue
            if (tok ~ /^[A-Z][A-Z0-9_]*$/) continue
            if (substr(tok,1,1) == "/") {
                if (tok ~ /^\/(bin|sbin|usr\/bin|usr\/sbin|usr\/local\/bin|usr\/local\/sbin)\//)
                    tools[tok] = 1
                continue                            # /tmp & friends: pod-created
            }
            if (tok !~ /^[A-Za-z0-9_+.\-]*[A-Za-z_][A-Za-z0-9_+.\-]*$/) continue
            tools[tok] = 1
        }
    }
    for (t in tools) print t
}

# drop quoted literal spans; spans containing $ or ` keep their content
# (just the quote chars go) so $(...) substitutions still split
function dequote(s,   out,i,n,c,q,inner,keep) {
    out = ""; i = 1; n = length(s)
    while (i <= n) {
        c = substr(s, i, 1)
        if (c != "\"" && c != "'") { out = out c; i++; continue }
        q = c; inner = ""; i++
        while (i <= n) {
            c = substr(s, i, 1)
            if (q == "\"" && c == "\\") { inner = inner c substr(s, i+1, 1); i += 2; continue }
            if (c == q) break
            inner = inner c; i++
        }
        if (i > n) { out = out inner; break }      # unterminated → content
        i++
        keep = (index(inner, "$") > 0 || index(inner, "`") > 0)
        if (keep) out = out inner
    }
    return out
}
AWKEOF

extract_tools() {  # pod.yaml path -> required tool names, one per line
    awk "$EXTRACT_TOOLS_AWK" "$1" 2>/dev/null | sort -u
}

# policy-v2.yaml -> "policy_name|rule_id1,rule_id2,..."
policy_info() {
    awk '
        function ind(s,   i){i=0;while(substr(s,i+1,1)==" "||substr(s,i+1,1)=="\t")i++;return i}
        BEGIN{ kind=""; md=-1; have=0; rk=-1; I=-1; rid=""; rname=""; nids=0 }
        /^---/ { if (I>=0 && rname!="") flush(); md=-1; rk=-1; I=-1 }
        function flush(   x){ if (rid!="") ids[++nids]=rid; else if (rname!="") ids[++nids]=rname; rid=""; rname="" }
        {
            li = ind($0)
            if ($0 ~ /^kind:/) { kind = $0; sub(/^kind:[ \t]*/, "", kind); sub(/[ \t].*$/, "", kind) }
            if ($0 ~ /^metadata:[ \t]*$/) { md = li; next }
            if (md >= 0 && li > md && $0 ~ /^[ \t]*name:[ \t]*/ && pname == "") {
                v = $0; sub(/^[ \t]*name:[ \t]*/, "", v); gsub(/^["'"'"']|["'"'"']$/, "", v); pname = v
            }
            if (md >= 0 && li <= md) md = -1
            if ($0 ~ /^[ \t]*rules:[ \t]*$/) { rk = li; next }
            if (rk >= 0) {
                if (li < rk || (li == rk && $0 !~ /^[ \t]*-/)) {
                    if (I >= 0) flush(); rk = -1; I = -1
                } else if (li == rk + 0 && $0 ~ /^[ \t]*-[ \t-]/) {
                    # new rules item — dash may sit at rk or deeper; lock I on first
                    if (I < 0) I = li
                    if (li == I) { if (I >= 0 && (rid != "" || rname != "")) flush();
                        it = $0; sub(/^[ \t]*-[ \t]?/, "", it)
                        if (it ~ /^name:[ \t]*/ && rname == "") { v=it; sub(/^name:[ \t]*/,"",v); gsub(/^["'"'"']|["'"'"']$/,"",v); rname=v }
                        if (it ~ /^id:[ \t]*/   && rid   == "") { v=it; sub(/^id:[ \t]*/,"",v);   gsub(/^["'"'"']|["'"'"']$/,"",v); rid=v }
                        next
                    }
                }
                if (I >= 0 && li == I + 2) {
                    if ($0 ~ /^[ \t]*id:[ \t]*/ && rid == "")   { v=$0; sub(/^[ \t]*id:[ \t]*/,"",v);   gsub(/^["'"'"']|["'"'"']$/,"",v); rid=v }
                    if ($0 ~ /^[ \t]*name:[ \t]*/ && rname == "") { v=$0; sub(/^[ \t]*name:[ \t]*/,"",v); gsub(/^["'"'"']|["'"'"']$/,"",v); rname=v }
                }
                next
            }
        }
        END { if (I>=0) flush();
              out = pname "|"; sep=""; for(i=1;i<=nids;i++){out=out sep ids[i]; sep=","}
              print out }
    ' "$1" 2>/dev/null
}

# workload refs "kind|name|namespace|has_command" per workload doc
pod_refs() {
    awk '
        function ind(s,   i){i=0;while(substr(s,i+1,1)==" "||substr(s,i+1,1)=="\t")i++;return i}
        function flush(){ if (kind ~ /^(Pod|Job|Deployment|CronJob|StatefulSet|DaemonSet|ReplicaSet)$/ && name != "")
                              print kind "|" name "|" (ns == "" ? "default" : ns) "|" hascmd
                          kind=""; name=""; ns=""; md=-1; hascmd=0 }
        /^[ \t]*---/ { flush(); next }
        /^kind:/     { flush(); kind=$0; sub(/^kind:[ \t]*/,"",kind); sub(/[ \t].*$/,"",kind); next }
        {
            li = ind($0)
            if ($0 ~ /^[ \t]*-?[ \t]*(command|args):/) hascmd = 1
            if ($0 ~ /^metadata:[ \t]*$/) { md = li; next }
            if (md >= 0) {
                if (li <= md && $0 !~ /^[ \t]*$/) { md = -1 }
                else {
                    if ($0 ~ /^[ \t]*name:[ \t]*/ && name == "")
                        { v=$0; sub(/^[ \t]*name:[ \t]*/,"",v); gsub(/^["'"'"']|["'"'"']$/,"",v); name=v }
                    if ($0 ~ /^[ \t]*namespace:[ \t]*/ && ns == "")
                        { v=$0; sub(/^[ \t]*namespace:[ \t]*/,"",v); gsub(/^["'"'"']|["'"'"']$/,"",v); ns=v }
                }
            }
        }
        END { flush() }
    ' "$1" 2>/dev/null
}

# patch_pod_image pod.yaml image out.yaml keptfile
# swap image only on container/initContainer items carrying command: or args:
patch_pod_image() {
    awk -v newimg="$2" -v kept="$4" '
        function ind(s,   i){i=0;while(substr(s,i+1,1)==" "||substr(s,i+1,1)=="\t")i++;return i}
        function flush(   i,has_cmd,name,img,out_line) {
            if (nb == 0) return
            has_cmd = 0; name = "?"; img = ""
            for (i = 1; i <= nb; i++) {
                if (buf[i] ~ /^[ \t]*-[ \t]*(command|args):/ || buf[i] ~ /^[ \t]+(command|args):/) has_cmd = 1
                if (name == "?" && buf[i] ~ /^[ \t]*-[ \t]*name:/)
                    { v=buf[i]; sub(/^[ \t]*-[ \t]*name:[ \t]*/,"",v); name=v }
                if (name == "?" && buf[i] ~ /^[ \t]+name:/)
                    { v=buf[i]; sub(/^[ \t]*name:[ \t]*/,"",v); name=v }
                if (img == "" && buf[i] ~ /^[ \t]*-?[ \t]*image:/)
                    { v=buf[i]; sub(/^[ \t]*-?[ \t]*image:[ \t]*/,"",v); img=v }
            }
            for (i = 1; i <= nb; i++) {
                out_line = buf[i]
                if (has_cmd && buf[i] ~ /^[ \t]*-?[ \t]*image:[ \t]*/) {
                    line = buf[i]
                    sub(/image:[ \t]*[^ \t]+/, "image: " newimg, line)
                    out_line = line
                }
                print out_line
            }
            if (!has_cmd && img != "") printf "KEPT|%s|%s\n", name, img > kept
            nb = 0
        }
        {
            li = ind($0)
            if (KC >= 0) {
                if ($0 ~ /^[ \t]*$/) { buf[++nb] = $0; next }     # keep blank lines
                if (li < KC || (li == KC && $0 !~ /^[ \t]*-[ \t-]/)) {
                    flush(); KC = -1
                } else if (li == KC && $0 ~ /^[ \t]*-[ \t-]/) {
                    flush(); buf[++nb] = $0; next                # new item
                } else { buf[++nb] = $0; next }                  # item content
            }
            if ($0 ~ /^[ \t]*(initContainers|containers):[ \t]*$/) {
                KC = li; nb = 0; print $0; next
            }
            print $0
        }
        END { flush() }
    ' "$1" > "$3"
}

# --------------------------------------------------------------------------
# config.yaml (flat key: value — same file crs-policy.py reads)
# --------------------------------------------------------------------------

cfg_value() {  # cfg_value key -> value (quotes stripped)
    awk -v key="$1" '
        $0 ~ "^" key ":" {
            sub("^" key ":[ \t]*", "")
            sub(/[ \t]*#.*$/, "")
            gsub(/^["'"'"']|["'"'"']$/, "")
            print; exit
        }' "$2" 2>/dev/null
}

CMS_CFG="$SCRIPT_DIR/config.yaml"
BASE_URL=""; CUSTOMER_ID=""; TOKEN=""; INSECURE=0
load_cms_cfg() {
    [ -f "$CMS_CFG" ] || return 1
    BASE_URL="$(cfg_value base_url "$CMS_CFG")"
    CUSTOMER_ID="$(cfg_value customer_id "$CMS_CFG")"
    TOKEN="$(cfg_value token "$CMS_CFG")"
    [ "$(cfg_value insecure "$CMS_CFG")" = "true" ] && INSECURE=1 || INSECURE=0
    [ -n "$BASE_URL" ] && [ -n "$CUSTOMER_ID" ]
}

curl_k() { [ "$INSECURE" -eq 1 ] && printf -- "-k"; }

cms_list_policy_names() {  # all policyName values on the CMS, one per line
    local page=1 url code body auth=() count
    [ -n "$TOKEN" ] && auth=(-H "Authorization: Bearer $TOKEN")
    while :; do
        url="$BASE_URL/v1.1/customer/$CUSTOMER_ID/user/$CUSTOMER_ID/crs-policy?pageSize=200&pageNumber=$page"
        body="$(curl -sS $(curl_k) "${auth[@]}" -o /tmp/.hre-cms-$$.json -w '%{http_code}' "$url" 2>/dev/null)"
        code="${body: -3}"
        case "$code" in 2*) : ;; *) rm -f /tmp/.hre-cms-$$.json; return 1 ;; esac
        grep -oE '"policyName"[[:space:]]*:[[:space:]]*"[^"]*"' /tmp/.hre-cms-$$.json 2>/dev/null \
            | sed -E 's/.*:[[:space:]]*"([^"]*)"/\1/'
        count=$(grep -coE '"policyName"[[:space:]]*:' /tmp/.hre-cms-$$.json 2>/dev/null || echo 0)
        rm -f /tmp/.hre-cms-$$.json
        [ "$count" -lt 200 ] && break
        page=$((page + 1))
    done
}

# --------------------------------------------------------------------------
# preflight
# --------------------------------------------------------------------------

PF_FATAL=0
PF_ITEMS=()
pf_add() {  # severity label [detail]
    PF_ITEMS+=("$1|$2|${3:-}")
    [ "$1" = "FAIL" ] && PF_FATAL=1
    local mark="[OK]  "
    case "$1" in
        FAIL) mark="${C_RED}[FAIL]${C_RST}" ;; WARN) mark="${C_YEL}[WARN]${C_RST}" ;;
        INFO) mark="[INFO]" ;;
    esac
    if [ -n "${3:-}" ]; then log "$mark $2 - $3"; else log "$mark $2"; fi
}

k8s_sensor_pods() {
    kubectl get pods -n qualys --no-headers \
        -o custom-columns=:metadata.name --request-timeout=10s 2>/dev/null \
        | grep qualys-runtime-sensor
}

SENSOR_LOG_FILES="/usr/local/qualys/runtime-sensor/data/logs/runtime_sensor.log
/usr/local/qualys/runtime-sensor/data/logs/ebpfAgentLogFile.log"

sensor_log_sample() {  # pod file -> tail(2000) via exec, kubectl logs fallback
    local pod="$1" f="$2" out
    out=$(run_to "$TIMEOUT_CMD" kubectl exec -n qualys "$pod" -- tail -n 2000 "$f")
    if [ -n "$out" ]; then printf '%s' "$out"; return 0; fi
    run_to "$TIMEOUT_CMD" kubectl logs -n qualys "$pod" --tail=2000
}

sensor_debug_state() {  # ok | off | unknown
    local pods pod f txt saw=0
    pods="$(k8s_sensor_pods)" || return 0
    [ -n "$pods" ] || { echo unknown; return 0; }
    while IFS= read -r pod; do
        while IFS= read -r f; do
            txt="$(sensor_log_sample "$pod" "$f")"
            [ -n "$txt" ] || continue
            saw=1
            if printf '%s' "$txt" | grep -qiE '\bDEBUG\b|level[=:]\s*"?debug"?'; then
                echo ok; return 0
            fi
        done <<< "$SENSOR_LOG_FILES"
    done <<< "$pods"
    [ "$saw" -eq 1 ] && echo off || echo unknown
}

# --------------------------------------------------------------------------
# RESULT.md fields (briefing)
# --------------------------------------------------------------------------

result_verdict() {  # RESULT.md -> verdict line stripped of *_`
    [ -f "$1" ] || return 0
    awk '
        /^## Verdict/ { getline; while ($0 ~ /^[ \t]*$/ && getline > 0) {};
                        gsub(/[*_`]/, ""); print substr($0, 1, 60); exit }
    ' "$1"
}

crs_version_of() {  # result pod -> version token
    cat "$1" "$2" 2>/dev/null | grep -oiE '(CRS version support|CRS version|sensor version|requires)[^0-9]{0,20}[0-9]{1,2}\.[0-9]{1,2}\+?' \
        | grep -oE '[0-9]{1,2}\.[0-9]{1,2}\+?' | head -1
}

# --------------------------------------------------------------------------
# lab scan
# --------------------------------------------------------------------------

LAB_NAMES=() LAB_HNUM=() LAB_DIR=() LAB_POLICY_PATH=() LAB_POD_PATH=()
LAB_RESULT=() LAB_VERDICT=() LAB_CRS=() LAB_RUNNABLE=() LAB_REASON=()
LAB_POLICY_NAME=() LAB_RULE_IDS=() LAB_TOOLS=() LAB_IMG_OK=() LAB_POLICY_OK=()

lab_count=0
scan_labs() {
    local entry d
    while IFS= read -r entry; do
        d="$LABS_DIR/$entry"
        [ -d "$d" ] || continue
        local p="$d/policy-v2.yaml" pod="$d/pod.yaml" res="$d/RESULT.md"
        local runnable=1 reason="" pname="" rids="" tools=""
        [ -f "$p" ]   || { runnable=0; reason="missing policy-v2.yaml"; }
        [ -f "$pod" ] || { runnable=0; reason="${reason:+$reason; }missing pod.yaml"; }
        if [ "$runnable" -eq 1 ]; then
            local info; info="$(policy_info "$p")"
            pname="${info%%|*}"; rids="${info#*|}"
            if [ -z "$pname" ]; then
                runnable=0; reason="policy-v2.yaml has no metadata.name"
            else
                tools="$(extract_tools "$pod")"
            fi
        fi
        LAB_NAMES+=("$entry")
        local h="${entry#QCS-H}"; h="${h%%-*}"; LAB_HNUM+=("$((10#$h))")
        LAB_DIR+=("$d"); LAB_POLICY_PATH+=("$p"); LAB_POD_PATH+=("$pod")
        LAB_RESULT+=("$res")
        LAB_VERDICT+=("$(result_verdict "$res")")
        LAB_CRS+=("$(crs_version_of "$res" "$pod")")
        LAB_RUNNABLE+=("$runnable"); LAB_REASON+=("$reason")
        LAB_POLICY_NAME+=("$pname"); LAB_RULE_IDS+=("$rids")
        LAB_TOOLS+=("$tools")
        LAB_IMG_OK+=(1); LAB_POLICY_OK+=(0)
        lab_count=$((lab_count + 1))
    done < <(ls -1 "$LABS_DIR" | grep -E '^QCS-H[0-9]+' | sort -t H -k2 -n)
}

# --------------------------------------------------------------------------
# image check
# --------------------------------------------------------------------------

docker_missing_tools() {  # image tools... -> MISSING names; rc!=0 & RUN_ERR on image failure
    local image="$1"; shift
    [ $# -eq 0 ] && return 0
    local tlist check out rc shell
    tlist="$(printf '%s\n' "$@" | sort -u | tr '\n' ' ')"
    check="for t in $tlist; do command -v \$t >/dev/null 2>&1 || echo MISSING:\$t; done"
    if ! run docker image inspect "$image" >/dev/null; then
        log "  image not local - pulling $image"
        if ! out=$(run_to 600 docker pull "$image"); then
            RUN_ERR="docker pull $image failed: $(trim_line "$RUN_ERR$out")"
            return 1
        fi
    fi
    for shell in sh bash; do
        out=$(run_to 120 docker run --rm --entrypoint "$shell" "$image" -c "$check"); rc=$?
        if [ "$rc" -eq 0 ]; then
            printf '%s\n' "$out" | sed -n 's/^MISSING://p'
            return 0
        fi
        case "$RUN_ERR" in *"executable file not found"*) continue ;; esac
        [ "$rc" -ne 127 ] && break
    done
    RUN_ERR="image $image cannot run a shell: $(trim_line "$RUN_ERR$out")"
    return 1
}

# --------------------------------------------------------------------------
# evidence
# --------------------------------------------------------------------------

line_ts() {  # epoch seconds for a log line, or empty
    local l="$1" ts
    if [[ "$l" =~ ^[[:space:]]*([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-][0-9]{2}:?[0-9]{2})?) ]]; then
        ts="$(date -d "${BASH_REMATCH[1]}" +%s 2>/dev/null)" && { printf '%s' "$ts"; return; }
    fi
    if [[ "$l" =~ \"time\"[[:space:]]*:[[:space:]]*([0-9]{10,}) ]]; then
        printf '%s' "$(( BASH_REMATCH[1] / 1000 ))"; return
    fi
    printf ''
}

# filter_evidence <since> <patterns-file> <out-file> — stdin -> matched lines
# appended to out-file (evidence must NOT share stdout with log())
filter_evidence() {
    local since="$1" patfile="$2" out="$3" line ts
    grep -iF -f "$patfile" 2>/dev/null | awk '!seen[substr($0,1,200)]++' \
    | while IFS= read -r line; do
        [ -z "$line" ] && continue
        if [ "$since" != "0" ]; then
            ts="$(line_ts "$line")"
            [ -n "$ts" ] && [ "$ts" -lt "$since" ] && continue
        fi
        printf '%s\n' "$line" >> "$out"
    done
}

k8s_sensor_evidence() {  # patfile since outfile -> appends evidence lines
    local patfile="$1" since="$2" outfile="$3" pods pod f logtxt attempt
    pods="$(k8s_sensor_pods)"
    [ -n "$pods" ] || { log "[WARN] no qualys-runtime-sensor pod found in namespace qualys"; return 0; }
    while IFS= read -r pod; do
        [ -z "$pod" ] && continue
        while IFS= read -r f; do
            interrupted && return 0
            logtxt=""
            for attempt in 1 2; do
                logtxt=$(run_to $((TIMEOUT_CMD * 2)) kubectl exec -n qualys "$pod" -- cat "$f")
                if [ -n "$logtxt" ]; then break; fi
                log "[WARN] kubectl exec cat $f (attempt $attempt) failed: $(trim_line "$RUN_ERR")"
                sleep_check 1
            done
            if [ -z "$logtxt" ]; then
                logtxt=$(run_to "$TIMEOUT_CMD" kubectl logs -n qualys "$pod" --tail=5000)
            fi
            [ -n "$logtxt" ] || continue
            log "  sensor log $f: $(printf '%s\n' "$logtxt" | grep -c .) lines"
            printf '%s\n' "$logtxt" | filter_evidence "$since" "$patfile" "$outfile"
        done <<< "$SENSOR_LOG_FILES"
    done <<< "$pods"
}

gather_evidence() {  # lab_idx since outfile -> appends evidence lines
    local i="$1" since="$2" outfile="$3" tmp rid
    tmp="$(mktemp)"
    {
        printf '%s\n' "${LAB_POLICY_NAME[$i]}"
        IFS=',' read -ra _rids <<< "${LAB_RULE_IDS[$i]}"
        for rid in "${_rids[@]}"; do
            [ -n "$rid" ] && printf '%s\n%s-v2-%s\n' "$rid" "${LAB_POLICY_NAME[$i]}" "$rid"
        done
        # base-policy variant (v2 files usually lack it — harmless either way)
        grep -oE 'base-policy:[[:space:]]*[^[:space:]]+' "${LAB_POLICY_PATH[$i]}" 2>/dev/null \
            | sed 's/.*:[[:space:]]*//'
    } | sed '/^$/d' > "$tmp"
    k8s_sensor_evidence "$tmp" "$since" "$outfile"
    if [ ! -s "$outfile" ] && [ -f "$EVENTS_FILE" ]; then
        tail -c "$MAX_LOG_BYTES" "$EVENTS_FILE" 2>/dev/null \
            | filter_evidence "$since" "$tmp" "$outfile"
    fi
    rm -f "$tmp"
}

# summarize one evidence line (approximation of the .py's JSON summarizer)
summarize_evidence_line() {
    local line="$1" hint="${2:-}" s ts kind pol hook status pod ctr
    s="${line#"${line%%[![:space:]]*}"}"
    if [[ "$s" =~ ^([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z?)[[:space:]]+(.*)$ ]]; then
        ts="${BASH_REMATCH[1]} "; s="${BASH_REMATCH[2]}"
    else ts=""; fi
    # operator lifecycle lines
    if [[ "$s" =~ msg=\"Adding\ policy\ [^:]*:\\n[^\"]*\"\ +([A-Za-z0-9._-]+)= ]]; then
        local acts hooks
        acts=$(printf '%s' "$s" | grep -oE '\baction:[[:space:]]*[a-zA-Z]+' | sort -u | sed 's/.*:[[:space:]]*//' | paste -sd,)
        hooks=$(printf '%s' "$s" | grep -oE '\bcall:[[:space:]]*[a-zA-Z_]+' | sort -u | sed 's/.*:[[:space:]]*//' | paste -sd,)
        printf '%sPOLICY %s: action=%s hook=%s' "$ts" "${BASH_REMATCH[1]}" "${acts:-?}" "${hooks:-?}"; return
    fi
    if [[ "$s" =~ msg=\"Successfully\ added\ policy\ [^\"]*\"\ +(!BADKEY=)?([A-Za-z0-9._-]+) ]]; then
        printf '%sPOLICY %s: added' "$ts" "${BASH_REMATCH[2]}"; return
    fi
    kind=""
    case "$s" in
        *"File event payload"*)            kind=FILE ;;
        *"Process-exec event payload"*)    kind=EXEC ;;
        *"Network Activity payload"*)      kind=NET ;;
    esac
    [ -z "$kind" ] && { printf '%s' "$line"; return; }
    jget() { printf '%s' "$1" | grep -oE "\"$2\"[[:space:]]*:[[:space:]]*(\"[^\"]*\"|[0-9]+)" | head -1 \
             | sed -E 's/.*:[[:space:]]*//; s/^"|"$//g'; }
    local body="${s#*payload}"; body="${body# }"; body="${body#:}"
    pol="$(printf '%s' "$body" | grep -oE '"policy"[^}]*"name"[^"]*"[^"]*"' | grep -oE '"[^"]*"$' | tr -d '"' | head -1)"
    [ -n "$pol" ] && pol="policy=$pol" || { [ -n "$hint" ] && pol="policy~=$hint" || pol="policy=?"; }
    hook="$(jget "$body" function_name)"; hook="${hook:-?}"
    status="$(jget "$body" status)"; status="${status:-?}"
    pod="$(jget "$body" pod_name)"; pod="${pod:-?}"
    ctr="$(jget "$body" container_name)"; [ -z "$ctr" ] && ctr="?"
    local ns; ns="$(printf '%s' "$body" | grep -oE '"namespace"[^,}]*"name"[^"]*"[^"]*"' | grep -oE '"[^"]*"$' | tr -d '"' | head -1)"; ns="${ns:-?}"
    case "$kind" in
        FILE) local act path actor
            act="$(jget "$body" activity_name)"; path="$(jget "$body" path)"; actor="$(jget "$body" name)"
            printf '%sFILE %s status=%s ns=%s pod=%s ctr=%s file=%s actor=%s %s hook=%s' \
                "$ts" "${act:-?}" "$status" "$ns" "$pod" "$ctr" "${path:-?}" "${actor:-?}" "$pol" "$hook" ;;
        EXEC) local bin pid cmd
            bin="$(jget "$body" path)"; [ -z "$bin" ] && bin="$(jget "$body" name)"
            pid="$(jget "$body" pid)"; cmd="$(jget "$body" cmd_line)"
            printf '%sEXEC %s pid=%s ns=%s pod=%s ctr=%s cmd=%s status=%s %s hook=%s' \
                "$ts" "${bin:-?}" "${pid:-?}" "$ns" "$pod" "$ctr" "${cmd:-?}" "$status" "$pol" "$hook" ;;
        NET)  local proto src sport dst dport proc args
            proto="$(jget "$body" protocol_name)"
            src=$(printf '%s' "$body" | grep -oE '"ip"[[:space:]]*:[[:space:]]*"[^"]*"' | sed -n '1s/.*"ip"[[:space:]]*:[[:space:]]*"\([^"]*\)"/\1/p')
            dst=$(printf '%s' "$body" | grep -oE '"ip"[[:space:]]*:[[:space:]]*"[^"]*"' | sed -n '2s/.*"ip"[[:space:]]*:[[:space:]]*"\([^"]*\)"/\1/p')
            sport="$(jget "$body" port)"; proc="$(jget "$body" name)"; args="$(jget "$body" cmd_line)"
            printf '%sNET %s %s -> %s proc=%s args=%s ns=%s pod=%s ctr=%s status=%s %s hook=%s' \
                "$ts" "${proto:-?}" "${src:-?}${sport:+:$sport}" "${dst:-?}" "${proc:-?}" "${args:-?}" \
                "$ns" "$pod" "$ctr" "$status" "$pol" "$hook" ;;
    esac
}

# --------------------------------------------------------------------------
# selection (strict — same errors as parse_selection in crs-run.py)
# --------------------------------------------------------------------------

sel_err=""
parse_selection() {  # text max outvar — sorted unique hnums into $outvar
    local text="$1" max="$2"; local -n _out=$3
    local tok tok_raw lo hi n
    sel_err=""
    if [ -z "$text" ] || [ "${text,,}" = "all" ] || [ "${text,,}" = "a" ]; then
        _out="$(seq 1 "$max" | tr '\n' ' ')"; return 0
    fi
    local -a idxs=()
    IFS=',' read -ra toks <<< "$text"
    for tok_raw in "${toks[@]}"; do
        tok="$(printf '%s' "$tok_raw" | sed 's/^ *//; s/ *$//')"
        if [[ "$tok" =~ ^[0-9]+$ ]]; then
            n=$((10#$tok))
            [ "$n" -eq 0 ] && { sel_err="index 0 is not a lab"; return 1; }
            [ "$n" -gt "$max" ] && { sel_err="$n out of range (1-$max)"; return 1; }
            idxs+=("$n")
        elif [[ "$tok" =~ ^[0-9]+-[0-9]+$ ]]; then
            lo=$((10#${tok%-*})); hi=$((10#${tok#*-}))
            if [ "$lo" -eq 0 ] || [ "$hi" -eq 0 ]; then sel_err="ranges must start at 1 (got '$tok')"; return 1; fi
            [ "$lo" -gt "$hi" ] && { sel_err="reversed range '$tok' (use $hi-$lo)"; return 1; }
            [ "$hi" -gt "$max" ] && { sel_err="$hi out of range (1-$max)"; return 1; }
            for ((n = lo; n <= hi; n++)); do idxs+=("$n"); done
        else
            sel_err="cannot parse '$tok' (use e.g. 3, 3-7, 1,3-5,7 or all)"; return 1
        fi
    done
    [ ${#idxs[@]} -eq 0 ] && { sel_err="empty selection"; return 1; }
    local dup
    dup=$(printf '%s\n' "${idxs[@]}" | sort -n | uniq -d | head -1)
    [ -n "$dup" ] && { sel_err="duplicate index $dup in selection"; return 1; }
    _out="$(printf '%s\n' "${idxs[@]}" | sort -nu | tr '\n' ' ')"
}

# --------------------------------------------------------------------------
# execution
# ---------------------------------------------------------------------------

RES_NAME=() RES_INDEX=() RES_VERDICT=() RES_EVID=() RES_DUR=() RES_NOTES=()
LEFT_INSTALLED=()

briefing() {  # lab_idx
    local i="$1"
    log ""
    log "======================================================================"
    local title="${LAB_NAMES[$i]}" hyp=""
    if [ -f "${LAB_RESULT[$i]}" ]; then
        title=$(head -50 "${LAB_RESULT[$i]}" | sed -n 's/^# *//p' | head -1)
        hyp=$(awk '/^## What we wanted to prove/{f=1;next} /^##/{f=0} f' \
              "${LAB_RESULT[$i]}" | tr '\n' ' ' | tr -s ' ' | cut -c1-300)
    fi
    log "HYPOTHESIS: ${title:-${LAB_NAMES[$i]}}"
    [ -n "$hyp" ] && log "  $hyp"
    log "  recorded verdict: ${LAB_VERDICT[$i]:-n/a} | CRS: ${LAB_CRS[$i]:-n/a}"
    log "  policy mode: v2 ($(basename "${LAB_POLICY_PATH[$i]}"))"
    log ""
}

wait_pod_statuses() {  # manifest -> wait; prints "name|status" lines
    local manifest="$1" budget=$(( TIMEOUT_POLL > 60 ? TIMEOUT_POLL : 60 ))
    [ "$budget" -gt 180 ] && budget=180
    local end=$(( $(date +%s) + budget )) refs kind name ns out phase reason
    refs="$(pod_refs "$manifest")"
    while [ "$(date +%s)" -lt "$end" ] && ! interrupted; do
        local statuses="" allok=1 bad=0
        while IFS='|' read -r kind name ns; do
            [ -z "$name" ] && continue
            if [ "$kind" = "Pod" ]; then
                out=$(run kubectl get pod "$name" -n "$ns" \
                      -o 'jsonpath={.status.phase}|{.status.containerStatuses[0].state.waiting.reason}' \
                      --request-timeout=10s)
                phase="${out%%|*}"; reason="${out#*|}"; [ "$reason" = "$out" ] && reason=""
                statuses+="$name|${reason:-$phase}"$'\n'
            else
                for pn in $(run kubectl get pods -n "$ns" --no-headers \
                            -o custom-columns=:metadata.name --request-timeout=10s \
                            | grep "^${name}-"); do
                    out=$(run kubectl get pod "$pn" -n "$ns" \
                          -o 'jsonpath={.status.phase}|{.status.containerStatuses[0].state.waiting.reason}' \
                          --request-timeout=10s)
                    phase="${out%%|*}"; reason="${out#*|}"; [ "$reason" = "$out" ] && reason=""
                    statuses+="$pn|${reason:-$phase}"$'\n'
                done
            fi
        done <<< "$refs"
        statuses="${statuses%$'\n'}"
        if [ -n "$statuses" ]; then
            allok=1; bad=0
            while IFS='|' read -r _n _s; do
                case "$_s" in
                    Running|Succeeded|Completed) : ;;
                    ImagePullBackOff|ErrImagePull|CrashLoopBackOff) bad=1; allok=0 ;;
                    *) allok=0 ;;
                esac
            done <<< "$statuses"
            [ "$allok" -eq 1 ] && { printf '%s\n' "$statuses"; return 0; }
            [ "$bad" -eq 1 ] && { printf '%s\n' "$statuses"; return 0; }
        fi
        sleep_check 2
    done
    printf '%s\n' "${statuses:-}"
}

READY_STATES="Running|Succeeded|Completed"
CTRL_FAIL_STATES="CreateContainerConfigError|ImagePullBackOff|ErrImagePull|CrashLoopBackOff|ImagePullError"

run_lab() {  # lab_idx -> sets RES_* entries
    local i="$1" t0; t0=$(date +%s)
    local verdict="PENDING" ev_count=0 notes=""
    briefing "$i"
    if [ "${LAB_POLICY_OK[$i]}" != "1" ]; then
        verdict="SKIPPED"
        notes="policy '${LAB_POLICY_NAME[$i]}' not applied on CMS - run crs-policy.py apply ${LAB_POLICY_PATH[$i]} first"
        log "[WARN] ${notes}"
        RES_NAME+=("${LAB_NAMES[$i]}"); RES_INDEX+=("${LAB_HNUM[$i]}")
        RES_VERDICT+=("$verdict"); RES_EVID+=(0); RES_DUR+=(0); RES_NOTES+=("$notes")
        return
    fi
    if interrupted; then verdict="ABORTED"; fi
    local patched="$RUN_DIR/pod-${LAB_NAMES[$i]}-$$.yaml"
    local kept="$RUN_DIR/.kept-$$" out
    if [ "$verdict" != "ABORTED" ]; then
        patch_pod_image "${LAB_POD_PATH[$i]}" "$IMAGE" "$patched" "$kept"
        if [ -s "$kept" ]; then
            local keptlist; keptlist=$(awk -F'|' '{printf "%s (%s), ", $2, $3}' "$kept")
            log "  image kept for entrypoint-only container(s): ${keptlist%, }"
        fi
        rm -f "$kept"
        log ""
        log "applying workload (image $IMAGE): $patched"
        log "  using kubectl apply (deterministic delete-then-apply)"
        run kubectl delete -f "$patched" --ignore-not-found=true >/dev/null \
            || log "[WARN] kubectl delete $patched: $(trim_line "$RUN_ERR")"
        if out=$(run_to $((TIMEOUT_CMD * 2)) kubectl apply -f "$patched"); then
            log "  applied: $patched"
        else
            notes="kubectl apply failed: $(trim_line "$RUN_ERR$out")"
            log "[WARN] $notes"
        fi
        local budget=$(( TIMEOUT_POLL > 60 ? TIMEOUT_POLL : 60 ))
        [ "$budget" -gt 180 ] && budget=180
        local statuses; statuses="$(wait_pod_statuses "$patched")"
        if [ -n "$statuses" ]; then
            local test_pod_name="" disp="" others_notready=""
            local test_ready=0
            test_pod_name=$(pod_refs "$patched" | awk -F'|' \
                '$1=="Pod" && $4==1 {print $2; f=1; exit} $1=="Pod" && fb=="" {fb=$2} END{if(!f && fb!="")print fb}' 2>/dev/null)
            # (awk END fallback keeps the first Pod when none carries a command)
            while IFS='|' read -r pn st; do
                [ -z "$pn" ] && continue
                disp+="$pn=$st "
                if [ "$pn" = "$test_pod_name" ]; then
                    case "$st" in Running|Succeeded|Completed) test_ready=1 ;; esac
                else
                    case "$st" in
                        Running|Succeeded|Completed) : ;;
                        CreateContainerConfigError|ImagePullBackOff|ErrImagePull|CrashLoopBackOff|ImagePullError) : ;;  # negative control
                        *) others_notready+="$pn=$st " ;;
                    esac
                fi
                case "$st" in
                    ImagePullBackOff|ErrImagePull|CrashLoopBackOff|ImagePullError)
                        notes="${notes:+$notes; }pod $pn in $st - activity may not have run" ;;
                esac
            done <<< "$statuses"
            if [ "$test_ready" -eq 1 ] && [ -z "$others_notready" ]; then
                log "  workload ready: $disp"
            else
                log "[WARN] workload not ready within ${budget}s: $disp - evidence likely weak"
                notes="${notes:+$notes; }workload not ready within ${budget}s: $disp"
            fi
        fi
    fi
    if ! interrupted; then
        log ""
        log "waiting ${SETTLE}s for events to settle..."
        sleep_check "$SETTLE"
        log "grepping evidence (policy '${LAB_POLICY_NAME[$i]}')..."
        local evfile; evfile="$(mktemp)"
        gather_evidence "$i" "$t0" "$evfile"
        ev_count=$(grep -c . "$evfile" 2>/dev/null || true)
        if [ "${ev_count:-0}" -gt 0 ]; then
            verdict="PROVEN"
            log "  evidence: $ev_count matching event(s)"
            local shown=0 ev
            while IFS= read -r ev && [ "$shown" -lt "$MAX_EVENTS" ]; do
                log "    $(summarize_evidence_line "$ev" "${LAB_POLICY_NAME[$i]}")"
                shown=$((shown + 1))
            done < "$evfile"
            [ "$ev_count" -gt "$shown" ] && log "    ... and $((ev_count - shown)) more"
        else
            verdict="NOT-PROVEN"
            log "[NOT-PROVEN] hypothesis not verified by events (may be disproven)"
        fi
        rm -f "$evfile"
    else
        verdict="ABORTED"
    fi
    if [ "$KEEP" -eq 1 ]; then
        notes="${notes:+$notes; }--keep: pod left running; policy untouched"
    else
        log "  cleanup: deleting pod (policy left in place)"
        run kubectl delete -f "$patched" --ignore-not-found=true >/dev/null \
            || notes="${notes:+$notes; }kubectl delete failed (benign if gone): $(trim_line "$RUN_ERR")"
    fi
    local dur=$(( $(date +%s) - t0 ))
    RES_NAME+=("${LAB_NAMES[$i]}"); RES_INDEX+=("${LAB_HNUM[$i]}")
    RES_VERDICT+=("$verdict"); RES_EVID+=("$ev_count"); RES_DUR+=("$dur"); RES_NOTES+=("$notes")
}

# --------------------------------------------------------------------------
# selection plumbing
# --------------------------------------------------------------------------

lab_by_hnum() {  # hnum -> index or -1
    local n="$1" j
    for ((j = 0; j < lab_count; j++)); do
        [ "${LAB_HNUM[$j]}" = "$n" ] && [ "${LAB_RUNNABLE[$j]}" = "1" ] \
            && [ "${LAB_IMG_OK[$j]}" = "1" ] && [ "${LAB_POLICY_OK[$j]}" = "1" ] \
            && { echo "$j"; return; }
    done
    echo -1
}

lab_reason() {  # hnum -> reason string
    local n="$1" j
    for ((j = 0; j < lab_count; j++)); do
        if [ "${LAB_HNUM[$j]}" = "$n" ]; then
            if [ "${LAB_RUNNABLE[$j]}" != "1" ]; then echo "${LAB_REASON[$j]}"; return; fi
            if [ "${LAB_IMG_OK[$j]}" != "1" ]; then echo "${LAB_REASON[$j]}"; return; fi
            if [ "${LAB_POLICY_OK[$j]}" != "1" ]; then echo "${LAB_REASON[$j]}"; return; fi
        fi
    done
    echo "not ready"
}

fmt_dur() { printf '%ds' "${1:-0}"; }

# --------------------------------------------------------------------------
# report
# --------------------------------------------------------------------------

json_str() { printf '"%s"' "$(printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g; s/\t/\\t/g')"; }

write_report() {  # exit_reason selection_str -> paths on stdout
    local reason="$1" sel="$2" ts base
    ts="$(date +%Y%m%d-%H%M%S)"
    base="$RUN_DIR/crs-events-$ts"
    mkdir -p "$RUN_DIR"
    {
        printf '{\n'
        printf '  "tool": "crs-events.sh",\n  "version": "%s",\n' "$VERSION"
        printf '  "started_at": %s,\n  "finished_at": %s,\n' "$STARTED_AT" "$(date +%s)"
        printf '  "exit_reason": %s,\n' "$(json_str "$reason")"
        printf '  "image": %s,\n' "$(json_str "$IMAGE")"
        printf '  "selection": [%s],\n' "$(printf '%s' "$sel" | sed 's/ /, /g')"
        printf '  "preflight": [\n'
        local first=1 it sev lab det
        for it in "${PF_ITEMS[@]:-}"; do
            [ -z "$it" ] && continue
            sev="${it%%|*}"; det="${it##*|}"; lab="${it#*|}"; lab="${lab%%|*}"
            [ "$first" -eq 0 ] && printf ',\n'; first=0
            printf '    {"severity": %s, "label": %s, "detail": %s}' \
                "$(json_str "$sev")" "$(json_str "$lab")" "$(json_str "$det")"
        done
        printf '\n  ],\n  "labs": [\n'
        first=1
        for ((j = 0; j < ${#RES_NAME[@]}; j++)); do
            [ "$first" -eq 0 ] && printf ',\n'; first=0
            printf '    {"index": %s, "name": %s, "verdict": %s, "evidence_count": %s, "duration_s": %s, "notes": %s}' \
                "${RES_INDEX[$j]}" "$(json_str "${RES_NAME[$j]}")" \
                "$(json_str "${RES_VERDICT[$j]}")" "${RES_EVID[$j]}" "${RES_DUR[$j]}" \
                "$(json_str "${RES_NOTES[$j]}")"
        done
        printf '\n  ],\n  "not_runnable": [\n'
        first=1
        for ((j = 0; j < lab_count; j++)); do
            if [ "${LAB_RUNNABLE[$j]}" != "1" ] || [ "${LAB_IMG_OK[$j]}" != "1" ] || [ "${LAB_POLICY_OK[$j]}" != "1" ]; then
                [ "$first" -eq 0 ] && printf ',\n'; first=0
                printf '    {"name": %s, "reason": %s}' \
                    "$(json_str "${LAB_NAMES[$j]}")" "$(json_str "${LAB_REASON[$j]}")"
            fi
        done
        printf '\n  ]\n}\n'
    } > "$base.json"
    {
        printf '# crs-events.sh report\n\n'
        printf -- '- finished: %s\n- exit: %s\n- image: %s\n\n' \
            "$(date)" "$reason" "$IMAGE"
        printf '## labs\n\n'
        printf '| # | lab | verdict | evidence | notes |\n|---|---|---|---|---|\n'
        for ((j = 0; j < ${#RES_NAME[@]}; j++)); do
            printf '| %s | %s | %s | %s | %s |\n' \
                "${RES_INDEX[$j]}" "${RES_NAME[$j]}" "${RES_VERDICT[$j]}" \
                "${RES_EVID[$j]}" "${RES_NOTES[$j]}"
        done
    } > "$base.md"
    printf '%s.json %s.md' "$base" "$base"
}

print_summary() {  # exit_reason
    log ""
    log "----------------------------------------------------------------------"
    log "CONSOLIDATED SUMMARY (exit: $1)"
    logf "%-3s %-30s %-11s %-9s %-9s %s" "#" "lab" "verdict" "evidence" "duration" "notes"
    logf "%-3s %-30s %-11s %-9s %-9s %s" "---" "---" "---" "---" "---" "---"
    for ((j = 0; j < ${#RES_NAME[@]}; j++)); do
        logf "%-3s %-30s %-11s %-9s %-9s %s" \
            "${RES_INDEX[$j]}" "${RES_NAME[$j]}" "${RES_VERDICT[$j]}" \
            "${RES_EVID[$j]}" "$(fmt_dur "${RES_DUR[$j]}")" \
            "$(printf '%s' "${RES_NOTES[$j]}" | cut -d';' -f1-2 | cut -c1-40)"
    done
    local any=0
    for ((j = 0; j < lab_count; j++)); do
        if [ "${LAB_RUNNABLE[$j]}" != "1" ] || [ "${LAB_IMG_OK[$j]}" != "1" ] || [ "${LAB_POLICY_OK[$j]}" != "1" ]; then
            [ "$any" -eq 0 ] && { log ""; log "not runnable labs:"; }
            any=1
            log "  - ${LAB_NAMES[$j]}: ${LAB_REASON[$j]}"
        fi
    done
    log "----------------------------------------------------------------------"
}

# --------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------

STARTED_AT=$(date +%s)

if [ -n "$LOG_FILE" ]; then
    if ! : >> "$LOG_FILE" 2>/dev/null; then
        logerr "[FAIL] cannot open --log-file $LOG_FILE"
        exit 2
    fi
fi

log "crs-events.sh $VERSION - $(date '+%Y-%m-%d %H:%M:%S')"
log "labs dir: $LABS_DIR | run dir: $RUN_DIR | events: $EVENTS_FILE"

exit_reason="completed"
sel_str=""

# ---- phase 1: preflight ----------------------------------------------------
log ""
log "== PHASE 1: PREFLIGHT =="
if command -v docker >/dev/null 2>&1; then
    if run docker ps >/dev/null; then pf_add OK "docker daemon responding"
    else pf_add FAIL "docker daemon not responding"; fi
else
    pf_add FAIL "docker not installed" "needed for the image tool check"
fi
if out=$(run kubectl get nodes --request-timeout=10s); then
    pf_add OK "kubectl cluster reachable"
else
    pf_add FAIL "kubectl cluster not reachable" "$(trim_line "$RUN_ERR$out")"
fi
sensor_pods="$(k8s_sensor_pods 2>/dev/null || true)"
if [ -n "$sensor_pods" ]; then
    pf_add OK "sensor pod(s): $(printf '%s' "$sensor_pods" | paste -sd,)"
else
    pf_add WARN "no qualys-runtime-sensor pod found in qualys ns"
fi
cms_ok=0
if [ -f "$CMS_CFG" ]; then
    if load_cms_cfg; then pf_add OK "CMS config loaded ($CMS_CFG)"; cms_ok=1
    else pf_add FAIL "CMS config unusable" "base_url/customer_id not set in config.yaml"; fi
else
    pf_add FAIL "CMS config unusable" "config.yaml not found next to the script"
fi
if [ "$DRY_RUN" -eq 0 ] && [ "$PF_FATAL" -eq 1 ]; then
    logerr "[FAIL] preflight failed - aborting"
    exit_reason="preflight-failed"
    write_report "$exit_reason" "" >/dev/null
    exit 1
fi

scan_labs
if [ "$lab_count" -eq 0 ]; then
    logerr "[FAIL] no labs found under $LABS_DIR"
    write_report "no-labs" "" >/dev/null; exit 1
fi

# ---- phase 2: image check --------------------------------------------------
log ""
log "== PHASE 2: IMAGE CHECK =="
if [ -z "$IMAGE" ]; then
    if has_tty; then read -rp "pod image to run the labs on > " IMAGE; fi
    if [ -z "$IMAGE" ]; then
        logerr "[FAIL] --image is required (or answer the prompt)"
        write_report "usage-error" "" >/dev/null; exit 2
    fi
fi
log "user image: $IMAGE"
union_tools=$(printf '%s\n' "${LAB_TOOLS[@]}" | grep -v '^$' | sort -u)
log "tools required across all labs: $(printf '%s' "$union_tools" | paste -sd, | sed 's/,/, /g')"
if [ "$DRY_RUN" -eq 1 ]; then
    log "[dry-run] docker run --rm --entrypoint sh $IMAGE -c '<command -v on $(printf '%s\n' "$union_tools" | grep -c .) tools>'"
    missing_tools=""
else
    mapfile -t _ut <<< "$union_tools"
    if ! missing_tools=$(docker_missing_tools "$IMAGE" "${_ut[@]}"); then
        pf_add FAIL "image check failed" "$RUN_ERR"
        exit_reason="image-unusable"; write_report "$exit_reason" "" >/dev/null; exit 1
    fi
fi
supported=0; unsupported=0
for ((j = 0; j < lab_count; j++)); do
    [ "${LAB_RUNNABLE[$j]}" = "1" ] || continue
    if [ -n "$missing_tools" ]; then
        need=$(printf '%s\n' "${LAB_TOOLS[$j]}" | sort -u)
        miss=$(comm -12 <(printf '%s\n' "$need") <(printf '%s\n' "$missing_tools" | sort -u))
        if [ -n "$miss" ]; then
            LAB_IMG_OK[$j]=0; unsupported=$((unsupported + 1))
            LAB_REASON[$j]="not supported by this image - missing: $(printf '%s' "$miss" | paste -sd,)"
            continue
        fi
    fi
    supported=$((supported + 1))
done
if [ "$unsupported" -gt 0 ]; then
    log ""
    log "[WARN] these hypos are NOT SUPPORTED by image $IMAGE:"
    for ((j = 0; j < lab_count; j++)); do
        [ "${LAB_IMG_OK[$j]}" = "0" ] && log "  - ${LAB_NAMES[$j]} (${LAB_REASON[$j]})"
    done
fi
log "[INFO] $supported lab(s) supported by this image"
if [ "$supported" -eq 0 ]; then
    logerr "[FAIL] no lab can run on image $IMAGE"
    write_report "image-unsupported-all" "" >/dev/null; exit 1
fi

# ---- phase 3: policy check -------------------------------------------------
log ""
log "== PHASE 3: POLICY CHECK =="
if [ "$DRY_RUN" -eq 1 ]; then
    log "[dry-run] would listPolicy on CMS and match each lab's policy name"
    applied_names=""
else
    if ! applied_names="$(cms_list_policy_names)"; then
        logerr "[FAIL] listPolicy failed on the CMS"
        write_report "env-error" "" >/dev/null; exit 1
    fi
    log "CMS reports $(printf '%s\n' "$applied_names" | grep -c .) polic(ies) for this customer"
fi
ready=0
for ((j = 0; j < lab_count; j++)); do
    [ "${LAB_RUNNABLE[$j]}" = "1" ] && [ "${LAB_IMG_OK[$j]}" = "1" ] || continue
    if [ "$DRY_RUN" -eq 1 ] || printf '%s\n' "$applied_names" | grep -qxF "${LAB_POLICY_NAME[$j]}"; then
        LAB_POLICY_OK[$j]=1; ready=$((ready + 1))
    else
        LAB_REASON[$j]="policy '${LAB_POLICY_NAME[$j]}' not applied - run: python3 crs-policy.py apply ${LAB_POLICY_PATH[$j]}"
        log "[WARN] ${LAB_NAMES[$j]}: ${LAB_REASON[$j]}"
    fi
done
if [ "$ready" -eq 0 ]; then
    logerr "[FAIL] no lab has its policy applied on the CMS"
    write_report "no-applied-policies" "" >/dev/null; exit 1
fi

if [ "$DRY_RUN" -eq 0 ]; then
    dstate="$(sensor_debug_state)"
    case "$dstate" in
        off)     log "[WARN] sensor has no DEBUG records - log-based evidence may be empty; check the Qualys UI for events" ;;
        unknown) log "[WARN] could not read the sensor log" ;;
    esac
fi

# ---- phase 4: selection ----------------------------------------------------
log ""
log "== PHASE 4: SELECTION =="
ready_list=()
for ((j = 0; j < lab_count; j++)); do
    if [ "${LAB_POLICY_OK[$j]}" = "1" ]; then
        ready_list+=("${LAB_HNUM[$j]}")
        logf "  %2d. %-32s policy=%s" "${LAB_HNUM[$j]}" "${LAB_NAMES[$j]}" "${LAB_POLICY_NAME[$j]}"
    fi
done
max_hnum=$(printf '%s\n' "${ready_list[@]}" | sort -n | tail -1)
if [ "$DRY_RUN" -eq 1 ] && [ -z "$LABS_SEL" ]; then
    sel_str="$(printf '%s ' "${ready_list[@]}")"
    log "dry-run: planning all ${#ready_list[@]} ready labs"
elif [ -n "$LABS_SEL" ]; then
    if ! parse_selection "$LABS_SEL" "$max_hnum" sel_str; then
        logerr "[FAIL] bad --labs value: $sel_err"
        write_report "usage-error" "" >/dev/null; exit 2
    fi
elif [ "$YES" -eq 1 ] || ! has_tty; then
    sel_str="$(printf '%s ' "${ready_list[@]}")"
    log "--yes/non-tty: selecting all ${#ready_list[@]} ready labs"
else
    while :; do
        read -rp "select hypos to run (e.g. 1,3-5,7 / all / Enter=all) > " text \
            || { exit_reason="interrupted"; break; }
        if parse_selection "$text" "$max_hnum" sel_str; then break; fi
        log "[WARN] $sel_err - try e.g. 1,3-5,7 or all"
    done
fi
if [ "$exit_reason" = "interrupted" ]; then
    write_report "$exit_reason" "" >/dev/null; exit 130
fi
# drop picks that are not ready
sel_final=""
for n in $sel_str; do
    if [ "$(lab_by_hnum "$n")" != "-1" ]; then
        sel_final+="$n "
    else
        log "[WARN] hypo $n excluded from selection: $(lab_reason "$n")"
    fi
done
sel_str="${sel_final% }"
if [ -z "$sel_str" ]; then
    logerr "[FAIL] selection contained no ready lab"
    write_report "usage-error" "" >/dev/null; exit 2
fi
log "selected $(wc -w <<< "$sel_str") lab(s): $(for n in $sel_str; do i=$(lab_by_hnum "$n"); printf '%s=%s, ' "$n" "${LAB_NAMES[$i]}"; done | sed 's/, $//')"

if [ "$DRY_RUN" -eq 1 ]; then
    log ""
    log "== DRY-RUN PLAN =="
    for n in $sel_str; do
        i=$(lab_by_hnum "$n")
        logf "  %2d. %s policy=%s tools=%s" "$n" "${LAB_NAMES[$i]}" \
            "${LAB_POLICY_NAME[$i]}" "$(printf '%s' "${LAB_TOOLS[$i]}" | paste -sd,)"
    done
    log "dry-run complete - no side effects performed"
    rp=$(write_report "dry-run" "$sel_str")
    log ""
    log "report written: $rp"
    print_summary "dry-run"
    exit 0
fi

# ---- phase 5: execution ----------------------------------------------------
log ""
log "== PHASE 5: EXECUTION =="
gi=0; total=$(wc -w <<< "$sel_str")
for n in $sel_str; do
    if interrupted; then exit_reason="interrupted"; break; fi
    gi=$((gi + 1))
    i=$(lab_by_hnum "$n")
    log ""
    log ">>> [$gi/$total] lab $n: ${LAB_NAMES[$i]}"
    run_lab "$i"
    j=$((${#RES_NAME[@]} - 1))
    log "<<< lab $n done: ${RES_VERDICT[$j]} - ${RES_EVID[$j]} evidence, ${RES_DUR[$j]}s"
    if [ "$FAIL_FAST" -eq 1 ]; then
        case "${RES_VERDICT[$j]}" in
            SKIPPED|NOT-PROVEN)
                log "[WARN] --fail-fast: stopping after lab ${LAB_NAMES[$i]} (${RES_VERDICT[$j]})"
                exit_reason="fail-fast"; break ;;
        esac
    fi
done

rp=$(write_report "$exit_reason" "$sel_str")
log ""
log "report written: $rp"
print_summary "$exit_reason"
interrupted && exit 130
case "$exit_reason" in
    preflight-failed|no-labs|env-error|image-unusable|image-unsupported-all|no-applied-policies) exit 1 ;;
    usage-error) exit 2 ;;
esac
exit 0
