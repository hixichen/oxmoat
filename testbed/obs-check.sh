#!/usr/bin/env bash
# Observability contract check (DESIGN §12.1 / OBSERVABILITY.md).
#
# Drives one agent lifecycle (two policies, one audit + one enforce), a blocked
# read, a would-block read, a mode switch, `env cat`, two SIGUSR1 signals, a
# POST to /metrics and SIGINT, then asserts every required log message, event
# field and metric series. Every VM-test target runs it as a scenario; verify.sh
# runs it too.
#
#   testbed/obs-check.sh
#   OXMOAT_BIN=/path/to/oxmoat testbed/obs-check.sh
#   testbed/obs-check.sh --from-mac

set -euo pipefail

if [ "${1:-}" = "--from-mac" ]; then
  exec limactl shell oxmoat -- bash -lc 'cd /oxmoat && ./testbed/obs-check.sh'
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

SUDO=""
if [ "$(id -u)" -ne 0 ]; then
  SUDO="sudo -E env PATH=$PATH"
fi
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
BIN="${OXMOAT_BIN:-$TARGET_DIR/release/oxmoat}"
[ -x "$BIN" ] || { echo "missing agent binary: $BIN" >&2; exit 1; }
for tool in jq curl python3; do
  command -v "$tool" >/dev/null || { echo "missing required tool: $tool" >&2; exit 1; }
done
if pgrep -x oxmoat >/dev/null 2>&1; then
  echo "an oxmoat agent is already running; stop it first" >&2
  exit 1
fi

WORK="$(mktemp -d /tmp/oxmoat-obs.XXXXXX)"
# Capabilities decide only the enforcement-outcome assertion. The logs, events,
# metrics and readiness contract must hold on every kernel (Task 0).
$SUDO "$BIN" doctor >"$WORK/doctor.txt" 2>&1 || true
if grep -qE '^\[ok\][[:space:]]+(bpf_lsm|fmod_ret)([[:space:]]|$)' "$WORK/doctor.txt"; then
  ENFORCE_CAPABLE=1
else
  ENFORCE_CAPABLE=0
fi
EVENTS="$WORK/events.jsonl"
LOG="$WORK/agent.log"
PIDFILE="$WORK/pid"
PORT="$(
  python3 - <<'PY'
import socket
sock = socket.socket()
sock.bind(("127.0.0.1", 0))
print(sock.getsockname()[1])
sock.close()
PY
)"
AGENT_PID=""
FAILED=0

safe_rm_rf() {
  local path="$1"
  case "$path" in
    /tmp/oxmoat-*) ;;
    *) echo "refusing rm -rf on $path" >&2; return 1 ;;
  esac
  if findmnt -rn -o TARGET 2>/dev/null | awk -v p="$path" '$0 == p || index($0, p "/") == 1 { found = 1 } END { exit !found }'; then
    echo "refusing rm -rf on $path: mounts underneath" >&2
    return 1
  fi
  $SUDO rm -rf --one-file-system -- "$path"
}

cleanup() {
  if [ -n "${AGENT_PID:-}" ] && $SUDO kill -0 "$AGENT_PID" 2>/dev/null; then
    $SUDO kill -INT "$AGENT_PID" 2>/dev/null || true
    sleep 1
    $SUDO kill -9 "$AGENT_PID" 2>/dev/null || true
  fi
  safe_rm_rf "$WORK" 2>/dev/null || true
}
trap cleanup EXIT

fail() { echo "obs-check FAIL: $*" >&2; FAILED=1; }
jq_e() { command jq -c "$@" | grep -vxE 'false|null' >/dev/null; }
need_log() {
  if ! grep -qF "$1" "$LOG"; then
    fail "missing log message: $1"
  fi
}
need_event() {
  if ! jq_e "$1" "$EVENTS" >/dev/null 2>&1; then
    fail "missing event: $1"
  fi
}

mkdir -p "$WORK/p"
echo secret >"$WORK/secret-enforce"
echo secret >"$WORK/secret-audit"
cat >"$WORK/p/enforce.yaml" <<POLICY
apiVersion: oxmoat.dev/v1alpha1
kind: Policy
mode: enforce
files:
  - name: enforce-read
    paths: ["$WORK/secret-enforce"]
    ops: [read]
    action: block
POLICY
cat >"$WORK/p/audit.yaml" <<POLICY
apiVersion: oxmoat.dev/v1alpha1
kind: Policy
mode: audit
files:
  - name: audit-read
    paths: ["$WORK/secret-audit"]
    ops: [read]
    action: block
POLICY

: >"$EVENTS"
: >"$LOG"
chmod 666 "$EVENTS" "$LOG"

$SUDO sh -c 'echo $$ > "$1"; shift; exec "$@"' sh "$PIDFILE" \
  "$BIN" run --policy "$WORK/p/enforce.yaml" --policy "$WORK/p/audit.yaml" \
  --mode enforce --mode-socket "$WORK/mode.sock" --listen "127.0.0.1:$PORT" \
  --log-format json --stats-interval 1 \
  >"$EVENTS" 2>"$LOG" &
BG_PID=$!
for _ in $(seq 1 100); do
  if [ -z "$AGENT_PID" ] && [ -s "$PIDFILE" ]; then AGENT_PID="$(cat "$PIDFILE")"; fi
  grep -q "oxmoat started" "$LOG" 2>/dev/null && break
  if [ -n "$AGENT_PID" ] && ! $SUDO kill -0 "$AGENT_PID" 2>/dev/null; then
    echo "agent exited during startup" >&2
    cat "$LOG" >&2
    exit 1
  fi
  sleep 0.1
done
grep -q "oxmoat started" "$LOG" || { echo "agent did not start" >&2; cat "$LOG" >&2; exit 1; }

# Blocked (enforce) and would-block (audit) reads.
$SUDO cat "$WORK/secret-enforce" >/dev/null 2>&1 || true
$SUDO cat "$WORK/secret-audit" >/dev/null 2>&1 || true
# New-image attribution: env execs cat.
$SUDO env cat /etc/hostname >/dev/null 2>&1 || true
# Runtime switch (root-only socket).
timeout 5 $SUDO "$BIN" mode get --socket "$WORK/mode.sock" >/dev/null
timeout 5 $SUDO "$BIN" mode set audit --socket "$WORK/mode.sock" >/dev/null
timeout 5 $SUDO "$BIN" mode set enforce --socket "$WORK/mode.sock" >/dev/null
# Two break-glass signals: the second must say it is already engaged.
$SUDO kill -USR1 "$AGENT_PID"
sleep 0.5
$SUDO kill -USR1 "$AGENT_PID"
sleep 0.5
# Health endpoint: POST must be rejected and counted.
curl -sS -o /dev/null -X POST "http://127.0.0.1:$PORT/metrics" || true
curl -sS --max-time 5 "http://127.0.0.1:$PORT/metrics" >"$WORK/metrics.txt"
curl -sS --max-time 5 "http://127.0.0.1:$PORT/readyz" >"$WORK/readyz.json"
sleep 1
$SUDO kill -INT "$AGENT_PID"
for _ in $(seq 1 50); do
  $SUDO kill -0 "$AGENT_PID" 2>/dev/null || break
  sleep 0.1
done
AGENT_PID=""
timeout 10 tail --pid="$BG_PID" -f /dev/null 2>/dev/null || true; wait "$BG_PID" 2>/dev/null || true

# --- logs -----------------------------------------------------------------
need_log '"message":"policy loaded"'
need_log '"message":"mode resolution"'
need_log '"message":"attach plan"'
need_log '"message":"feature attached"'
need_log '"message":"break glass engaged'
need_log '"message":"break glass already engaged'
engaged="$(grep -c '"message":"break glass engaged;' "$LOG" || true)"
[ "$engaged" -eq 1 ] || fail "one SIGUSR1 produced $engaged 'break glass engaged' WARN lines"
need_log '"message":"shutdown summary"'
need_log '"message":"health and metrics endpoint listening"'
need_log '"message":"enforcement mode changed"'
if grep -vE '^\s*$' "$LOG" | while IFS= read -r line; do
     printf '%s' "$line" | jq -e . >/dev/null 2>&1 || exit 1
   done; then :; else
  fail "a non-JSON line appeared on stderr with --log-format json"
fi
if grep -q '"kind":"file"' "$LOG"; then
  fail "an event was written to stderr"
fi

# --- events ---------------------------------------------------------------
need_event 'select(.kind == "agent" and .rule == "started")'
need_event 'select(.kind == "agent" and .rule == "capabilities")'
need_event 'select(.kind == "agent" and .rule == "mode_switch")'
need_event 'select(.kind == "agent" and .rule == "stopped" and ((.message // "") | test("uptime_secs")))'
need_event 'select(.kind == "agent" and .rule == "break_glass" and .mode == "audit" and .reason == "break_glass")'
need_event 'select(.kind == "file" and .rule == "audit-read" and .would_block == true and .mode == "audit" and .policy == "audit")'
need_event 'select(.kind == "exec" and .process.comm == "cat" and .previous_comm == "env")'
if [ "$ENFORCE_CAPABLE" = 1 ]; then
  need_event 'select(.kind == "file" and .rule == "enforce-read" and .action == "blocked" and .mode == "enforce" and .policy == "enforce" and .enforce_method != null)'
else
  # No BPF LSM and no fmod_ret: the file rule must be downgraded, the event
  # must say would_block with the audit mode and the rung that explains why,
  # and the operator must get the WARN + metric.
  need_event 'select(.kind == "file" and .rule == "enforce-read" and .would_block == true and .mode == "audit" and (.enforce_method == "none" or .enforce_method == "audit"))'
  need_log '"message":"rule downgraded to observe'
  grep -qE '^oxmoat_enforce_method\{.*(method="none"|method="audit").*rule="enforce-read".*\} 1$' "$WORK/metrics.txt" \
    || fail "missing oxmoat_enforce_method{rule="enforce-read",method="none"}"
  awk '/^oxmoat_attach_method\{/ && /feature="files"/ && /degraded="true"/ {found=1} END {exit !found}' "$WORK/metrics.txt" \
    || fail "missing degraded oxmoat_attach_method for files"
fi
if jq_e 'select(.kind == "exec")' "$EVENTS" >/dev/null 2>&1; then :; else
  fail "no exec event"
fi

# --- metrics --------------------------------------------------------------
python3 - "$WORK/metrics.txt" <<'PY'
import sys
seen = set()
help_seen = set()
type_seen = set()
for line in open(sys.argv[1], encoding="utf-8"):
    line = line.rstrip("\n")
    if not line:
        continue
    if line.startswith("# HELP "):
        name = line.split()[2]
        if name in help_seen:
            raise SystemExit(f"duplicate HELP {name}")
        help_seen.add(name)
    elif line.startswith("# TYPE "):
        name = line.split()[2]
        if name in type_seen:
            raise SystemExit(f"duplicate TYPE {name}")
        type_seen.add(name)
    elif line.startswith("#"):
        continue
    else:
        key = line.rsplit(" ", 1)[0]
        if key in seen:
            raise SystemExit(f"duplicate series {key}")
        seen.add(key)
PY
for pattern in \
  '^oxmoat_build_info{' \
  '^oxmoat_policies_loaded 2$' \
  '^oxmoat_programs_attached{.*feature="files".*method="[a-z_]+"[^}]*} [0-9]' \
  '^oxmoat_feature_available{feature="files"} 1$' \
  '^oxmoat_mode{mode="audit",policy="audit",rule="audit-read"} 1' \
  '^oxmoat_mode_requested{mode="audit",policy="audit"} 1' \
  '^oxmoat_mode_switches_total{scope="break_glass"} 1' \
  '^oxmoat_mode_switches_total{scope="agent"} 2' \
  '^oxmoat_verdicts_total{action="would_block",rule="audit-read"} 1' \
  '^oxmoat_watched_inodes ' \
  '^oxmoat_http_requests_total{' \
  '^oxmoat_events_total{' \
  '^oxmoat_memory_rss_bytes ' ; do
  grep -qE "$pattern" "$WORK/metrics.txt" || fail "missing metric: $pattern"
done
if [ "$ENFORCE_CAPABLE" = 1 ]; then
  grep -qE '^oxmoat_mode\{mode="enforce",policy="enforce",rule="enforce-read"\} 1$' "$WORK/metrics.txt" \
    || fail "missing enforced mode for enforce-read"
  grep -qE '^oxmoat_verdicts_total\{action="blocked",rule="enforce-read"\} 1$' "$WORK/metrics.txt" \
    || fail "missing blocked verdict for enforce-read"
else
  grep -qE '^oxmoat_mode\{mode="audit",policy="enforce",rule="enforce-read"\} 1$' "$WORK/metrics.txt" \
    || fail "missing downgraded mode for enforce-read"
fi
grep -qE '^oxmoat_mode\{[^}]*policy="builtin"[^}]*rule="ssh-config"\} ' "$WORK/metrics.txt" \
  || fail "ssh-config mode has no stable builtin policy label"
# Agent events are not policy verdicts.
for agent_rule in started capabilities break_glass mode_switch; do
  if grep -qE "^oxmoat_verdicts_total\{.*rule=\"$agent_rule\".*\}" "$WORK/metrics.txt"; then
    fail "agent event rule=$agent_rule counted as a policy verdict"
  fi
done
grep -q '^oxmoat_attach_failures_total' "$WORK/metrics.txt" || true

# --- readiness ------------------------------------------------------------
if [ "$ENFORCE_CAPABLE" = 1 ]; then
  jq -e '.mode == "enforce" and (.rule_modes["audit-read"] == "audit") and (.rule_modes["enforce-read"] == "enforce")' \
    "$WORK/readyz.json" >/dev/null 2>&1 \
    || fail "/readyz does not expose the effective modes"
else
  jq -e '.mode == "enforce" and (.rule_modes["audit-read"] == "audit") and (.rule_modes["enforce-read"] == "audit")' \
    "$WORK/readyz.json" >/dev/null 2>&1 \
    || fail "/readyz does not expose the downgraded effective mode"
fi
if [ -e "$WORK/mode.sock" ]; then
  fail "the mode socket was left behind"
fi
if pgrep -x oxmoat >/dev/null 2>&1; then
  fail "an oxmoat agent is still running"
fi

# Both event formats carry the shutdown event.
TETRA="$WORK/tetragon.jsonl"
: >"$TETRA"
chmod 666 "$TETRA"
$SUDO sh -c 'echo $$ > "$1"; shift; exec "$@"' sh "$WORK/tpid" \
  "$BIN" run --policy "$WORK/p/audit.yaml" --mode audit --listen off \
  --event-format tetragon --log-format json >"$TETRA" 2>"$WORK/tetragon.log" &
TETRA_BG=$!
TPID=""
for _ in $(seq 1 100); do
  [ -s "$WORK/tpid" ] && TPID="$(cat "$WORK/tpid")"
  grep -q "oxmoat started" "$WORK/tetragon.log" 2>/dev/null && break
  sleep 0.1
done
$SUDO kill -INT "$TPID" 2>/dev/null || true
timeout 10 tail --pid="$TETRA_BG" -f /dev/null 2>/dev/null || true
wait "$TETRA_BG" 2>/dev/null || true
jq_e 'select(.oxmoat.rule == "stopped") | .process_kprobe.function_name == "oxmoat_agent"' "$TETRA" >/dev/null 2>&1 \
  || fail "no agent stopped event in the Tetragon format"

if [ "$FAILED" -ne 0 ]; then
  echo "obs-check diagnostics: $WORK (events: $EVENTS, log: $LOG)" >&2
  cp -f "$LOG" /var/tmp/oxmoat-obs-last.log 2>/dev/null || true
  cp -f "$EVENTS" /var/tmp/oxmoat-obs-last-events.jsonl 2>/dev/null || true
  cp -f "$WORK/metrics.txt" /var/tmp/oxmoat-obs-last-metrics.txt 2>/dev/null || true
  exit 1
fi
echo "obs-check: PASS (logs, events, metrics, readiness)"
