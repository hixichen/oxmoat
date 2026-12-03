#!/usr/bin/env bash
# 32-bit syscall guard on x86_64 (DESIGN §23.2).
#
# Oxmoat supports 64-bit workloads only: a compat task's syscall is one
# anomalous `compat_syscall` event and, when a syscall LSM/fmod_ret hook is
# attached, one denial. This is not a per-number truth table.
#
# The helper forks and PTRACE_ATTACHes through the i386 `int 0x80` ABI. With a
# policy that has no syscall rules of its own:
#   * enforce mode -> `sys_enter` sends SIGKILL (status 137) and the agent
#                     emits a `compat_syscall` event with action `killed`;
#   * audit mode   -> the helper must succeed (status 0) and the agent must
#                     emit a `compat_syscall` event for raw nr 26.
#
#   sudo testbed/x86_64-compat.sh        # on an x86_64 host with gcc-multilib

set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
BIN="${OXMOAT_BIN:-$TARGET_DIR/release/oxmoat}"
[ -x "$BIN" ] || { echo "missing agent binary: $BIN" >&2; exit 1; }
if ! command -v gcc >/dev/null; then echo "SKIP: gcc missing"; exit 0; fi
WORK="$(mktemp -d /tmp/oxmoat-compat.XXXXXX)"
cleanup() {
  if [ -n "${AGENT:-}" ]; then kill -INT "$AGENT" 2>/dev/null || true; wait "$AGENT" 2>/dev/null || true; fi
  rm -rf --one-file-system -- "$WORK"
}
trap cleanup EXIT
if ! gcc -m32 -static -O2 -o "$WORK/ia32-ptrace" testbed/compat/ia32-ptrace.c 2>"$WORK/cc.log"; then
  echo "SKIP: gcc -m32 -static is unavailable (install gcc-multilib)"
  exit 0
fi

# Built-in guard only: no user syscall rules, so an EPERM proves the guard.
cat >"$WORK/policy.yaml" <<'EOF'
apiVersion: oxmoat.dev/v1alpha1
kind: Policy
mode: enforce
EOF

caps="$WORK/doctor.txt"
$BIN doctor >"$caps" 2>&1 || true
if ! grep -qE 'compat_syscalls[[:space:]]+present' "$caps"; then
  echo "SKIP: this kernel does not accept 32-bit compat syscalls (DESIGN §23.2)"
  exit 0
fi
# The guard is denied by the syscall LSM/fmod_ret shells. The override rung
# attaches to the native wrappers, which a compat task never enters.
if ! grep -qE '^\[ok\][[:space:]]+compat_guard([[:space:]]|$)' "$caps"; then
  echo "SKIP: BTF has no arch compat marker; the guard is disabled (DESIGN §23.2)"
  exit 0
fi

run_agent() { # run_agent <mode> <event-log>
  "$BIN" run --policy "$WORK/policy.yaml" --mode "$1" --log-format json \
    >"$2" 2>"$WORK/agent-$1.log" &
  AGENT=$!
  # Wait for the agent's own startup line: a fixed sleep let the helper run
  # before enforcement was attached on a slow runner (startup verifies every
  # planned program; ~10 s on a 2-vCPU x86_64 runner).
  local limit="${OXMOAT_STARTUP_SECS:-60}" i
  for i in $(seq 1 $((limit * 10))); do
    grep -q "oxmoat started" "$WORK/agent-$1.log" 2>/dev/null && return 0
    if ! kill -0 "$AGENT" 2>/dev/null; then
      echo "FAIL: agent exited during startup ($1); log:" >&2
      cat "$WORK/agent-$1.log" >&2
      exit 1
    fi
    sleep 0.1
  done
  echo "FAIL: agent did not report startup within ${limit}s ($1); log:" >&2
  cat "$WORK/agent-$1.log" >&2
  exit 1
}

# One plain line per compat event (CI annotations drop JSON lines).
compat_summary() {
  jq -r 'select(.kind == "compat_syscall") | "  compat: nr=\(.syscall_nr) action=\(.action) rule=\(.rule // "-") mode=\(.mode // "-") pid=\(.process.pid // "-")"' \
    "$1" 2>/dev/null | head -20 >&2 || true
  echo "  ($(jq -c 'select(.kind == "compat_syscall")' "$1" 2>/dev/null | wc -l) compat events, $(wc -l <"$1") events total)" >&2
}

stop_agent() {
  kill -INT "$AGENT" 2>/dev/null || true
  wait "$AGENT" 2>/dev/null || true
  AGENT=""
}

# --- enforce: the first compat syscall kills the task ----------------------
run_agent enforce "$WORK/enforce.jsonl"
status=0
"$WORK/ia32-ptrace" || status=$?
stop_agent
case "$status" in
  137) : ;;
  0) echo "FAIL: ia32 compat ptrace bypassed the guard in enforce mode" >&2
     exit 1 ;;
  *) echo "FAIL: ia32 helper status $status (expected SIGKILL=137); see $WORK/agent-enforce.log" >&2
     exit 1 ;;
esac
# The guard kills on the task's FIRST compat syscall: for a static -m32 binary
# that is a startup call (brk, set_thread_area, ...), never ptrace (26).
if ! jq -e 'select(.kind == "compat_syscall" and .action == "killed"
      and .rule == "builtin-no-32bit")' "$WORK/enforce.jsonl" >/dev/null 2>&1; then
  echo "FAIL: no compat_syscall event with action killed in enforce mode; recorded:" >&2
  compat_summary "$WORK/enforce.jsonl"
  exit 1
fi

# --- audit: same syscall is alerted, not blocked ---------------------------
run_agent audit "$WORK/audit.jsonl"
status=0
"$WORK/ia32-ptrace" || status=$?
stop_agent
case "$status" in
  0) : ;;
  *) echo "FAIL: ia32 compat ptrace was blocked in audit mode (status $status)" >&2
     exit 1 ;;
esac
if ! jq -e 'select(.kind == "compat_syscall" and .syscall_nr == 26
      and .rule == "builtin-no-32bit" and .mode == "audit")' \
    "$WORK/audit.jsonl" >/dev/null 2>&1; then
  echo "FAIL: no compat_syscall alert for raw nr 26 in audit mode; recorded:" >&2
  compat_summary "$WORK/audit.jsonl"
  exit 1
fi

echo "PASS: compat syscall blocked in enforce mode and alerted in audit mode (DESIGN §23.2)"
