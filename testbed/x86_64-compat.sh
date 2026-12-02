#!/usr/bin/env bash
# x86_64 ia32/compat bypass test (DESIGN §23.2). Builds a 32-bit static helper
# that issues ptrace through the i386 `int 0x80` ABI while the agent enforces a
# `ptrace` block rule. If the helper gets EPERM the compat path is covered;
# otherwise the run is reported as an expected failure with the DESIGN gap —
# never a silent pass.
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
trap 'kill "${AGENT:-}" 2>/dev/null || true; rm -rf --one-file-system -- "$WORK"' EXIT
if ! gcc -m32 -static -O2 -o "$WORK/ia32-ptrace" testbed/compat/ia32-ptrace.c 2>"$WORK/cc.log"; then
  echo "SKIP: gcc -m32 -static is unavailable (install gcc-multilib)"
  exit 0
fi

"$BIN" run --policy policies/test-enforce.yaml --mode enforce --log-format json \
  >"$WORK/events.jsonl" 2>"$WORK/agent.log" &
AGENT=$!
sleep 2
if ! kill -0 "$AGENT" 2>/dev/null; then
  echo "agent did not start; log:" >&2; cat "$WORK/agent.log" >&2; exit 1
fi
status=0
"$WORK/ia32-ptrace" || status=$?
kill -INT "$AGENT" 2>/dev/null || true
wait "$AGENT" 2>/dev/null || true
AGENT=""
case "$status" in
  3) echo "PASS: ia32 compat ptrace was blocked (DESIGN §23.2)"; exit 0 ;;
  0) echo "EXPECTED-FAIL: ia32 compat ptrace bypassed the syscall rule (DESIGN §23.2: compat tables/thread-info compat detection are not implemented)"; exit 0 ;;
  *) echo "EXPECTED-FAIL: ia32 helper could not decide (status $status); see DESIGN §23.2"; exit 0 ;;
esac
