#!/usr/bin/env bash
# Run `oxmoat doctor --load-all` and save the JSON verifier report.
#
# Inside the VM, from the repository root:
#   testbed/verifier-report.sh
#   OXMOAT_BIN=/path/to/oxmoat testbed/verifier-report.sh
#
# From macOS (wraps the Lima instance):
#   testbed/verifier-report.sh --from-mac
#
# The report is written under /tmp/oxmoat-verifier-* and the directory is
# printed; nothing else is created and no program stays loaded (doctor unloads
# every variant before exit).

set -euo pipefail

if [ "${1:-}" = "--from-mac" ]; then
  shift
  REMOTE="cd /oxmoat && ./testbed/verifier-report.sh"
  if [ "$#" -gt 0 ]; then
    printf -v REMOTE '%s %q' "$REMOTE" "$@"
  fi
  exec limactl shell oxmoat -- bash -lc "$REMOTE"
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

BIN="${OXMOAT_BIN:-${CARGO_TARGET_DIR:-$ROOT/target}/release/oxmoat}"
[ -x "$BIN" ] || {
  echo "missing agent binary: $BIN (build with: cargo build --release -p oxmoat)" >&2
  exit 1
}

SUDO=""
if [ "$(id -u)" -ne 0 ]; then
  SUDO="sudo -E env PATH=$PATH"
fi

RUN_DIR="$(mktemp -d /tmp/oxmoat-verifier.XXXXXX)"
REPORT="$RUN_DIR/report.json"
LOG="$RUN_DIR/doctor.log"

echo "==> writing verifier report to $REPORT"
$SUDO "$BIN" doctor --load-all --json >"$REPORT" 2>"$LOG" || {
  echo "doctor --load-all failed; log: $LOG" >&2
  cat "$LOG" >&2
  exit 1
}

jq -e '.programs | length > 0' "$REPORT" >/dev/null
jq -r '
  "programs: \(.summary.loaded) loaded, \(.summary.skipped) skipped, \(.summary.failed) failed\n" +
  "max processed: \(.summary.max_processed_insns) / \(.summary.insn_limit)\n" +
  "max stack:     \(.summary.max_stack_bytes) B\n" +
  "max jited:     \(.summary.max_jited_bytes) B\n" +
  "max xlated:    \(.summary.max_xlated_bytes) B"' "$REPORT"

if jq -e '.summary.failed > 0' "$REPORT" >/dev/null; then
  jq -r '.programs[] | select(.status == "failed") | "FAILED \(.name): \(.reason)"' "$REPORT" >&2
  exit 1
fi

echo "report: $REPORT"
echo "log:    $LOG"
