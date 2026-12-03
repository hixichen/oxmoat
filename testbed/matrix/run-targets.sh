#!/usr/bin/env bash
# Run the test bed (testbed/matrix/targets.txt) from macOS: for each target, start its VM, run
# testbed/matrix/run.sh against it, stop the VM again (one test VM at a time; the dev VM is never
# touched). Results: $OUT/<id>/ and $OUT/summary.tsv.
#
#   testbed/matrix/run-targets.sh                    # all targets
#   testbed/matrix/run-targets.sh ubuntu22-5.15      # a subset
#   SUITE=0 BIN=/path/to/static/oxmoat testbed/matrix/run-targets.sh
set -euo pipefail
LIMACTL="${LIMACTL:-$(command -v limactl || echo "$HOME/.local/lima/bin/limactl")}"
DEV_VM="${DEV_VM:-oxmoat}"
here="$(cd "$(dirname "$0")" && pwd)"
OUT="${OUT:-$(mktemp -d "${TMPDIR:-/tmp}/oxmoat-targets.XXXXXX")}"
mkdir -p "$OUT"
want=" $* "
printf 'target\tkernel\tlsm_bpf\tbtf\tdoctor\tload_all\tpreflight\tsuite_pass\tsuite_skip\tsuite_fail\n' > "$OUT/summary.tsv"
# Inner commands get </dev/null: limactl reads stdin and would swallow the target list.
while read -r id vm token _; do
  [ "$#" -eq 0 ] || [[ "$want" == *" $id "* ]] || continue
  [ "$vm" != "$DEV_VM" ] || { echo "refusing: $id uses the dev VM" >&2; exit 2; }
  echo "==> [$id] $vm ($token)"
  if ! "$LIMACTL" list --format '{{.Name}}' </dev/null | grep -x "$vm" >/dev/null; then
    echo "    VM $vm does not exist; create it from testbed/matrix/distro/*.yaml" >&2
    printf '%s\tNO-VM\t-\t-\t-\t-\t0\t0\t0\n' "$id" >> "$OUT/summary.tsv"; continue
  fi
  # Only stop VMs this script started (someone else may be using a running one).
  was_running=$("$LIMACTL" list --format '{{.Name}} {{.Status}}' </dev/null | awk -v v="$vm" '$1==v{print $2}')
  [ "$was_running" = Running ] || "$LIMACTL" start "$vm" --tty=false </dev/null >/dev/null 2>&1 || true
  # The five-minute no-false-positive stress run (DESIGN §19) runs on the two
  # targets the M13 part 3 budget names, and only there, to keep the matrix fast.
  stress=0
  case "$id" in
    ubuntu24-6.8|al2023-6.18) stress=1 ;;
  esac
  # An explicit OXMOAT_STRESS=1 (or 0) from the caller overrides the default.
  case "${OXMOAT_STRESS:-}" in
    0 | 1) stress="$OXMOAT_STRESS" ;;
  esac
  OXMOAT_STRESS="$stress" MATRIX_VM="$vm" OUT="$OUT/$id" "$here/run.sh" "$token" </dev/null > "$OUT/$id.log" 2>&1 || true
  tail -n +2 "$OUT/$id/summary.tsv" 2>/dev/null | cut -f2- | sed "s/^/$id\t/" >> "$OUT/summary.tsv" \
    || printf '%s\tRUN-FAIL\t-\t-\t-\t-\t0\t0\t0\n' "$id" >> "$OUT/summary.tsv"
  [ "$was_running" = Running ] || "$LIMACTL" stop "$vm" </dev/null >/dev/null 2>&1 || true
done < <(grep -vE '^\s*(#|$)' "$here/targets.txt")
echo "==> results: $OUT"
column -t -s $'\t' "$OUT/summary.tsv"
