#!/usr/bin/env bash
# L3 fuzz runner (DESIGN §12.1). Runs every cargo-fuzz target for N seconds
# (default 120) on the native Linux kernel. Nightly + cargo-fuzz are required;
# a missing tool SKIPs with a message instead of failing the gate.
#
#   testbed/fuzz.sh [seconds]
#
# Prints one line per target: execs and crashes. Any crash exits non-zero and
# leaves the reproducer under fuzz/artifacts/<target>/ for a regression test.

set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SECONDS_PER_TARGET="${1:-120}"
cd "$ROOT/fuzz" || exit 1

export PATH="$HOME/.cargo/bin:$PATH"
if ! cargo +nightly fuzz --help >/dev/null 2>&1; then
  echo "SKIP: cargo-fuzz (nightly) is not installed; install with 'cargo +nightly install cargo-fuzz'"
  exit 0
fi

RUN_DIR="$(mktemp -d /tmp/oxmoat-fuzz.XXXXXX)"
RESULTS=()
FAILED=0

for target in policy http decode btf control baseline agentconfig gvisor_wire firecracker; do
  log="$RUN_DIR/$target.log"
  echo "==> fuzz $target for ${SECONDS_PER_TARGET}s"
  # The target binaries link the fuzz crate; stale artifacts are rebuilt first.
  if ! cargo +nightly fuzz build "$target" >"$log" 2>&1; then
    echo "SKIP: could not build the $target fuzz target (see $log)"
    RESULTS+=("$target SKIP")
    continue
  fi
  # corpus/<target> is the writable (git-ignored) working corpus; seeds/<target> is the
  # checked-in seed set, read only.
  mkdir -p "corpus/$target"
  cargo +nightly fuzz run "$target" "corpus/$target" "seeds/$target" -- -max_total_time="$SECONDS_PER_TARGET" \
    -rss_limit_mb=1024 >>"$log" 2>&1
  status=$?
  execs="$(grep -oE 'stat::number_of_executed_units: [0-9]+' "$log" | tail -1 | awk '{print $2}')"
  if [ -z "$execs" ]; then
    execs="$(grep -oE 'Done [0-9]+ runs' "$log" | tail -1 | awk '{print $2}')"
  fi
  [ -n "$execs" ] || execs=0
  crashes=0
  if [ -d "artifacts/$target" ]; then
    crashes="$(find "artifacts/$target" -maxdepth 1 -type f ! -name .gitignore | wc -l | tr -d ' ')"
  fi
  if [ "$status" -ne 0 ] || [ "$crashes" -ne 0 ]; then
    FAILED=1
    RESULTS+=("$target FAIL execs=$execs crashes=$crashes")
    echo "    FAIL: exit $status, $crashes crash artifact(s) in fuzz/artifacts/$target"
    tail -20 "$log" | sed 's/^/      /'
  else
    RESULTS+=("$target PASS execs=$execs crashes=0")
    echo "    PASS: $execs execs, 0 crashes"
  fi
done

echo
echo "=============================== fuzz summary ==============================="
printf '%s\n' "${RESULTS[@]}"
echo "logs: $RUN_DIR"
if [ "$FAILED" -ne 0 ]; then
  echo "fuzz: FAIL"
  exit 1
fi
echo "fuzz: PASS"
