#!/usr/bin/env bash
# L10 soak test (DESIGN §12.1): a mixed nominal workload for N minutes; memory,
# file descriptors and BPF map memory must plateau, the agent must not restart,
# and no events may be dropped at the nominal rate.
#
#   testbed/soak.sh 15        # this round
#   testbed/soak.sh 60        # nightly
#
# Prints a CSV of samples and a one-line verdict. Leaves nothing behind.

set -euo pipefail

MINUTES="${1:-60}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

SUDO=""
if [ "$(id -u)" -ne 0 ]; then SUDO="sudo -E env PATH=$PATH"; fi
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
BIN="${OXMOAT_BIN:-$TARGET_DIR/release/oxmoat}"
[ -x "$BIN" ] || { echo "missing agent binary: $BIN" >&2; exit 1; }

WORK="$(mktemp -d /tmp/oxmoat-soak.XXXXXX)"
CSV="$WORK/samples.csv"
PID=""
AGENT_PID=""
END=$(( $(date +%s) + MINUTES * 60 ))

safe_rm_rf() {
  local path="$1"
  case "$path" in /tmp/oxmoat-*) ;; *) echo "refusing rm -rf $path" >&2; return 1 ;; esac
  if findmnt -rn -o TARGET 2>/dev/null | awk -v p="$path" '$0 == p || index($0, p "/") == 1 { f=1 } END { exit !f }'; then
    echo "refusing rm -rf $path: mounts below" >&2; return 1
  fi
  $SUDO rm -rf --one-file-system -- "$path"
}
cleanup() {
  [ -n "${AGENT_PID:-}" ] && $SUDO kill -INT "$AGENT_PID" 2>/dev/null || true
  [ -n "${PID:-}" ] && wait "$PID" 2>/dev/null || true
  $SUDO rmdir /tmp/oxmoat-smoke 2>/dev/null || true
  safe_rm_rf "$WORK" 2>/dev/null || true
}
trap cleanup EXIT

mkdir -p /tmp/oxmoat-smoke
: >"$WORK/events.jsonl"
: >"$WORK/agent.log"
chmod 666 "$WORK/events.jsonl" "$WORK/agent.log"

echo "==> soak for ${MINUTES} min (events: $WORK/events.jsonl)"
$SUDO sh -c 'echo $$ > "$1"; shift; exec "$@"' sh "$WORK/agent.log.pid" \
  "$BIN" run --policy testbed/policies/test-coverage.yaml --log-format json \
  --listen 127.0.0.1:9465 >"$WORK/events.jsonl" 2>"$WORK/agent.log" &
PID=$!
for _ in $(seq 1 100); do
  [ -s "$WORK/agent.log.pid" ] && AGENT_PID="$(cat "$WORK/agent.log.pid")"
  grep -q "oxmoat started" "$WORK/agent.log" 2>/dev/null && break
  sleep 0.1
done
grep -q "oxmoat started" "$WORK/agent.log" || { echo "agent did not start" >&2; cat "$WORK/agent.log" >&2; exit 1; }

echo "t,rss_bytes,fds,bpf_memlock_bytes" >"$CSV"
sample() {
  local rss fds bpf
  rss="$(awk '/^VmRSS:/{print $2*1024}' "/proc/$AGENT_PID/status" 2>/dev/null || echo 0)"
  fds="$(ls "/proc/$AGENT_PID/fd" 2>/dev/null | wc -l | tr -d ' ')"
  bpf="$($SUDO sh -c "cat /proc/$AGENT_PID/fdinfo/* 2>/dev/null || true" | awk '/^memlock:/{s+=$2} END{print s+0}')"
  echo "$(date +%s),$rss,$fds,$bpf" >>"$CSV"
}
sample

while [ "$(date +%s)" -lt "$END" ]; do
  if ! $SUDO kill -0 "$AGENT_PID" 2>/dev/null; then
    echo "FAIL: the agent died during the soak; log tail:" >&2
    tail -30 "$WORK/agent.log" >&2
    exit 1
  fi
  /bin/true || true
  echo soak >/tmp/oxmoat-smoke/soak.txt
  cat /tmp/oxmoat-smoke/soak.txt >/dev/null
  $SUDO unshare --mount true >/dev/null 2>&1 || true
  sample
  sleep 9
done

curl -sS --max-time 2 "http://127.0.0.1:9465/metrics" >"$WORK/metrics.txt" 2>/dev/null || true
$SUDO kill -INT "$AGENT_PID" 2>/dev/null || true
wait "$PID" 2>/dev/null || true
PID=""; AGENT_PID=""

python3 - "$CSV" "$WORK/metrics.txt" "$MINUTES" <<'PY'
import csv, statistics, sys
rows = list(csv.DictReader(open(sys.argv[1])))
if len(rows) < 4:
    print("FAIL: too few samples")
    sys.exit(1)
half = len(rows) // 2
def med(key, part):
    return statistics.median(int(r[key]) for r in part)
first, second = rows[:half], rows[half:]
growth = {
    "rss_bytes": med("rss_bytes", second) - med("rss_bytes", first),
    "fds": med("fds", second) - med("fds", first),
    "bpf_memlock_bytes": med("bpf_memlock_bytes", second) - med("bpf_memlock_bytes", first),
}
limits = {"rss_bytes": 8 * 1024 * 1024, "fds": 16, "bpf_memlock_bytes": 4 * 1024 * 1024}
failed = [key for key, limit in limits.items() if growth[key] > limit]
drops = 0
try:
    for line in open(sys.argv[2]):
        if line.startswith('oxmoat_events_dropped_total{reason="ringbuf"}'):
            drops = float(line.split()[-1])
except OSError:
    pass
print(f"samples={len(rows)} minutes={sys.argv[3]}")
print("growth_second_half_median_minus_first_half:", {k: int(v) for k, v in growth.items()})
print(f"ringbuf_drops={int(drops)}")
if failed or drops > 0:
    print("FAIL: growth=" + ",".join(failed) + (f" drops={int(drops)}" if drops else ""))
    sys.exit(1)
print("PASS: memory, fds and map memory plateau; no drops at the nominal rate")
PY
