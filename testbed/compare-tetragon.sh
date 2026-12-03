#!/usr/bin/env bash
# Opt-in baseline comparison with Tetragon (DESIGN §24.2). Dev VM only.
#
# Downloads a pinned Tetragon release tarball into a mktemp dir, verifies its
# sha256, runs it in the foreground with the §15 Tetragon policy corpus, and
# measures the same things as `testbed/perf.sh`: open/close and exec overhead,
# user-space RSS, BPF map memory, and the number of events produced by the same
# workload. Nothing is installed and everything is removed on exit.
#
#   sudo OXMOAT_TETRAGON=1 testbed/compare-tetragon.sh
#   sudo OXMOAT_TETRAGON=1 TETRAGON_VERSION=v1.4.0 testbed/compare-tetragon.sh
#
# Without OXMOAT_TETRAGON=1 this prints SKIP and exits 0, so verify.sh can call
# it unconditionally.

set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [ "${OXMOAT_TETRAGON:-0}" != 1 ]; then
  echo "SKIP: Tetragon comparison is opt-in (set OXMOAT_TETRAGON=1; dev VM only)"
  exit 0
fi

SUDO=""
if [ "$(id -u)" -ne 0 ]; then SUDO="sudo -E env PATH=$PATH"; fi
BIN="${OXMOAT_BIN:-$ROOT/target/release/oxmoat}"
[ -x "$BIN" ] || { echo "missing Oxmoat binary: $BIN" >&2; exit 1; }
command -v curl >/dev/null || { echo "missing curl" >&2; exit 1; }
command -v sha256sum >/dev/null || { echo "missing sha256sum" >&2; exit 1; }
command -v cc >/dev/null || { echo "missing C compiler" >&2; exit 1; }

VERSION="${TETRAGON_VERSION:-v1.4.0}"
case "$(uname -m)" in
  aarch64|arm64)
    ARCH=arm64
    SHA256="${TETRAGON_SHA256:-966136422fafc3119fea170d899a6d493bcf6b1dbbcb65131b99d438e78d2d45}"
    ;;
  x86_64|amd64)
    ARCH=amd64
    SHA256="${TETRAGON_SHA256:-f59b07286cdcbba8fcabee66c2538a52d8ff56f21ff11663c631636910250596}"
    ;;
  *) echo "SKIP: unsupported architecture $(uname -m)"; exit 0 ;;
esac

WORK="$(mktemp -d /tmp/oxmoat-tetragon.XXXXXX)"
AGENT_PID=""
cleanup() {
  if [ -n "$AGENT_PID" ] && kill -0 "$AGENT_PID" 2>/dev/null; then
    kill -INT "$AGENT_PID" 2>/dev/null || true
    for _ in $(seq 1 50); do kill -0 "$AGENT_PID" 2>/dev/null || break; sleep 0.1; done
    kill -9 "$AGENT_PID" 2>/dev/null || true
  fi
  rm -f /var/run/tetragon/tetragon.pid 2>/dev/null || true
  rmdir /var/run/tetragon 2>/dev/null || true
  case "$WORK" in /tmp/oxmoat-tetragon.*) rm -rf --one-file-system -- "$WORK" ;; esac
}
trap cleanup EXIT

TARBALL="$WORK/tetragon-$VERSION-$ARCH.tar.gz"
URL="https://github.com/cilium/tetragon/releases/download/$VERSION/tetragon-$VERSION-$ARCH.tar.gz"
echo "==> downloading $URL"
curl -fsSL --max-time 180 -o "$TARBALL" "$URL"
echo "$SHA256  $TARBALL" | sha256sum -c -
mkdir -p "$WORK/tetragon-root"
tar -xzf "$TARBALL" -C "$WORK/tetragon-root" --strip-components=1
TETRAGON_BIN="$WORK/tetragon-root/usr/local/bin/tetragon"
TETRAGON_BPF="$WORK/tetragon-root/usr/local/lib/tetragon/bpf"
chmod 0755 "$TETRAGON_BIN"

mkdir -p "$WORK/policies"
# One representative TracingPolicy from the §15 corpus: the full set contains
# conflicting block/observe rules for the same syscall (rejected by Oxmoat's
# policy validation), so both agents get the same single file.
cp testbed/policies/tetragon/ptrace-sigkill.yaml "$WORK/policies/"

cat >"$WORK/bench.c" <<'EOF'
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifndef ITERS
#define ITERS 100000
#endif
#ifndef EXECS
#define EXECS 200
#endif
static double now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}
int main(void) {
    int fd = open("/tmp/oxmoat-tetragon-bench", O_CREAT | O_RDWR, 0644);
    if (fd < 0) { perror("open"); return 1; }
    double t0 = now();
    for (int i = 0; i < ITERS; i++) { close(open("/tmp/oxmoat-tetragon-bench", O_RDONLY)); }
    double t1 = now();
    for (int i = 0; i < EXECS; i++) {
        pid_t pid = fork();
        if (pid == 0) { execl("/bin/true", "true", (char *)NULL); _exit(127); }
        waitpid(pid, NULL, 0);
    }
    double t2 = now();
    close(fd);
    unlink("/tmp/oxmoat-tetragon-bench");
    printf("%.6f %.6f\n", t1 - t0, t2 - t1);
    return 0;
}
EOF
cc -O2 -o "$WORK/bench" "$WORK/bench.c"

BEFORE="$("$WORK/bench")"
echo "==> starting tetragon (pid namespace host, no Kubernetes API)"
$SUDO sh -c 'echo $$ > "$1"; shift; exec "$@"' sh "$WORK/tetragon.pid" \
  "$TETRAGON_BIN" --bpf-lib "$TETRAGON_BPF/" \
  --tracing-policy-dir "$WORK/policies" --log-format json \
  --export-filename "$WORK/tetragon-events.json" \
  --server-address "" --health-server-address "" \
  >"$WORK/tetragon.log" 2>&1 &
AGENT_PID=""
for _ in $(seq 1 50); do
  [ -s "$WORK/tetragon.pid" ] && AGENT_PID="$(cat "$WORK/tetragon.pid")"
  [ -n "$AGENT_PID" ] && break
  sleep 0.1
done
ready=0
for _ in $(seq 1 100); do
  if grep -qiE 'Tetragon pid file creation succeeded|Loaded tracing policies|Starting tetragon' "$WORK/tetragon.log" 2>/dev/null; then ready=1; break; fi
  kill -0 "$AGENT_PID" 2>/dev/null || break
  sleep 0.2
done
if [ "$ready" != 1 ] || ! kill -0 "$AGENT_PID" 2>/dev/null; then
  echo "FAIL: tetragon did not start; last log lines:" >&2
  tail -20 "$WORK/tetragon.log" >&2
  exit 1
fi
sleep 5
echo "==> tetragon pid=${AGENT_PID:-unknown} alive=$(kill -0 "$AGENT_PID" 2>/dev/null && echo yes || echo no) ps=$($SUDO ps -o rss= -p "$AGENT_PID" 2>/dev/null | tr -d ' ') status=$($SUDO grep -c VmRSS "/proc/$AGENT_PID/status" 2>/dev/null || echo 0)" >&2
AFTER="$("$WORK/bench")"
rss="$($SUDO awk '/^VmRSS:/{print $2*1024}' "/proc/$AGENT_PID/status" 2>/dev/null || echo 0)"
bpf="$($SUDO sh -c "cat /proc/$AGENT_PID/fdinfo/* 2>/dev/null || true" | awk '/^memlock:/{s+=$2} END{print s+0}')"
events="$(grep -c '"process_' "$WORK/tetragon-events.json" 2>/dev/null || true)"
kill -INT "$AGENT_PID" 2>/dev/null || true
for _ in $(seq 1 100); do kill -0 "$AGENT_PID" 2>/dev/null || break; sleep 0.1; done
kill -9 "$AGENT_PID" 2>/dev/null || true
AGENT_PID=""

# Same corpus and workload with Oxmoat, so the numbers are comparable.
OX_EVENTS="$WORK/oxmoat-events.jsonl"
: >"$OX_EVENTS"
$SUDO sh -c 'echo $$ > "$1"; shift; exec "$@"' sh "$WORK/oxmoat.pid" \
  "$BIN" run --policy "$WORK/policies/ptrace-sigkill.yaml" \
  --listen off --log-format json >"$OX_EVENTS" 2>"$WORK/oxmoat.log" &
OX_BG=$!
OX_PID=""
for _ in $(seq 1 100); do
  [ -s "$WORK/oxmoat.pid" ] && OX_PID="$(cat "$WORK/oxmoat.pid")"
  grep -q "oxmoat started" "$WORK/oxmoat.log" 2>/dev/null && break
  sleep 0.1
done
if ! grep -q "oxmoat started" "$WORK/oxmoat.log" 2>/dev/null; then
  echo "FAIL: oxmoat did not start for the comparison; last lines:" >&2
  tail -5 "$WORK/oxmoat.log" >&2
  exit 1
fi
OX_AFTER="$("$WORK/bench")"
ox_rss="$($SUDO awk '/^VmRSS:/{print $2*1024}' "/proc/$OX_PID/status" 2>/dev/null || echo 0)"
ox_bpf="$($SUDO sh -c "cat /proc/$OX_PID/fdinfo/* 2>/dev/null || true" | awk '/^memlock:/{s+=$2} END{print s+0}')"
ox_events="$(grep -c '"kind"' "$OX_EVENTS" 2>/dev/null || true)"
$SUDO kill -INT "$OX_PID" 2>/dev/null || true
for _ in $(seq 1 100); do kill -0 "$OX_PID" 2>/dev/null || break; sleep 0.1; done
kill -9 "$OX_PID" 2>/dev/null || true
wait "$OX_BG" 2>/dev/null || true

python3 - "$BEFORE" "$AFTER" "$rss" "$bpf" "$events" "$VERSION" "$OX_AFTER" "$ox_rss" "$ox_bpf" "$ox_events" <<'PY'
import json, sys
before = list(map(float, sys.argv[1].split()))
after = list(map(float, sys.argv[2].split()))
ox_after = list(map(float, sys.argv[7].split()))
def pct(base, agent):
    return None if base <= 0 else round((agent - base) / base * 100.0, 2)
print(json.dumps({
    "tetragon_version": sys.argv[6],
    "tetragon": {
        "open_overhead_pct": pct(before[0], after[0]),
        "exec_overhead_pct": pct(before[1], after[1]),
        "rss_bytes": int(sys.argv[3]),
        "bpf_memlock_bytes": int(sys.argv[4]),
        "events": int(sys.argv[5]),
    },
    "oxmoat": {
        "open_overhead_pct": pct(before[0], ox_after[0]),
        "exec_overhead_pct": pct(before[1], ox_after[1]),
        "rss_bytes": int(sys.argv[8]),
        "bpf_memlock_bytes": int(sys.argv[9]),
        "events": int(sys.argv[10]),
    },
    "policies": "testbed/policies/tetragon/ptrace-sigkill.yaml (same single policy for both; the full corpus contains conflicting block/observe rules)",
    "note": "Single 4-vCPU VM, one run each; run several times for a range.",
}, indent=2))
PY
