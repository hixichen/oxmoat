#!/usr/bin/env bash
# L9 performance report (DESIGN §12.1): micro-benchmarks with and without the
# agent, event throughput until drops, and the memory envelope. Prints JSON to
# stdout; diagnostics go to stderr. The ≤5 % overhead budget is reported
# honestly (the benchmarks are never tuned to pass).
#
#   testbed/perf.sh           # inside the Linux VM, as root (eBPF)
#   OXMOAT_BIN=/path/to/oxmoat testbed/perf.sh

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

SUDO=""
if [ "$(id -u)" -ne 0 ]; then SUDO="sudo -E env PATH=$PATH"; fi
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
BIN="${OXMOAT_BIN:-$TARGET_DIR/release/oxmoat}"
[ -x "$BIN" ] || { echo "missing agent binary: $BIN" >&2; exit 1; }
command -v cc >/dev/null || { echo "missing C compiler (cc)" >&2; exit 1; }

WORK="$(mktemp -d /tmp/oxmoat-perf.XXXXXX)"
RUNS="${PERF_RUNS:-5}"
ITERS="${PERF_ITERS:-200000}"
EVICT="${PERF_EXEC_ITERS:-300}"
PID=""
AGENT_PID=""

safe_rm_rf() {
  local path="$1"
  case "$path" in /tmp/oxmoat-*) ;; *) echo "refusing rm -rf $path" >&2; return 1 ;; esac
  if findmnt -rn -o TARGET 2>/dev/null | awk -v p="$path" '$0 == p || index($0, p "/") == 1 { f=1 } END { exit !f }'; then
    echo "refusing rm -rf $path: mounts below" >&2; return 1
  fi
  $SUDO rm -rf --one-file-system -- "$path"
}
cleanup() {
  if [ -n "${BPF_STATS_WAS:-}" ]; then
    echo "$BPF_STATS_WAS" | $SUDO tee /proc/sys/kernel/bpf_stats_enabled >/dev/null 2>&1 || true
  fi
  [ -n "${AGENT_PID:-}" ] && $SUDO kill -INT "$AGENT_PID" 2>/dev/null || true
  [ -n "${PID:-}" ] && wait "$PID" 2>/dev/null || true
  $SUDO rmdir /tmp/oxmoat-smoke 2>/dev/null || true
  safe_rm_rf "$WORK" 2>/dev/null || true
}
trap cleanup EXIT

# Per-program run time (M12 §24 profiling). `bpf_stats_enabled` must be on
# before the workload; restore the previous value in the trap.
BPF_STATS_WAS=""
if [ -w /proc/sys/kernel/bpf_stats_enabled ]; then
  BPF_STATS_WAS="$(cat /proc/sys/kernel/bpf_stats_enabled)"
  echo 1 | $SUDO tee /proc/sys/kernel/bpf_stats_enabled >/dev/null 2>&1 || BPF_STATS_WAS=""
fi

cat >"$WORK/bench.c" <<'EOF'
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static double now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    const char *mode = argv[1];
    long iters = atol(argv[2]);
    double start = now();
    if (!strcmp(mode, "syscall")) {
        for (long i = 0; i < iters; i++) (void)getpid();
    } else if (!strcmp(mode, "open")) {
        const char *path = argv[3];
        for (long i = 0; i < iters; i++) {
            int fd = open(path, O_RDONLY);
            if (fd >= 0) close(fd);
        }
    } else if (!strcmp(mode, "exec")) {
        for (long i = 0; i < iters; i++) {
            pid_t pid = fork();
            if (pid == 0) {
                execl("/bin/true", "true", (char *)0);
                _exit(127);
            }
            if (pid > 0) { int status; waitpid(pid, &status, 0); }
        }
    } else {
        return 2;
    }
    printf("%.9f\n", now() - start);
    return 0;
}
EOF
cc -O2 -o "$WORK/bench" "$WORK/bench.c"
mkdir -p /tmp/oxmoat-smoke
echo perf >"$WORK/file.txt"

median() { sort -n | awk '{a[NR]=$1} END{print a[int((NR+1)/2)]}'; }

bench() { # mode [path]
  local mode="$1" path="${2:-}" i n
  local iters="$ITERS" values=()
  [ "$mode" = exec ] && iters="$EVICT"
  for i in $(seq 1 "$RUNS"); do
    if [ -n "$path" ]; then
      values+=("$("$WORK/bench" "$mode" "$iters" "$path")")
    else
      values+=("$("$WORK/bench" "$mode" "$iters")")
    fi
  done
  printf '%s\n' "${values[@]}" | median
}

start_agent() {
  : >"$WORK/events.jsonl"; : >"$WORK/agent.log"
  chmod 666 "$WORK/events.jsonl" "$WORK/agent.log"
  $SUDO sh -c 'echo $$ > "$1"; shift; exec "$@"' sh "$WORK/agent.log.pid" \
    "$BIN" run --policy testbed/policies/test-smoke.yaml --log-format json ${PERF_AGENT_ARGS:-} \
    >"$WORK/events.jsonl" 2>"$WORK/agent.log" &
  PID=$!
  for _ in $(seq 1 100); do
    [ -s "$WORK/agent.log.pid" ] && AGENT_PID="$(cat "$WORK/agent.log.pid")"
    grep -q "oxmoat started" "$WORK/agent.log" 2>/dev/null && return 0
    sleep 0.1
  done
  echo "agent did not start; log:" >&2
  cat "$WORK/agent.log" >&2
  exit 1
}
stop_agent() {
  [ -n "${AGENT_PID:-}" ] && $SUDO kill -INT "$AGENT_PID" 2>/dev/null || true
  [ -n "${PID:-}" ] && wait "$PID" 2>/dev/null || true
  PID=""; AGENT_PID=""
}

echo "==> baseline (no agent)" >&2
BASE_SYSCALL="$(bench syscall)"
BASE_OPEN="$(bench open "$WORK/file.txt")"
BASE_EXEC="$(bench exec)"

echo "==> with the agent" >&2
start_agent
AGENT_SYSCALL="$(bench syscall)"
AGENT_OPEN="$(bench open "$WORK/file.txt")"
AGENT_EXEC="$(bench exec)"

# Event throughput: write to the watched file for 2 s and count JSON lines.
before_lines="$(wc -l <"$WORK/events.jsonl")"
start_ns="$(date +%s%N)"
flood_pids=()
for i in 1 2 3 4; do
  ( end=$(( $(date +%s) + 2 )); while [ "$(date +%s)" -lt "$end" ]; do echo "$i" >>/tmp/oxmoat-smoke/flood.txt; done ) &
  flood_pids+=("$!")
done
wait "${flood_pids[@]}"
elapsed_ns=$(( $(date +%s%N) - start_ns ))
sleep 0.5
after_lines="$(wc -l <"$WORK/events.jsonl")"
events=$(( after_lines - before_lines ))

rss="$(awk '/^VmRSS:/{print $2*1024}' "/proc/$AGENT_PID/status" 2>/dev/null || echo 0)"
bpf="$($SUDO sh -c "cat /proc/$AGENT_PID/fdinfo/* 2>/dev/null || true" | awk '/^memlock:/{s+=$2} END{print s+0}')"
drops="$(curl -sS --max-time 2 "http://127.0.0.1:9464/metrics" 2>/dev/null \
  | awk -F' ' '/oxmoat_events_dropped_total\\{reason="ringbuf"\\}/{print $2}' | head -1)"
if command -v bpftool >/dev/null 2>&1; then
  $SUDO bpftool prog show -j >"$WORK/progs.json" 2>/dev/null || : >"$WORK/progs.json"
else
  : >"$WORK/progs.json"
fi
stop_agent

python3 - "$BASE_SYSCALL" "$AGENT_SYSCALL" "$BASE_OPEN" "$AGENT_OPEN" \
  "$BASE_EXEC" "$AGENT_EXEC" "$events" "$elapsed_ns" "$rss" "$bpf" "${drops:-0}" "$WORK/progs.json" <<'PY'
import json, sys
base_sys, agent_sys, base_open, agent_open, base_exec, agent_exec = map(float, sys.argv[1:7])
events = int(sys.argv[7]); elapsed = max(int(sys.argv[8]), 1)
rss = int(sys.argv[9]); bpf = int(sys.argv[10]); drops = float(sys.argv[11])
programs = []
try:
    import json as _json
    for prog in _json.load(open(sys.argv[12], encoding="utf-8")):
        cnt = int(prog.get("run_cnt") or 0)
        ns = int(prog.get("run_time_ns") or 0)
        if cnt or ns:
            programs.append({"name": prog.get("name"), "run_cnt": cnt, "run_time_ns": ns,
                             "ns_per_run": round(ns / cnt, 1) if cnt else None})
    programs.sort(key=lambda p: p["run_time_ns"], reverse=True)
except Exception as err:
    programs = [{"error": str(err)}]
def pct(base, agent):
    return None if base <= 0 else round((agent - base) / base * 100.0, 2)
overhead = {"syscall": pct(base_sys, agent_sys), "open": pct(base_open, agent_open),
            "exec": pct(base_exec, agent_exec)}
budget_ok = all(v is not None and v <= 5.0 for v in overhead.values())
print(json.dumps({
    "overhead_pct": overhead,
    "budget_pct": 5.0,
    "within_budget": budget_ok,
    "events_per_second": round(events / (elapsed / 1e9), 1),
    "ringbuf_drops": int(drops),
    "rss_bytes": rss,
    "bpf_memlock_bytes": bpf,
    "total_agent_bytes": rss + bpf,
    "seconds": {"baseline": {"syscall": base_sys, "open": base_open, "exec": base_exec},
                 "agent": {"syscall": agent_sys, "open": agent_open, "exec": agent_exec}},
    "programs": programs[:12],
}, indent=2))
PY
