#!/usr/bin/env bash
# Linux-VM smoke test for the release agent.
#
# Run inside a Linux VM from the repository root:
#   ./testbed/vm-test.sh
#   OXMOAT_BIN=/path/to/oxmoat ./testbed/vm-test.sh   # e.g. the static build
#
# Runs the original smoke scenarios (default, `files=kprobe`, `files=fentry`),
# a k8s-pki scenario under every file attach method, syscall scenarios for
# both transports, enforcement/break-glass/kill, container paths, ssh auth,
# the systemd unit, the health/metrics endpoint, and the container image
# emulating the DaemonSet. It checks:
#   * exec events carry the kernel-attributed ppid/pid_ns/mnt_ns,
#   * file events for /tmp/oxmoat-smoke carry the expected `source`,
#   * a pid-namespace exec (nsenter, no container runtime) is reported as
#     `container_exec` via=nsenter,
#   * k8s PKI reads/writes/rename/chmod/chown/unlink/create are classified
#     correctly, allow-listed exe reads are silent, and the agent's own
#     fswatch traffic produces no events,
#   * unshare/setns/mount syscall events carry names and decoded flags, and a
#     syscall busy loop is rate limited (drops reported in agent stats),
#   * aya-log records are bridged to stderr, spans are present, and events are
#     never written to stderr,
#   * the systemd unit verifies, starts, emits exec+file events, and all BPF
#     programs are gone after SIGINT; scripts/install.sh works with DESTDIR,
#   * /healthz, /readyz and /metrics answer correctly, 404/405 are rejected and
#     the port closes on stop,
#   * the scratch container image reaches the attach plan, serves /readyz on a
#     published port, sees host exec and host PKI reads on stdout, and leaves no
#     container or image behind.
# Requires: kernel >= 5.15 with BTF and BPF LSM (`lsm=...,bpf`), cargo, jq,
# root (eBPF), unshare/nsenter/pgrep, podman and systemd. The agent runs under
# sudo as needed. bpftool is used for program-leak checks when present.


set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Portable `jq -e`: jq 1.6 (Debian 12, RHEL 9) takes `-e`'s exit status from the LAST input
# only, so `jq_e 'select(...)' events.jsonl` fails whenever the final event does not match.
# Succeed when ANY output is neither false nor null (jq 1.7 semantics for select filters).
# No `grep -q`: an early exit would SIGPIPE jq and fail the pipeline under pipefail.
jq_e() {
  local out
  # The agent appends while these assertions run; a partially written last
  # line makes jq exit non-zero *after* emitting the complete matches. Judge
  # the emitted records, not jq's trailing error (empty output still fails).
  out="$(command jq -c "$@" 2>/dev/null || true)"
  [ -n "$out" ] || return 1
  printf '%s\n' "$out" | grep -vxE 'false|null' >/dev/null
}
cd "$ROOT"

for tool in jq unshare nsenter pgrep python3 timeout file; do
  command -v "$tool" >/dev/null || {
    echo "missing required tool: $tool" >&2
    exit 1
  }
done
# Packaging scenarios are capability-aware: systemd/podman are not part of the
# eBPF path and are absent on minimal cloud images.
have_tool() { command -v "$1" >/dev/null 2>&1; }
# cargo is only needed to build the release binary and the container image's
# static binary. The kernel matrix passes a prebuilt static OXMOAT_BIN and has
# no Rust toolchain; every scenario then reuses that binary.
if [ -z "${OXMOAT_BIN:-}" ]; then
  command -v cargo >/dev/null || {
    echo "missing required tool: cargo" >&2
    exit 1
  }
fi

SUDO=""
if [ "$(id -u)" -ne 0 ]; then
  SUDO="sudo -E env PATH=$PATH"
fi

if pgrep -x oxmoat >/dev/null 2>&1; then
  echo "an oxmoat agent is already running; stop it before running the smoke test" >&2
  exit 1
fi

# The instructions require building into CARGO_TARGET_DIR (the shared ./target
# is not writable from the VM in the usual setup).
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
BIN="${OXMOAT_BIN:-$TARGET_DIR/release/oxmoat}"
WATCH="/tmp/oxmoat-smoke"
CROOT=""
SSH_USER=""
SSH_DROPIN=""
SSHPASS_INSTALLED=0
PID=""
AGENT_PID=""
NSPID=""
UNSHARE_PID=""
KUBE_ROOT_CREATED=0
UNIT_INSTALLED=0
CONTAINER_STARTED=0
IMAGE_BUILT=0
LOGS_PID=""
BASELINE_PROGS=""
WATCHDOG_PID=""
SCENARIO_START=0
CGROUP_DIR=""
SERVER_PID=""
FC_WORK=""
FC_USER=""
FC_CGROUP=""
FC_JAILER_PID=""
FC_HOST_FD_PID=""
FC_BIND_MOUNTS=""
SYSTEMD_UNIT="/etc/systemd/system/oxmoat-vmtest.service"
PODMAN_IMAGE="localhost/oxmoat:vmtest"
PODMAN_CONTAINER="oxmoat-vmtest"

# Never let a recursive delete follow a mount into a host directory. Every
# caller passes a path created by mktemp under /tmp/oxmoat-*.
safe_rm_rf() {
  local path="$1"
  case "$path" in
    /tmp/oxmoat-*) ;;
    *)
      echo "refusing rm -rf on $path (not under /tmp/oxmoat-*)" >&2
      return 1
      ;;
  esac
  if findmnt -rn -o TARGET | awk -v p="$path" '$0 == p || index($0, p "/") == 1 { found = 1 } END { exit !found }'; then
    echo "refusing rm -rf on $path: mounts underneath" >&2
    return 1
  fi
  $SUDO rm -rf --one-file-system -- "$path"
}

# Fail if the agent left a bpffs pin. The CO-RE C programs are statically
# linked with the Rust programs (DESIGN §25.3), so the agent must never write
# /sys/fs/bpf, not even transiently.
assert_no_bpf_pins() {
  local name="$1" events="$2" pins
  pins="$(ls -d /sys/fs/bpf/oxmoat* 2>/dev/null || true)"
  [ -z "$pins" ] || fail_scenario "$name" "bpffs pin left behind: $pins" "$events"
}

# Per-architecture syscall numbers. The suite runs on aarch64 VMs and on the
# x86_64 CI runner; a raw number in a scenario is a latent cross-arch bug
# (280 is bpf on aarch64 but utimensat on x86_64). Route every number here.
syscall_nr() {
  local name="$1" machine
  machine="$(uname -m)"
  case "$name:$machine" in
    bpf:x86_64) echo 321 ;;
    bpf:aarch64 | bpf:arm64) echo 280 ;;
    io_uring_setup:x86_64 | io_uring_setup:aarch64 | io_uring_setup:arm64) echo 425 ;;
    *)
      echo "unknown syscall '$name' for $machine" >&2
      return 1
      ;;
  esac
}

cleanup() {
  # A forked watchdog subshell inherits this EXIT trap. When run_timed stops
  # its timer, that subshell must not run the global cleanup: it would delete
  # CAPS_LOG and stop the real watchdog mid-suite, silently turning every
  # later capability check into a SKIP. Only the main shell owns this state.
  if [ "${BASHPID:-$$}" != "$$" ]; then
    # `exit`, not `return`: bash can resume the EXIT trap after a `return`
    # when the subshell still has an unreaped child (the killed timer sleep).
    exit 0
  fi
  # A scenario that fails exits through here without returning to run_timed:
  # stop its watchdog so it cannot hold stdout open for the full deadline.
  if [ -n "${SCENARIO_TIMER:-}" ]; then
    # The watchdog is a setsid group leader; SIGKILL wipes timeout+sh+sleep
    # without running any trap.
    kill -KILL -- "-$SCENARIO_TIMER" 2>/dev/null || kill -KILL "$SCENARIO_TIMER" 2>/dev/null || true
    SCENARIO_TIMER=""
  fi
  if [ -n "${SERVER_PID:-}" ]; then
    kill "$SERVER_PID" 2>/dev/null || true
    SERVER_PID=""
  fi
  if [ -n "${CGROUP_DIR:-}" ] && [ -d "$CGROUP_DIR" ]; then
    # cgroup.kill (v2) kills every task in the subtree so rmdir cannot fail and
    # leave the test directory behind.
    printf '1' | $SUDO tee "$CGROUP_DIR/cgroup.kill" >/dev/null 2>&1 || true
    $SUDO rmdir "$CGROUP_DIR" 2>/dev/null || true
    CGROUP_DIR=""
  fi
  if [ -n "${WATCHDOG_PID:-}" ]; then
    kill -KILL -- "-$WATCHDOG_PID" 2>/dev/null || kill -KILL "$WATCHDOG_PID" 2>/dev/null || true
    WATCHDOG_PID=""
  fi
  if [ "${UNIT_INSTALLED:-0}" = 1 ]; then
    $SUDO systemctl stop oxmoat-vmtest.service >/dev/null 2>&1 || true
    $SUDO rm -f -- "$SYSTEMD_UNIT" 2>/dev/null || true
    UNIT_INSTALLED=0
    $SUDO systemctl daemon-reload >/dev/null 2>&1 || true
  fi
  if [ "${CONTAINER_STARTED:-0}" = 1 ]; then
    timeout 60 $SUDO podman rm -f "$PODMAN_CONTAINER" >/dev/null 2>&1 || true
    CONTAINER_STARTED=0
  fi
  if [ "${IMAGE_BUILT:-0}" = 1 ]; then
    timeout 60 $SUDO podman rmi -f "$PODMAN_IMAGE" >/dev/null 2>&1 || true
    IMAGE_BUILT=0
  fi
  if [ -n "${LOGS_PID:-}" ] && kill -0 "$LOGS_PID" 2>/dev/null; then
    kill "$LOGS_PID" 2>/dev/null || true
  fi
  if [ -n "${CROOT:-}" ]; then
    $SUDO umount -R "$CROOT" 2>/dev/null || true
    safe_rm_rf "$CROOT" 2>/dev/null || true
    CROOT=""
  fi
  if [ -n "${SSH_DROPIN:-}" ]; then
    $SUDO rm -f "$SSH_DROPIN" 2>/dev/null || true
    if $SUDO sshd -t 2>/dev/null; then
      $SUDO systemctl reload ssh 2>/dev/null || true
    fi
    SSH_DROPIN=""
  fi
  if [ -n "${SSH_USER:-}" ]; then
    $SUDO userdel -r -f "$SSH_USER" 2>/dev/null || true
    SSH_USER=""
  fi
  # Defence in depth: no temporary ssh test account may survive the suite.
  $SUDO getent passwd | awk -F: '/^oxmoat-ssh-/{print $1}' | while read -r user; do
    $SUDO pkill -u "$user" 2>/dev/null || true
    $SUDO userdel -r -f "$user" 2>/dev/null || true
  done
  if [ "${SSHPASS_INSTALLED:-0}" = 1 ]; then
    timeout 120 $SUDO apt-get remove -y sshpass >/dev/null 2>&1 || true
    SSHPASS_INSTALLED=0
  fi
  if [ -n "${NSPID:-}" ] && kill -0 "$NSPID" 2>/dev/null; then
    $SUDO kill "$NSPID" 2>/dev/null || true
  fi
  if [ -n "${UNSHARE_PID:-}" ] && kill -0 "$UNSHARE_PID" 2>/dev/null; then
    $SUDO kill "$UNSHARE_PID" 2>/dev/null || true
  fi
  if [ -n "${AGENT_PID:-}" ] && $SUDO kill -0 "$AGENT_PID" 2>/dev/null; then
    $SUDO kill -INT "$AGENT_PID" 2>/dev/null || true
  fi
  if [ -n "${PID:-}" ]; then
    timeout 5 tail --pid="$PID" -f /dev/null 2>/dev/null || true
    kill -9 "$PID" 2>/dev/null || true
    wait "$PID" 2>/dev/null || true
  fi
  safe_rm_rf "$WATCH" 2>/dev/null || true
  local dir
  for dir in /tmp/oxmoat-smoke.* /tmp/oxmoat-pki.* /tmp/oxmoat-syscall.* \
    /tmp/oxmoat-enforce-run.* /tmp/oxmoat-enforce-fmod.* /tmp/oxmoat-override.* /tmp/oxmoat-kill.* \
    /tmp/oxmoat-croot.* /tmp/oxmoat-croot-run.* /tmp/oxmoat-ssh-run.* \
    /tmp/oxmoat-systemd.* /tmp/oxmoat-container.* /tmp/oxmoat-install.* \
    /tmp/oxmoat-health.* /tmp/oxmoat-memory.* /tmp/oxmoat-degraded.* \
    /tmp/oxmoat-coverage.* /tmp/oxmoat-matrix.* \
    /tmp/oxmoat-modes.* /tmp/oxmoat-drift.* /tmp/oxmoat-escape.* /tmp/oxmoat-ports.* /tmp/oxmoat-fault-m11.* \
    /tmp/oxmoat-nopin.* /tmp/oxmoat-compat.* /tmp/oxmoat-firecracker.* /tmp/oxmoat-fc.*; do
    [ -d "$dir" ] || continue
    safe_rm_rf "$dir" 2>/dev/null || true
  done
  # Created by LogsDirectory=oxmoat in the temp unit; only remove when empty.
  $SUDO rmdir /var/log/oxmoat 2>/dev/null || true
  $SUDO rm -f /etc/kubernetes/pki/ca.key /etc/kubernetes/pki/old.key \
    /etc/kubernetes/pki/new.key /etc/kubernetes/pki/ca.key.new \
    /etc/kubernetes/pki/reimported.key /etc/kubernetes/oxmoat-moved.* \
    /usr/local/bin/kube-apiserver /usr/local/bin/oxmoat-allow-cat 2>/dev/null || true
  $SUDO rmdir /etc/kubernetes/pki 2>/dev/null || true
  if [ "${KUBE_ROOT_CREATED:-0}" = 1 ]; then
    $SUDO rmdir /etc/kubernetes 2>/dev/null || true
  fi
  if [ -n "${CAPS_LOG:-}" ]; then
    $SUDO rm -f -- "$CAPS_LOG" 2>/dev/null || true
  fi
  if [ -n "${FC_JAILER_PID:-}" ]; then
    kill -KILL "$FC_JAILER_PID" 2>/dev/null || true
    FC_JAILER_PID=""
  fi
  if [ -n "${FC_HOST_FD_PID:-}" ]; then
    kill -KILL "$FC_HOST_FD_PID" 2>/dev/null || true
    FC_HOST_FD_PID=""
  fi
  if [ -n "${FC_USER:-}" ]; then
    $SUDO pkill -KILL -u "$FC_USER" 2>/dev/null || true
    $SUDO userdel -r -f "$FC_USER" 2>/dev/null || true
    FC_USER=""
  fi
  if [ -n "${FC_CGROUP:-}" ] && [ -d "$FC_CGROUP" ]; then
    printf '1' | $SUDO tee "$FC_CGROUP/cgroup.kill" >/dev/null 2>&1 || true
    $SUDO rmdir "$FC_CGROUP/firecracker" "$FC_CGROUP/other" "$FC_CGROUP" 2>/dev/null || true
    FC_CGROUP=""
  fi
  local mount
  for mount in ${FC_BIND_MOUNTS:-}; do
    $SUDO umount "$mount" 2>/dev/null || true
  done
  FC_BIND_MOUNTS=""
  if [ -n "${FC_WORK:-}" ]; then
    safe_rm_rf "$FC_WORK" 2>/dev/null || true
    FC_WORK=""
  fi
  safe_rm_rf /tmp/oxmoat-mnt 2>/dev/null || true
  safe_rm_rf /tmp/oxmoat-enforce 2>/dev/null || true
  safe_rm_rf /tmp/oxmoat-fmod 2>/dev/null || true
}

# The PKI scenarios write fake keys into /etc/kubernetes/pki and a fake
# /usr/local/bin/kube-apiserver, and cleanup() deletes them. On a real node that
# would destroy the cluster CA, so refuse before the cleanup trap is installed.
for real in /etc/kubernetes/pki /usr/local/bin/kube-apiserver /usr/local/bin/oxmoat-allow-cat; do
  if $SUDO test -e "$real"; then
    echo "refusing to run: $real already exists (this suite is for a throwaway VM, not a real node)" >&2
    exit 2
  fi
done
trap cleanup EXIT
trap 'exit 143' TERM

# Global watchdog (Task 1): a scenario that blocks in a syscall with no
# deadline must not burn the CI job. The value is a hard upper bound for the
# whole suite; CI adds its own outer `timeout` as a second line of defence.
WATCHDOG_SECS="${OXMOAT_VMTEST_WATCHDOG:-3600}"
if [ "$WATCHDOG_SECS" -gt 0 ]; then
  # A shell subshell would inherit the EXIT trap; when it is killed while
  # waiting for a child, bash can still run the global cleanup mid-suite
  # (deleting the capability cache and stopping the real watchdog). Use a
  # fresh `sh` under `timeout` in its own process group instead: no inherited
  # traps, and the group is killed with SIGKILL when the suite ends.
  setsid timeout "$WATCHDOG_SECS" sh -c '
    trap "echo \"FAIL: global vm-test watchdog (${0}s) expired\" >&2; kill -TERM \"$1\" 2>/dev/null" TERM
    sleep infinity
  ' "$WATCHDOG_SECS" "$$" >&2 &
  WATCHDOG_PID=$!
fi

echo "==> building release binary"
if [ -n "${OXMOAT_BIN:-}" ]; then
  [ -x "$BIN" ] || {
    echo "OXMOAT_BIN=$BIN is not executable" >&2
    exit 1
  }
  echo "    using OXMOAT_BIN=$BIN"
else
  cargo build --release
  [ -x "$BIN" ] || {
    echo "missing release binary: $BIN" >&2
    exit 1
  }
fi
echo "    agent binary: $BIN"
file "$BIN" | sed 's/^/    /'

# Capability-aware scenarios: each one declares what it needs and reports SKIP
# with the reason when the kernel cannot provide it (DESIGN §19.1).
CAPS_LOG="$(mktemp "/tmp/oxmoat-smoke.caps.XXXXXX")"
$SUDO "$BIN" doctor >"$CAPS_LOG" 2>&1 || true
cap_ok() {
  if [ ! -r "$CAPS_LOG" ]; then
    # Something removed the cache; re-probe rather than silently reporting
    # every feature as missing (which would turn scenarios into false SKIPs).
    echo "==> capability cache lost; re-probing doctor" >&2
    CAPS_LOG="$(mktemp "/tmp/oxmoat-smoke.caps.XXXXXX")"
    $SUDO "$BIN" doctor >"$CAPS_LOG" 2>&1 || true
  fi
  grep -qE "^\[ok\][[:space:]]+$1([[:space:]]|$)" "$CAPS_LOG"
}
caps_have() {
  case "$1" in
    lsm) cap_ok bpf_lsm ;;
    fentry) cap_ok fentry ;;
    kprobe) cap_ok kprobe ;;
    raw_tp) cap_ok raw_tracepoint ;;
    tracepoint) cap_ok tracepoints ;;
    uprobe) cap_ok uprobes ;;
    override_return) cap_ok override_return ;;
    fmod_ret) cap_ok fmod_ret ;;
    syscalls) cap_ok raw_tracepoint || cap_ok tracepoints ;;
    *) return 1 ;;
  esac
}
skip_unless() {
  local name="$1" feature
  shift
  for feature in "$@"; do
    if ! caps_have "$feature"; then
      echo "==> [$name] SKIP: kernel lacks $feature"
      return 1
    fi
  done
  return 0
}

# Programs as "id name"; systemd/podman cgroup programs (sd_*) are loaded when
# a unit/container starts and are not the agent's (filtered from leak checks).
# "id name" for every BPF object of a kind (prog|map) that no process other than
# the agent holds open. A system service can load programs and maps mid-suite
# (systemd's RestrictFileSystems= LSM program, systemd-networkd's
# sysctl_monitor, their maps); those stay held by the service, while an object
# the agent leaked would have no holder or an oxmoat one. Holder pids need a
# bpftool built with skeletons; without them only the name filters apply.
bpf_object_entries() {
  command -v bpftool >/dev/null 2>&1 || return 0
  # A kernel/VM without bpftool access must not abort the suite under pipefail;
  # the leak check then simply has no baseline (and says so).
  if ! command -v jq >/dev/null 2>&1; then
    $SUDO bpftool "$1" list 2>/dev/null | awk '
      /^[0-9]+:/ {
        id = $1; sub(":", "", id); name = ""
        for (i = 1; i <= NF; i++) if ($i == "name") name = $(i + 1)
        print id, name
      }' | sort -n || true
    return 0
  fi
  $SUDO bpftool -j "$1" show 2>/dev/null | jq -r '
    .[] | select([(.pids // [])[] | select(.comm != "oxmoat")] | length == 0)
    | "\(.id) \(.name // "")"' 2>/dev/null | sort -n || true
}

bpf_prog_entries() { bpf_object_entries prog; }
BASELINE_PROGS="$(bpf_prog_entries)"

# Kernel health (SAFETY.md §1.1): eBPF cannot crash the kernel by design, but a
# kernel bug in a helper, a link or the verifier could still oops, warn, stall
# or taint it. The suite records the kernel log position and taint mask at the
# start and fails on any new oops/BUG/WARNING/lockup/stall/corruption line or
# new taint bit at the end (and after the churn scenario).
KLOG_PATTERN='BUG:|Oops|WARNING:|general protection fault|Unable to handle kernel|soft lockup|hard LOCKUP|rcu.*(stall|detected stalls)|blocked for more than|hung_task|Kernel panic|kernel BUG|refcount_t:|list_(add|del) corruption|use-after-free|KASAN|UBSAN|kmemleak'
# Known, documented and harmless (SAFETY.md §4): 5.15 warns once that tracing
# programs reference BPF_F_NO_PREALLOC hash maps.
KLOG_ALLOW='trace type BPF program uses run-time allocation|bpf_check.*run-time allocation'
kernel_log_lines() { $SUDO dmesg 2>/dev/null | wc -l || echo 0; }
kernel_taint() { cat /proc/sys/kernel/tainted 2>/dev/null || echo 0; }
KLOG_START="$(kernel_log_lines)"
TAINT_START="$(kernel_taint)"

# kernel_health_check <label> <since-line>: print new suspicious kernel lines
# and new taint bits; return non-zero if any.
kernel_health_check() {
  local label="$1" since="$2" now new bad taint added
  now="$(kernel_log_lines)"
  if [ "$now" -lt "$since" ]; then
    # The ring buffer wrapped: check everything that is still there.
    since=0
  fi
  new="$($SUDO dmesg 2>/dev/null | tail -n "+$((since + 1))" || true)"
  bad="$(printf '%s\n' "$new" | grep -E "$KLOG_PATTERN" | grep -vE "$KLOG_ALLOW" || true)"
  taint="$(kernel_taint)"
  added=$(( taint & ~TAINT_START ))
  # A W (512) taint from the allowlisted 5.15 warning alone is accepted.
  if [ "$added" -eq 512 ] && [ -z "$bad" ] &&
      printf '%s\n' "$new" | grep -qE "$KLOG_ALLOW"; then
    added=0
  fi
  if [ -n "$bad" ] || [ "$added" -ne 0 ]; then
    echo "FAIL: kernel health after $label: new taint bits $added (was $TAINT_START, now $taint)" >&2
    [ -n "$bad" ] && printf '  kernel: %s\n' "$bad" | head -40 >&2
    return 1
  fi
  return 0
}

PID_NS="$(readlink "/proc/$$/ns/pid" | sed 's/.*\[\([0-9]*\)\]/\1/')"
MNT_NS="$(readlink "/proc/$$/ns/mnt" | sed 's/.*\[\([0-9]*\)\]/\1/')"
PPID_EXPECTED="$$"
echo "==> host pid_ns=$PID_NS mnt_ns=$MNT_NS (test shell $$)"

# run_scenario <name> <expected file source> [extra agent args...]
run_scenario() {
  local name="$1"
  local expected_source="$2"
  shift 2
  if [ "$expected_source" != auto ]; then
    skip_unless "$name" "$expected_source" || return 0
  fi
  local work
  work="$(mktemp -d "/tmp/oxmoat-smoke.${name}.XXXXXX")"
  local events="$work/events.jsonl"
  local log="$work/agent.log"

  safe_rm_rf "$WATCH" 2>/dev/null || true
  mkdir -p "$WATCH"
  echo "seed" >"$WATCH/seed.txt"
  # The agent runs as root; make the files readable by the assertions.
  : >"$events"
  : >"$log"
  chmod 666 "$events" "$log"

  echo "==> [$name] starting agent (events: $events, logs: $log)"
  start_agent "$name" "$events" "$log" \
    --policy testbed/policies/test-smoke.yaml \
    --log-level debug --log-format json --ebpf-debug "$@"

  /bin/true
  echo "smoke" >"$WATCH/work.txt"
  cat "$WATCH/work.txt" >/dev/null

  # Container-exec traffic without a container runtime. `unshare --fork` makes
  # its child pid 1 of a new pid namespace; resolve that child from the
  # wrapper chain and enter it with nsenter, whose forked process execs inside
  # the namespace while its parent stays in the host namespace.
  $SUDO unshare --fork --pid --mount-proc sleep 3600 >/dev/null 2>&1 &
  UNSHARE_PID=$!
  NSPID=""
  for _ in $(seq 1 50); do
    local child="$UNSHARE_PID"
    while :; do
      local next
      next="$(pgrep -P "$child" | head -1 || true)"
      [ -z "$next" ] && break
      NSPID="$next"
      child="$next"
    done
    [ -n "$NSPID" ] && break
    sleep 0.1
  done
  if [ -z "$NSPID" ]; then
    echo "[$name] could not find the unshare child process" >&2
    exit 1
  fi
  $SUDO nsenter -t "$NSPID" -p -m /bin/true
  # Exec-session audit: a second exec in the same container_exec subtree keeps
  # the session id (DESIGN §24.3).
  # Two commands so the shell forks (the first cat is a child of the session
  # root); its exec must inherit the session id through sched_process_fork.
  $SUDO nsenter -t "$NSPID" -p -m /bin/sh -c '/bin/cat /etc/hostname; /bin/cat /etc/hostname' >/dev/null 2>&1 || true
  # sudo -> unshare -> sleep: killing the sudo wrapper does not signal the
  # grandchildren, so clean up the whole tree explicitly.
  $SUDO kill "$UNSHARE_PID" "$NSPID" 2>/dev/null || true
  $SUDO pkill -9 -f '^unshare --fork --pid --mount-proc sleep 3600$' 2>/dev/null || true
  $SUDO pkill -9 -f '^sleep 3600$' 2>/dev/null || true
  NSPID=""
  UNSHARE_PID=""

  # Exec through a `#!` interpreter: the event carries the script path.
  local script="$work/script.$$"
  printf '#!/bin/sh\nexit 0\n' >"$script"
  chmod 755 "$script"
  "$script"

  # binfmt_misc, when the VM has it mounted: an extension handler whose
  # interpreter is /bin/true, so the exec event names the fake file. The
  # handler is unregistered immediately (never an ELF magic handler, which
  # would shadow every binary in the VM).
  BINFMT=0
  local fake="$work/fake.oxm" binfmt_dir="/proc/sys/fs/binfmt_misc"
  printf 'not a binary\n' >"$fake"
  chmod 755 "$fake"
  if [ -r "$binfmt_dir/status" ] && grep -q enabled "$binfmt_dir/status"; then
    if echo ':oxmoat-vmtest:E::oxm::/bin/true:' \
        | $SUDO tee "$binfmt_dir/register" >/dev/null 2>&1; then
      BINFMT=1
      "$fake" >/dev/null 2>&1 || true
      echo -1 | $SUDO tee "$binfmt_dir/oxmoat-vmtest" >/dev/null 2>&1 || true
    fi
  fi

  sleep 1
  echo "==> [$name] stopping agent"
  stop_agent

  jq_e --argjson ppid "$PPID_EXPECTED" --argjson pidns "$PID_NS" --argjson mntns "$MNT_NS" \
    'select(.kind == "exec"
            and ((.exec.filename // "") | endswith("/bin/true"))
            and .process.ppid == $ppid
            and .process.pid_ns == $pidns
            and .process.mnt_ns == $mntns
            and .source == "tracepoint")' \
    "$events" >/dev/null || {
    echo "[$name] FAIL: no exec event for /bin/true with kernel attribution" >&2
    cat "$events" >&2
    exit 1
  }

  jq_e --arg source "$expected_source" \
    'select(.kind == "file"
            and ((.path // "") | contains("/tmp/oxmoat-smoke"))
            and (if $source == "auto" then (.source | IN("lsm","fentry","kprobe")) else .source == $source end))' \
    "$events" >/dev/null || {
    echo "[$name] FAIL: no file event from source=$expected_source" >&2
    cat "$events" >&2
    exit 1
  }

  jq_e 'select(.kind == "container_exec"
            and .via == "nsenter"
            and .exec.flags == 1
            and .exec.vpid > 1)' \
    "$events" >/dev/null || {
    echo "[$name] FAIL: no container_exec event for the nsenter exec" >&2
    cat "$events" >&2
    exit 1
  }
  jq_e 'select(.kind == "exec" and .exec_session_id != null and .process.comm == "cat")' \
    "$events" >/dev/null || {
    echo "[$name] FAIL: a child exec did not inherit the exec-session id" >&2
    cat "$events" >&2
    exit 1
  }

  jq_e --arg script "$script" 'select(.kind == "exec" and .exec.filename == $script)' \
    "$events" >/dev/null || {
    echo "[$name] FAIL: no exec event for the #! script" >&2
    cat "$events" >&2
    exit 1
  }
  if [ "$BINFMT" -eq 1 ]; then
    jq_e --arg fake "$fake" 'select(.kind == "exec" and .exec.filename == $fake)' \
      "$events" >/dev/null || {
      echo "[$name] FAIL: no exec event for the binfmt_misc file" >&2
      cat "$events" >&2
      exit 1
    }
  fi

  jq_e 'select(.kind == "agent" and .rule == "capabilities")' "$events" >/dev/null || {
    echo "[$name] FAIL: no capabilities agent event" >&2
    cat "$events" >&2
    exit 1
  }

  grep -q '"target":"oxmoat::ebpf"' "$log" || {
    echo "[$name] FAIL: kernel aya-log messages were not bridged to stderr" >&2
    cat "$log" >&2
    exit 1
  }
  grep -q '"spans"' "$log" || {
    echo "[$name] FAIL: structured spans are missing from the JSON log" >&2
    exit 1
  }
  if grep -q '"kind":"exec"' "$log"; then
    echo "[$name] FAIL: an event was written to stderr instead of the sink" >&2
    exit 1
  fi
  echo "==> [$name] PASS (events: $events)"
}


# Start the agent and wait until it reports startup. Uses the globals PID and
# the given events/log paths.
start_agent() {
  local name="$1" events="$2" log="$3"
  shift 3
  local pidfile="$log.pid"
  rm -f "$pidfile"
  # `sh` records its pid, then `exec` replaces it with the agent: the pid file
  # is the root agent itself, so signals reach it even if sudo does not forward.
  $SUDO sh -c 'echo $$ > "$1"; shift; exec "$@"' sh "$pidfile" \
    "$BIN" run "$@" >"$events" 2>"$log" &
  PID=$!
  AGENT_PID=""
  # Startup verifies every planned program; on a 2-vCPU x86_64 runner
  # `doctor --load-all` alone takes ~9 s. The deadline is generous, and the
  # measured time is printed so a slow-startup regression stays visible.
  local startup_limit="${OXMOAT_STARTUP_SECS:-60}" started_ns
  started_ns="$(date +%s%N)"
  for _ in $(seq 1 $((startup_limit * 10))); do
    if [ -z "$AGENT_PID" ] && [ -s "$pidfile" ]; then
      AGENT_PID="$(cat "$pidfile")"
    fi
    if grep -q "oxmoat started" "$log" 2>/dev/null; then
      local startup_ms=$(( ($(date +%s%N) - started_ns) / 1000000 ))
      echo "==> [$name] agent started in ${startup_ms} ms"
      if [ "$startup_ms" -gt 5000 ] && command -v python3 >/dev/null 2>&1; then
        # Name the slow startup phases (gaps between consecutive agent log
        # lines) so a regression on a remote runner is diagnosable.
        python3 - "$log" "$name" <<'SLOWPY' || true
import json, sys
from datetime import datetime
prev = None
for line in open(sys.argv[1], errors="replace"):
    try:
        record = json.loads(line)
        ts = datetime.fromisoformat(record["timestamp"].replace("Z", "+00:00"))
    except Exception:
        continue
    fields = record.get("fields", {})
    if prev is not None and (ts - prev).total_seconds() > 0.5:
        extra = {k: v for k, v in fields.items() if k != "message"}
        print(f"==> [{sys.argv[2]}] slow startup: +{(ts - prev).total_seconds():.1f}s before "
              f"{fields.get('message', '')} {str(extra)[:160]}")
    prev = ts
    if "oxmoat started" in fields.get("message", ""):
        break
SLOWPY
      fi
      return 0
    fi
    # The agent runs as root, so only `sudo kill -0` can probe it; a plain
    # `kill -0` on the root sudo process fails with EPERM.
    if [ -n "$AGENT_PID" ] && ! $SUDO kill -0 "$AGENT_PID" 2>/dev/null; then
      local status=0
      timeout 5 tail --pid="$PID" -f /dev/null 2>/dev/null || true; wait "$PID" 2>/dev/null || status=$?
      echo "[$name] agent exited during startup (status $status); log:" >&2
      cat "$log" >&2
      exit 1
    fi
    sleep 0.1
  done
  echo "[$name] FAIL: agent did not report startup within ${startup_limit}s; log:" >&2
  cat "$log" >&2
  exit 1
}

stop_agent() {
  if [ -n "$AGENT_PID" ]; then
    $SUDO kill -INT "$AGENT_PID" 2>/dev/null || true
    # A wedged agent must not hang the whole suite: give SIGINT 10 s, then
    # SIGKILL. This was the unbounded `wait` that could block forever.
    local waited=0
    while $SUDO kill -0 "$AGENT_PID" 2>/dev/null; do
      [ "$waited" -ge 100 ] && break
      sleep 0.1
      waited=$((waited + 1))
    done
    if $SUDO kill -0 "$AGENT_PID" 2>/dev/null; then
      echo "[stop_agent] agent $AGENT_PID ignored SIGINT; sending SIGKILL" >&2
      $SUDO kill -9 "$AGENT_PID" 2>/dev/null || true
    fi
  fi
  kill -INT "$PID" 2>/dev/null || true
  timeout 5 tail --pid="$PID" -f /dev/null 2>/dev/null || true
  kill -9 "$PID" 2>/dev/null || true
  wait "$PID" 2>/dev/null || true
  PID=""
  AGENT_PID=""
}

# Wait for a background pid with a deadline, then SIGKILL it. `wait` alone can
# block forever on a stopped or uninterruptible child (Task 1).
wait_pid() {
  local pid="$1" secs="${2:-15}" tick=0
  [ -n "$pid" ] || return 0
  while kill -0 "$pid" 2>/dev/null; do
    if [ "$tick" -ge $((secs * 10)) ]; then
      kill -9 "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
      return 1
    fi
    sleep 0.1
    tick=$((tick + 1))
  done
  wait "$pid" 2>/dev/null || true
  return 0
}

# Per-scenario wrapper: prints start/end and elapsed time so a hung scenario is
# identifiable from the last line of output (CI annotations use this).
run_timed() {
  local name="$1"
  shift
  if [ -n "${OXMOAT_VMTEST_ONLY:-}" ] && [[ " ${OXMOAT_VMTEST_ONLY} " != *" ${name} "* ]]; then
    return 0
  fi
  SCENARIO_START="$(date +%s)"
  echo "==> [$name] start"
  # Per-scenario watchdog: a scenario that blocks without a deadline fails with
  # its own name instead of consuming the whole CI job.
  local limit="${OXMOAT_SCENARIO_TIMEOUT:-300}" timer=""
  [ "$name" = stress ] && limit="${OXMOAT_STRESS_TIMEOUT:-420}"
  if [ "$limit" -gt 0 ]; then
    # Fresh `sh` under `timeout` in its own process group (see the global
    # watchdog): no inherited EXIT trap, and SIGKILL cleans up the group.
    setsid timeout "$limit" sh -c '
      trap "echo \"FAIL: [$1] exceeded the ${0}s scenario deadline\" >&2; kill -TERM \"$2\" 2>/dev/null" TERM
      sleep infinity
    ' "$limit" "$name" "$$" </dev/null >&2 &
    timer=$!
    SCENARIO_TIMER="$timer"
  fi
  "$@"
  local rc=$?
  if [ -n "$timer" ]; then
    kill -KILL -- "-$timer" 2>/dev/null || kill -KILL "$timer" 2>/dev/null || true
    wait "$timer" 2>/dev/null || true
    SCENARIO_TIMER=""
  fi
  local elapsed=$(( $(date +%s) - SCENARIO_START ))
  echo "==> [$name] finished in ${elapsed}s (rc=$rc)"
  return "$rc"
}

# Sum `memlock` (bytes) over the agent's open BPF fds.
map_memlock_bytes() {
  local pid="$1"
  # The agent runs as root; a non-root invocation cannot even list its fdinfo
  # directory, so expand the glob inside the privileged shell.
  $SUDO sh -c "cat /proc/$pid/fdinfo/* 2>/dev/null | awk '/^memlock:/{sum+=\$2} END{print sum+0}'"
}

# A free loopback port for the health/metrics endpoint.
free_port() {
  python3 - <<'PY'
import socket
sock = socket.socket()
sock.bind(("127.0.0.1", 0))
print(sock.getsockname()[1])
sock.close()
PY
}

fail_scenario() {
  local name="$1" message="$2" events="$3"
  echo "[$name] FAIL: $message" >&2
  # One plain line per event before the raw JSON dump: CI annotations keep
  # only non-JSON lines, and the reason needs to show what was recorded.
  if command -v jq >/dev/null 2>&1 && [ -s "$events" ]; then
    jq -r 'select(.kind != null) | "  ev: \(.kind) op=\(.op // "-") syscall=\(.syscall // "-") path=\(.path // .exe // "-") action=\(.action // "-") src=\(.source // "-")"' \
      "$events" 2>/dev/null | tail -40 >&2 || true
  fi
  cat "$events" >&2
  exit 1
}

# k8s-pki: real policy against fake PKI files on the root ext4 disk.
# run_pki_scenario <name> <expected file source> [agent args...]
run_pki_scenario() {
  local name="$1"
  local expected_source="$2"
  shift 2
  if [ "$expected_source" != auto ]; then
    skip_unless "$name" "$expected_source" || return 0
  fi
  local pki="/etc/kubernetes/pki"
  local work events log kube_exe="/usr/local/bin/kube-apiserver"
  work="$(mktemp -d "/tmp/oxmoat-pki.${name}.XXXXXX")"
  events="$work/events.jsonl"
  log="$work/agent.log"

  if [ ! -d /etc/kubernetes ]; then
    $SUDO mkdir -p /etc/kubernetes
    KUBE_ROOT_CREATED=1
  fi
  $SUDO mkdir -p "$pki"
  $SUDO rm -f "$pki/ca.key" "$pki/old.key" "$pki/new.key" "$pki/ca.key.new"
  # A copy of python3 under the allow-listed name: coreutils >= 9.7 is a
# multi-call binary and refuses an unknown program name, while python reads the
# argument as a script (so the exe path still matches allow_exe).
$SUDO cp "$(command -v python3)" "$kube_exe"
  echo "secret" | $SUDO tee "$pki/ca.key" >/dev/null
  echo "old" | $SUDO tee "$pki/old.key" >/dev/null
  : >"$events"
  : >"$log"
  chmod 666 "$events" "$log"

  echo "==> [$name] starting agent (events: $events, logs: $log)"
  start_agent "$name" "$events" "$log" \
    --policy policies/kubernetes/control-plane-node.yaml \
    --log-level debug --log-format json --ebpf-debug "$@"

  $SUDO cat "$pki/ca.key" >/dev/null
  # Allow-listed executable (same inode as the policy's allow_exe path).
  $SUDO "$kube_exe" "$pki/ca.key" >/dev/null 2>&1 || true
  echo "more" | $SUDO tee -a "$pki/ca.key" >/dev/null
  # Cert rotation via cp + mv: new inode, then a read of the rotated file.
  $SUDO cp "$pki/ca.key" "$pki/ca.key.new"
  $SUDO mv "$pki/ca.key.new" "$pki/ca.key"
  $SUDO cat "$pki/ca.key" >/dev/null
  $SUDO chmod 600 "$pki/ca.key"
  $SUDO chown 1:1 "$pki/ca.key"
  $SUDO touch "$pki/new.key"
  $SUDO rm -f "$pki/old.key"
  # Rename across directories out of and back into the watched tree; the
  # destination does not exist yet (negative dentry -> parent-inode fallback).
  # Same filesystem (the parent directory): /tmp may be tmpfs on AL2023 and
  # Ubuntu 26, where mv would copy+unlink instead of rename.
  $SUDO mv "$pki/new.key" "$pki/../oxmoat-moved.$$"
  $SUDO mv "$pki/../oxmoat-moved.$$" "$pki/reimported.key"
  $SUDO rm -f "$pki/reimported.key"
  # Same mode: still one chmod through the built-in ssh-config rule.
  local ssh_mode
  ssh_mode="$(stat -c %a /etc/ssh/sshd_config)"
  $SUDO chmod "$ssh_mode" /etc/ssh/sshd_config
  sleep 1
  echo "==> [$name] stopping agent"
  stop_agent

  # The right `inode_setattr` variant follows the kernel's actual argument
  # layout, which the loader resolves from BTF (Debian 12's 6.1 backports the
  # 6.3 `mnt_idmap` argument). Compare the attached program with that layout;
  # the BPF LSM trampoline never carries the idmap argument.
  local kvariant lsm_base probe_base expect_idmap actual_idmap is_lsm
  kvariant="$(grep -o '"variant":"inode_setattr_[a-z_]*"' "$log" | tail -1 || true)"
  [ -n "$kvariant" ] \
    || fail_scenario "$name" "no inode_setattr variant was reported in the log" "$events"
  lsm_base="$(grep -o '"setattr_lsm_base":[0-9]*' "$log" | tail -1 | cut -d: -f2)"
  probe_base="$(grep -o '"setattr_probe_base":[0-9]*' "$log" | tail -1 | cut -d: -f2)"
  [ -n "$lsm_base" ] && [ -n "$probe_base" ] \
    || fail_scenario "$name" "no inode_setattr argument layout was reported in the log" "$events"
  expect_idmap=0 actual_idmap=0 is_lsm=0
  case "$kvariant" in
    *_lsm\") is_lsm=1 ;;
  esac
  if [ "$is_lsm" -eq 1 ]; then
    expect_idmap="$lsm_base"
  else
    expect_idmap="$probe_base"
  fi
  case "$kvariant" in
    *_idmap\") actual_idmap=1 ;;
  esac
  [ "$actual_idmap" -eq "$expect_idmap" ] \
    || fail_scenario "$name" "attached $kvariant but BTF resolved lsm=$lsm_base probe=$probe_base (expected idmap=$expect_idmap)" "$events"

  $SUDO rm -f "$pki/ca.key" "$pki/old.key" "$pki/new.key" "$pki/ca.key.new" \
    "$pki/reimported.key" "$pki/../oxmoat-moved.$$"
  $SUDO rmdir "$pki" 2>/dev/null || true
  $SUDO rm -f "$kube_exe"

  local ca="$pki/ca.key"
  jq_e --arg ca "$ca" 'select(.kind == "file" and .op == "read"
      and .process.comm == "cat" and .path == $ca)' "$events" >/dev/null \
    || fail_scenario "$name" "no read event for ca.key by cat" "$events"

  if jq_e 'select(.kind == "file" and .op == "read"
              and .process.comm == "kube-apiserver")' "$events" >/dev/null; then
    fail_scenario "$name" "allow-listed kube-apiserver read produced an event" "$events"
  fi

  jq_e --arg ca "$ca" 'select(.kind == "file" and .op == "write" and .path == $ca)' \
    "$events" >/dev/null \
    || fail_scenario "$name" "no write event for ca.key" "$events"

  jq_e 'select(.kind == "file" and .op == "rename")' "$events" >/dev/null \
    || fail_scenario "$name" "no rename event for cert rotation" "$events"

  local reads
  reads="$(jq -s --arg ca "$ca" '[.[] | select(.kind == "file" and .op == "read"
      and .process.comm == "cat" and .path == $ca)] | length' "$events")"
  [ "$reads" -ge 2 ] \
    || fail_scenario "$name" "expected a read after rotation (got $reads cat reads)" "$events"

  jq_e --arg ca "$ca" 'select(.kind == "file" and .op == "chmod" and .path == $ca)' \
    "$events" >/dev/null \
    || fail_scenario "$name" "no chmod event for ca.key" "$events"
  local chmods
  chmods="$(jq -s --arg ca "$ca" '[.[] | select(.kind == "file" and .op == "chmod"
      and .path == $ca)] | length' "$events")"
  [ "$chmods" -eq 1 ] \
    || fail_scenario "$name" "chmod produced $chmods events (expected exactly 1)" "$events"

  jq_e --arg ca "$ca" 'select(.kind == "file" and .op == "chown" and .path == $ca)' \
    "$events" >/dev/null \
    || fail_scenario "$name" "no chown event for ca.key" "$events"
  local chowns
  chowns="$(jq -s --arg ca "$ca" '[.[] | select(.kind == "file" and .op == "chown"
      and .path == $ca)] | length' "$events")"
  [ "$chowns" -eq 1 ] \
    || fail_scenario "$name" "chown produced $chowns events (expected exactly 1)" "$events"

  if jq_e 'select(.kind == "file" and .op == "setattr")' "$events" >/dev/null; then
    fail_scenario "$name" "legacy op=setattr event still emitted" "$events"
  fi

  local old_name="$pki/old.key"
  jq_e --arg old "$old_name" 'select(.kind == "file" and .op == "unlink"
      and .path == $old)' "$events" >/dev/null \
    || fail_scenario "$name" "unlink event does not carry the deleted file path" "$events"

  local rename_old="$pki/ca.key.new" rename_new="$pki/ca.key"
  jq_e --arg old "$rename_old" 'select(.kind == "file" and .op == "rename"
      and .path == $old)' "$events" >/dev/null \
    || fail_scenario "$name" "rename event does not carry the source path" "$events"
  jq_e --arg new "$rename_new" 'select(.kind == "file" and .op == "rename"
      and .path == $new)' "$events" >/dev/null \
    || fail_scenario "$name" "rename event does not carry the destination path" "$events"
  jq_e --arg old "$pki/new.key" 'select(.kind == "file" and .op == "rename"
      and .path == $old)' "$events" >/dev/null \
    || fail_scenario "$name" "no rename event for a move out of the watched dir" "$events"
  jq_e --arg new "$pki/reimported.key" 'select(.kind == "file" and .op == "rename"
      and .path == $new)' "$events" >/dev/null \
    || fail_scenario "$name" "no rename event for a move into the watched dir (negative dentry)" "$events"

  jq_e 'select(.kind == "agent" and ((.message // "") | test("watch_matches=[1-9]")))' \
    "$events" >/dev/null \
    || fail_scenario "$name" "agent stats do not report a positive watch_matches" "$events"

  jq_e --arg ca "$pki/new.key" 'select(.kind == "file" and .op == "create"
      and .path == $ca)' "$events" >/dev/null \
    || fail_scenario "$name" "create event does not carry the full file path" "$events"

  jq_e 'select(.kind == "file" and .rule == "ssh-config" and .op == "chmod")' \
    "$events" >/dev/null \
    || fail_scenario "$name" "no ssh-config chmod event" "$events"

  local noise
  noise="$(jq -s '[.[] | select(.kind != "agent" and .process.comm == "oxmoat")] | length' \
    "$events")"
  [ "$noise" -eq 0 ] \
    || fail_scenario "$name" "$noise self-events from the oxmoat process" "$events"

  jq_e --arg source "$expected_source" 'select(.kind == "file" and .op == "read"
      and .process.comm == "cat"
      and (if $source == "auto" then (.source | IN("lsm","fentry","kprobe")) else .source == $source end))' "$events" >/dev/null \
    || fail_scenario "$name" "file events do not carry source=$expected_source" "$events"

  echo "==> [$name] PASS (events: $events)"
}


# M13 part 3: drive sys_enter_raw with BPF_PROG_TEST_RUN. The harness asserts
# filter/scope/rails/arg matching/rate limiting and compat kill decisions;
# kills run in forked children (DESIGN §19).
run_bpf_selftest_scenario() {
  local name="bpf-selftest"
  skip_unless "$name" raw_tp || return 0
  local out rc=0
  out="$(mktemp "/tmp/oxmoat-bpf-selftest.XXXXXX")"
  echo "==> [$name] running oxmoat selftest bpf"
  $SUDO "$BIN" selftest bpf >"$out" 2>&1 || rc=$?
  sed 's/^/    /' "$out"
  if [ "$rc" -ne 0 ] || grep -q '^FAIL' "$out"; then
    fail_scenario "$name" "bpf selftest failed (rc=$rc)" "$out"
  fi
  safe_rm_rf "$out"
  echo "==> [$name] PASS"
}

# Five minutes of mixed load with every C program attached in enforce mode and
# a policy that matches nothing: zero blocks/kills are allowed (DESIGN §19).
# Gated by OXMOAT_STRESS=1 so the normal matrix stays fast.
run_stress_scenario() {
  local name="stress"
  if [ "${OXMOAT_STRESS:-0}" != 1 ]; then
    echo "==> [$name] SKIP: set OXMOAT_STRESS=1 to run the 5-minute no-false-positive load"
    return 0
  fi
  skip_unless "$name" syscalls || return 0
  local work events log base rss_start rss_end
  work="$(mktemp -d "/tmp/oxmoat-stress-run.XXXXXX")"
  events="$work/events.jsonl"
  log="$work/agent.log"
  base="$(mktemp -d "/tmp/oxmoat-stress.XXXXXX")"
  : >"$events"
  : >"$log"
  chmod 666 "$events" "$log"

  echo "==> [$name] starting agent (events: $events, logs: $log)"
  start_agent "$name" "$events" "$log" \
    --policy testbed/policies/test-stress-no-match.yaml --mode enforce --log-level info --log-format json
  rss_start="$(awk '/VmRSS:/ {print $2}' "/proc/$AGENT_PID/status" 2>/dev/null || echo 0)"

  # The generator must really produce load: a crashed generator once made this
  # scenario PASS in 4 s (Python 3.14 defaults multiprocessing to forkserver,
  # which cannot re-import a script read from stdin). It now forks explicitly,
  # counts its work, and fails loudly; the scenario asserts minimum counts.
  local load_out
  load_out="$work/load.txt"
  if ! python3 - "$base" 300 >"$load_out" 2>&1 <<'PY'; then
import multiprocessing as mp
import os
import subprocess
import sys
import time

base = sys.argv[1]
seconds = int(sys.argv[2])
deadline = time.time() + seconds

ctx = mp.get_context("fork")
counts = {name: ctx.Value("q", 0) for name in ("files", "execs", "ioctls")}

def file_worker(_):
    i = 0
    while time.time() < deadline:
        path = os.path.join(base, f"f{i % 64}")
        try:
            with open(path, "w") as handle:
                handle.write("x" * 4096)
            os.rename(path, path + ".r")
            os.unlink(path + ".r")
            with counts["files"].get_lock():
                counts["files"].value += 1
        except OSError:
            pass
        i += 1
        time.sleep(0.001)

def exec_worker(_):
    # Every exec is one record; 20/s for five minutes is enough load without
    # producing millions of JSON lines (which would OOM the assertions).
    while time.time() < deadline:
        subprocess.run(["/bin/true"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        with counts["execs"].get_lock():
            counts["execs"].value += 1
        time.sleep(0.05)

def ioctl_worker(_):
    import fcntl
    while time.time() < deadline:
        try:
            fd = os.open("/dev/null", os.O_RDONLY)
            try:
                fcntl.ioctl(fd, 0x5401, b"\x00" * 4)  # TIOCGWINSZ -> ENOTTY
            except OSError:
                pass  # ENOTTY is the expected result; the syscall still ran
            finally:
                os.close(fd)
            with counts["ioctls"].get_lock():
                counts["ioctls"].value += 1
        except OSError:
            pass

workers = [
    ctx.Process(target=file_worker, args=(0,)),
    ctx.Process(target=file_worker, args=(1,)),
    ctx.Process(target=exec_worker, args=(0,)),
    ctx.Process(target=ioctl_worker, args=(0,)),
]
for worker in workers:
    worker.start()
for worker in workers:
    worker.join(timeout=seconds + 30)
print(" ".join(f"{name}={value.value}" for name, value in counts.items()))
failed = [w.exitcode for w in workers if w.exitcode != 0]
if failed:
    print(f"worker exit codes {failed}")
    sys.exit(1)
PY
    cat "$load_out" >&2
    stop_agent
    fail_scenario "$name" "the load generator failed: $(tail -1 "$load_out")" "$events"
  fi
  # Minimum work over 300 s (expected: ~100k file ops, ~5k execs, ~1M ioctls).
  local files execs ioctls
  files="$(grep -o 'files=[0-9]*' "$load_out" | cut -d= -f2)"
  execs="$(grep -o 'execs=[0-9]*' "$load_out" | cut -d= -f2)"
  ioctls="$(grep -o 'ioctls=[0-9]*' "$load_out" | cut -d= -f2)"
  if [ "${files:-0}" -lt 1000 ] || [ "${execs:-0}" -lt 100 ] || [ "${ioctls:-0}" -lt 1000 ]; then
    stop_agent
    fail_scenario "$name" "the load was too small: $(cat "$load_out")" "$events"
  fi
  sleep 2
  rss_end="$(awk '/VmRSS:/ {print $2}' "/proc/$AGENT_PID/status" 2>/dev/null || echo 0)"
  stop_agent

  local blocked kills compat errors dropped
  blocked="$(jq -s '[.[] | select(.action == "blocked" or .action == "killed")] | length' "$events")"
  [ "$blocked" -eq 0 ] || fail_scenario "$name" "$blocked blocked/killed events under a non-matching policy" "$events"
  compat="$(jq -s '[.[] | select(.kind == "compat_syscall")] | length' "$events")"
  [ "$compat" -eq 0 ] || fail_scenario "$name" "$compat compat_syscall events from 64-bit workers" "$events"
  kills="$(jq -s '[.[] | select(.kind == "agent" and ((.message // "") | test("killed=[1-9]"))) ] | length' "$events")"
  [ "$kills" -eq 0 ] || fail_scenario "$name" "kernel killed counter is non-zero" "$events"
  errors="$(grep -c '"level":"ERROR"' "$log" || true)"
  [ "$errors" -eq 0 ] || fail_scenario "$name" "$errors ERROR log lines during the stress run" "$events"
  # The last agent record is `stopped`, whose message has no `kernel_drops=`;
  # select the periodic stats records. `|| true` keeps pipefail+set -e from
  # exiting the suite when a short run produced no stats record.
  dropped="$(jq -sr '[.[] | select(.kind == "agent") | (.message // "")
      | select(test("kernel_drops="))] | last // ""' "$events" \
    | grep -o 'kernel_drops=[0-9]*' | tail -1 | cut -d= -f2 || true)"
  [ "${dropped:-0}" -eq 0 ] || fail_scenario "$name" "kernel dropped ${dropped:-?} events" "$events"
  if [ "$rss_start" -gt 0 ] && [ "$rss_end" -gt $((rss_start + 32768)) ]; then
    fail_scenario "$name" "agent RSS grew from ${rss_start}kB to ${rss_end}kB" "$events"
  fi
  echo "==> [$name] PASS (load ${files} file ops, ${execs} execs, ${ioctls} ioctls; rss ${rss_start}kB -> ${rss_end}kB, events: $events)"
  safe_rm_rf "$base" || true
}

# Syscall monitoring: names, decoded arguments, and the per-tgid rate limit.
# run_syscall_scenario <name> <expected source> [agent args...]
run_syscall_scenario() {
  local name="$1"
  local expected_source="$2"
  shift 2
  case "$expected_source" in
    raw_tp) skip_unless "$name" raw_tp || return 0 ;;
    tracepoint) skip_unless "$name" tracepoint || return 0 ;;
    *) skip_unless "$name" syscalls || return 0 ;;
  esac
  local work events log
  work="$(mktemp -d "/tmp/oxmoat-syscall.${name}.XXXXXX")"
  events="$work/events.jsonl"
  log="$work/agent.log"
  : >"$events"
  : >"$log"
  chmod 666 "$events" "$log"

  echo "==> [$name] starting agent (events: $events, logs: $log)"
  start_agent "$name" "$events" "$log" \
    --policy policies/kubernetes/control-plane-node.yaml \
    --log-level info --log-format json "$@"

  $SUDO unshare --pid --fork true
  $SUDO nsenter -t 1 -m true
  $SUDO mkdir -p /tmp/oxmoat-mnt
  # Issue mount(2) directly: util-linux 2.40 on Rocky 10 uses the new mount
  # API (fsopen/fsmount), which produces no `mount` syscall event.
  $SUDO python3 - <<'PYMOUNT'
import ctypes
libc = ctypes.CDLL(None, use_errno=True)
if libc.mount(b"tmpfs", b"/tmp/oxmoat-mnt", b"tmpfs", 0, None) != 0:
    raise SystemExit(1)
PYMOUNT
  $SUDO umount /tmp/oxmoat-mnt
  # One tgid, many filtered syscalls: the token bucket must cap the events.
  python3 -c 'import ctypes; f=ctypes.CDLL(None, use_errno=True).ptrace; [f(999, 0, 0, 0) for _ in range(20000)]' 2>/dev/null || true
  sleep 11
  echo "==> [$name] stopping agent"
  stop_agent
  $SUDO rmdir /tmp/oxmoat-mnt 2>/dev/null || true

  jq_e --arg src "$expected_source" 'select(.kind == "syscall" and .syscall == "unshare"
      and .source == $src
      and ((.syscall_args[0] // "") | contains("CLONE_NEWPID")))' "$events" >/dev/null \
    || fail_scenario "$name" "no decoded unshare syscall event" "$events"

  jq_e --arg src "$expected_source" 'select(.kind == "syscall" and .syscall == "setns"
      and .source == $src
      and ((.syscall_args[1] // "") | contains("CLONE_NEWNS")))' "$events" >/dev/null \
    || fail_scenario "$name" "no decoded setns syscall event" "$events"

  jq_e --arg src "$expected_source" 'select(.kind == "syscall" and .syscall == "mount"
      and .source == $src
      and ((.syscall_args // []) | join(" ") | contains("target=/tmp/oxmoat-mnt"))
      and ((.syscall_args // []) | join(" ") | contains("fstype=tmpfs")))' "$events" >/dev/null \
    || fail_scenario "$name" "mount event does not carry the target path and fstype" "$events"

  local ptrace_events
  ptrace_events="$(jq -s '[.[] | select(.kind == "syscall" and .syscall == "ptrace")] | length' \
    "$events")"
  [ "$ptrace_events" -gt 0 ] && [ "$ptrace_events" -le 500 ] \
    || fail_scenario "$name" "ptrace events not rate limited (got $ptrace_events)" "$events"

  jq_e 'select(.kind == "agent" and ((.message // "") | test("syscall_rate_limited=")))
      | ((.message | capture("syscall_rate_limited=(?<n>[0-9]+)").n | tonumber) > 0)' \
    "$events" >/dev/null \
    || fail_scenario "$name" "rate-limit drops missing from agent stats" "$events"

  local noise
  noise="$(jq -s '[.[] | select(.kind != "agent" and .process.comm == "oxmoat")] | length' \
    "$events")"
  [ "$noise" -eq 0 ] \
    || fail_scenario "$name" "$noise self-events from the oxmoat process" "$events"

  echo "==> [$name] PASS (events: $events)"
}

# M5: in-container path prefixes (DESIGN §5.5). The test root is a private
# tmpfs populated with *copies* of a shell, cat and their libraries; the host
# filesystem is never bind-mounted into it.
run_container_paths_scenario() {
  local name="$1" mode="$2"
  shift 2
  skip_unless "$name" lsm || return 0
  local work events log host_marker="/usr/local/bin/oxmoat-host-write-$$"
  work="$(mktemp -d "/tmp/oxmoat-croot-run.XXXXXX")"
  events="$work/events.jsonl"
  log="$work/agent.log"
  CROOT="$(mktemp -d "/tmp/oxmoat-croot.XXXXXX")"
  : >"$events"
  : >"$log"
  chmod 666 "$events" "$log"

  $SUDO mount -t tmpfs tmpfs "$CROOT"
  $SUDO mkdir -p "$CROOT/bin" "$CROOT/usr/bin" "$CROOT/mnt" \
    "$CROOT/var/run/secrets/kubernetes.io/serviceaccount"
  $SUDO cp -L /bin/sh "$CROOT/bin/sh"
  $SUDO cp -L /bin/cat "$CROOT/bin/cat"
  local lib
  for lib in $(ldd /bin/sh /bin/cat | awk '{ if ($2 == "=>") print $3; else if ($1 ~ /^\//) print $1 }' | sort -u); do
    [ -e "$lib" ] || continue
    $SUDO mkdir -p "$CROOT$(dirname "$lib")"
    $SUDO cp -L "$lib" "$CROOT$lib"
  done
  echo token | $SUDO tee "$CROOT/var/run/secrets/kubernetes.io/serviceaccount/token" >/dev/null
  # A bind mount inside the same filesystem does not create dentries: the
  # dentry walk below reports the fs-relative path (/usr/bin/bind-probe), not
  # the mount point (/mnt/bind-probe). DESIGN §5.4 records this limitation.
  $SUDO mount --bind "$CROOT/usr/bin" "$CROOT/mnt"
  # The chroot only ships sh and cat; create the deep tree from outside and
  # pass the 100-byte component in, so the in-container shell needs no tools.
  $SUDO mkdir -p "$CROOT/usr/bin/d1/d2/d3/d4/d5/d6/d7/d8"
  local long_name
  long_name="$(awk 'BEGIN{for(i=0;i<100;i++)printf "a"}')"

  echo "==> [$name] starting agent (events: $events, logs: $log)"
  start_agent "$name" "$events" "$log" \
    --policy testbed/policies/test-container-paths.yaml --mode "$mode" --log-level info --log-format json

  if ! timeout 60 $SUDO unshare --mount --pid --fork chroot "$CROOT" /bin/sh -c \
    "echo evil > /usr/bin/evil
     /bin/cat /var/run/secrets/kubernetes.io/serviceaccount/token
     echo deep > /usr/bin/d1/d2/d3/d4/d5/d6/d7/d8/deepfile
     echo long > /usr/bin/$long_name
     echo bind > /mnt/bind-probe" >/dev/null 2>&1; then
    fail_scenario "$name" "chroot run failed" "$events"
  fi
  # A host-mount-namespace write must not match a containerPaths rule.
  echo host | $SUDO tee "$host_marker" >/dev/null
  $SUDO rm -f "$host_marker"
  sleep 1
  stop_agent

  jq_e 'select(.kind == "file" and .rule == "bin-drift"
              and .path == "/usr/bin/evil"
              and (.op == "write" or .op == "create")
              and .source == "lsm")' "$events" >/dev/null \
    || fail_scenario "$name" "no in-container bin-drift event for /usr/bin/evil" "$events"
  jq_e 'select(.kind == "file" and .rule == "serviceaccount-token-read"
              and .path == "/var/run/secrets/kubernetes.io/serviceaccount/token"
              and .op == "read" and .source == "lsm")' "$events" >/dev/null \
    || fail_scenario "$name" "no in-container serviceaccount token read" "$events"
  if jq_e 'select(.kind == "file"
              and ((.path // "") | contains("oxmoat-host-write")))' "$events" >/dev/null; then
    fail_scenario "$name" "host-side write matched a containerPaths rule" "$events"
  fi
  # Truncated walks (11 components / a 100-byte component) are reported, not
  # silently dropped, and are not blocked.
  local truncated
  truncated="$(jq -s '[.[] | select(.kind == "file" and .op == "path_truncated")] | length' "$events")"
  [ "$truncated" -ge 2 ] \
    || fail_scenario "$name" "expected >=2 path_truncated events for the deep/long paths, got $truncated" "$events"
  if jq_e 'select(.kind == "file" and .op == "path_truncated" and .action == "blocked")' "$events" >/dev/null; then
    fail_scenario "$name" "a truncated path was blocked" "$events"
  fi
  if jq_e 'select(.action == "blocked" or .action == "killed")' "$events" >/dev/null; then
    fail_scenario "$name" "the observe-only container policy blocked something in $mode mode" "$events"
  fi
  # The bind-mounted file reports its fs-relative path; the /usr/bin rule
  # matches it because the underlying dentry is /usr/bin/bind-probe.
  jq_e 'select(.kind == "file" and .path == "/usr/bin/bind-probe"
              and (.op == "write" or .op == "create"))' "$events" >/dev/null \
    || fail_scenario "$name" "bind-mounted file did not report the fs-relative path /usr/bin/bind-probe" "$events"
  if jq_e 'select(.kind == "file" and .path == "/mnt/bind-probe")' "$events" >/dev/null; then
    fail_scenario "$name" "bind-mounted file reported the mount-point path" "$events"
  fi

  $SUDO umount -R "$CROOT" 2>/dev/null || true
  safe_rm_rf "$CROOT" || fail_scenario "$name" "could not remove the test root" "$events"
  CROOT=""
  echo "==> [$name] PASS (events: $events)"
}

# M6: sshd config write + libpam password authentication (DESIGN §5.6).
run_ssh_auth_scenario() {
  local name="ssh-auth"
  skip_unless "$name" uprobe || return 0
  # The scenario reloads a running sshd with a loopback-only drop-in; it never
  # starts one. Without it, `sshd -t` fails (no /run/sshd) and so would reload.
  if ! $SUDO systemctl is-active --quiet ssh 2>/dev/null; then
    echo "==> [$name] SKIP: ssh.service is not running on this host"
    return 0
  fi
  local work events log user pass dropin="/etc/ssh/sshd_config.d/99-oxmoat-vmtest.conf"
  local failed=0 success=0
  work="$(mktemp -d "/tmp/oxmoat-ssh-run.XXXXXX")"
  events="$work/events.jsonl"
  log="$work/agent.log"
  : >"$events"
  : >"$log"
  chmod 666 "$events" "$log"

  if ! command -v sshpass >/dev/null; then
    if ! command -v apt-get >/dev/null; then
      echo "==> [$name] SKIP: sshpass is not installed and this distro has no apt-get"
      safe_rm_rf "$work" 2>/dev/null || true
      return 0
    fi
    if ! timeout 180 $SUDO apt-get install -y sshpass >/dev/null 2>&1; then
      echo "==> [$name] SKIP: cannot install sshpass"
      safe_rm_rf "$work" 2>/dev/null || true
      return 0
    fi
    SSHPASS_INSTALLED=1
  fi
  user="oxmoat-ssh-$$"
  pass="OxmoatVmPass$$"
  SSH_USER="$user"
  $SUDO useradd -m -s /bin/bash "$user" || fail_scenario "$name" "useradd failed" "$events"
  echo "$user:$pass" | $SUDO chpasswd || fail_scenario "$name" "chpasswd failed" "$events"

  echo "==> [$name] starting agent (events: $events, logs: $log)"
  start_agent "$name" "$events" "$log" \
    --policy policies/default.yaml --log-level info --log-format json

  # Loopback-only password auth; validated before the reload. If validation
  # fails the drop-in is removed without ever touching the running sshd.
  SSH_DROPIN="$dropin"
  printf 'Match Address 127.0.0.1\n    PasswordAuthentication yes\n' | $SUDO tee "$dropin" >/dev/null
  if ! $SUDO sshd -t; then
    $SUDO rm -f "$dropin"
    SSH_DROPIN=""
    fail_scenario "$name" "sshd -t rejected the test drop-in" "$events"
  fi
  $SUDO systemctl reload ssh || fail_scenario "$name" "sshd reload failed" "$events"
  sleep 1

  timeout 30 $SUDO sshpass -p "wrong-$pass" ssh -o PreferredAuthentications=password \
    -o PubkeyAuthentication=no -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o ConnectTimeout=5 "$user@127.0.0.1" true >/dev/null 2>&1 || true
  if timeout 30 $SUDO sshpass -p "$pass" ssh -o PreferredAuthentications=password \
    -o PubkeyAuthentication=no -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o ConnectTimeout=5 "$user@127.0.0.1" true >/dev/null 2>&1; then
    success=1
  fi
  sleep 2
  stop_agent

  # Restore sshd and remove the user before asserting, so a failure cannot
  # leave a password-enabled sshd or an extra account behind.
  $SUDO rm -f "$dropin"
  SSH_DROPIN=""
  if ! $SUDO sshd -t; then
    echo "[$name] FAIL: sshd -t failed after cleanup" >&2
    exit 1
  fi
  $SUDO systemctl reload ssh 2>/dev/null || true
  $SUDO userdel -r -f "$user" 2>/dev/null || true
  SSH_USER=""

  jq_e --arg user "$user" 'select(.kind == "ssh_auth" and .result == "failure"
              and .user == $user and .rhost == "127.0.0.1"
              and .pam_func == "pam_authenticate")' "$events" >/dev/null \
    || fail_scenario "$name" "no ssh_auth failure for the test user" "$events"
  jq_e --arg user "$user" 'select(.kind == "ssh_auth" and .result == "success"
              and .user == $user and .rhost == "127.0.0.1"
              and .pam_func == "pam_authenticate")' "$events" >/dev/null \
    || fail_scenario "$name" "no ssh_auth success for the test user" "$events"
  jq_e 'select(.kind == "file" and .rule == "ssh-config" and .op == "write"
              and ((.path // "") | contains("sshd_config.d/99-oxmoat-vmtest")))' "$events" >/dev/null \
    || fail_scenario "$name" "no ssh-config write event for the drop-in" "$events"
  [ "$success" -eq 1 ] || fail_scenario "$name" "password login did not succeed" "$events"
  echo "==> [$name] PASS (events: $events)"
}

# Enforcement (M4): file block with allow_exe, ptrace block, container-exec
# block, break-glass, audit would_block and the observe-only kprobe downgrade.
run_enforce_scenario() {
  local name="enforce"
  skip_unless "$name" lsm || return 0
  local work events log secret="/tmp/oxmoat-enforce/secret" allow="/usr/local/bin/oxmoat-allow-cat"
  local target
  work="$(mktemp -d "/tmp/oxmoat-enforce-run.${name}.XXXXXX")"
  events="$work/events.jsonl"
  log="$work/agent.log"

  $SUDO mkdir -p /tmp/oxmoat-enforce
  echo topsecret | $SUDO tee "$secret" >/dev/null
  $SUDO cp /bin/cat "$allow"
  : >"$events"
  : >"$log"
  chmod 666 "$events" "$log"

  echo "==> [$name] starting agent (events: $events, logs: $log)"
  start_agent "$name" "$events" "$log" \
    --policy testbed/policies/test-enforce.yaml --mode enforce --log-level info --log-format json

  if $SUDO cat "$secret" >/dev/null 2>&1; then
    fail_scenario "$name" "cat read the blocked file" "$events"
  fi
  if ! $SUDO "$allow" "$secret" >/dev/null 2>&1; then
    fail_scenario "$name" "allow-listed reader was blocked" "$events"
  fi
  if jq_e 'select(.kind == "file" and .op == "read"
              and .process.comm == "oxmoat-allow-cat")' "$events" >/dev/null; then
    fail_scenario "$name" "allow-listed reader produced a file event" "$events"
  fi

  $SUDO sleep 30 &
  target=$!
  sleep 0.3
  if ! $SUDO python3 - "$target" <<'PY'
import ctypes
import sys

libc = ctypes.CDLL(None, use_errno=True)
result = libc.ptrace(16, int(sys.argv[1]), 0, 0)  # PTRACE_ATTACH
errno = ctypes.get_errno()
print(f"ptrace={result} errno={errno}")
sys.exit(0 if errno == 1 else 1)
PY
  then
    $SUDO kill "$target" 2>/dev/null || true
    fail_scenario "$name" "ptrace attach did not return EPERM" "$events"
  fi
  $SUDO kill "$target" 2>/dev/null || true

  # Container start (vpid 1) is allowed; an exec from the host into the
  # container (nsenter, vpid > 1) must be denied.
  $SUDO unshare --fork --pid --mount-proc sleep 3600 >/dev/null 2>&1 &
  UNSHARE_PID=$!
  NSPID=""
  for _ in $(seq 1 50); do
    local child="$UNSHARE_PID"
    while :; do
      local next
      next="$(pgrep -P "$child" | head -1 || true)"
      [ -z "$next" ] && break
      NSPID="$next"
      child="$next"
    done
    [ -n "$NSPID" ] && break
    sleep 0.1
  done
  if [ -z "$NSPID" ]; then
    fail_scenario "$name" "container start was blocked or the child vanished" "$events"
  fi
  if $SUDO nsenter -t "$NSPID" -p -m /bin/true >/dev/null 2>&1; then
    fail_scenario "$name" "container exec from outside was not denied" "$events"
  fi
  $SUDO kill "$UNSHARE_PID" "$NSPID" 2>/dev/null || true
  $SUDO pkill -9 -f '^unshare --fork --pid --mount-proc sleep 3600$' 2>/dev/null || true
  $SUDO pkill -9 -f '^sleep 3600$' 2>/dev/null || true
  NSPID=""
  UNSHARE_PID=""

  $SUDO kill -USR1 "$AGENT_PID"
  sleep 0.5
  if ! $SUDO cat "$secret" >/dev/null 2>&1; then
    fail_scenario "$name" "break-glass did not disable the verdict" "$events"
  fi
  sleep 1
  echo "==> [$name] stopping agent"
  stop_agent

  jq_e 'select(.kind == "file" and .op == "read" and .process.comm == "cat"
              and .action == "blocked")' "$events" >/dev/null \
    || fail_scenario "$name" "no blocked file event" "$events"
  local blocked_reads
  blocked_reads="$(jq -s '[.[] | select(.kind == "file" and .op == "read"
      and .process.comm == "cat" and .action == "blocked")] | length' "$events")"
  [ "$blocked_reads" -eq 1 ] \
    || fail_scenario "$name" "expected exactly 1 blocked read, got $blocked_reads" "$events"
  jq_e 'select(.kind == "syscall" and .syscall == "ptrace" and .action == "blocked")' \
    "$events" >/dev/null \
    || fail_scenario "$name" "no blocked ptrace event" "$events"
  jq_e 'select(.kind == "container_exec" and .action == "blocked")' "$events" >/dev/null \
    || fail_scenario "$name" "no blocked container_exec event" "$events"
  jq_e 'select(.kind == "file" and .op == "read"
              and (.process.comm == "cat"
                   or ((.process.exe // "") | endswith("/cat")))
              and .would_block == true and .break_glass == true)' "$events" >/dev/null \
    || fail_scenario "$name" "break-glass read is not marked would_block+break_glass" "$events"
  jq_e 'select(.kind == "agent" and .rule == "break_glass")' "$events" >/dev/null \
    || fail_scenario "$name" "no agent event when break-glass was engaged" "$events"
  grep -q "break glass engaged" "$log" \
    || fail_scenario "$name" "no WARN log for break-glass" "$events"
  if jq_e 'select(.kind == "agent" and ((.message // "") | test("blocked=[1-9]")))' \
    "$events" >/dev/null; then
    :
  else
    fail_scenario "$name" "kernel blocked counter is zero" "$events"
  fi
  echo "==> [$name] PASS (events: $events)"
}

# fmod_ret is the enforcement rung when BPF LSM is inactive (stock-nolsm) or
# when forced; prove a file open is denied with EPERM through BPF_MODIFY_RETURN.
run_enforce_fmod_scenario() {
  local name="enforce-fmod-ret"
  skip_unless "$name" fmod_ret || return 0
  local work events log secret="/tmp/oxmoat-fmod/secret"
  work="$(mktemp -d "/tmp/oxmoat-enforce-fmod.${name}.XXXXXX")"
  events="$work/events.jsonl"
  log="$work/agent.log"

  $SUDO mkdir -p /tmp/oxmoat-fmod
  echo topsecret | $SUDO tee "$secret" >/dev/null
  : >"$events"
  : >"$log"
  chmod 666 "$events" "$log"

  echo "==> [$name] starting agent (events: $events, logs: $log)"
  start_agent "$name" "$events" "$log"     --policy testbed/policies/test-fmod.yaml --mode enforce --attach-override files=fmod_ret     --log-level info --log-format json

  if $SUDO cat "$secret" >/dev/null 2>&1; then
    fail_scenario "$name" "fmod_ret did not deny the read" "$events"
  fi
  # A different file (not watched) must remain readable: no collateral denial.
  if ! $SUDO cat /etc/hostname >/dev/null 2>&1; then
    fail_scenario "$name" "unrelated file was denied" "$events"
  fi
  # Break-glass must disable the fmod_ret verdict too.
  $SUDO kill -USR1 "$AGENT_PID"
  sleep 0.5
  if ! $SUDO cat "$secret" >/dev/null 2>&1; then
    fail_scenario "$name" "break-glass did not disable the fmod_ret verdict" "$events"
  fi
  sleep 1
  echo "==> [$name] stopping agent"
  stop_agent

  jq_e 'select(.kind == "file" and .op == "read" and .action == "blocked"
              and .source == "fmod_ret" and .rule == "fmod-block")'     "$events" >/dev/null     || fail_scenario "$name" "no fmod_ret blocked file event" "$events"
  local blocked
  blocked="$(jq -s '[.[] | select(.kind == "file" and .action == "blocked")] | length' "$events")"
  [ "$blocked" -ge 1 ] || fail_scenario "$name" "blocked counter is zero" "$events"
  jq_e 'select(.kind == "file" and .rule == "fmod-block"
              and .would_block == true and .break_glass == true)'     "$events" >/dev/null     || fail_scenario "$name" "break-glass fmod event is not marked would_block+break_glass" "$events"
  jq_e 'select(.kind == "agent" and .rule == "break_glass")' "$events" >/dev/null     || fail_scenario "$name" "no agent event when break-glass was engaged" "$events"
  echo "==> [$name] PASS (events: $events)"
}

# Same policy in audit mode: nothing is denied, events carry would_block.
run_enforce_audit_scenario() {
  local name="enforce-audit"
  skip_unless "$name" lsm || return 0
  local work events log secret="/tmp/oxmoat-enforce/secret"
  work="$(mktemp -d "/tmp/oxmoat-enforce-run.${name}.XXXXXX")"
  events="$work/events.jsonl"
  log="$work/agent.log"
  $SUDO mkdir -p /tmp/oxmoat-enforce
  echo topsecret | $SUDO tee "$secret" >/dev/null
  : >"$events"
  : >"$log"
  chmod 666 "$events" "$log"

  echo "==> [$name] starting agent (events: $events, logs: $log)"
  start_agent "$name" "$events" "$log" \
    --policy testbed/policies/test-enforce.yaml --mode audit --log-level info --log-format json

  if ! $SUDO cat "$secret" >/dev/null 2>&1; then
    fail_scenario "$name" "audit mode denied the read" "$events"
  fi

  $SUDO unshare --fork --pid --mount-proc sleep 3600 >/dev/null 2>&1 &
  UNSHARE_PID=$!
  NSPID=""
  for _ in $(seq 1 50); do
    local child="$UNSHARE_PID"
    while :; do
      local next
      next="$(pgrep -P "$child" | head -1 || true)"
      [ -z "$next" ] && break
      NSPID="$next"
      child="$next"
    done
    [ -n "$NSPID" ] && break
    sleep 0.1
  done
  if [ -z "$NSPID" ] || ! $SUDO nsenter -t "$NSPID" -p -m /bin/true >/dev/null 2>&1; then
    fail_scenario "$name" "audit mode denied a container exec" "$events"
  fi
  $SUDO kill "$UNSHARE_PID" "$NSPID" 2>/dev/null || true
  $SUDO pkill -9 -f '^unshare --fork --pid --mount-proc sleep 3600$' 2>/dev/null || true
  $SUDO pkill -9 -f '^sleep 3600$' 2>/dev/null || true
  NSPID=""
  UNSHARE_PID=""
  sleep 1
  stop_agent

  jq_e 'select(.kind == "file" and .op == "read" and .process.comm == "cat"
              and .action == "observed" and .would_block == true)' "$events" >/dev/null \
    || fail_scenario "$name" "no would_block file event" "$events"
  jq_e 'select(.kind == "container_exec" and .action == "observed"
              and .would_block == true)' "$events" >/dev/null \
    || fail_scenario "$name" "no would_block container_exec event" "$events"
  echo "==> [$name] PASS (events: $events)"
}

# Forced kprobe file hooks are observe-only: the rule must be downgraded and
# the read must not be blocked.
run_enforce_downgrade_scenario() {
  local name="enforce-kprobe-downgrade"
  # Also needs the syscall override rung to be available, or `no-ptrace` is
  # legitimately downgraded too and the final assertion does not apply.
  skip_unless "$name" kprobe override_return || return 0
  local work events log secret="/tmp/oxmoat-enforce/secret"
  work="$(mktemp -d "/tmp/oxmoat-enforce-run.${name}.XXXXXX")"
  events="$work/events.jsonl"
  log="$work/agent.log"
  $SUDO mkdir -p /tmp/oxmoat-enforce
  echo topsecret | $SUDO tee "$secret" >/dev/null
  : >"$events"
  : >"$log"
  chmod 666 "$events" "$log"

  echo "==> [$name] starting agent (events: $events, logs: $log)"
  start_agent "$name" "$events" "$log" \
    --policy testbed/policies/test-enforce.yaml --mode enforce --attach-override files=kprobe \
    --log-level info --log-format json

  if ! $SUDO cat "$secret" >/dev/null 2>&1; then
    fail_scenario "$name" "kprobe file hook blocked the read" "$events"
  fi
  sleep 1
  stop_agent

  jq_e 'select(.kind == "file" and .op == "read" and .source == "kprobe"
              and .action == "observed" and .would_block == true)' "$events" >/dev/null \
    || fail_scenario "$name" "no downgraded kprobe file event" "$events"
  jq_e 'select(.kind == "agent" and .rule == "capabilities")
      | (.message | fromjson).plan.downgraded_rules | index("block-secret-read") != null' \
    "$events" >/dev/null \
    || fail_scenario "$name" "file rule is not reported as downgraded" "$events"
  jq_e 'select(.kind == "agent" and .rule == "capabilities")
      | (.message | fromjson).plan.downgraded_rules | index("no-ptrace") == null' \
    "$events" >/dev/null \
    || fail_scenario "$name" "file override downgraded the syscall rule" "$events"
  echo "==> [$name] PASS (events: $events)"
}

# Weak syscall enforcement: kprobe on the syscall wrapper + bpf_override_return.
run_enforce_kprobe_override_scenario() {
  local name="enforce-kprobe-override"
  skip_unless "$name" kprobe override_return || return 0
  local work events log target status
  work="$(mktemp -d "/tmp/oxmoat-override.${name}.XXXXXX")"
  events="$work/events.jsonl"
  log="$work/agent.log"
  : >"$events"
  : >"$log"
  chmod 666 "$events" "$log"

  echo "==> [$name] starting agent (events: $events, logs: $log)"
  start_agent "$name" "$events" "$log" \
    --policy testbed/policies/test-enforce.yaml --mode enforce --attach-override syscalls=kprobe \
    --log-level info --log-format json

  $SUDO sleep 30 &
  target=$!
  sleep 0.3
  status=0
  timeout 10 $SUDO python3 - "$target" <<'PY' || status=$?
import ctypes
import sys

libc = ctypes.CDLL(None, use_errno=True)
pid = int(sys.argv[1])
result = libc.ptrace(16, pid, 0, 0)  # PTRACE_ATTACH
errno = ctypes.get_errno()
if result == 0:
    # Never leave a stopped tracee behind.
    libc.ptrace(17, pid, 0, 0)  # PTRACE_DETACH
    print(f"attach unexpectedly succeeded errno={errno}")
    sys.exit(1)
print(f"ptrace={result} errno={errno}")
sys.exit(0 if errno == 1 else 2)
PY
  # Kill the tracee whatever happened (timeout guards a stopped child).
  timeout 5 $SUDO kill -9 "$target" 2>/dev/null || true
  wait_pid "$target" 5 || true
  if [ "$status" -ne 0 ]; then
    stop_agent
    fail_scenario "$name" "PTRACE_ATTACH was not denied with EPERM (status $status)" "$events"
  fi
  sleep 1
  stop_agent

  jq_e 'select(.kind == "syscall" and .syscall == "ptrace"
              and .action == "blocked" and .source == "kprobe")' "$events" >/dev/null \
    || fail_scenario "$name" "no blocked kprobe syscall event" "$events"
  jq_e 'select(.kind == "agent" and .rule == "capabilities")
      | (.message | fromjson).plan.syscalls_enforcement == "weak"' "$events" >/dev/null \
    || fail_scenario "$name" "plan does not report syscalls=weak" "$events"
  echo "==> [$name] PASS (events: $events)"
}

# `kill` syscall rule: bpf_send_signal(SIGKILL) from sys_enter.
# Load/unload churn: attach and detach every planned program 25 times in
# enforce mode, every fifth stop a SIGKILL (no cleanup path runs). Program and
# map teardown, link release and RCU freeing are where kernel bugs in BPF
# attach paths have shown up; the kernel log, taint mask, leaked programs and
# leaked maps are checked afterwards.
# Ids of named BPF maps, excluding systemd's (`sd_*`); every agent map is
# named, while systemd may create unnamed maps for units started mid-test.
# "id name" of every named map that only the agent (or nothing) holds. Not the
# agent's: systemd's (`sd_*`), and the ones bpftool creates while it takes the
# snapshot itself (a bpftool built with skeletons loads `pid_iter` to find map
# holders, and libbpf's feature probes create `libbpf_global`/`libbpf_det_bind`
# with fresh ids on every run). The agent loads through aya, never libbpf.
bpf_named_maps() {
  bpf_object_entries map |
    awk '$2 != "" && $2 !~ /^(sd_|libbpf_|pid_iter)/' | sort || true
}

run_churn_scenario() {
  local name="churn"
  local work events log since before_progs before_maps i
  work="$(mktemp -d "/tmp/oxmoat-churn.XXXXXX")"
  events="$work/events.jsonl"
  log="$work/agent.log"
  since="$(kernel_log_lines)"
  before_progs="$(bpf_prog_entries)"
  before_maps="$(bpf_named_maps)"
  for i in $(seq 1 25); do
    : >"$events"
    : >"$log"
    chmod 666 "$events" "$log"
    start_agent "$name" "$events" "$log" \
      --policy policies/kubernetes/control-plane-node.yaml --mode enforce --log-format json
    /bin/true
    if [ $((i % 5)) -eq 0 ]; then
      $SUDO kill -KILL "$AGENT_PID" 2>/dev/null || true
      wait_pid "$PID" 10 || true
      PID=""
      AGENT_PID=""
    else
      stop_agent
    fi
  done
  assert_no_new_progs "$name" "$before_progs" "$(bpf_prog_entries)" "$events"
  # Same bounded grace as assert_no_new_progs: a map can stay listed briefly
  # after its last reference drops (freed through RCU/workqueues).
  local after_maps leaked_maps waited=0
  while :; do
    after_maps="$(bpf_named_maps)"
    leaked_maps="$(comm -13 <(printf '%s\n' "$before_maps") <(printf '%s\n' "$after_maps") | sed '/^$/d')"
    [ -z "$leaked_maps" ] && break
    [ "$waited" -ge 50 ] && break
    sleep 0.1
    waited=$((waited + 1))
  done
  if [ -n "$leaked_maps" ]; then
    fail_scenario "$name" "BPF maps (id name) still present 5 s after 25 start/stop cycles: $(printf '%s' "$leaked_maps" | tr '\n' ';')" "$events"
  fi
  echo "==> [$name] map teardown settled after $((waited * 100)) ms"
  kernel_health_check "$name" "$since" || fail_scenario "$name" "kernel log or taint changed during churn" "$events"
  echo "==> [$name] PASS (25 start/stop cycles, 5 by SIGKILL; no leaked programs or maps; kernel log and taint clean)"
  safe_rm_rf "$work" || true
}

run_kill_scenario() {
  local name="kill"
  skip_unless "$name" syscalls || return 0
  local work events log status
  work="$(mktemp -d "/tmp/oxmoat-kill.${name}.XXXXXX")"
  events="$work/events.jsonl"
  log="$work/agent.log"
  : >"$events"
  : >"$log"
  chmod 666 "$events" "$log"

  echo "==> [$name] starting agent (events: $events, logs: $log)"
  start_agent "$name" "$events" "$log" \
    --policy testbed/policies/test-kill.yaml --mode enforce --log-level info --log-format json

  local nr
  nr="$(syscall_nr bpf)" || fail_scenario "$name" "no bpf syscall number for $(uname -m)" "$events"
  status=0
  $SUDO python3 -c 'import ctypes, sys; ctypes.CDLL(None, use_errno=True).syscall(int(sys.argv[1]), 0, 0, 0)' "$nr" \
    >/dev/null 2>&1 || status=$?
  [ "$status" -eq 137 ] \
    || fail_scenario "$name" "bpf syscall ($nr) status $status (expected SIGKILL=137)" "$events"

  sleep 2
  stop_agent

  jq_e 'select(.kind == "syscall" and .syscall == "bpf" and .action == "blocked")' \
    "$events" >/dev/null \
    || fail_scenario "$name" "no blocked bpf syscall event" "$events"
  jq_e 'select(.kind == "agent" and ((.message // "") | test("killed=[1-9]")))' \
    "$events" >/dev/null \
    || fail_scenario "$name" "kernel killed counter is zero" "$events"
  echo "==> [$name] PASS (events: $events)"
}

# Bug 1 regression: a 64-bit task doing io_uring task work sets
# TIF_NOTIFY_SIGNAL (x86 flags bit 17). It must never be mistaken for a compat
# task: zero `compat_syscall` events and no kill in enforce mode.
run_compat_noise_scenario() {
  local name="compat-noise"
  skip_unless "$name" syscalls || return 0
  local work events log nr
  work="$(mktemp -d "/tmp/oxmoat-compat.${name}.XXXXXX")"
  events="$work/events.jsonl"
  log="$work/agent.log"
  : >"$events"
  : >"$log"
  chmod 666 "$events" "$log"
  nr="$(syscall_nr io_uring_setup)" || fail_scenario "$name" "no io_uring_setup number" "$events"

  echo "==> [$name] starting agent (events: $events, logs: $log)"
  start_agent "$name" "$events" "$log" \
    --policy testbed/policies/test-enforce.yaml --mode enforce --log-format json

  local rc=0
  $SUDO python3 - "$nr" <<'PY' || rc=$?
import ctypes, os, sys
nr = int(sys.argv[1])
libc = ctypes.CDLL(None, use_errno=True)
params = ctypes.create_string_buffer(256)
fd = libc.syscall(nr, 8, ctypes.byref(params))
if fd < 0:
    err = ctypes.get_errno()
    # ENOSYS/EACCES/EPERM: io_uring is unavailable in this kernel/VM.
    sys.exit(77 if err in (38, 1, 13) else 1)
# Closing the ring consumes the io_uring task work on this task.
os.close(fd)
PY
  if [ "$rc" -eq 77 ]; then
    stop_agent
    echo "==> [$name] SKIP: io_uring is unavailable on this kernel"
    return 0
  fi
  [ "$rc" -eq 0 ] || fail_scenario "$name" "io_uring workload failed (status $rc)" "$events"

  # Ordinary 64-bit syscalls from the same kind of task.
  /bin/true
  echo compat-noise >"$work/noise.txt"
  cat "$work/noise.txt" >/dev/null
  sleep 2
  stop_agent

  if jq -e 'select(.kind == "compat_syscall")' "$events" >/dev/null 2>&1; then
    fail_scenario "$name" "false compat_syscall event from a 64-bit io_uring task" "$events"
  fi
  if jq -e 'select(.kind == "agent" and ((.message // "") | test("killed=[1-9]")))' \
    "$events" >/dev/null 2>&1; then
    fail_scenario "$name" "the 32-bit guard killed a 64-bit io_uring task" "$events"
  fi
  echo "==> [$name] PASS (events: $events)"
}

# Program ids loaded since `before` (bpftool is optional; empty without it).
new_bpf_progs() {
  local before="$1" after="$2" id name new_ids
  new_ids="$(comm -13 \
    <(printf '%s\n' "$before" | awk '{print $1}' | sed '/^$/d' | sort) \
    <(printf '%s\n' "$after" | awk '{print $1}' | sed '/^$/d' | sort))"
  while read -r id; do
    [ -n "$id" ] || continue
    name="$(printf '%s\n' "$after" | awk -v id="$id" '$1 == id { print $2; exit }')"
    # Not the agent's: systemd's named cgroup programs (`sd_*`), and unnamed
    # programs. Every agent program is loaded with a name (aya and the raw
    # fmod_ret/attach-probe loaders all set `prog_name`), while older systemd
    # (Ubuntu 22.04) attaches unnamed cgroup_device/cgroup_skb programs when a
    # unit with device or IP accounting starts mid-suite.
    case "$name" in
      '' | sd_*) continue ;;
    esac
    printf '%s\n' "$id"
  done <<<"$new_ids"
}

assert_no_new_progs() {
  local name="$1" before="$2" after="$3" events="$4"
  local leaked
  leaked="$(new_bpf_progs "$before" "$after")"
  [ -z "$leaked" ] && return 0
  # Newer kernels free programs through RCU/workqueues after the fd closes, so
  # a program can stay listed for a moment. Give teardown a bounded grace
  # period, then fail with the ids that really survived.
  local _
  for _ in $(seq 1 50); do
    sleep 0.1
    leaked="$(new_bpf_progs "$before" "$(bpf_prog_entries)")"
    [ -z "$leaked" ] && return 0
  done
  fail_scenario "$name" "BPF programs left behind after stop: $leaked" "$events"
}

# A static binary for the scratch image: OXMOAT_STATIC_BIN, a static OXMOAT_BIN,
# or build one for this host's musl target.
static_binary_for_container() {
  local triple candidate
  case "$(uname -m)" in
    aarch64) triple="aarch64-unknown-linux-musl" ;;
    x86_64) triple="x86_64-unknown-linux-musl" ;;
    *)
      echo "unsupported host architecture for the container scenario: $(uname -m)" >&2
      return 1
      ;;
  esac
  if [ -n "${OXMOAT_STATIC_BIN:-}" ]; then
    file "$OXMOAT_STATIC_BIN" 2>/dev/null | grep -E 'statically linked|static-pie linked' >/dev/null \
      || { echo "OXMOAT_STATIC_BIN=$OXMOAT_STATIC_BIN is not static" >&2; return 1; }
    printf '%s\n' "$OXMOAT_STATIC_BIN"
    return 0
  fi
  if [ -n "${OXMOAT_BIN:-}" ] \
    && file "$OXMOAT_BIN" 2>/dev/null | grep -E 'statically linked|static-pie linked' >/dev/null; then
    printf '%s\n' "$OXMOAT_BIN"
    return 0
  fi
  candidate="$TARGET_DIR/$triple/release/oxmoat"
  if [ ! -x "$candidate" ] \
    || ! file "$candidate" 2>/dev/null | grep -E 'statically linked|static-pie linked' >/dev/null; then
    echo "==> building a static binary for the container scenario ($triple)" >&2
    "$ROOT/scripts/build-static.sh" --target "$triple" >&2 || return 1
  fi
  printf '%s\n' "$candidate"
}

# M8: health, readiness and Prometheus metrics over the agent's HTTP endpoint.
run_health_scenario() {
  local name="health"
  local work events log port status before after
  work="$(mktemp -d "/tmp/oxmoat-health.XXXXXX")"
  events="$work/events.jsonl"
  log="$work/agent.log"
  port="$(free_port)"
  : >"$events"
  : >"$log"
  chmod 666 "$events" "$log"

  echo "==> [$name] starting agent on 127.0.0.1:$port (events: $events, logs: $log)"
  # No --log-format: stderr is a file, so the agent must default to JSON.
  start_agent "$name" "$events" "$log" \
    --policy testbed/policies/test-smoke.yaml --log-level info \
    --listen "127.0.0.1:$port" --stats-interval 1

  status="$(curl -sS -o "$work/healthz" -w '%{http_code}' --max-time 2 "http://127.0.0.1:$port/healthz")"
  [ "$status" = 200 ] || fail_scenario "$name" "/healthz returned $status" "$events"

  status="$(curl -sS -o "$work/readyz" -w '%{http_code}' --max-time 2 "http://127.0.0.1:$port/readyz")"
  [ "$status" = 200 ] || fail_scenario "$name" "/readyz returned $status" "$events"
  jq_e '.files.method != "none" and (.transport | length > 0)' "$work/readyz" >/dev/null \
    || fail_scenario "$name" "/readyz body is not the attach plan summary" "$events"

  curl -sS --max-time 2 "http://127.0.0.1:$port/metrics" >"$work/metrics.before"
  grep -q '^oxmoat_build_info{' "$work/metrics.before" \
    || fail_scenario "$name" "/metrics does not expose oxmoat_build_info" "$events"
  before="$(awk '/^oxmoat_events_total\{/ {sum += $2} END {print sum + 0}' "$work/metrics.before")"
  /bin/true
  sleep 1
  curl -sS --max-time 2 "http://127.0.0.1:$port/metrics" >"$work/metrics.after"
  after="$(awk '/^oxmoat_events_total\{/ {sum += $2} END {print sum + 0}' "$work/metrics.after")"
  [ "$after" -gt "$before" ] \
    || fail_scenario "$name" "oxmoat_events_total did not increase ($before -> $after)" "$events"
  grep -q '^oxmoat_verdicts_total{' "$work/metrics.after" \
    || fail_scenario "$name" "/metrics does not expose oxmoat_verdicts_total" "$events"

  status="$(curl -sS -o "$work/404" -w '%{http_code}' --max-time 2 "http://127.0.0.1:$port/nope")"
  [ "$status" = 404 ] || fail_scenario "$name" "unknown path returned $status" "$events"
  status="$(curl -sS -o "$work/405" -w '%{http_code}' -X POST --max-time 2 "http://127.0.0.1:$port/healthz")"
  [ "$status" = 405 ] || fail_scenario "$name" "POST returned $status" "$events"
  grep -q '^Allow: GET' <(curl -sS -i -X POST --max-time 2 "http://127.0.0.1:$port/healthz") \
    || fail_scenario "$name" "405 response does not list Allow: GET" "$events"

  # Let the periodic stats line fire (interval 1s) and prove the default log
  # format is JSON when stderr is not a TTY.
  sleep 1.5
  echo "==> [$name] stopping agent"
  stop_agent
  if curl -sS -o /dev/null --max-time 1 "http://127.0.0.1:$port/healthz" 2>/dev/null; then
    fail_scenario "$name" "the metrics port is still open after stop" "$events"
  fi
  grep -q '"level":"INFO"' "$log" \
    || fail_scenario "$name" "default log format is not JSON" "$events"
  grep -q '"message":"stats"' "$log" \
    || fail_scenario "$name" "no periodic stats INFO log line" "$events"
  echo "==> [$name] PASS (events: $events)"
}

# M7: systemd unit, detach on SIGINT, and install.sh with DESTDIR.
run_systemd_scenario() {
  local name="systemd"
  if ! have_tool systemctl || ! have_tool systemd-analyze; then
    echo "==> [$name] SKIP: systemctl/systemd-analyze are not installed"
    return 0
  fi
  skip_unless "$name" lsm || return 0
  local work events log policy env_file unit main started=0
  local before_progs after_progs dest health_port
  health_port="$(free_port)"
  work="$(mktemp -d "/tmp/oxmoat-systemd.XXXXXX")"
  events="$work/events.jsonl"
  log="$work/agent.log"
  policy="$work/policy.yaml"
  env_file="$work/oxmoat.env"
  unit="/etc/systemd/system/oxmoat-vmtest.service"
  mkdir -p "$work/watch"
  echo seed >"$work/watch/seed.txt"
  : >"$events"
  : >"$log"
  : >"$env_file"

  cat >"$policy" <<EOF
apiVersion: oxmoat.dev/v1alpha1
kind: Policy
mode: audit
scope: all
output:
  - stdout
files:
  - name: systemd-watch
    paths:
      - $work/watch/**
    ops: [read, write, create]
    action: observe
    severity: high
containerExec:
  action: observe
EOF

  # A uniquely named unit copied from the shipped one, with paths rewritten.
  sed \
    -e "s|^ExecStart=.*|ExecStart=$BIN run --policy $policy --log-format json --listen 127.0.0.1:$health_port|" \
    -e "s|^ConditionPathExists=.*|ConditionPathExists=$policy|" \
    -e "s|^EnvironmentFile=.*|EnvironmentFile=-$env_file|" \
    "$ROOT/deploy/systemd/oxmoat.service" >"$work/oxmoat-vmtest.service"

  echo "==> [$name] verifying the unit"
  if ! $SUDO systemd-analyze verify "$work/oxmoat-vmtest.service" 2>"$work/verify.log"; then
    cat "$work/verify.log" >&2
    fail_scenario "$name" "systemd-analyze verify failed" "$events"
  fi

  echo "==> [$name] testing install.sh with DESTDIR"
  dest="$work/dest"
  "$ROOT/scripts/install.sh" --destdir "$dest" --binary "$BIN" >"$work/install.log" 2>&1 \
    || fail_scenario "$name" "install.sh --destdir failed" "$events"
  [ -x "$dest/usr/local/bin/oxmoat" ] \
    || fail_scenario "$name" "install.sh did not install the binary" "$events"
  [ -f "$dest/etc/systemd/system/oxmoat.service" ] \
    || fail_scenario "$name" "install.sh did not install the unit" "$events"
  [ -f "$dest/etc/oxmoat/policy.yaml" ] \
    || fail_scenario "$name" "install.sh did not install the policy" "$events"
  grep -q "^ExecStart=/usr/local/bin/oxmoat " "$dest/etc/systemd/system/oxmoat.service" \
    || fail_scenario "$name" "installed unit has the wrong ExecStart" "$events"
  "$ROOT/scripts/install.sh" --uninstall --destdir "$dest" >"$work/uninstall.log" 2>&1 \
    || fail_scenario "$name" "install.sh --uninstall failed" "$events"
  if [ -e "$dest/usr/local/bin/oxmoat" ] || [ -e "$dest/etc/systemd/system/oxmoat.service" ]; then
    fail_scenario "$name" "install.sh --uninstall left files behind" "$events"
  fi

  echo "==> [$name] starting the temp unit (events: $events, logs: $log)"
  $SUDO install -m 0644 -- "$work/oxmoat-vmtest.service" "$unit"
  UNIT_INSTALLED=1
  # The unit keeps the shipped StandardOutput/StandardError=journal (redirecting to a file in
  # /tmp fails under SELinux enforcing: init_t may not open user_tmp_t, 209/STDOUT). Events and
  # logs are read back from this invocation's journal: JSON with "kind" = event, rest = log.
  if command -v getenforce >/dev/null 2>&1 && [ "$(getenforce 2>/dev/null)" = Enforcing ]; then
    $SUDO chcon -t bin_t "$BIN" 2>/dev/null || true   # systemd may not exec user_tmp_t files
  fi
  unit_journal() {
    local inv
    inv="$($SUDO systemctl show -p InvocationID --value oxmoat-vmtest.service 2>/dev/null)"
    [ -n "$inv" ] && INVOCATION="$inv"
    [ -n "${INVOCATION:-}" ] || return 0
    $SUDO journalctl "_SYSTEMD_INVOCATION_ID=$INVOCATION" -o cat --no-pager 2>/dev/null >"$work/journal.txt" || true
    # Line by line (-R): a non-JSON journal line must not stop jq.
    jq -cR '(try fromjson catch null) | select(type == "object" and has("kind"))' \
      "$work/journal.txt" 2>/dev/null >"$events" || true
    jq -rR '. as $l | (try fromjson catch null) as $j
            | if ($j | type) == "object" and ($j | has("kind")) then empty else $l end' \
      "$work/journal.txt" 2>/dev/null >"$log" || true
  }
  INVOCATION=""
  $SUDO systemctl daemon-reload
  before_progs="$(bpf_prog_entries)"
  timeout 30 $SUDO systemctl start oxmoat-vmtest.service

  for _ in $(seq 1 100); do
    unit_journal
    if grep -q "oxmoat started" "$log" 2>/dev/null; then
      started=1
      break
    fi
    if ! $SUDO systemctl is-active --quiet oxmoat-vmtest.service; then
      break
    fi
    sleep 0.1
  done
  if [ "$started" != 1 ]; then
    $SUDO cat "$log" >&2 2>/dev/null || true
    $SUDO systemctl status oxmoat-vmtest.service --no-pager >&2 2>/dev/null || true
    fail_scenario "$name" "the unit did not report startup" "$events"
  fi

  # `oxmoat started` is emitted just before the runtime binds the optional HTTP
  # endpoint, so retry briefly instead of racing the bind (the CO-RE object
  # load added ~1 s to startup on the dev VM).
  health_code=""
  for _ in $(seq 1 100); do
    health_code="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 1 \
      "http://127.0.0.1:$health_port/healthz" 2>/dev/null || true)"
    [ "$health_code" = 200 ] && break
    sleep 0.1
  done
  if [ "$health_code" != 200 ]; then
    fail_scenario "$name" "the unit's /healthz did not return 200" "$events"
  fi

  /bin/true
  echo smoke >"$work/watch/event.txt"
  cat "$work/watch/event.txt" >/dev/null
  sleep 1

  main="$($SUDO systemctl show -p MainPID --value oxmoat-vmtest.service)"
  if [ -z "$main" ] || [ "$main" = 0 ]; then
    fail_scenario "$name" "no MainPID for the unit" "$events"
  fi
  echo "==> [$name] SIGINT to MainPID $main"
  $SUDO kill -INT "$main"
  for _ in $(seq 1 50); do
    $SUDO systemctl is-active --quiet oxmoat-vmtest.service || break
    sleep 0.1
  done
  $SUDO systemctl stop oxmoat-vmtest.service >/dev/null 2>&1 || true
  after_progs="$(bpf_prog_entries)"
  sleep 0.5; unit_journal   # final events/logs of this invocation

  $SUDO rm -f -- "$unit"
  UNIT_INSTALLED=0
  $SUDO systemctl daemon-reload
  if pgrep -x oxmoat >/dev/null 2>&1; then
    fail_scenario "$name" "the agent process survived the unit stop" "$events"
  fi
  assert_no_new_progs "$name" "$before_progs" "$after_progs" "$events"

  jq_e 'select(.kind == "agent" and .rule == "capabilities")
      | ((.message | fromjson).plan.files.method | IN("lsm","fentry"))' "$events" >/dev/null \
    || fail_scenario "$name" "the attach plan did not select a file hook" "$events"
  jq_e 'select(.kind == "exec"
      and ((.exec.filename // "") | endswith("/bin/true")))' "$events" >/dev/null \
    || fail_scenario "$name" "no exec event for /bin/true" "$events"
  jq_e --arg path "$work/watch/event.txt" 'select(.kind == "file"
      and .op == "read" and .path == $path and (.source | IN("lsm","fentry"))
      and .process.comm == "cat")' "$events" >/dev/null \
    || fail_scenario "$name" "no file read event from the unit" "$events"
  assert_no_bpf_pins "$name" "$events"

  echo "==> [$name] PASS (events: $events)"
}

# M13: the Rust and CO-RE C objects are one statically linked ELF, so the agent
# shares maps without bpffs. Prove no pin exists while running and after a
# SIGKILL that skips every cleanup path.
run_no_pin_scenario() {
  local name="no-pin"
  skip_unless "$name" lsm || return 0
  local work events log
  work="$(mktemp -d "/tmp/oxmoat-nopin.XXXXXX")"
  events="$work/events.jsonl"
  log="$work/agent.log"
  : >"$events"
  : >"$log"
  chmod 666 "$events" "$log"

  echo "==> [$name] starting agent (events: $events, logs: $log)"
  start_agent "$name" "$events" "$log" --policy testbed/policies/test-enforce.yaml \
    --mode enforce --log-format json
  assert_no_bpf_pins "$name" "$events"
  /bin/true
  local _ seen=0
  for _ in $(seq 1 50); do
    if jq_e 'select(.kind == "exec")' "$events" >/dev/null; then seen=1; break; fi
    sleep 0.1
  done
  [ "$seen" -eq 1 ] \
    || fail_scenario "$name" "no exec event within 5s; the CO-RE C programs did not run" "$events"

  $SUDO kill -KILL "$AGENT_PID" 2>/dev/null || true
  wait "$PID" 2>/dev/null || true
  PID=""; AGENT_PID=""
  sleep 0.5
  assert_no_bpf_pins "$name" "$events"
  echo "==> [$name] PASS (events: $events)"
}

# M7: the scratch image emulating the DaemonSet (no Kubernetes here).
# run_container_image_scenario [name] [privileged|caps]
# `caps` runs the image with the Helm chart's default security context
# (deploy/helm/oxmoat values `securityContext`): no privileged container, all
# capabilities dropped except the six the agent needs, seccomp unconfined
# (bpf(2)/perf_event_open), no-new-privileges, a read-only root filesystem
# with a tmpfs /run (the chart's emptyDir for the mode socket), and the
# runtime's default AppArmor profile. It proves the default chart works, not
# just the privileged escape hatch.
run_container_image_scenario() {
  local name="${1:-container-image}" security="${2:-privileged}"
  local -a security_args
  case "$security" in
    privileged) security_args=(--privileged) ;;
    caps)
      security_args=(
        --cap-drop=ALL
        --cap-add=CAP_BPF,CAP_PERFMON,CAP_SYS_ADMIN,CAP_SYS_RESOURCE,CAP_SYS_PTRACE,CAP_DAC_READ_SEARCH
        --security-opt seccomp=unconfined
        --security-opt no-new-privileges
        --read-only
        --tmpfs /run
      )
      ;;
    *) fail_scenario "$name" "unknown security mode $security" /dev/null ;;
  esac
  if ! have_tool podman; then
    echo "==> [$name] SKIP: podman is not installed"
    return 0
  fi
  skip_unless "$name" lsm || return 0
  local work events log static ctx pki="/etc/kubernetes/pki" run_pid started=0
  local before_progs after_progs port
  port="$(free_port)"
  work="$(mktemp -d "/tmp/oxmoat-container.XXXXXX")"
  events="$work/events.jsonl"
  log="$work/agent.log"
  ctx="$work/ctx"
  : >"$events"
  : >"$log"

  static="$(static_binary_for_container)" || fail_scenario "$name" "no static binary" "$events"
  echo "==> [$name] static binary: $static"

  if [ ! -d /etc/kubernetes ]; then
    $SUDO mkdir -p /etc/kubernetes
    KUBE_ROOT_CREATED=1
  fi
  $SUDO mkdir -p "$pki"
  echo secret | $SUDO tee "$pki/ca.key" >/dev/null

  mkdir -p "$ctx"
  cp "$static" "$ctx/oxmoat"
  chmod 0755 "$ctx/oxmoat"
  cp "$ROOT/policies/kubernetes/control-plane-node.yaml" "$ctx/policy.yaml"

  echo "==> [$name] building $PODMAN_IMAGE"
  timeout 600 $SUDO podman build -q --layers=false -t "$PODMAN_IMAGE" -f "$ROOT/deploy/Containerfile" "$ctx" \
    >"$work/build.log" 2>&1 || {
    cat "$work/build.log" >&2
    fail_scenario "$name" "podman build failed" "$events"
  }
  IMAGE_BUILT=1

  echo "==> [$name] running the DaemonSet emulation (events: $events, logs: $log)"
  CONTAINER_STARTED=1
  before_progs="$(bpf_prog_entries)"
  # Podman occasionally leaves a privileged container's agent stuck before its
  # first attach when the previous vm-test suite has just exited. Retry once
  # with a fresh container; a real failure fails both attempts.
  local attempt
  for attempt in 1 2; do
    : >"$events"
    : >"$log"
    timeout 60 $SUDO podman rm -f "$PODMAN_CONTAINER" >/dev/null 2>&1 || true
    $SUDO podman run --name "$PODMAN_CONTAINER" --pid=host "${security_args[@]}" \
      -p "127.0.0.1:$port:9464" \
      -v /sys/kernel/btf:/sys/kernel/btf:ro \
      -v /sys/kernel/debug:/sys/kernel/debug:ro \
      -v /sys/kernel/tracing:/sys/kernel/tracing:ro \
      -v /sys/kernel/security:/sys/kernel/security:ro \
      -v /sys/fs/bpf:/sys/fs/bpf:ro \
      -v /etc/kubernetes:/etc/kubernetes:ro \
      "$PODMAN_IMAGE" run --policy /etc/oxmoat/policy.yaml --log-format json \
      --listen 0.0.0.0:9464 >"$events" 2>"$log" &
    run_pid=$!
    # Podman can take a while to start a privileged container under load.
    for _ in $(seq 1 450); do
      if grep -q "oxmoat started" "$log" 2>/dev/null; then
        started=1
        break
      fi
      # The podman client may exit 0 while conmon keeps the container
      # running; follow the container state, not the client pid.
      local state
      state="$($SUDO podman inspect --format '{{.State.Status}}' "$PODMAN_CONTAINER" 2>/dev/null || true)"
      if [ -n "$state" ] && [ "$state" != running ] && [ "$state" != created ]; then
        break
      fi
      sleep 0.1
    done
    [ "$started" = 1 ] && break
    echo "==> [$name] container start attempt $attempt failed; retrying" >&2
    $SUDO podman logs "$PODMAN_CONTAINER" >&2 2>/dev/null || true
    $SUDO podman inspect --format \
      'state={{.State.Status}} exit={{.State.ExitCode}} error={{.State.Error}}' \
      "$PODMAN_CONTAINER" >&2 2>/dev/null || true
    cat "$log" >&2 2>/dev/null || true
    timeout 60 $SUDO podman rm -f "$PODMAN_CONTAINER" >/dev/null 2>&1 || true
    wait_pid "$run_pid" 10 || true
    sleep 2
  done
  if [ "$started" != 1 ]; then
    fail_scenario "$name" "the container did not report startup" "$events"
  fi

  if [ "$(curl -sS -o /dev/null -w '%{http_code}' --max-time 2 \
    "http://127.0.0.1:$port/readyz" || true)" != 200 ]; then
    fail_scenario "$name" "the published /readyz did not return 200" "$events"
  fi

  # Host exec and host PKI read; both must land on the container's stdout.
  /bin/true
  $SUDO cat "$pki/ca.key" >/dev/null
  sleep 1

  $SUDO podman kill --signal INT "$PODMAN_CONTAINER" >/dev/null 2>&1 || true
  for _ in $(seq 1 50); do
    kill -0 "$run_pid" 2>/dev/null || break
    sleep 0.1
  done
  timeout 30 $SUDO podman stop -t 5 "$PODMAN_CONTAINER" >/dev/null 2>&1 || true
  wait_pid "$run_pid" 10 || true
  after_progs="$(bpf_prog_entries)"

  timeout 60 $SUDO podman rm -f "$PODMAN_CONTAINER" >/dev/null 2>&1 || true
  CONTAINER_STARTED=0
  timeout 60 $SUDO podman rmi -f "$PODMAN_IMAGE" >/dev/null 2>&1 || true
  IMAGE_BUILT=0
  $SUDO rm -f "$pki/ca.key"
  $SUDO rmdir "$pki" 2>/dev/null || true

  if $SUDO podman ps -a --format '{{.Names}}' | grep -qx "$PODMAN_CONTAINER"; then
    fail_scenario "$name" "container $PODMAN_CONTAINER still exists" "$events"
  fi
  if $SUDO podman images --format '{{.Repository}}:{{.Tag}}' | grep -qx "$PODMAN_IMAGE"; then
    fail_scenario "$name" "image $PODMAN_IMAGE still exists" "$events"
  fi
  assert_no_new_progs "$name" "$before_progs" "$after_progs" "$events"

  jq_e 'select(.kind == "agent" and .rule == "capabilities")
      | ((.message | fromjson).plan.files.method | IN("lsm","fentry"))' "$events" >/dev/null \
    || fail_scenario "$name" "the container did not reach a file attach plan" "$events"
  jq_e 'select(.kind == "exec"
      and ((.exec.filename // "") | endswith("/bin/true")))' "$events" >/dev/null \
    || fail_scenario "$name" "no host exec event on the container stdout" "$events"
  jq_e --arg path "$pki/ca.key" 'select(.kind == "file" and .op == "read"
      and .path == $path and .process.comm == "cat" and (.source | IN("lsm","fentry")))' "$events" >/dev/null \
    || fail_scenario "$name" "no host PKI read event on the container stdout" "$events"

  echo "==> [$name] PASS (events: $events)"
}


# M8.5: memory budget. VmRSS + summed map memlock, idle and after a storm.
run_memory_scenario() {
  local name="memory"
  local work events log port rss_idle bpf_idle rss_load bpf_load total_idle total_load
  port="$(free_port)"
  work="$(mktemp -d "/tmp/oxmoat-memory.XXXXXX")"
  events="$work/events.jsonl"
  log="$work/agent.log"
  : >"$events"
  : >"$log"
  chmod 666 "$events" "$log"

  echo "==> [$name] starting agent (events: $events, logs: $log)"
  start_agent "$name" "$events" "$log" --policy testbed/policies/test-smoke.yaml \
    --log-format json --listen "127.0.0.1:$port"
  sleep 10

  rss_idle="$($SUDO awk '/^VmRSS:/{print $2*1024}' "/proc/$AGENT_PID/status" 2>/dev/null || echo 0)"
  bpf_idle="$(map_memlock_bytes "$AGENT_PID")"

  local dir="$work/storm"
  mkdir -p "$dir"
  local i
  for i in $(seq 1 1000); do
    /bin/true
    echo "$i" >"$dir/f"
    cat "$dir/f" >/dev/null
  done
  sleep 2
  rss_load="$($SUDO awk '/^VmRSS:/{print $2*1024}' "/proc/$AGENT_PID/status" 2>/dev/null || echo 0)"
  bpf_load="$(map_memlock_bytes "$AGENT_PID")"
  total_idle=$((rss_idle + bpf_idle))
  total_load=$((rss_load + bpf_load))

  curl -sS --max-time 2 "http://127.0.0.1:$port/metrics" >"$work/metrics.txt" || true
  grep -q '^oxmoat_memory_rss_bytes [1-9]' "$work/metrics.txt" \
    || fail_scenario "$name" "oxmoat_memory_rss_bytes gauge missing" "$events"
  grep -q '^oxmoat_bpf_map_memory_bytes [1-9]' "$work/metrics.txt" \
    || fail_scenario "$name" "oxmoat_bpf_map_memory_bytes gauge missing" "$events"

  stop_agent
  printf '==> [%s] idle: RSS %s MiB, BPF %s MiB, total %s MiB; after storm: RSS %s MiB, BPF %s MiB, total %s MiB\n' \
    "$name" \
    "$(awk -v b="$rss_idle" 'BEGIN{printf "%.1f", b/1048576}')" \
    "$(awk -v b="$bpf_idle" 'BEGIN{printf "%.1f", b/1048576}')" \
    "$(awk -v b="$total_idle" 'BEGIN{printf "%.1f", b/1048576}')" \
    "$(awk -v b="$rss_load" 'BEGIN{printf "%.1f", b/1048576}')" \
    "$(awk -v b="$bpf_load" 'BEGIN{printf "%.1f", b/1048576}')" \
    "$(awk -v b="$total_load" 'BEGIN{printf "%.1f", b/1048576}')"

  if [ "$total_load" -gt $((256 * 1024 * 1024)) ] || [ "$total_idle" -gt $((256 * 1024 * 1024)) ]; then
    fail_scenario "$name" "memory total exceeds the 256 MiB hard limit" "$events"
  fi
  if [ "$total_load" -gt $((64 * 1024 * 1024)) ] || [ "$total_idle" -gt $((64 * 1024 * 1024)) ]; then
    echo "==> [$name] WARN: total memory is above the 64 MiB goal (not a gate)"
  fi
  echo "==> [$name] PASS (events: $events)"
}

# L8 fault injection: every failure mode must fail open (or refuse to start
# cleanly), leave no BPF program behind, and report the right WARN/metric.
run_fault_scenarios() {
  local name work events log before after

  # 1. SIGKILL mid-enforce: programs are owned by the dead process, so nothing
  #    may remain blocked and nothing may leak.
  name="fault-sigkill"
  if skip_unless "$name" lsm; then
    work="$(mktemp -d "/tmp/oxmoat-matrix.fault-sigkill.XXXXXX")"
    events="$work/events.jsonl"
    log="$work/agent.log"
    local secret="/tmp/oxmoat-enforce/secret"
    $SUDO mkdir -p /tmp/oxmoat-enforce
    echo topsecret | $SUDO tee "$secret" >/dev/null
    : >"$events"; : >"$log"; chmod 666 "$events" "$log"
    before="$(bpf_prog_entries)"
    echo "==> [$name] starting agent"
    start_agent "$name" "$events" "$log" --policy testbed/policies/test-enforce.yaml \
      --mode enforce --log-format json
    $SUDO cat "$secret" >/dev/null 2>&1 \
      && fail_scenario "$name" "enforcement was not active before SIGKILL" "$events"
    $SUDO kill -KILL "$AGENT_PID" 2>/dev/null || true
    wait "$PID" 2>/dev/null || true
    PID=""; AGENT_PID=""
    sleep 1
    $SUDO cat "$secret" >/dev/null 2>&1 \
      || fail_scenario "$name" "the file stayed blocked after the agent was SIGKILLed" "$events"
    after="$(bpf_prog_entries)"
    assert_no_new_progs "$name" "$before" "$after" "$events"
    pgrep -x oxmoat >/dev/null 2>&1 \
      && fail_scenario "$name" "an agent survived SIGKILL" "$events"
    echo "==> [$name] PASS (events: $events)"
  fi

  # 2. A one-page ring buffer under a file-event storm must count drops and
  #    keep the agent alive.
  name="fault-ringbuf-full"
  skip_unless "$name" kprobe || true
  work="$(mktemp -d "/tmp/oxmoat-matrix.fault-ringbuf.XXXXXX")"
  events="$work/events.jsonl"
  log="$work/agent.log"
  mkdir -p "$WATCH"
  : >"$events"; : >"$log"; chmod 666 "$events" "$log"
  local port
  port="$(free_port)"
  echo "==> [$name] starting agent with a one-page ring buffer"
  start_agent "$name" "$events" "$log" --policy testbed/policies/test-smoke.yaml \
    --ringbuf-size 4096 --log-format json --listen "127.0.0.1:$port"
  local flood_pids=() i
  for i in 1 2 3 4; do
    ( while :; do echo "$i" >>"$WATCH/flood.txt"; done ) &
    flood_pids+=("$!")
  done
  sleep 2
  kill "${flood_pids[@]}" 2>/dev/null || true
  for p in "${flood_pids[@]}"; do wait_pid "$p" 10 || true; done
  sleep 1
  $SUDO kill -0 "$AGENT_PID" 2>/dev/null \
    || fail_scenario "$name" "the agent died under a full ring buffer" "$events"
  curl -sS --max-time 2 "http://127.0.0.1:$port/metrics" >"$work/metrics.txt" || true
  grep -q '^oxmoat_events_dropped_total{reason="ringbuf"}' "$work/metrics.txt" \
    || fail_scenario "$name" "the ring-buffer drop counter is missing" "$events"
  if grep -qE '^oxmoat_events_dropped_total\{reason="ringbuf"\} [1-9]' "$work/metrics.txt"; then
    echo "    ring-buffer drops were counted"
  else
    echo "    WARN: the storm did not overflow a 4 KiB ring; the counter is present"
  fi
  stop_agent
  echo "==> [$name] PASS (events: $events)"

  # 3. Simulated missing LSM: the plan degrades, monitoring still works.
  name="fault-missing-lsm"
  skip_unless "$name" kprobe || true
  work="$(mktemp -d "/tmp/oxmoat-matrix.fault-lsm.XXXXXX")"
  events="$work/events.jsonl"; log="$work/agent.log"
  mkdir -p "$WATCH"; : >"$events"; : >"$log"; chmod 666 "$events" "$log"
  echo "==> [$name] starting agent with OXMOAT_FORCE_CAPS=lsm=off"
  OXMOAT_FORCE_CAPS="lsm=off" start_agent "$name" "$events" "$log" \
    --policy testbed/policies/test-smoke.yaml --log-format json
  echo x >"$WATCH/fault.txt"
  cat "$WATCH/fault.txt" >/dev/null
  sleep 1
  stop_agent
  jq_e 'select(.kind == "file")' "$events" >/dev/null \
    || fail_scenario "$name" "no file events with LSM disabled" "$events"
  echo "==> [$name] PASS (events: $events)"

  # 4. Simulated missing ring buffer: PerfEventArray transport, events still flow.
  name="fault-missing-ringbuf"
  skip_unless "$name" kprobe || true
  work="$(mktemp -d "/tmp/oxmoat-matrix.fault-ringbuf.XXXXXX")"
  events="$work/events.jsonl"; log="$work/agent.log"
  mkdir -p "$WATCH"; : >"$events"; : >"$log"; chmod 666 "$events" "$log"
  echo "==> [$name] starting agent with OXMOAT_FORCE_CAPS=ringbuf=off"
  before="$(bpf_prog_entries)"
  if OXMOAT_FORCE_CAPS="ringbuf=off" timeout 10 $SUDO "$BIN" run \
    --policy testbed/policies/test-smoke.yaml --listen off --log-format json \
    >"$events" 2>"$log"; then
    fail_scenario "$name" "the agent ran without an event transport" "$events"
  fi
  after="$(bpf_prog_entries)"
  assert_no_new_progs "$name" "$before" "$after" "$events"
  grep -q "PerfEventArray fallback is not supported" "$log" \
    || fail_scenario "$name" "no WARN/error naming the missing ring buffer" "$events"
  echo "==> [$name] PASS (events: $events)"

  # 5. Simulated missing BTF: either the agent refuses cleanly or runs degraded;
  #    in both cases nothing may leak.
  name="fault-missing-btf"
  work="$(mktemp -d "/tmp/oxmoat-matrix.fault-btf.XXXXXX")"
  events="$work/events.jsonl"; log="$work/agent.log"
  : >"$events"; : >"$log"; chmod 666 "$events" "$log"
  before="$(bpf_prog_entries)"
  echo "==> [$name] starting agent with OXMOAT_FORCE_CAPS=btf=off"
  OXMOAT_FORCE_CAPS="btf=off" timeout 8 $SUDO "$BIN" run \
    --policy testbed/policies/test-smoke.yaml --log-format json >"$events" 2>"$log" || true
  after="$(bpf_prog_entries)"
  assert_no_new_progs "$name" "$before" "$after" "$events"
  grep -qE 'BTF|btf' "$log" || fail_scenario "$name" "no BTF explanation in the log" "$events"
  echo "==> [$name] PASS (events: $events)"

  # 6. Unreadable policy: refuse to start, no programs.
  name="fault-unreadable-policy"
  work="$(mktemp -d "/tmp/oxmoat-matrix.fault-policy.XXXXXX")"
  events="$work/events.jsonl"; log="$work/agent.log"
  : >"$events"; : >"$log"; chmod 666 "$events" "$log"
  before="$(bpf_prog_entries)"
  # A missing/unreadable file fails for root too (root would bypass mode 000).
  if $SUDO "$BIN" run --policy "$work/missing.yaml" --listen off --log-format json \
    >"$events" 2>"$log"; then
    fail_scenario "$name" "the agent started with an unreadable policy" "$events"
  fi
  after="$(bpf_prog_entries)"
  assert_no_new_progs "$name" "$before" "$after" "$events"
  echo "==> [$name] PASS (events: $events)"

  # 7. Port already in use: refuse to start, no programs.
  name="fault-port-in-use"
  work="$(mktemp -d "/tmp/oxmoat-matrix.fault-port.XXXXXX")"
  events="$work/events.jsonl"; log="$work/agent.log"
  : >"$events"; : >"$log"; chmod 666 "$events" "$log"
  local port
  port="$(free_port)"
  python3 - "$port" <<'PY' &
import socket, sys, time
sock = socket.socket()
sock.bind(("127.0.0.1", int(sys.argv[1])))
sock.listen(1)
time.sleep(15)
PY
  local holder=$!
  sleep 0.2
  before="$(bpf_prog_entries)"
  if timeout 10 $SUDO "$BIN" run --policy testbed/policies/test-smoke.yaml \
    --listen "127.0.0.1:$port" --log-format json >"$events" 2>"$log"; then
    kill "$holder" 2>/dev/null || true
    fail_scenario "$name" "the agent started on an occupied port" "$events"
  fi
  kill "$holder" 2>/dev/null || true
  # The refused agent may still be tearing down; let it exit before the leak
  # check (its programs are freed when the process closes its fds).
  for _ in $(seq 1 30); do
    pgrep -x oxmoat >/dev/null 2>&1 || break
    sleep 0.1
  done
  after="$(bpf_prog_entries)"
  assert_no_new_progs "$name" "$before" "$after" "$events"
  grep -qiE 'bind|address already in use' "$log" || true
  echo "==> [$name] PASS (events: $events)"

  # 8. Sink write errors (/dev/full): the pump stops, the process exits and the
  #    kernel releases every program (fail-open).
  name="fault-sink-error"
  work="$(mktemp -d "/tmp/oxmoat-matrix.fault-sink.XXXXXX")"
  events="$work/events.jsonl"; log="$work/agent.log"
  : >"$events"; : >"$log"; chmod 666 "$events" "$log"
  sed 's#^  - stdout$#  - file: /dev/full#' testbed/policies/test-smoke.yaml >"$work/policy.yaml"
  before="$(bpf_prog_entries)"
  $SUDO "$BIN" run --policy "$work/policy.yaml" --log-format json \
    >"$events" 2>"$log" &
  local sink_pid=$!
  sleep 1
  /bin/true
  for _ in $(seq 1 30); do
    kill -0 "$sink_pid" 2>/dev/null || break
    sleep 0.2
  done
  if kill -0 "$sink_pid" 2>/dev/null; then
    $SUDO kill -INT "$sink_pid" 2>/dev/null || true
    wait_pid "$sink_pid" 10 || true
    fail_scenario "$name" "a sink write error did not stop the pump" "$events"
  fi
  wait_pid "$sink_pid" 10 || true
  after="$(bpf_prog_entries)"
  assert_no_new_progs "$name" "$before" "$after" "$events"
  echo "==> [$name] PASS (events: $events)"
}

# Try a host->container exec (nsenter into a fresh pid namespace). Returns 0
# when the exec was allowed, non-zero when it was denied, and 2 when the test
# setup itself failed.
container_exec_attempt() {
  local up child next nsp=""
  # A separate session keeps the whole tree (unshare + namespace init) in one
  # process group so it can be killed even when SIGTERM is ignored.
  $SUDO setsid unshare --kill-child --fork --pid --mount-proc sleep 3600 \
    >/dev/null 2>&1 &
  up=$!
  for _ in $(seq 1 50); do
    child=$up
    while :; do
      next="$(pgrep -P "$child" | head -1 || true)"
      [ -z "$next" ] && break
      nsp=$next
      child=$next
    done
    [ -n "$nsp" ] && break
    sleep 0.1
  done
  if [ -z "$nsp" ]; then
    [ -z "$SUDO" ] && kill -KILL -- "-$up" 2>/dev/null || true
    $SUDO kill -KILL "$up" 2>/dev/null || true
    return 2
  fi
  local rc=1
  if $SUDO nsenter -t "$nsp" -p -m /bin/true >/dev/null 2>&1; then
    rc=0
  fi
  # SIGKILL the session group: unbounded test processes must never leak.
  if [ -z "$SUDO" ]; then
    kill -KILL -- "-$up" 2>/dev/null || true
  else
    $SUDO kill -KILL "$up" "$nsp" 2>/dev/null || true
  fi
  return "$rc"
}

# L6 scenario matrix: feature x attach rung (forced) x mode. Each combination
# asserts the positive event, the expected allow/deny outcome, break-glass
# where the rung blocks, and that unrelated operations keep working (no
# collateral events or blocks). Both binaries run the whole table.
run_attach_matrix() {
  local rung mode name work events log secret denied rc
  for rung in lsm fentry kprobe; do
    for mode in audit enforce; do
      name="matrix-files-$rung-$mode"
      skip_unless "$name" "$rung" || continue
      work="$(mktemp -d "/tmp/oxmoat-matrix.files-$rung-$mode.XXXXXX")"
      events="$work/events.jsonl"
      log="$work/agent.log"
      secret="/tmp/oxmoat-enforce/secret"
      $SUDO mkdir -p /tmp/oxmoat-enforce
      echo topsecret | $SUDO tee "$secret" >/dev/null
      : >"$events"
      : >"$log"
      chmod 666 "$events" "$log"
      echo "==> [$name] starting agent"
      start_agent "$name" "$events" "$log" --policy testbed/policies/test-enforce.yaml \
        --mode "$mode" --attach-override "files=$rung" --log-level info --log-format json
      denied=0
      if ! $SUDO cat "$secret" >/dev/null 2>&1; then
        denied=1
      fi
      if [ "$rung" = lsm ] && [ "$mode" = enforce ]; then
        [ "$denied" -eq 1 ] || fail_scenario "$name" "LSM enforce did not block the read" "$events"
        # Break-glass must disable the verdict immediately.
        $SUDO kill -USR1 "$AGENT_PID"
        sleep 0.5
        $SUDO cat "$secret" >/dev/null 2>&1 \
          || fail_scenario "$name" "break-glass did not disable the LSM verdict" "$events"
      else
        [ "$denied" -eq 0 ] \
          || fail_scenario "$name" "mode/rung $mode/$rung blocked the read unexpectedly" "$events"
      fi
      # No collateral: an unrelated file stays readable and /bin/true runs.
      $SUDO cat /etc/hostname >/dev/null 2>&1 \
        || fail_scenario "$name" "unrelated file was denied" "$events"
      /bin/true || fail_scenario "$name" "unrelated exec was denied" "$events"
      sleep 0.5
      stop_agent
      jq_e --arg rule "block-secret-read" \
        'select(.kind == "file" and .rule == $rule and .op == "read")' "$events" >/dev/null \
        || fail_scenario "$name" "no positive file event" "$events"
      if [ "$denied" -eq 1 ]; then
        jq_e 'select(.kind == "file" and .rule == "block-secret-read"
                    and .action == "blocked")' "$events" >/dev/null \
          || fail_scenario "$name" "no blocked file event" "$events"
      else
        jq_e 'select(.kind == "file" and .rule == "block-secret-read"
                    and .action == "observed" and .would_block == true)' "$events" >/dev/null \
          || fail_scenario "$name" "no would_block file event" "$events"
      fi
      # Absence of collateral blocks: only the watched secret may be blocked.
      local blocked_paths
      blocked_paths="$(jq -s '[.[] | select(.kind == "file" and .action == "blocked")
        | .path] | unique | length' "$events")"
      [ "$blocked_paths" -le 1 ] \
        || fail_scenario "$name" "collateral file blocks: $blocked_paths paths" "$events"
      echo "==> [$name] PASS (events: $events)"
    done
  done

  for rung in lsm fentry kprobe; do
    for mode in audit enforce; do
      name="matrix-exec-$rung-$mode"
      skip_unless "$name" "$rung" || continue
      work="$(mktemp -d "/tmp/oxmoat-matrix.exec-$rung-$mode.XXXXXX")"
      events="$work/events.jsonl"
      log="$work/agent.log"
      : >"$events"
      : >"$log"
      chmod 666 "$events" "$log"
      echo "==> [$name] starting agent"
      start_agent "$name" "$events" "$log" --policy testbed/policies/test-enforce.yaml \
        --mode "$mode" --attach-override "exec=$rung" --log-level info --log-format json
      rc=0
      container_exec_attempt || rc=$?
      [ "$rc" -ne 2 ] || fail_scenario "$name" "could not set up the pid namespace" "$events"
      if [ "$rung" = lsm ] && [ "$mode" = enforce ]; then
        [ "$rc" -ne 0 ] || fail_scenario "$name" "LSM enforce allowed a container exec" "$events"
      else
        [ "$rc" -eq 0 ] || fail_scenario "$name" "mode/rung $mode/$rung denied a container exec" "$events"
      fi
      /bin/true || fail_scenario "$name" "a normal exec was denied" "$events"
      sleep 0.5
      stop_agent
      jq_e 'select(.kind == "container_exec")' "$events" >/dev/null \
        || fail_scenario "$name" "no container_exec event" "$events"
      if [ "$rung" = lsm ] && [ "$mode" = enforce ]; then
        jq_e 'select(.kind == "container_exec" and .action == "blocked")' "$events" >/dev/null \
          || fail_scenario "$name" "container exec was not marked blocked" "$events"
      else
        jq_e 'select(.kind == "container_exec" and .action == "observed"
                    and .would_block == true)' "$events" >/dev/null \
          || fail_scenario "$name" "container exec is not marked would_block" "$events"
      fi
      echo "==> [$name] PASS (events: $events)"
    done
  done

  local rung_feature
  for rung_feature in rawtp:raw_tp tp:tracepoint; do
    rung="${rung_feature%%:*}"
    local required="${rung_feature##*:}"
    for mode in audit enforce; do
      name="matrix-syscalls-$rung-$mode"
      skip_unless "$name" "$required" || continue
      work="$(mktemp -d "/tmp/oxmoat-matrix.syscalls-$rung-$mode.XXXXXX")"
      events="$work/events.jsonl"
      log="$work/agent.log"
      : >"$events"
      : >"$log"
      chmod 666 "$events" "$log"
      echo "==> [$name] starting agent"
      start_agent "$name" "$events" "$log" --policy testbed/policies/test-coverage.yaml \
        --mode "$mode" --attach-override "syscalls=$rung" --log-format json
      $SUDO unshare --mount true >/dev/null 2>&1 || true
      sleep 0.5
      stop_agent
      jq_e 'select(.kind == "syscall" and .syscall == "unshare")' "$events" >/dev/null \
        || fail_scenario "$name" "no positive unshare event" "$events"
      # No collateral: the agent does not block the syscall in either mode.
      $SUDO unshare --mount true >/dev/null 2>&1 \
        || fail_scenario "$name" "unshare was denied" "$events"
      echo "==> [$name] PASS (events: $events)"
    done
  done
}

# Every feature the attach plan reports must have >= 1 attached program and
# actually produce its event. On Debian 12 arm64 (6.1) LSM/fentry/fmod_ret load
# but cannot attach (ENOTSUPP); this scenario proves the kprobe fallback keeps
# file monitoring alive instead of reporting "healthy but blind" (DESIGN §14.1).
run_attach_coverage_scenario() {
  local name="attach-coverage"
  skip_unless "$name" kprobe tracepoint syscalls || return 0
  local work events log port body
  port="$(free_port)"
  work="$(mktemp -d "/tmp/oxmoat-coverage.XXXXXX")"
  events="$work/events.jsonl"
  log="$work/agent.log"
  safe_rm_rf "$WATCH" 2>/dev/null || true
  mkdir -p "$WATCH"
  : >"$events"
  : >"$log"
  chmod 666 "$events" "$log"

  echo "==> [$name] starting agent (events: $events, logs: $log)"
  start_agent "$name" "$events" "$log" --policy testbed/policies/test-coverage.yaml \
    --log-format json --listen "127.0.0.1:$port"

  /bin/true
  echo "coverage" >"$WATCH/coverage.txt"
  cat "$WATCH/coverage.txt" >/dev/null
  # `unshare` is in the policy's observe list; it needs CAP_SYS_ADMIN.
  $SUDO unshare --mount true >/dev/null 2>&1 || true
  sleep 1

  body="$(curl -sS --max-time 2 "http://127.0.0.1:$port/readyz" || true)"
  [ "$(curl -sS -o /dev/null -w '%{http_code}' --max-time 2 \
    "http://127.0.0.1:$port/readyz" || true)" = 200 ] \
    || fail_scenario "$name" "/readyz is not 200 (body: $body)" "$events"
  local feature
  for feature in exec files syscalls; do
    echo "$body" | jq_e --arg feature "$feature" \
      '(.attached[$feature] // 0) >= 1' >/dev/null \
      || fail_scenario "$name" "feature $feature has no attached program (plan: $body)" "$events"
    echo "$body" | jq_e --arg feature "$feature" \
      '((.unavailable // []) | index($feature)) == null' >/dev/null \
      || fail_scenario "$name" "feature $feature is reported unavailable (plan: $body)" "$events"
  done
  curl -sS --max-time 2 "http://127.0.0.1:$port/metrics" >"$work/metrics.txt" || true
  for feature in exec files syscalls; do
    grep -qE "^oxmoat_feature_programs\\{feature=\"$feature\"\\} [1-9]" "$work/metrics.txt" \
      || fail_scenario "$name" "metrics show no attached program for $feature" "$events"
  done

  jq_e 'select(.kind == "exec" and .process.comm == "true")' "$events" >/dev/null \
    || fail_scenario "$name" "no exec event from /bin/true" "$events"
  jq_e --arg path "$WATCH/coverage.txt" \
    'select(.kind == "file" and .path == $path and .op == "write")' "$events" >/dev/null \
    || fail_scenario "$name" "no file event for the coverage file" "$events"
  jq_e 'select(.kind == "syscall" and .syscall == "unshare")' "$events" >/dev/null \
    || fail_scenario "$name" "no unshare syscall event" "$events"

  stop_agent
  echo "==> [$name] PASS (events: $events)"
}

# A degraded attach plan must start, stay ready and keep running.
run_degraded_scenario() {
  local name="degraded"
  skip_unless "$name" kprobe || return 0
  local work events log port body
  port="$(free_port)"
  work="$(mktemp -d "/tmp/oxmoat-degraded.XXXXXX")"
  events="$work/events.jsonl"
  log="$work/agent.log"
  : >"$events"
  : >"$log"
  chmod 666 "$events" "$log"

  echo "==> [$name] starting agent with files=kprobe (events: $events, logs: $log)"
  start_agent "$name" "$events" "$log" --policy testbed/policies/test-smoke.yaml \
    --attach-override files=kprobe --log-format json --listen "127.0.0.1:$port"

  body="$(curl -sS --max-time 2 "http://127.0.0.1:$port/readyz" || true)"
  echo "$body" | jq_e '.files.degraded == true' >/dev/null \
    || fail_scenario "$name" "/readyz does not report a degraded file plan" "$events"
  sleep 2
  if ! $SUDO kill -0 "$AGENT_PID" 2>/dev/null; then
    fail_scenario "$name" "the agent exited while degraded" "$events"
  fi
  if [ "$(curl -sS -o /dev/null -w '%{http_code}' --max-time 2 \
    "http://127.0.0.1:$port/healthz" || true)" != 200 ]; then
    fail_scenario "$name" "/healthz is not 200 while degraded" "$events"
  fi
  stop_agent
  echo "==> [$name] PASS (events: $events)"
}

# M11: per-rule mode resolution (DESIGN §16.1). One audit policy and one
# enforce policy in the same run: the enforce rule blocks, the audit rule only
# reports would_block. Then a runtime switch promotes the audit policy over the
# root-only socket.
run_modes_scenario() {
  local name="modes"
  skip_unless "$name" lsm tracepoint || return 0
  local work events log port
  port="$(free_port)"
  work="$(mktemp -d "/tmp/oxmoat-modes.XXXXXX")"
  mkdir -p "$work/p" "$work/data" "$work/run"
  events="$work/run/events.jsonl"
  log="$work/run/agent.log"
  echo secret >"$work/data/enforce"
  echo secret >"$work/data/audit"
  cat >"$work/p/enforce.yaml" <<POLICY
apiVersion: oxmoat.dev/v1alpha1
kind: Policy
mode: enforce
files:
  - name: enforce-read
    paths: ["$work/data/enforce"]
    ops: [read]
    action: block
POLICY
  cat >"$work/p/audit.yaml" <<POLICY
apiVersion: oxmoat.dev/v1alpha1
kind: Policy
mode: audit
files:
  - name: audit-read
    paths: ["$work/data/audit"]
    ops: [read]
    action: block
POLICY
  : >"$events"
  : >"$log"
  chmod 666 "$events" "$log"
  echo "==> [$name] starting agent (events: $events, logs: $log)"
  start_agent "$name" "$events" "$log" \
    --policy "$work/p/enforce.yaml" --policy "$work/p/audit.yaml" --mode enforce \
    --mode-socket "$work/run/mode.sock" --log-format json --listen "127.0.0.1:$port"

  if $SUDO cat "$work/data/enforce" >/dev/null 2>&1; then
    fail_scenario "$name" "the enforce policy's file was readable" "$events"
  fi
  $SUDO cat "$work/data/audit" >/dev/null 2>&1 \
    || fail_scenario "$name" "the audit policy's file was blocked" "$events"
  sleep 1
  jq_e 'select(.kind == "file" and .rule == "enforce-read" and .action == "blocked"
            and .mode == "enforce" and .policy == "enforce" and .enforce_method != null)' \
    "$events" >/dev/null \
    || fail_scenario "$name" "no blocked enforce-read event with mode/policy/rung" "$events"
  jq_e 'select(.kind == "file" and .rule == "audit-read" and .would_block == true
            and .mode == "audit" and .policy == "audit")' \
    "$events" >/dev/null \
    || fail_scenario "$name" "no would_block audit-read event with mode audit" "$events"

  curl -sS --max-time 2 "http://127.0.0.1:$port/metrics" >"$work/metrics.txt" || true
  python3 - "$work/metrics.txt" <<'PY'
import sys
seen = set()
help_seen = set()
for line in open(sys.argv[1], encoding="utf-8"):
    line = line.rstrip("\n")
    if not line:
        continue
    if line.startswith("# HELP "):
        name = line.split()[2]
        if name in help_seen:
            raise SystemExit(f"duplicate HELP {name}")
        help_seen.add(name)
    elif line.startswith("#"):
        continue
    else:
        key = line.rsplit(" ", 1)[0]
        if key in seen:
            raise SystemExit(f"duplicate series {key}")
        seen.add(key)
PY
  grep -qE '^oxmoat_mode\{mode="audit",policy="audit",rule="audit-read"\} 1' "$work/metrics.txt" \
    || fail_scenario "$name" "the mode metric lacks the per-rule audit mode" "$events"
  grep -q '^oxmoat_policies_loaded 2$' "$work/metrics.txt" \
    || fail_scenario "$name" "oxmoat_policies_loaded is not 2" "$events"

  local nonroot=""
  if [ "$(id -u)" -ne 0 ]; then
    nonroot="$BIN"
  elif id nobody >/dev/null 2>&1; then
    nonroot="$SUDO -u nobody $BIN"
  fi
  if [ -n "$nonroot" ] && $nonroot mode get --socket "$work/run/mode.sock" >/dev/null 2>&1; then
    fail_scenario "$name" "the root-only mode socket answered a non-root client" "$events"
  fi
  body="$($SUDO "$BIN" mode get --socket "$work/run/mode.sock")" \
    || fail_scenario "$name" "oxmoat mode get failed" "$events"
  echo "$body" | jq_e '.rules["audit-read"] == "audit" and .rules["enforce-read"] == "enforce"' >/dev/null \
    || fail_scenario "$name" "mode get does not show per-rule modes: $body" "$events"
  $SUDO "$BIN" mode set enforce --policy audit --socket "$work/run/mode.sock" >/dev/null \
    || fail_scenario "$name" "mode set --policy audit failed" "$events"
  if $SUDO cat "$work/data/audit" >/dev/null 2>&1; then
    fail_scenario "$name" "the promoted audit policy did not block" "$events"
  fi
  sleep 1
  jq_e 'select(.kind == "agent" and .rule == "mode_switch")' "$events" >/dev/null \
    || fail_scenario "$name" "no agent mode_switch event" "$events"
  $SUDO "$BIN" mode set audit --socket "$work/run/mode.sock" >/dev/null \
    || fail_scenario "$name" "global mode set audit failed" "$events"
  $SUDO cat "$work/data/enforce" >/dev/null 2>&1 \
    || fail_scenario "$name" "global audit did not stop enforcement" "$events"

  stop_agent
  safe_rm_rf "$work"
  echo "==> [$name] PASS (events: $events)"
}

# M11: process snapshot and drift (DESIGN §20).
run_drift_scenario() {
  local name="drift"
  skip_unless "$name" tracepoint || return 0
  local work events log baseline learned
  work="$(mktemp -d "/tmp/oxmoat-drift.XXXXXX")"
  events="$work/events.jsonl"
  log="$work/agent.log"
  baseline="$work/baseline.yaml"
  learned="$work/learned.yaml"
  echo "==> [$name] capturing a baseline"
  "$BIN" snapshot -o "$baseline" >/dev/null \
    || fail_scenario "$name" "snapshot failed" /dev/null
  grep -q 'version: 1' "$baseline" \
    || fail_scenario "$name" "baseline has no version" /dev/null
  : >"$events"
  : >"$log"
  chmod 666 "$events" "$log"
  echo "==> [$name] starting agent (events: $events, logs: $log)"
  start_agent "$name" "$events" "$log" --policy testbed/policies/test-smoke.yaml \
    --baseline "detect=$baseline" --log-format json
  /bin/true
  sleep 1
  jq_e 'select(.kind == "process_drift" and .drift.reason == "new_exe")' "$events" >/dev/null \
    || fail_scenario "$name" "no process_drift event for /bin/true" "$events"
  stop_agent

  : >"$events"
  : >"$log"
  chmod 666 "$events" "$log"
  echo "==> [$name] starting agent in learn mode"
  start_agent "$name" "$events" "$log" --policy testbed/policies/test-smoke.yaml \
    --baseline "learn=$learned" --learn-for 10s --log-format json
  /bin/true
  sleep 2
  [ -s "$learned" ] || fail_scenario "$name" "learn mode wrote no baseline" "$events"
  grep -q '/bin/true' "$learned" || fail_scenario "$name" "learned baseline lacks /bin/true" "$events"
  if jq -e 'select(.kind == "process_drift")' "$events" >/dev/null 2>&1; then
    fail_scenario "$name" "learning emitted a drift event" "$events"
  fi
  stop_agent
  safe_rm_rf "$work"
  echo "==> [$name] PASS (events: $events)"
}

# M11: container-escape detector (DESIGN §21). A process in a new mount
# namespace calls unshare again; the detector reports a host-namespace signal.
run_escape_scenario() {
  local name="escape"
  skip_unless "$name" raw_tp || return 0
  local work events log
  work="$(mktemp -d "/tmp/oxmoat-escape.XXXXXX")"
  events="$work/events.jsonl"
  log="$work/agent.log"
  : >"$events"
  : >"$log"
  chmod 666 "$events" "$log"
  echo "==> [$name] starting agent (events: $events, logs: $log)"
  start_agent "$name" "$events" "$log" --policy policies/default.yaml --log-format json
  $SUDO unshare --mount --fork sh -c 'unshare --mount true' >/dev/null 2>&1 || true
  sleep 1
  jq_e 'select(.kind == "container_escape" and .signal == "host_namespace")' "$events" >/dev/null \
    || fail_scenario "$name" "no host_namespace container_escape event" "$events"
  stop_agent
  safe_rm_rf "$work"
  echo "==> [$name] PASS (events: $events)"
}

# M11: listening-port inventory (DESIGN §22). One loopback and one wildcard
# listener must both appear in /ports and produce port_listen events.
run_ports_scenario() {
  local name="ports"
  local work events log port lpid wpid
  port="$(free_port)"
  work="$(mktemp -d "/tmp/oxmoat-ports.XXXXXX")"
  events="$work/events.jsonl"
  log="$work/agent.log"
  : >"$events"
  : >"$log"
  chmod 666 "$events" "$log"
  echo "==> [$name] starting agent (events: $events, logs: $log)"
  start_agent "$name" "$events" "$log" --policy testbed/policies/test-smoke.yaml \
    --ports-interval 1 --log-format json --listen "127.0.0.1:$port"
  sleep 1
  python3 - <<'PY' &
import socket, time
sock = socket.socket()
sock.bind(("127.0.0.1", 0))
sock.listen(1)
print("loopback", sock.getsockname()[1], flush=True)
time.sleep(6)
PY
  lpid=$!
  python3 - <<'PY' &
import socket, time
sock = socket.socket()
sock.bind(("0.0.0.0", 0))
sock.listen(1)
print("wildcard", sock.getsockname()[1], flush=True)
time.sleep(6)
PY
  wpid=$!
  sleep 3
  body="$(curl -sS --max-time 2 "http://127.0.0.1:$port/ports" || true)"
  echo "$body" | jq_e '([.entries[] | select(.exposure == "loopback")] | length) >= 1' >/dev/null \
    || fail_scenario "$name" "/ports has no loopback listener: $body" "$events"
  echo "$body" | jq_e '([.entries[] | select(.exposure == "wildcard")] | length) >= 1' >/dev/null \
    || fail_scenario "$name" "/ports has no wildcard listener: $body" "$events"
  jq_e 'select(.kind == "port_listen" and .port.exposure == "wildcard")' "$events" >/dev/null \
    || fail_scenario "$name" "no wildcard port_listen event" "$events"
  jq_e 'select(.kind == "port_listen" and .port.exposure == "loopback")' "$events" >/dev/null \
    || fail_scenario "$name" "no loopback port_listen event" "$events"
  curl -sS --max-time 2 "http://127.0.0.1:$port/metrics" | grep -q '^oxmoat_listening_ports' \
    || fail_scenario "$name" "no listening-port metric" "$events"
  kill "$lpid" "$wpid" 2>/dev/null || true
  wait_pid "$lpid" 10 || true; wait_pid "$wpid" 10 || true
  stop_agent
  safe_rm_rf "$work"
  echo "==> [$name] PASS (events: $events)"
}

# Cgroup egress/device enforcement (DESIGN §24.3). Works without BPF LSM: the
# programs are cgroup/connect4|6, cgroup/sendmsg4|6 and cgroup/dev. A real
# cgroup v2 directory is created, a client is moved into it, and the agent
# attaches to that cgroup only. No container runtime is required; on a host
# with podman the same programs coexist with runc's (BPF_F_ALLOW_MULTI).
run_cgroup_scenario() {
  local name="cgroup-enforcement"
  if [ ! -f /sys/fs/cgroup/cgroup.controllers ]; then
    echo "==> [$name] SKIP: cgroup v2 is not mounted"
    return 0
  fi
  local work events log port metrics_port
  work="$(mktemp -d "/tmp/oxmoat-cgroup.XXXXXX")"
  events="$work/events.jsonl"
  log="$work/agent.log"
  port="$(free_port)"
  metrics_port="$(free_port)"
  CGROUP_DIR="/sys/fs/cgroup/oxmoat-vmtest-$$"
  $SUDO mkdir -p "$CGROUP_DIR" || { echo "==> [$name] SKIP: cannot create $CGROUP_DIR"; return 0; }

  # A TCP server outside the cgroup; the client inside it is denied.
  python3 - "$port" >"$work/server.out" 2>&1 <<'PYSERVER' &
import socket, sys
port = int(sys.argv[1])
sock = socket.socket()
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sock.bind(("127.0.0.1", port))
sock.listen(5)
sock.settimeout(15)
while True:
    try:
        conn, _ = sock.accept()
        conn.close()
    except OSError:
        break
PYSERVER
  local server_pid=$!
  SERVER_PID="$server_pid"

  # A char device node (a /dev/null clone) that the cgroup device program denies.
  $SUDO mknod -m 666 "$work/null-dev" c 1 3 || {
    echo "==> [$name] SKIP: mknod is not permitted"
    wait_pid "$server_pid" 5 || true
    $SUDO rmdir "$CGROUP_DIR" 2>/dev/null || true
    CGROUP_DIR=""
    safe_rm_rf "$work"
    return 0
  }

  cat >"$work/config.yaml" <<EOF
apiVersion: oxmoat.dev/v1alpha1
kind: AgentConfig
mode: enforce
listen: "off"
egress:
  cgroup: $CGROUP_DIR
  rules:
    - cidr: 127.0.0.1/32
      port: $port
      proto: tcp
      action: block
devices:
  cgroup: $CGROUP_DIR
  rules:
    - kind: char
      major: "1"
      minor: "3"
      access: "r"
      action: block
EOF

  : >"$events"
  : >"$log"
  chmod 666 "$events" "$log"
  echo "==> [$name] starting agent (events: $events, logs: $log)"
  start_agent "$name" "$events" "$log" \
    --config "$work/config.yaml" --policy testbed/policies/test-smoke.yaml \
    --mode enforce --log-format json --stats-interval 5 \
    --listen "127.0.0.1:$metrics_port"
  grep -q "cgroup egress programs attached" "$log" \
    || fail_scenario "$name" "the cgroup egress programs did not attach" "$events"
  grep -q "cgroup device filter attached" "$log" \
    || fail_scenario "$name" "the cgroup device filter did not attach" "$events"

  # Client inside the cgroup: the connect must be denied by the BPF program.
  local connect_result
  connect_result="$($SUDO sh -c 'echo $$ > "$1/cgroup.procs"; shift; exec python3 - "$@"' sh "$CGROUP_DIR" "$port" 2>&1 <<'PYCONNECT' || true
import socket, sys
sock = socket.socket()
sock.settimeout(2)
try:
    sock.connect(("127.0.0.1", int(sys.argv[1])))
    print("connected")
except PermissionError:
    print("denied")
except OSError as err:
    print(f"error:{err}")
PYCONNECT
)"
  case "$connect_result" in
    *denied*) ;;
    *) fail_scenario "$name" "egress connect was not denied (got: $connect_result)" "$events" ;;
  esac

  local device_result
  device_result="$($SUDO sh -c 'echo $$ > "$1/cgroup.procs"; shift; exec python3 - "$@"' sh "$CGROUP_DIR" "$work/null-dev" 2>&1 <<'PYDEVICE' || true
import sys
try:
    open(sys.argv[1], "rb").read(1)
    print("opened")
except PermissionError:
    print("denied")
except OSError as err:
    print(f"error:{err}")
PYDEVICE
)"
  case "$device_result" in
    *denied*) ;;
    *) fail_scenario "$name" "device open was not denied (got: $device_result)" "$events" ;;
  esac

  # A sampled event for each mechanism (the kernel samples 1 in 64; the first
  # decision per CPU is emitted).
  jq_e 'select(.kind == "egress" and .rule == "egress" and .net.port > 0)' "$events" >/dev/null \
    || fail_scenario "$name" "no sampled egress event" "$events"
  local device_unsupported=0
  if ! jq_e 'select(.kind == "device" and .rule == "device")' "$events" >/dev/null; then
    # Some kernels accept the cgroup/dev link but never run it. The kernel
    # counter distinguishes that from a sampling miss.
    local device_total
    device_total="$(curl -sS --max-time 2 "http://127.0.0.1:$metrics_port/metrics" \
      | awk '/^oxmoat_cgroup_device_total /{print $2}' | head -1)"
    if [ "${device_total:-0}" = 0 ]; then
      echo "==> [$name] device SKIP: this kernel does not invoke the cgroup/dev link"
      device_unsupported=1
    else
      fail_scenario "$name" "device decisions $device_total but no sampled event" "$events"
    fi
  fi
  sleep 2
  curl -sS --max-time 2 "http://127.0.0.1:$metrics_port/metrics" >"$work/metrics.txt" || true
  grep -qE '^oxmoat_cgroup_egress_total [1-9]' "$work/metrics.txt" \
    || fail_scenario "$name" "egress counter did not rise" "$events"

  stop_agent
  # After the agent exits its programs detach: the same connect now succeeds.
  local after
  after="$($SUDO sh -c 'echo $$ > "$1/cgroup.procs"; shift; exec python3 - "$@"' sh "$CGROUP_DIR" "$port" 2>&1 <<'PYAFTER' || true
import socket, sys
sock = socket.socket()
sock.settimeout(2)
try:
    sock.connect(("127.0.0.1", int(sys.argv[1])))
    print("connected")
except OSError as err:
    print(f"error:{err}")
PYAFTER
)"
  case "$after" in
    *connected*) ;;
    *) fail_scenario "$name" "egress still denied after the agent stopped (got: $after)" "$events" ;;
  esac

  wait_pid "$server_pid" 5 || true
  SERVER_PID=""
  printf '1' | $SUDO tee "$CGROUP_DIR/cgroup.kill" >/dev/null 2>&1 || true
  $SUDO rmdir "$CGROUP_DIR" 2>/dev/null || CGROUP_DIR=""
  CGROUP_DIR=""
  safe_rm_rf "$work"
  echo "==> [$name] PASS (events: $events)"
}

# Task 0 race: a blocked record must keep the kernel's decision-time mode even
# when `mode set audit` lands before user space reads it. 20 iterations under
# CPU load; every blocked event must say enforce.
run_mode_race_scenario() {
  local name="mode-race"
  if ! caps_have lsm && ! caps_have fmod_ret; then
    echo "==> [$name] SKIP: no file-enforcement hook (needs lsm or fmod_ret)"
    return 0
  fi
  local work events log secret
  work="$(mktemp -d "/tmp/oxmoat-moderace.XXXXXX")"
  events="$work/events.jsonl"
  log="$work/agent.log"
  secret="$work/secret"
  echo secret >"$secret"
  cat >"$work/policy.yaml" <<POLICY
apiVersion: oxmoat.dev/v1alpha1
kind: Policy
mode: enforce
files:
  - name: race-read
    paths: ["$secret"]
    ops: [read]
    action: block
POLICY
  : >"$events"
  : >"$log"
  chmod 666 "$events" "$log"
  start_agent "$name" "$events" "$log" \
    --policy "$work/policy.yaml" --mode enforce \
    --mode-socket "$work/mode.sock" --log-format json --listen off
  # Four busy loops so the ring-buffer reader is delayed relative to the writer.
  local loaders=()
  for _ in 1 2; do
    nice -n 10 python3 -c 'while True: pass' &
    loaders+=("$!")
  done
  local i
  for i in $(seq 1 20); do
    $SUDO cat "$secret" >/dev/null 2>&1 || true
    timeout 5 $SUDO "$BIN" mode set audit --socket "$work/mode.sock" >/dev/null 2>&1 || true
    timeout 5 $SUDO "$BIN" mode set enforce --socket "$work/mode.sock" >/dev/null 2>&1 || true
  done
  for p in "${loaders[@]}"; do kill -9 "$p" 2>/dev/null || true; done
  for p in "${loaders[@]}"; do wait_pid "$p" 2 || true; done
  sleep 1
  stop_agent
  local blocked bad
  blocked="$(jq -s '[.[] | select(.kind == "file" and .rule == "race-read" and .action == "blocked")] | length' "$events")"
  bad="$(jq -s '[.[] | select(.kind == "file" and .rule == "race-read" and .action == "blocked" and .mode != "enforce")] | length' "$events")"
  [ "$blocked" -ge 20 ] || fail_scenario "$name" "only $blocked blocked reads were recorded" "$events"
  [ "$bad" -eq 0 ] || fail_scenario "$name" "$bad blocked events recorded the post-switch audit mode" "$events"
  safe_rm_rf "$work"
  echo "==> [$name] PASS ($blocked blocked events, all mode=enforce)"
}

# L6 contract: every required log message, event field and metric series
# (OBSERVABILITY.md), on this kernel.
run_obs_check_scenario() {
  local name="obs-check"
  # Task 0: the observability contract does not depend on BPF LSM and runs on
  # every kernel. Only the enforcement outcome inside obs-check.sh is gated on
  # what `doctor` reports.
  echo "==> [$name] running the observability contract"
  if OXMOAT_BIN="$BIN" ./testbed/obs-check.sh; then
    echo "==> [$name] PASS"
  else
    echo "[$name] FAIL" >&2
    exit 1
  fi
}

# L8: corrupt baseline refuses startup; abusive control-socket input does not
# take the agent down.
run_m11_fault_scenario() {
  local name="fault-m11"
  local work bad events log
  work="$(mktemp -d "/tmp/oxmoat-fault-m11.XXXXXX")"
  bad="$work/bad.yaml"
  printf 'version: 1\nentries:\n  - exe: relative/path\n' >"$bad"
  if timeout 10 "$BIN" run --policy testbed/policies/test-smoke.yaml --baseline "detect=$bad"       --listen off >/dev/null 2>"$work/bad.log"; then
    fail_scenario "$name" "a corrupt baseline was accepted" /dev/null
  fi
  grep -qiE "baseline|exe|absolute" "$work/bad.log"     || fail_scenario "$name" "the corrupt-baseline error does not name the problem" /dev/null
  if pgrep -x oxmoat >/dev/null 2>&1; then
    fail_scenario "$name" "an agent stayed running after the corrupt baseline" /dev/null
  fi

  events="$work/events.jsonl"
  log="$work/agent.log"
  : >"$events"
  : >"$log"
  chmod 666 "$events" "$log"
  start_agent "$name" "$events" "$log" --policy testbed/policies/test-smoke.yaml     --mode-socket "$work/mode.sock" --log-format json
  python3 - "$work/mode.sock" <<'PY' || true
import socket, sys
s = socket.socket(socket.AF_UNIX)
s.connect(sys.argv[1])
s.sendall(b"x" * 8192 + b"\n")
try:
    print(s.recv(4096).decode())
except OSError:
    pass
PY
  $SUDO "$BIN" mode get --socket "$work/mode.sock" >/dev/null     || fail_scenario "$name" "the agent stopped answering after a 8 KiB request" "$events"
  $SUDO kill -0 "$AGENT_PID" 2>/dev/null     || fail_scenario "$name" "the agent died on a long socket request" "$events"
  stop_agent
  safe_rm_rf "$work"
  echo "==> [$name] PASS"
}



# M15: real jailer + fake Firecracker. Every action is safe: no host mount,
# no write outside the mktemp tree, and a leaked directory fd that only gives
# read access to /etc (the host helper opens no file). The real Firecracker
# boot runs on oxmoat-fc only (scenario selected by FC_REAL=1).
run_firecracker_scenario() {
  local name="firecracker"
  if ! have_tool curl || ! have_tool sha256sum || ! have_tool cc || ! have_tool python3; then
    echo "==> [$name] SKIP: curl, sha256sum, cc or python3 is missing"
    return 0
  fi
  local arch sha256
  case "$(uname -m)" in
    aarch64)
      arch=aarch64
      sha256=e351ebe4f7a16b5873bbd51005d2e6767103cff4d5ebc829df2d3f95a93e2256
      ;;
    x86_64)
      arch=x86_64
      sha256=06094a1108ae9e82aa4c23a775aa92758f53f1175d422270d9d6162cb9ade558
      ;;
    *)
      echo "==> [$name] SKIP: unsupported architecture $(uname -m)"
      return 0
      ;;
  esac
  local work events log metrics_port base execdir jailer uid gid
  work="$(mktemp -d "/tmp/oxmoat-firecracker.XXXXXX")"
  FC_WORK="$work"
  events="$work/events.jsonl"
  log="$work/agent.log"
  metrics_port="$(free_port)"
  base="$work/jail"
  execdir="$work/exec/firecracker"
  mkdir -p "$base" "$execdir"
  chmod 755 "$work" "$base" "$execdir"
  : >"$events"
  : >"$log"
  chmod 666 "$events" "$log"

  echo "==> [$name] downloading pinned jailer v1.17.0 ($arch)"
  if ! curl -fsSL --max-time 120 \
      "https://github.com/firecracker-microvm/firecracker/releases/download/v1.17.0/firecracker-v1.17.0-$arch.tgz" \
      -o "$work/firecracker.tgz"; then
    echo "==> [$name] SKIP: could not download the pinned firecracker release"
    FC_WORK=""
    safe_rm_rf "$work" || true
    return 0
  fi
  if ! echo "$sha256  $work/firecracker.tgz" | sha256sum -c - >/dev/null 2>&1; then
    fail_scenario "$name" "firecracker archive sha256 verification failed" "$events"
  fi
  if ! tar -xzf "$work/firecracker.tgz" -C "$work" >/dev/null 2>&1; then
    echo "==> [$name] SKIP: could not extract the firecracker release"
    FC_WORK=""
    safe_rm_rf "$work" || true
    return 0
  fi
  jailer="$work/release-v1.17.0-$arch/jailer-v1.17.0-$arch"
  [ -x "$jailer" ] || { echo "==> [$name] SKIP: jailer missing from the release"; FC_WORK=""; safe_rm_rf "$work" || true; return 0; }
  if ! cc -static -O2 -o "$execdir/firecracker" "$ROOT/testbed/firecracker/fake-firecracker.c" >"$work/cc.log" 2>&1; then
    echo "==> [$name] SKIP: could not build the static fake exec file:"
    tail -3 "$work/cc.log" | sed 's/^/      /'
    FC_WORK=""
    safe_rm_rf "$work" || true
    return 0
  fi
  chmod 755 "$execdir/firecracker"

  FC_USER="oxmoatfc$$"
  $SUDO useradd --no-create-home --shell /usr/sbin/nologin "$FC_USER" \
    || fail_scenario "$name" "could not create the temporary uid/gid" "$events"
  uid="$(id -u "$FC_USER")"
  gid="$(id -g "$FC_USER")"

  FC_CGROUP="/sys/fs/cgroup/oxmoat-fc-$$"
  $SUDO mkdir -p "$FC_CGROUP/firecracker" "$FC_CGROUP/other" \
    || fail_scenario "$name" "could not create the test cgroup" "$events"

  cat >"$work/config.yaml" <<EOF
apiVersion: oxmoat.dev/v1alpha1
kind: AgentConfig
mode: audit
listen: 127.0.0.1:$metrics_port
firecracker:
  enabled: true
  chrootBaseDirs: [$base]
EOF
  # No syscall rule at all: every F2/F4-F10 syscall below must arrive through
  # the kernel `JAILED` fast path (DESIGN §27.2), not a policy filter.
  cat >"$work/policy.yaml" <<'EOF'
apiVersion: oxmoat.dev/v1alpha1
kind: Policy
mode: audit
scope: all
files:
  - name: fc-noop
    paths: ["/tmp/oxmoat-fc-never"]
    ops: [read]
    action: observe
syscalls:
  # F10 is host-side: the jail fast path only forces jailed tasks, so the
  # ptrace attempt needs one observe rule (the same rule a real deployment
  # uses for ptrace).
  observe: [ptrace]
EOF

  # Abstract-socket fd broker for F3: it sends a directory fd and never opens
  # a file itself; the fake VMM does the cross-root open. `/etc` proves a
  # leaked directory fd; `/dev` proves a host character device is no longer
  # exempt by type alone.
  python3 - <<'PYFD' &
import os, select, socket
servers = {}
for name, directory in ((b"\0oxmoat-fc-test-fd", "/etc"), (b"\0oxmoat-fc-test-dev", "/dev")):
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(name)
    server.listen(4)
    servers[server] = directory
try:
    for _ in range(16):
        readable, _, _ = select.select(list(servers), [], [], 300)
        if not readable:
            break
        server = readable[0]
        conn, _ = server.accept()
        try:
            dirfd = os.open(servers[server], os.O_RDONLY | os.O_DIRECTORY)
            socket.send_fds(conn, [b"x"], [dirfd])
            os.close(dirfd)
        except Exception:
            pass
        finally:
            conn.close()
except Exception:
    pass
finally:
    for server in servers:
        server.close()
PYFD
  FC_HOST_FD_PID=$!

  # A VMM that predates the agent: the map starts empty, so only the startup
  # /proc scan can seed it. It waits for SIGUSR1, then issues unshare (F5).
  ( timeout 40 $SUDO "$jailer" --id fc-preexist --exec-file "$execdir/firecracker" \
      --uid "$uid" --gid "$gid" --chroot-base-dir "$base" --new-pid-ns \
      -- --action=drift >"$work/fc-preexist.log" 2>&1 ) &
  FC_JAILER_PID=$!
  sleep 2

  start_agent "$name" "$events" "$log" \
    --config "$work/config.yaml" --policy "$work/policy.yaml" \
    --mode audit --log-format json --stats-interval 5
  curl -sS --max-time 2 "http://127.0.0.1:$metrics_port/readyz" >"$work/readyz.json" \
    || fail_scenario "$name" "/readyz is not reachable" "$events"
  jq_e '.firecracker.enabled == true' "$work/readyz.json" >/dev/null \
    || fail_scenario "$name" "/readyz does not report firecracker" "$events"

  local preexist_pid=""
  local candidate
  for candidate in $($SUDO pgrep -u "$FC_USER" -x firecracker || true); do
    if $SUDO grep -qa "/fc-preexist/root" "/proc/$candidate/mountinfo" 2>/dev/null; then
      preexist_pid="$candidate"
    fi
  done
  [ -n "$preexist_pid" ] \
    || fail_scenario "$name" "the pre-existing jail is not running" "$events"
  $SUDO kill -USR1 "$preexist_pid" 2>/dev/null || true
  wait "$FC_JAILER_PID" 2>/dev/null || true
  FC_JAILER_PID=""

  # A drive file bind-mounted into the jail (Kata and many deployments do
  # this). The mount must exist before the jailer unshares its mount namespace.
  drive="$work/drive"
  mkdir -p "$drive"
  printf 'fake kernel image\n' >"$drive/kernel"
  chmod 755 "$drive" "$work"
  chmod 644 "$drive/kernel"
  prepare_bind_jail() {
    local id="$1"
    local root="$base/firecracker/$id/root"

    $SUDO mkdir -p "$root/drive" \
      || fail_scenario "$name" "could not create the bind target for $id" "$events"
    $SUDO mount --bind "$drive" "$root/drive" \
      || fail_scenario "$name" "could not bind the drive into $id" "$events"
    FC_BIND_MOUNTS="$FC_BIND_MOUNTS $root/drive"
    $SUDO findmnt -T "$root/drive" >"$work/bind-$id.txt" 2>&1 || true
    $SUDO ls -la "$root/drive" >>"$work/bind-$id.txt" 2>&1 || true
  }

  run_fake_jail() {
    local id="$1" action="$2"
    shift 2
    timeout 30 $SUDO "$jailer" --id "$id" --exec-file "$execdir/firecracker" \
      --uid "$uid" --gid "$gid" --chroot-base-dir "$base" --new-pid-ns "$@" \
      -- --action="$action" >"$work/$id.log" 2>&1
  }

  # The jailer exits as soon as it has spawned the VMM (it is pid 1 of a new
  # pid namespace), so a marker in the fake's log is the only proof its action
  # ran. Bounded wait; the later grep reports the failure with context.
  wait_for_marker() {
    local file="$1" pattern="$2" i
    for i in $(seq 1 100); do
      grep -q "$pattern" "$file" 2>/dev/null && return 0
      sleep 0.1
    done
    return 0
  }

  local id
  for id_action in "fc-exec:exec" "fc-fork:fork" "fc-setuid:setuid" "fc-unshare:unshare" \
                   "fc-ptrace:ptrace" "fc-socket:socket" "fc-recvfd:recvfd" \
                   "fc-hostdev:hostdev"; do
    id="${id_action%%:*}"
    run_fake_jail "$id" "${id_action#*:}" \
      || fail_scenario "$name" "jailer action $id failed: $(tail -3 "$work/$id.log" | tr '\n' ' ')" "$events"
  done
  # F3 must not fire for inside-jail work, however deep, and a walk that hits
  # the bound must fail open (counted, never blocked).
  run_fake_jail fc-deep deep \
    || fail_scenario "$name" "jailer action fc-deep failed" "$events"
  wait_for_marker "$work/fc-deep.log" "deep-open="
  run_fake_jail fc-deep80 deep80 \
    || fail_scenario "$name" "jailer action fc-deep80 failed" "$events"
  wait_for_marker "$work/fc-deep80.log" "deep-open="
  prepare_bind_jail fc-bind
  run_fake_jail fc-bind bindfile \
    || fail_scenario "$name" "jailer action fc-bind failed" "$events"
  wait_for_marker "$work/fc-bind.log" "bind-open="
  # F7 configuration weakness: --no-seccomp is forwarded to the VMM argv.
  timeout 30 $SUDO "$jailer" --id fc-noseccomp --exec-file "$execdir/firecracker" \
    --uid "$uid" --gid "$gid" --chroot-base-dir "$base" --new-pid-ns \
    -- --no-seccomp --action=noop >"$work/fc-noseccomp.log" 2>&1 \
    || fail_scenario "$name" "jailer action fc-noseccomp failed" "$events"

  # F9: one jail in a real cgroup, then move it out and trigger a forced
  # syscall (unshare) so the next event carries the new cgroup id.
  ( timeout 30 $SUDO "$jailer" --id fc-drift --exec-file "$execdir/firecracker" \
      --uid "$uid" --gid "$gid" --chroot-base-dir "$base" --new-pid-ns \
      --cgroup-version 2 --parent-cgroup "oxmoat-fc-$$/firecracker" \
      -- --action=drift >"$work/fc-drift.log" 2>&1 ) &
  FC_JAILER_PID=$!
  sleep 2
  local drift_pid
  drift_pid="$($SUDO pgrep -u "$FC_USER" -x firecracker | tail -1 || true)"
  [ -n "$drift_pid" ] || fail_scenario "$name" "drift jail is not running" "$events"
  # Never move anything but the jailed test VMM: writing pid 1 (or a stray
  # pid) into cgroup.procs takes PID 1 out of init.scope and wedges systemd's
  # job queue until `systemctl daemon-reexec` (this happened once on the dev
  # VM during M15 development).
  case "$drift_pid" in
    '' | *[!0-9]* | 0 | 1) fail_scenario "$name" "refusing to move pid '$drift_pid' between cgroups" "$events" ;;
  esac
  [ "$(ps -o comm= -p "$drift_pid" 2>/dev/null)" = firecracker ] \
    && [ "$(ps -o uid= -p "$drift_pid" 2>/dev/null | tr -d ' ')" = "$(id -u "$FC_USER" 2>/dev/null)" ] \
    || fail_scenario "$name" "pid $drift_pid is not the jailed firecracker of $FC_USER" "$events"
  printf '%s' "$drift_pid" | $SUDO tee "$FC_CGROUP/other/cgroup.procs" >/dev/null 2>&1 || true
  $SUDO kill -USR1 "$drift_pid" 2>/dev/null || true
  wait "$FC_JAILER_PID" 2>/dev/null || true
  FC_JAILER_PID=""

  # Benign: permissive seccomp filter, only the allowed devices. Zero findings.
  run_fake_jail fc-benign benign \
    || fail_scenario "$name" "benign jail failed" "$events"

  # F10: a jail held open; the host attaches with ptrace. The default policy
  # observes ptrace, so the agent sees the host-side attempt.
  ( timeout 30 $SUDO "$jailer" --id fc-sleep --exec-file "$execdir/firecracker" \
      --uid "$uid" --gid "$gid" --chroot-base-dir "$base" --new-pid-ns \
      -- --action=sleep >"$work/fc-sleep.log" 2>&1 ) &
  FC_JAILER_PID=$!
  sleep 2
  local sleep_pid=""
  local candidate
  for candidate in $($SUDO pgrep -u "$FC_USER" -x firecracker || true); do
    if $SUDO grep -qa "/fc-sleep/root" "/proc/$candidate/mountinfo" 2>/dev/null; then
      sleep_pid="$candidate"
    fi
  done
  [ -n "$sleep_pid" ] || fail_scenario "$name" "sleep jail is not running" "$events"
  $SUDO "$BIN" firecracker list --json --config "$work/config.yaml" >"$work/list.json" 2>"$work/list.err" \
    || fail_scenario "$name" "firecracker list failed: $(tail -2 "$work/list.err")" "$events"
  jq_e --arg id fc-sleep '.[] | select(.jail == $id)' "$work/list.json" >/dev/null \
    || fail_scenario "$name" "firecracker list does not show the live jail" "$events"
  for _ in 1 2 3; do
    $SUDO python3 - "$sleep_pid" <<'PYPTRACE' >/dev/null 2>&1 || true
import ctypes, sys
libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace(16, int(sys.argv[1]), 0, 0)
PYPTRACE
    sleep 1
  done
  $SUDO kill -KILL "$sleep_pid" 2>/dev/null || true
  wait "$FC_JAILER_PID" 2>/dev/null || true
  FC_JAILER_PID=""

  sleep 1
  curl -sS --max-time 2 "http://127.0.0.1:$metrics_port/metrics" >"$work/metrics.txt" 2>/dev/null || true
  stop_agent

  for spec in "F1_exec:fc-exec" "F2_fork:fc-fork" "F3_file_escape:fc-recvfd" \
              "F4_credential_change:fc-setuid" "F5_namespace_change:fc-unshare" \
              "F6_dangerous_syscall:fc-ptrace" "F7_seccomp:fc-noseccomp" \
              "F8_network:fc-socket" "F9_drift:fc-drift" "F10_host_tamper:fc-sleep"; do
    local signal="${spec%%:*}" jail="${spec#*:}"
    jq_e --arg signal "$signal" --arg jail "$jail" \
      'select(.kind == "firecracker_escape" and .signal == $signal and .firecracker.jail == $jail)' \
      "$events" >/dev/null \
      || fail_scenario "$name" "no $signal event for jail $jail" "$events"
  done
  for spec in "fc-preexist:F5_namespace_change" "fc-hostdev:F3_file_escape"; do
    local jail="${spec%%:*}" signal="${spec#*:}"
    jq_e --arg signal "$signal" --arg jail "$jail" \
      'select(.kind == "firecracker_escape" and .signal == $signal and .firecracker.jail == $jail)' \
      "$events" >/dev/null \
      || fail_scenario "$name" "no $signal event for jail $jail" "$events"
  done
  local clean
  for jail in fc-deep fc-deep80 fc-bind; do
    clean="$(jq -s --arg jail "$jail" '[.[] | select(.kind == "firecracker_escape" and .firecracker.jail == $jail)] | length' "$events")"
    [ "$clean" -eq 0 ] || fail_scenario "$name" "jail $jail produced $clean findings" "$events"
  done
  grep -q 'deep-open=[0-9]' "$work/fc-deep.log" \
    || fail_scenario "$name" "the 40-deep in-jail open did not succeed: $(tail -3 "$work/fc-deep.log" | tr '\n' ' ')" "$events"
  grep -q 'bind-open=[0-9]' "$work/fc-bind.log" \
    || fail_scenario "$name" "the bind-mounted drive open did not succeed: $(tail -3 "$work/fc-bind.log" | tr '\n' ' '); mount: $(tr '\n' ' ' < "$work/bind-fc-bind.txt" 2>/dev/null)" "$events"
  grep -q '^oxmoat_firecracker_walk_unknown_total [1-9]' "$work/metrics.txt" \
    || fail_scenario "$name" "the walk-unknown counter did not move" "$events"
  local benign
  benign="$(jq -s '[.[] | select(.kind == "firecracker_escape" and .firecracker.jail == "fc-benign")] | length' "$events")"
  [ "$benign" -eq 0 ] || fail_scenario "$name" "benign jail produced $benign findings" "$events"
  grep -q '^oxmoat_firecracker_jails ' "$work/metrics.txt" \
    || fail_scenario "$name" "oxmoat_firecracker_jails is missing" "$events"
  grep -q '^oxmoat_firecracker_findings_total' "$work/metrics.txt" \
    || fail_scenario "$name" "oxmoat_firecracker_findings_total is missing" "$events"

  # Enforce: the inside-jail deep and bind-mounted opens must still succeed
  # (no false F3/block), while the leaked host char device is denied.
  sed 's/^mode: audit/mode: enforce/' "$work/policy.yaml" >"$work/policy-enforce.yaml"
  events="$work/events-enforce.jsonl"
  log="$work/agent-enforce.log"
  metrics_port="$(free_port)"
  : >"$events"
  : >"$log"
  chmod 666 "$events" "$log"
  start_agent "$name-enforce" "$events" "$log" \
    --config "$work/config.yaml" --policy "$work/policy-enforce.yaml" \
    --mode enforce --listen "127.0.0.1:$metrics_port" \
    --log-format json --stats-interval 5
  curl -sS --max-time 2 "http://127.0.0.1:$metrics_port/readyz" >"$work/readyz-enforce.json" \
    || fail_scenario "$name" "the enforce /readyz is not reachable" "$events"
  # F1/F3 can deny only through the CO-RE LSM hooks; without BPF LSM the
  # built-in rules are observe-only by design, so the block assertion below
  # only applies where the hook attached.
  local fc_file_lsm=0
  if jq_e '.files.method == "lsm" and ((.attached.files // 0) > 0)' \
      "$work/readyz-enforce.json" >/dev/null; then
    fc_file_lsm=1
  fi
  run_fake_jail fc-deep-e deep \
    || fail_scenario "$name" "enforce deep jail failed" "$events"
  wait_for_marker "$work/fc-deep-e.log" "deep-open="
  prepare_bind_jail fc-bind-e
  run_fake_jail fc-bind-e bindfile \
    || fail_scenario "$name" "enforce bind jail failed" "$events"
  wait_for_marker "$work/fc-bind-e.log" "bind-open="
  run_fake_jail fc-hostdev-e hostdev || true
  wait_for_marker "$work/fc-hostdev-e.log" "leaked-open="
  sleep 2
  curl -sS --max-time 2 "http://127.0.0.1:$metrics_port/metrics" >"$work/metrics-enforce.txt" 2>/dev/null || true
  stop_agent
  for jail in fc-deep-e fc-bind-e; do
    clean="$(jq -s --arg jail "$jail" '[.[] | select(.kind == "firecracker_escape" and .firecracker.jail == $jail)] | length' "$events")"
    [ "$clean" -eq 0 ] || fail_scenario "$name" "enforce jail $jail produced $clean findings" "$events"
  done
  grep -q 'deep-open=[0-9]' "$work/fc-deep-e.log" \
    || fail_scenario "$name" "enforce blocked the 40-deep in-jail open" "$events"
  grep -q 'bind-open=[0-9]' "$work/fc-bind-e.log" \
    || fail_scenario "$name" "enforce blocked the bind-mounted drive open" "$events"
  if [ "$fc_file_lsm" = 1 ]; then
    grep -q 'leaked-open=-1 errno=1' "$work/fc-hostdev-e.log" \
      || fail_scenario "$name" "enforce did not deny the leaked host char device" "$events"
    jq_e 'select(.kind == "firecracker_escape" and .signal == "F3_file_escape" and .firecracker.jail == "fc-hostdev-e" and .action == "blocked")' \
      "$events" >/dev/null \
      || fail_scenario "$name" "the host char device open was not a blocked F3" "$events"
  fi

  kill "$FC_HOST_FD_PID" 2>/dev/null || true
  FC_HOST_FD_PID=""

  local mount
  for mount in $FC_BIND_MOUNTS; do
    $SUDO umount "$mount" 2>/dev/null || true
  done
  FC_BIND_MOUNTS=""

  $SUDO pkill -KILL -u "$FC_USER" 2>/dev/null || true
  $SUDO userdel -r -f "$FC_USER" 2>/dev/null || true
  FC_USER=""
  printf '1' | $SUDO tee "$FC_CGROUP/cgroup.kill" >/dev/null 2>&1 || true
  $SUDO rmdir "$FC_CGROUP/firecracker" "$FC_CGROUP/other" "$FC_CGROUP" 2>/dev/null || true
  FC_CGROUP=""
  safe_rm_rf "$work" || fail_scenario "$name" "could not remove the test tree" "$events"
  FC_WORK=""
  echo "==> [$name] PASS (F1-F10 once each, benign 0, pre-existing+deep+bind+hostdev, audit+enforce F3)"
}


# M15 (b): real Firecracker under the real jailer on a KVM host. Boots a
# busybox initramfs, drives the API, and proves zero findings with seccomp on;
# a second boot with --no-seccomp proves F7. SKIP without /dev/kvm.
run_firecracker_real_scenario() {
  local name="firecracker-real"
  if [ ! -e /dev/kvm ]; then
    echo "==> [$name] SKIP: /dev/kvm is unavailable (nested KVM not enabled)"
    return 0
  fi
  if ! have_tool curl || ! have_tool sha256sum || ! have_tool cpio || ! have_tool busybox; then
    echo "==> [$name] SKIP: curl, sha256sum, cpio or busybox is missing"
    return 0
  fi
  local arch sha256 kernel_src
  case "$(uname -m)" in
    aarch64)
      arch=aarch64
      sha256=e351ebe4f7a16b5873bbd51005d2e6767103cff4d5ebc829df2d3f95a93e2256
      ;;
    x86_64)
      arch=x86_64
      sha256=06094a1108ae9e82aa4c23a775aa92758f53f1175d422270d9d6162cb9ade558
      ;;
    *) echo "==> [$name] SKIP: unsupported architecture $(uname -m)"; return 0 ;;
  esac
  kernel_src="/usr/src/linux-headers-$(uname -r)/scripts/extract-vmlinux"
  [ -x "$kernel_src" ] || kernel_src="/usr/src/linux-headers-$(uname -r)/scripts/extract-vmlinux"
  [ -x "$kernel_src" ] || { echo "==> [$name] SKIP: extract-vmlinux is missing"; return 0; }

  local work events log metrics_port base jailer firecracker_bin uid gid drive
  work="$(mktemp -d "/tmp/oxmoat-firecracker-real.XXXXXX")"
  FC_WORK="$work"
  events="$work/events.jsonl"
  log="$work/agent.log"
  base="$work/jail"
  drive="$work/drive"
  metrics_port="$(free_port)"
  mkdir -p "$base" "$drive"
  : >"$events"
  : >"$log"
  chmod 666 "$events" "$log"
  echo "==> [$name] downloading pinned firecracker/jailer v1.17.0 ($arch)"
  if ! curl -fsSL --max-time 180 \
      "https://github.com/firecracker-microvm/firecracker/releases/download/v1.17.0/firecracker-v1.17.0-$arch.tgz" \
      -o "$work/firecracker.tgz"; then
    echo "==> [$name] SKIP: could not download the pinned firecracker release"
    FC_WORK=""; safe_rm_rf "$work" || true; return 0
  fi
  echo "$sha256  $work/firecracker.tgz" | sha256sum -c - >/dev/null 2>&1 \
    || fail_scenario "$name" "firecracker archive sha256 verification failed" "$events"
  tar -xzf "$work/firecracker.tgz" -C "$work" >/dev/null 2>&1 \
    || { echo "==> [$name] SKIP: could not extract the release"; FC_WORK=""; safe_rm_rf "$work" || true; return 0; }
  jailer="$work/release-v1.17.0-$arch/jailer-v1.17.0-$arch"
  firecracker_bin="$work/release-v1.17.0-$arch/firecracker-v1.17.0-$arch"
  [ -x "$jailer" ] && [ -x "$firecracker_bin" ] \
    || { echo "==> [$name] SKIP: binaries missing from the release"; FC_WORK=""; safe_rm_rf "$work" || true; return 0; }
  # The jailer uses the exec file's basename as <exec_name>; pin it to the
  # default so the jail path is `<base>/firecracker/<id>/root`.
  cp "$firecracker_bin" "$work/firecracker"
  chmod 755 "$work/firecracker"
  firecracker_bin="$work/firecracker"

  if [ "$arch" = aarch64 ]; then
    $SUDO gzip -dc "/boot/vmlinuz-$(uname -r)" >"$work/vmlinux" 2>/dev/null
  else
    $SUDO "$kernel_src" "/boot/vmlinuz-$(uname -r)" >"$work/vmlinux" 2>/dev/null
  fi
  [ -s "$work/vmlinux" ] \
    || { echo "==> [$name] SKIP: could not extract the host kernel image"; FC_WORK=""; safe_rm_rf "$work" || true; return 0; }
  local initrd_dir="$work/initrd"
  mkdir -p "$initrd_dir"/{bin,dev,proc,sys,run}
  cp "$(command -v busybox)" "$initrd_dir/bin/busybox"
  for tool in sh mount poweroff sleep; do ln -s busybox "$initrd_dir/bin/$tool"; done
  cat >"$initrd_dir/init" <<'INIT'
#!/bin/busybox sh
mount -t proc proc /proc
mount -t sysfs sys /sys
echo "oxmoat-fc-guest ready"
sleep 1
poweroff -f
INIT
  chmod +x "$initrd_dir/init"
  ( cd "$initrd_dir" && find . -print0 | cpio --null -o -H newc 2>/dev/null | gzip -9 ) >"$work/initrd.img" \
    || { echo "==> [$name] SKIP: could not build the initramfs"; FC_WORK=""; safe_rm_rf "$work" || true; return 0; }

  FC_USER="oxmoatfcr$$"
  $SUDO useradd --no-create-home --shell /usr/sbin/nologin "$FC_USER" \
    || fail_scenario "$name" "could not create the temporary uid/gid" "$events"
  uid="$(id -u "$FC_USER")"
  gid="$(id -g "$FC_USER")"

  cat >"$work/config.yaml" <<EOF
apiVersion: oxmoat.dev/v1alpha1
kind: AgentConfig
mode: audit
listen: 127.0.0.1:$metrics_port
firecracker:
  enabled: true
  chrootBaseDirs: [$base]
EOF
  cat >"$work/policy.yaml" <<'EOF'
apiVersion: oxmoat.dev/v1alpha1
kind: Policy
mode: audit
scope: all
syscalls:
  observe: [clone, clone3, fork, vfork, socket, connect, setns, unshare, mount, ptrace]
EOF

  start_agent "$name" "$events" "$log" \
    --config "$work/config.yaml" --policy "$work/policy.yaml" \
    --mode audit --log-format json --stats-interval 5

  # The bind-mounted boot uses a drive directory outside the jail root that
  # the jail sees through a bind mount (Kata and many deployments lay the
  # rootfs out exactly like this). F3 must resolve it back to the jail root.
  cp "$work/vmlinux" "$drive/kernel"
  cp "$work/initrd.img" "$drive/initrd"
  chmod 644 "$drive/kernel" "$drive/initrd"
  chmod 755 "$drive" "$work"

  boot_real_vm() {
    local id="$1" extra="$2" layout="${3:-copy}"
    local root="$base/firecracker/$id/root" sock logfile kernel initrd
    kernel="/kernel"
    initrd="/initrd"
    if [ "$layout" = bind ]; then
      $SUDO mkdir -p "$root/drive" || return 1
      $SUDO mount --bind "$drive" "$root/drive" || return 1
      FC_BIND_MOUNTS="$FC_BIND_MOUNTS $root/drive"
      kernel="/drive/kernel"
      initrd="/drive/initrd"
    else
      mkdir -p "$root"
      cp "$work/vmlinux" "$root/kernel"
      cp "$work/initrd.img" "$root/initrd"
      chmod 644 "$root/kernel" "$root/initrd"
      chmod 755 "$root"
    fi
    logfile="$work/$id.log"
    timeout 60 $SUDO "$jailer" --id "$id" --exec-file "$firecracker_bin" \
      --uid "$uid" --gid "$gid" --chroot-base-dir "$base" --new-pid-ns \
      -- --api-sock /run/firecracker.socket $extra >"$logfile" 2>&1 &
    local jpid=$!
    FC_JAILER_PID=$jpid
    sock="$root/run/firecracker.socket"
    local i
    # The jail root is mode 0700 owned by the VMM uid, so the unprivileged
    # test user cannot stat the socket (or connect to it).
    for i in $(seq 1 100); do
      $SUDO test -S "$sock" && break
      sleep 0.1
    done
    if ! $SUDO test -S "$sock"; then
      kill "$jpid" 2>/dev/null || true
      wait "$jpid" 2>/dev/null || true
      FC_JAILER_PID=""
      return 1
    fi
    $SUDO curl -sS --max-time 3 --unix-socket "$sock" -X PUT http://localhost/boot-source \
      -d "{\"kernel_image_path\":\"$kernel\",\"initrd_path\":\"$initrd\",\"boot_args\":\"console=ttyS0 reboot=k panic=1 pci=off\"}" >/dev/null || true
    $SUDO curl -sS --max-time 3 --unix-socket "$sock" -X PUT http://localhost/machine-config \
      -d '{"vcpu_count":1,"mem_size_mib":128,"smt":false}' >/dev/null || true
    $SUDO curl -sS --max-time 3 --unix-socket "$sock" -X PUT http://localhost/actions \
      -d '{"action_type":"InstanceStart"}' >/dev/null || true
    if [ "$id" = "fc-real" ]; then
      sleep 1
      $SUDO "$BIN" firecracker list --json --config "$work/config.yaml" >"$work/list.json" 2>/dev/null || true
      jq_e --arg id "$id" '.[] | select(.jail == $id and .seccomp_filtered == true)' "$work/list.json" >/dev/null 2>&1 || true
    fi
    # The guest powers off; the VMM exits and the jailer returns. A wedged
    # API call leaves the VMM behind, so kill it before returning.
    wait "$jpid" 2>/dev/null || true
    $SUDO pkill -KILL -u "$FC_USER" -x firecracker 2>/dev/null || true
    if [ "$layout" = bind ]; then
      $SUDO umount "$root/drive" 2>/dev/null || true
    fi
    FC_JAILER_PID=""
    return 0
  }

  if ! boot_real_vm fc-real ""; then
    echo "==> [$name] SKIP: Firecracker could not start (nested KVM or kernel image):"
    tail -5 "$work/fc-real.log" 2>/dev/null | sed 's/^/      /'
    stop_agent
    $SUDO pkill -KILL -u "$FC_USER" 2>/dev/null || true
    $SUDO userdel -r -f "$FC_USER" 2>/dev/null || true
    FC_USER=""; FC_WORK=""; safe_rm_rf "$work" || true
    return 0
  fi
  # The API accepted the boot and the VMM exited; the guest ran with seccomp
  # mode 2 on every thread and produced zero findings (asserted below).
  sleep 2
  boot_real_vm fc-noseccomp "--no-seccomp" || true
  sleep 2
  boot_real_vm fc-bind "" bind \
    || fail_scenario "$name" "the bind-mounted-rootfs boot failed" "$events"
  sleep 2
  curl -sS --max-time 2 "http://127.0.0.1:$metrics_port/metrics" >"$work/metrics.txt" 2>/dev/null || true
  stop_agent

  local fp
  fp="$(jq -s '[.[] | select(.kind == "firecracker_escape" and .firecracker.jail == "fc-real")] | length' "$events")"
  [ "$fp" -eq 0 ] || fail_scenario "$name" "real Firecracker boot produced $fp findings" "$events"
  fp="$(jq -s '[.[] | select(.kind == "firecracker_escape" and .firecracker.jail == "fc-bind")] | length' "$events")"
  [ "$fp" -eq 0 ] || fail_scenario "$name" "the bind-mounted rootfs produced $fp findings" "$events"
  jq_e --arg id fc-real '.[] | select(.jail == $id and .seccomp_filtered == true)' "$work/list.json" >/dev/null 2>&1 \
    || fail_scenario "$name" "firecracker list does not show seccomp 2 for the real jail" "$events"
  jq_e 'select(.kind == "firecracker_escape" and .signal == "F7_seccomp" and .firecracker.jail == "fc-noseccomp")' "$events" >/dev/null \
    || fail_scenario "$name" "no F7 for the --no-seccomp boot" "$events"
  grep -q '^oxmoat_firecracker_seccomp_disabled ' "$work/metrics.txt" \
    || fail_scenario "$name" "oxmoat_firecracker_seccomp_disabled is missing" "$events"

  $SUDO pkill -KILL -u "$FC_USER" 2>/dev/null || true
  $SUDO userdel -r -f "$FC_USER" 2>/dev/null || true
  FC_USER=""
  local mount
  for mount in $FC_BIND_MOUNTS; do
    $SUDO umount "$mount" 2>/dev/null || true
  done
  FC_BIND_MOUNTS=""
  safe_rm_rf "$work" || true
  FC_WORK=""
  echo "==> [$name] PASS (real Firecracker boot and bind-mounted rootfs, zero findings, seccomp 2, --no-seccomp F7)"
}

# M14: a real gVisor sandbox sends its seccheck points to the agent. The
# release is pinned and downloaded into a mktemp dir; it is never installed.
run_gvisor_scenario() {
  local name="gvisor"
  if ! have_tool curl || ! have_tool sha512sum; then
    echo "==> [$name] SKIP: curl or sha512sum is missing"
    return 0
  fi
  # The digests are pinned here, not fetched next to the archive: a checksum
  # from the same origin proves transport integrity, not the release we chose.
  local arch sha512
  case "$(uname -m)" in
    aarch64)
      arch=aarch64
      sha512=a0b5d911512ef5fe70e833821e653a90c4d06c7027246ee49423f1d2fe2b2a509389a637797248958b90e49a069bb079ecde860efe1871b1d980ec0fe17e18ac
      ;;
    x86_64)
      arch=x86_64
      sha512=0a0041fd862f4ea3042a9db8d41c742f48a01f909699adc2a0256e46d85e53f97b82b9fd154b3dce636f62b8d557677639f91c77d13f3f875ff9fa535275393c
      ;;
    *) echo "==> [$name] SKIP: unsupported architecture $(uname -m)"; return 0 ;;
  esac
  local release="20261109.0"
  local work events log metrics_port watched
  work="$(mktemp -d "/tmp/oxmoat-gvisor.XXXXXX")"
  events="$work/events.jsonl"
  log="$work/agent.log"
  watched="$work/watched"
  metrics_port="$(free_port)"
  : >"$events"
  : >"$log"
  chmod 666 "$events" "$log"
  echo "gvisor-secret" >"$watched"

  echo "==> [$name] downloading pinned runsc release $release ($arch)"
  if ! curl -fsSL --max-time 120 \
      "https://storage.googleapis.com/gvisor/releases/release/$release/$arch/gvisor.tar.zstd" \
      -o "$work/gvisor.tar.zstd"; then
    echo "==> [$name] SKIP: could not download the pinned runsc release"
    safe_rm_rf "$work" || true
    return 0
  fi
  if ! echo "$sha512  $work/gvisor.tar.zstd" | sha512sum -c - >/dev/null 2>&1; then
    safe_rm_rf "$work" || true
    fail_scenario "$name" "runsc archive sha512 verification failed" "$events"
  fi
  if ! tar --zstd -xf "$work/gvisor.tar.zstd" -C "$work" >/dev/null 2>&1; then
    # Some target images have the zstd binary but a tar without --zstd, and
    # Rocky 10 ships only libzstd. Try the CLI, then libzstd via ctypes.
    if have_tool zstd && zstd -q -d "$work/gvisor.tar.zstd" -o "$work/gvisor.tar" >/dev/null 2>&1 &&
        tar -xf "$work/gvisor.tar" -C "$work" >/dev/null 2>&1; then
      :
    elif python3 - "$work/gvisor.tar.zstd" "$work/gvisor.tar" <<'PYZSTD' >/dev/null 2>&1 &&
import ctypes, sys

class In(ctypes.Structure):
    _fields_ = [("src", ctypes.c_void_p), ("size", ctypes.c_size_t), ("pos", ctypes.c_size_t)]

class Out(ctypes.Structure):
    _fields_ = [("dst", ctypes.c_void_p), ("size", ctypes.c_size_t), ("pos", ctypes.c_size_t)]

src = open(sys.argv[1], "rb").read()
lib = ctypes.CDLL("libzstd.so.1")
lib.ZSTD_createDStream.restype = ctypes.c_void_p
lib.ZSTD_initDStream.argtypes = [ctypes.c_void_p]
lib.ZSTD_initDStream.restype = ctypes.c_size_t
lib.ZSTD_decompressStream.argtypes = [ctypes.c_void_p, ctypes.POINTER(Out), ctypes.POINTER(In)]
lib.ZSTD_decompressStream.restype = ctypes.c_size_t
lib.ZSTD_isError.argtypes = [ctypes.c_size_t]
lib.ZSTD_isError.restype = ctypes.c_uint
stream = lib.ZSTD_createDStream()
if not stream:
    raise SystemExit(1)
lib.ZSTD_initDStream(stream)
in_buf = In(ctypes.cast(ctypes.c_char_p(src), ctypes.c_void_p), len(src), 0)
out_buf = ctypes.create_string_buffer(1 << 20)
out = Out(ctypes.cast(out_buf, ctypes.c_void_p), len(out_buf), 0)
with open(sys.argv[2], "wb") as handle:
    while True:
        out.pos = 0
        ret = lib.ZSTD_decompressStream(stream, ctypes.byref(out), ctypes.byref(in_buf))
        if lib.ZSTD_isError(ret):
            raise SystemExit(2)
        handle.write(out_buf.raw[: out.pos])
        if ret == 0 and in_buf.pos >= in_buf.size:
            break
PYZSTD
        tar -xf "$work/gvisor.tar" -C "$work" >/dev/null 2>&1; then
      :
    else
      echo "==> [$name] SKIP: no usable zstd (CLI, tar --zstd or libzstd) for the pinned runsc archive"
      safe_rm_rf "$work" || true
      return 0
    fi
  fi
  local runsc="$work/runsc"
  [ -x "$runsc" ] || { echo "==> [$name] SKIP: runsc missing from the release"; safe_rm_rf "$work" || true; return 0; }

  "$BIN" gvisor config --socket "$work/gvisor.sock" >"$work/pod-init.json" \
    || { safe_rm_rf "$work" || true; fail_scenario "$name" "gvisor config generator failed" "$events"; }
  cat >"$work/policy.yaml" <<POLICY
apiVersion: oxmoat.dev/v1alpha1
kind: Policy
mode: audit
files:
  - name: gvisor-watch
    paths: ["$watched"]
    ops: [read]
    action: block
syscalls:
  rules:
    - name: gvisor-ptrace
      syscalls: [ptrace]
      action: block
    - name: gvisor-connect
      syscalls: [connect]
      action: block
POLICY

  start_agent "$name" "$events" "$log" \
    --policy "$work/policy.yaml" --gvisor-socket "$work/gvisor.sock" \
    --mode audit --log-format json --listen "127.0.0.1:$metrics_port"
  curl -sS --max-time 2 "http://127.0.0.1:$metrics_port/readyz" >"$work/readyz.json" \
    || fail_scenario "$name" "/readyz is not reachable" "$events"
  jq_e '.gvisor.enabled == true and .gvisor.listening == true' "$work/readyz.json" >/dev/null \
    || fail_scenario "$name" "/readyz does not report the gVisor listener" "$events"

  # The sandbox: exec cat on the watched path, open it, connect to loopback and
  # issue a ptrace. `runsc do` uses the host rootfs and leaves no sandbox.
  local runsc_log="$work/runsc.log"
  if ! timeout 90 $SUDO "$runsc" --root "$work/runsc-root" --network=none \
      --pod-init-config="$work/pod-init.json" do /bin/sh -c '
        cat "$1" >/dev/null || true
        python3 -c "import socket; s=socket.socket(); s.settimeout(1); exec(\"try:\\n s.connect((\\\"127.0.0.1\\\", 9))\\nexcept Exception: pass\")" || true
        python3 -c "import ctypes; ctypes.CDLL(None).ptrace(16,0,0,0)" || true
        echo gvisor-workload-done
      ' sh "$watched" >"$runsc_log" 2>&1; then
    echo "==> [$name] SKIP: runsc could not run a platform on this kernel:"
    tail -5 "$runsc_log" | sed 's/^/      /'
    stop_agent
    safe_rm_rf "$work" || true
    return 0
  fi
  grep -q 'gvisor-workload-done' "$runsc_log" \
    || fail_scenario "$name" "the sandbox workload did not complete" "$events"

  # Give the listener a moment to drain the last datagrams.
  sleep 2
  curl -sS --max-time 2 "http://127.0.0.1:$metrics_port/metrics" >"$work/metrics.txt" 2>/dev/null || true
  stop_agent

  jq_e 'select(.source == "gvisor")' "$events" >/dev/null \
    || fail_scenario "$name" "no gVisor events reached the sink" "$events"
  jq_e 'select(.source == "gvisor" and .kind == "exec" and ((.exec.filename // "") | endswith("/cat")))' "$events" >/dev/null \
    || fail_scenario "$name" "no gVisor exec event for the inner cat" "$events"
  jq_e "select(.source == \"gvisor\" and .kind == \"file\" and .path == \"$watched\" and .rule == \"gvisor-watch\" and .would_block == true and .reason == \"gvisor_async\" and .mode == \"audit\")" "$events" >/dev/null \
    || fail_scenario "$name" "the watched read is not a gVisor audit hit" "$events"
  jq_e 'select(.source == "gvisor" and .kind == "network" and .op == "connect")' "$events" >/dev/null \
    || fail_scenario "$name" "no gVisor connect event" "$events"
  jq_e 'select(.source == "gvisor" and .syscall == "ptrace")' "$events" >/dev/null \
    || fail_scenario "$name" "no gVisor ptrace event" "$events"
  # This is why the source exists: the host kernel never saw the inner cat.
  local host_cat host_watch
  host_cat="$(jq -s '[.[] | select(.source != "gvisor" and .kind == "exec" and ((.exec.filename // "") | endswith("/cat")))] | length' "$events")"
  # The Sentry itself opens the backing file on the host (comm runsc), but the
  # sandbox task's open must not appear: gVisor attributes it.
  host_watch="$(jq -s --arg path "$watched" '[.[] | select(.source != "gvisor" and .kind == "file" and .path == $path and .process.comm == "cat")] | length' "$events")"
  [ "$host_cat" -eq 0 ] \
    || fail_scenario "$name" "the host eBPF saw the inner cat $host_cat times" "$events"
  [ "$host_watch" -eq 0 ] \
    || fail_scenario "$name" "the host eBPF saw the sandbox open $host_watch times" "$events"
  grep -q '^oxmoat_gvisor_connections ' "$work/metrics.txt" \
    || fail_scenario "$name" "the gVisor connection metric is missing" "$events"
  safe_rm_rf "$work" || true
  echo "==> [$name] PASS (real runsc points, host eBPF blind to the sandbox)"
}

if [ "${OXMOAT_VMTEST_SOURCE_ONLY:-0}" = 1 ]; then
  return 0 2>/dev/null || exit 0
fi

run_timed default run_scenario default auto
run_timed kprobe run_scenario kprobe kprobe --attach-override files=kprobe
run_timed fentry run_scenario fentry fentry --attach-override files=fentry

run_timed pki-default run_pki_scenario pki-default auto
run_timed pki-kprobe run_pki_scenario pki-kprobe kprobe --attach-override files=kprobe
run_timed pki-fentry run_pki_scenario pki-fentry fentry --attach-override files=fentry

run_timed syscall-raw run_syscall_scenario syscall-raw raw_tp
run_timed syscall-tp run_syscall_scenario syscall-tp tracepoint --attach-override syscalls=tp
run_timed compat-noise run_compat_noise_scenario
run_timed bpf-selftest run_bpf_selftest_scenario
run_timed stress run_stress_scenario

run_timed enforce run_enforce_scenario
run_timed enforce-fmod-ret run_enforce_fmod_scenario
run_timed enforce-audit run_enforce_audit_scenario
run_timed enforce-kprobe-downgrade run_enforce_downgrade_scenario
run_timed enforce-kprobe-override run_enforce_kprobe_override_scenario
run_timed kill run_kill_scenario
run_timed churn run_churn_scenario
run_timed container-paths run_container_paths_scenario container-paths audit
run_timed container-paths-enforce run_container_paths_scenario container-paths-enforce enforce
run_timed ssh-auth run_ssh_auth_scenario
run_timed health run_health_scenario
run_timed memory run_memory_scenario
run_timed faults run_fault_scenarios
run_timed attach-matrix run_attach_matrix
run_timed attach-coverage run_attach_coverage_scenario
run_timed degraded run_degraded_scenario
run_timed modes run_modes_scenario
run_timed drift run_drift_scenario
run_timed escape run_escape_scenario
run_timed ports run_ports_scenario
run_timed mode-race run_mode_race_scenario
run_timed obs-check run_obs_check_scenario
run_timed fault-m11 run_m11_fault_scenario
run_timed no-pin run_no_pin_scenario
run_timed systemd run_systemd_scenario
run_timed container-image run_container_image_scenario container-image privileged
run_timed container-image-caps run_container_image_scenario container-image-caps caps
run_timed cgroup-enforcement run_cgroup_scenario
run_timed gvisor run_gvisor_scenario
run_timed firecracker run_firecracker_scenario
run_timed firecracker-real run_firecracker_real_scenario

echo "==> checking kernel health (log since suite start, taint mask)"
kernel_health_check "the suite" "$KLOG_START" || exit 1

echo "==> checking for leftovers"
if pgrep -x oxmoat >/dev/null 2>&1; then
  echo "FAIL: an oxmoat agent is still running" >&2
  exit 1
fi
# Same bounded grace period as assert_no_new_progs: newer kernels free a
# program through RCU/workqueues after its last fd closes, and the final
# scenario may have stopped its agent only moments ago.
LEAKED_PROGS="$(new_bpf_progs "$BASELINE_PROGS" "$(bpf_prog_entries)")"
for _ in $(seq 1 50); do
  [ -n "$LEAKED_PROGS" ] || break
  sleep 0.1
  LEAKED_PROGS="$(new_bpf_progs "$BASELINE_PROGS" "$(bpf_prog_entries)")"
done
if [ -n "$LEAKED_PROGS" ]; then
  echo "FAIL: BPF programs left behind: $LEAKED_PROGS" >&2
  # Type, name and owning pids make a leak attributable (agent or system).
  for id in $LEAKED_PROGS; do
    $SUDO bpftool prog show id "$id" 2>/dev/null | head -3 | sed 's/^/      /' >&2 || true
  done
  exit 1
fi
if $SUDO podman ps -a --format '{{.Names}}' | grep -qx "$PODMAN_CONTAINER"; then
  echo "FAIL: container $PODMAN_CONTAINER left behind" >&2
  exit 1
fi
if $SUDO podman images --format '{{.Repository}}:{{.Tag}}' | grep -qx "$PODMAN_IMAGE"; then
  echo "FAIL: image $PODMAN_IMAGE left behind" >&2
  exit 1
fi
if [ -e "$SYSTEMD_UNIT" ]; then
  echo "FAIL: $SYSTEMD_UNIT left behind" >&2
  exit 1
fi

echo "PASS: exec, file, k8s-pki, syscall, container-exec, enforcement, break-glass, container paths, ssh auth, health/metrics, capabilities, logging, systemd, install.sh, the container image and the real gVisor sandbox"
exit 0
