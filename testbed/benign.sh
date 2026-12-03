#!/usr/bin/env bash
# L7 false-positive test (DESIGN §12.1): run a benign workload while the
# example policies are enforcing. Nothing benign may be blocked and no
# allow-listed path may produce an event.
#
#   testbed/benign.sh
#   OXMOAT_BIN=/path/to/oxmoat testbed/benign.sh
#
# Workload: package-manager dry run, a C compile, SSH login (when a local
# passwordless setup is available), `podman run`, log rotation, and a
# kubeadm-style PKI rotation by the allow-listed `kube-apiserver` path.
# Every temporary path is created under /tmp/oxmoat-benign.* or is the fake
# PKI tree the rest of the testbed already uses; all of it is removed in a trap.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

SUDO=""
if [ "$(id -u)" -ne 0 ]; then
  SUDO="sudo -E env PATH=$PATH"
fi

TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
BIN="${OXMOAT_BIN:-$TARGET_DIR/release/oxmoat}"
[ -x "$BIN" ] || { echo "missing agent binary: $BIN" >&2; exit 1; }
command -v jq >/dev/null || { echo "missing jq" >&2; exit 1; }

WORK="$(mktemp -d /tmp/oxmoat-benign.XXXXXX)"
EVENTS="$WORK/events.jsonl"
LOG="$WORK/agent.log"
POLICY="$WORK/policy.yaml"
PID=""
AGENT_PID=""
FAKE_PKI_CREATED=0
FAKE_EXE=""
KUBE_ROOT_CREATED=0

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
  if [ -n "${AGENT_PID:-}" ]; then
    $SUDO kill -INT "$AGENT_PID" 2>/dev/null || true
  fi
  if [ -n "${PID:-}" ]; then
    wait "$PID" 2>/dev/null || true
  fi
  if [ -n "${FAKE_EXE:-}" ]; then
    $SUDO rm -f -- "$FAKE_EXE" 2>/dev/null || true
  fi
  if [ "${FAKE_PKI_CREATED:-0}" = 1 ]; then
    $SUDO rm -f /etc/kubernetes/pki/* 2>/dev/null || true
    $SUDO rmdir /etc/kubernetes/pki 2>/dev/null || true
  fi
  if [ "${KUBE_ROOT_CREATED:-0}" = 1 ]; then
    $SUDO rmdir /etc/kubernetes 2>/dev/null || true
  fi
  safe_rm_rf "$WORK" 2>/dev/null || true
}
trap cleanup EXIT

if pgrep -x oxmoat >/dev/null 2>&1; then
  echo "an oxmoat agent is already running; stop it before running this test" >&2
  exit 1
fi
# Never touch a real cluster's PKI.
if $SUDO test -e /etc/kubernetes; then
  echo "refusing to run: /etc/kubernetes exists (this test is for a throwaway VM)" >&2
  exit 2
fi

# Enforce the two realistic example policies. `mode: audit` in the shipped
# files is replaced here because the most conservative level wins (DESIGN
# §16.1), and this test is specifically about enforcement false positives.
# The two shipped examples both list `syscalls.observe` and cannot be merged
# (duplicate syscall names are a validation error), so enforce the broader
# control-plane example, which covers files, container paths, ssh and syscalls.
sed 's/^mode: audit$/mode: enforce/' policies/kubernetes/control-plane-node.yaml >"$POLICY"

# Create the fake PKI tree and allow-listed executable before the agent starts,
# so only the rotation itself is exercised (and must be silent). The allowed
# executable is a copy of /bin/mv: the kernel matches the process executable,
# not the script name.
FAKE_EXE="/usr/local/bin/kube-apiserver"
KUBE_ROOT_CREATED=1
FAKE_PKI_CREATED=1
$SUDO mkdir -p /etc/kubernetes/pki /usr/local/bin
echo old-ca | $SUDO tee /etc/kubernetes/pki/ca.key >/dev/null
echo new-ca | $SUDO tee /etc/kubernetes/pki/ca.key.new >/dev/null
$SUDO cp /bin/mv "$FAKE_EXE"
: >"$EVENTS"
: >"$LOG"
chmod 666 "$EVENTS" "$LOG"

echo "==> starting agent in enforce mode"
$SUDO sh -c 'echo $$ > "$1"; shift; exec "$@"' sh "$LOG.pid" \
  "$BIN" run --policy "$POLICY" --mode enforce --log-format json \
  --ports-interval 1 --baseline "learn=$WORK/learned-baseline.yaml" --learn-for 1h \
  >"$EVENTS" 2>"$LOG" &
PID=$!
for _ in $(seq 1 100); do
  [ -s "$LOG.pid" ] && AGENT_PID="$(cat "$LOG.pid")"
  grep -q "oxmoat started" "$LOG" 2>/dev/null && break
  if [ -n "$AGENT_PID" ] && ! $SUDO kill -0 "$AGENT_PID" 2>/dev/null; then
    echo "agent exited during startup; log:" >&2
    cat "$LOG" >&2
    exit 1
  fi
  sleep 0.1
done
grep -q "oxmoat started" "$LOG" || { echo "agent did not start" >&2; cat "$LOG" >&2; exit 1; }

step() { echo "==> benign: $1"; }

step "package-manager dry run"
if command -v apt-get >/dev/null; then
  $SUDO apt-get -s install -y curl >/dev/null 2>&1 || true
elif command -v dnf >/dev/null; then
  $SUDO dnf --assumeno install curl >/dev/null 2>&1 || true
elif command -v yum >/dev/null; then
  $SUDO yum --assumeno install curl >/dev/null 2>&1 || true
fi

step "compile a C file"
if command -v cc >/dev/null || command -v gcc >/dev/null; then
  printf 'int main(void){return 0;}\n' >"$WORK/build.c"
  (command -v cc >/dev/null && cc -o "$WORK/build" "$WORK/build.c") \
    || gcc -o "$WORK/build" "$WORK/build.c" 2>/dev/null || true
  [ -x "$WORK/build" ] && "$WORK/build" || true
fi

step "SSH login"
if command -v sshpass >/dev/null; then
  # A local password login is only possible when the image has a test account;
  # vm-test creates one. Here, authenticate to localhost if a key is available.
  ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=3 \
    localhost true >/dev/null 2>&1 || true
else
  echo "    SKIP: sshpass/sshd password login is not configured on this host"
fi

step "podman run"
if command -v podman >/dev/null && $SUDO podman images --format '{{.Repository}}:{{.Tag}}' 2>/dev/null \
  | grep -qx 'localhost/oxmoat:vmtest'; then
  $SUDO podman run --rm --network=none localhost/oxmoat:vmtest version >/dev/null 2>&1 || true
else
  echo "    SKIP: no localhost/oxmoat:vmtest image"
fi

step "log rotation"
if command -v logrotate >/dev/null; then
  mkdir -p "$WORK/logs"
  for i in $(seq 1 3); do echo "line $i" >"$WORK/logs/app.log"; done
  cat >"$WORK/logrotate.conf" <<EOF
$WORK/logs/app.log {
  rotate 2
  size 1
  copytruncate
  missingok
}
EOF
  $SUDO logrotate -f "$WORK/logrotate.conf" >/dev/null 2>&1 || true
else
  echo "    SKIP: logrotate is not installed"
fi

step "kubeadm-style PKI rotation by the allow-listed kube-apiserver"
$SUDO "$FAKE_EXE" /etc/kubernetes/pki/ca.key.new /etc/kubernetes/pki/ca.key || true

sleep 1
echo "==> stopping agent"
stop_status=0
$SUDO kill -INT "$AGENT_PID" 2>/dev/null || true
wait "$PID" 2>/dev/null || stop_status=$?
PID=""
AGENT_PID=""

echo "==> checking for false positives"
blocked="$(jq -s '[.[] | select(.action == "blocked")] | length' "$EVENTS" 2>/dev/null || echo 0)"
[ "$blocked" -eq 0 ] || {
  echo "FAIL: $blocked benign operation(s) were blocked" >&2
  jq -c 'select(.action == "blocked")' "$EVENTS" >&2 || true
  exit 1
}
allowed_events="$(jq -s '[.[] | select(.kind == "file" and .rule == "k8s-pki"
  and ((.process.exe // "") | endswith("/kube-apiserver")))] | length' "$EVENTS" 2>/dev/null || echo 0)"
[ "$allowed_events" -eq 0 ] || {
  echo "FAIL: $allowed_events event(s) from the allow-listed kube-apiserver" >&2
  exit 1
}
escapes="$(jq -s '[.[] | select(.kind == "container_escape")] | length' "$EVENTS" 2>/dev/null || echo 0)"
[ "$escapes" -eq 0 ] || {
  echo "FAIL: $escapes container-escape false positive(s)" >&2
  jq -c 'select(.kind == "container_escape")' "$EVENTS" >&2 || true
  exit 1
}
kills="$(jq -s '[.[] | select(.action == "killed")] | length' "$EVENTS" 2>/dev/null || echo 0)"
[ "$kills" -eq 0 ] || { echo "FAIL: $kills benign process(es) were killed" >&2; exit 1; }

echo "==> [benign] PASS (0 blocks, 0 allow-listed events, events: $EVENTS)"
