#!/usr/bin/env bash
# Kernel matrix runner (macOS host). For each kernel in kernels.txt (or the ones given as
# arguments): select it in the oxmoat-matrix VM, restart that VM, confirm `uname -r`, copy in the
# static oxmoat binary, and run `doctor`, `doctor --load-all` and the vm-test suite against it.
# Results land in $OUT/<kernel>/ and a summary table is printed.
#
#   testbed/matrix/run.sh                 # all kernels
#   testbed/matrix/run.sh 5.15 7.0        # a subset
#   BIN=/path/to/static/oxmoat testbed/matrix/run.sh
#   SUITE=0 testbed/matrix/run.sh         # boot + doctor only
#   MATRIX_VM=oxmoat-debian12 testbed/matrix/run.sh current   # a distro VM, its own kernel
#
# Safety: only the oxmoat-matrix VM is restarted (never the dev VM `oxmoat`); the repository is
# mounted read-only inside it; the binary is copied to /tmp in the VM.
set -euo pipefail
LIMACTL="${LIMACTL:-$(command -v limactl || echo "$HOME/.local/lima/bin/limactl")}"
VM="${MATRIX_VM:-oxmoat-matrix}"
DEV_VM="${DEV_VM:-oxmoat}"
here="$(cd "$(dirname "$0")" && pwd)"
OUT="${OUT:-$(mktemp -d "${TMPDIR:-/tmp}/oxmoat-matrix.XXXXXX")}"
mkdir -p "$OUT"
[ "$VM" != "$DEV_VM" ] || { echo "refusing: matrix VM must not be the dev VM" >&2; exit 2; }

if [ "$#" -gt 0 ]; then kernels=("$@"); else
  kernels=(); while read -r v _; do kernels+=("$v"); done < <(grep -vE '^\s*(#|$)' "$here/kernels.txt")
fi

# Static binary: explicit BIN, else copy the one built in the dev VM.
bin="${BIN:-}"
if [ -z "$bin" ]; then
  bin="$OUT/oxmoat"
  "$LIMACTL" copy "$DEV_VM:/home/$USER.guest/target/aarch64-unknown-linux-musl/release/oxmoat" "$bin" 2>/dev/null \
    || "$LIMACTL" shell "$DEV_VM" -- bash -lc 'cat $HOME/target/aarch64-unknown-linux-musl/release/oxmoat' > "$bin"
  chmod +x "$bin"
fi
file "$bin" | grep -qE "statically linked|static-pie linked" || { echo "not a static binary: $bin" >&2; exit 1; }

vmsh() { "$LIMACTL" shell "$VM" -- bash -lc "$1"; }
summary="$OUT/summary.tsv"
printf 'kernel\tuname\tlsm_bpf\tbtf\tdoctor\tload_all\tpreflight\tsuite_pass\tsuite_skip\tsuite_fail\n' > "$summary"

for k in "${kernels[@]}"; do
  d="$OUT/$k"; mkdir -p "$d"
  if [ "$k" = current ]; then
    # Distro VMs (testbed/matrix/distro/*.yaml): test the running kernel; no switch, no reboot.
    echo "==> [$k] using the running kernel of $VM"
    rel=$(vmsh 'uname -r')
  else
    echo "==> [$k] selecting kernel"
    rel=$(vmsh "sudo /oxmoat/testbed/matrix/boot-kernel.sh $k") || { echo "[$k] cannot select" >&2; continue; }
    "$LIMACTL" stop "$VM" >/dev/null 2>&1 || true
    "$LIMACTL" start "$VM" --tty=false >/dev/null 2>&1
  fi
  got=$(vmsh 'uname -r')
  if [ "$got" != "$rel" ]; then
    echo "[$k] booted $got, expected $rel" | tee "$d/error.txt"
    printf '%s\t%s\t-\t-\tBOOT-FAIL\t-\t0\t0\t0\n' "$k" "$got" >> "$summary"; continue
  fi
  "$LIMACTL" copy "$bin" "$VM:/tmp/oxmoat-bin" >/dev/null
  "$LIMACTL" copy "$here/../preflight.sh" "$VM:/tmp/oxmoat-preflight.sh" >/dev/null
  # limactl copy does not always preserve the executable bit.
  vmsh 'sudo chmod 0755 /tmp/oxmoat-bin' >/dev/null
  vmsh 'cat /sys/kernel/security/lsm; echo; ls /sys/kernel/btf/vmlinux; getconf PAGESIZE; nproc' > "$d/host.txt" 2>&1 || true
  lsm=$(grep -q bpf "$d/host.txt" && echo yes || echo no)
  btf=$(grep -q /sys/kernel/btf/vmlinux "$d/host.txt" && echo yes || echo no)
  vmsh 'sudo /tmp/oxmoat-bin doctor' > "$d/doctor.txt" 2>&1 && doc=ok || doc=FAIL
  vmsh 'sh /tmp/oxmoat-preflight.sh' > "$d/preflight.txt" 2>&1 || true
  preflight=ok
  while IFS= read -r line; do
    case "$line" in
      "expect "*=1)
        feature="${line#expect }"; feature="${feature%%=*}"
        alt="$feature"; [ "$feature" = ring_buffer ] && alt=ring_buffer
        if ! grep -qE "^\[ok\][[:space:]]+${alt}([[:space:]]|$)" "$d/doctor.txt"; then
          echo "preflight promised $feature=1 but doctor says unavailable" >> "$d/preflight.txt"
          preflight=FAIL
        fi
        ;;
      "expect "*=0)
        feature="${line#expect }"; feature="${feature%%=*}"
        if grep -qE "^\[ok\][[:space:]]+${feature}([[:space:]]|$)" "$d/doctor.txt"; then
          echo "preflight promised $feature=0 but doctor reports it available" >> "$d/preflight.txt"
          preflight=FAIL
        fi
        ;;
    esac
  done < "$d/preflight.txt"
  if vmsh 'sudo /tmp/oxmoat-bin doctor --help' 2>/dev/null | grep -q -- --load-all; then
    vmsh 'sudo /tmp/oxmoat-bin doctor --load-all' > "$d/load-all.txt" 2>&1 && la=ok || la=FAIL
  else la=n/a; fi
  if [ "${SUITE:-1}" = 1 ]; then
    vmsh "cd /oxmoat && t=testbed/vm-test.sh; [ -f \$t ] || t=scripts/vm-test.sh; sudo env OXMOAT_BIN=/tmp/oxmoat-bin OXMOAT_STRESS=${OXMOAT_STRESS:-0} OXMOAT_VMTEST_ONLY='${OXMOAT_VMTEST_ONLY:-}' ./\$t" > "$d/suite.log" 2>&1 || true
  else : > "$d/suite.log"; fi
  pass=$(grep -c '\] PASS' "$d/suite.log" || true)
  skip=$(grep -c '\] SKIP' "$d/suite.log" || true)
  fail=$(grep -cE '\] FAIL|^FAIL' "$d/suite.log" || true)
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$k" "$got" "$lsm" "$btf" "$doc" "$la" "$preflight" "$pass" "$skip" "$fail" >> "$summary"
  vmsh 'rm -f /tmp/oxmoat-bin /tmp/oxmoat-preflight.sh; pgrep -xc oxmoat || true' > "$d/leftover-agents.txt" 2>&1 || true
done

echo "==> results: $OUT"
column -t -s $'\t' "$summary"
