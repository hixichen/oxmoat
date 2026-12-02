#!/bin/sh
# Read-only preflight for vendor-managed / GPU nodes (DESIGN §24.4).
#
# Prints the §16 enforcement rungs this kernel is expected to provide, without
# installing anything and without root where the kernel exposes the facts to
# unprivileged readers. `oxmoat doctor` remains authoritative: every
# `expect NAME=1` line below must have a matching `[ok] NAME` in doctor.
#
#   sh testbed/preflight.sh
#   testbed/preflight.sh --json
set -eu

json=0
[ "${1:-}" = "--json" ] || true
[ "${1:-}" = "--json" ] && json=1

release="$(uname -r)"
machine="$(uname -m)"
page_size="$(getconf PAGE_SIZE 2>/dev/null || echo 0)"
cpus="$(getconf _NPROCESSORS_ONLN 2>/dev/null || nproc 2>/dev/null || echo 0)"

# Endianness: the eBPF object is bpfel (little-endian).
endian="$(printf '\1\0' | od -An -tu2 2>/dev/null | tr -d ' ')"
[ "$endian" = "1" ] && byte_order=little || byte_order=big

# Kernel major.minor.
major="$(printf '%s' "$release" | sed -E 's/^([0-9]+)\.([0-9]+).*/\1/')"
minor="$(printf '%s' "$release" | sed -E 's/^([0-9]+)\.([0-9]+).*/\2/')"
[ -n "$major" ] || major=0
[ -n "$minor" ] || minor=0
version_ge() { # version_ge MAJOR MINOR WANT_MAJOR WANT_MINOR
  [ "$1" -gt "$3" ] || { [ "$1" -eq "$3" ] && [ "$2" -ge "$4" ]; }
}

btf=0
[ -r /sys/kernel/btf/vmlinux ] && btf=1
lsm_list="$(cat /sys/kernel/security/lsm 2>/dev/null || true)"
case ",$lsm_list," in *,bpf,*) lsm_active=1 ;; *) lsm_active=0 ;; esac

config=""
for candidate in "/boot/config-$release" /proc/config.gz; do
  if [ -r "$candidate" ]; then config="$candidate"; break; fi
done
config_has() {
  [ -n "$config" ] || return 1
  case "$config" in
    *.gz) gzip -dc "$config" 2>/dev/null | grep -qx "CONFIG_$1=y" ;;
    *) grep -qx "CONFIG_$1=y" "$config" 2>/dev/null ;;
  esac
}
config_has_bpf_lsm=0
config_has BPF_LSM && config_has_bpf_lsm=1 || true
config_override=0
config_has BPF_KPROBE_OVERRIDE && config_override=1 || true
call_ops=0
config_has DYNAMIC_FTRACE_WITH_CALL_OPS && call_ops=1 || true

# arm64 gained BPF trampolines in 6.0; x86_64 has them since 5.7. The 6.3
# call-ops build returns ENOTSUPP from register_fentry and is treated as no.
trampolines=0
case "$machine" in
  aarch64|arm64) if version_ge "$major" "$minor" 6 0; then trampolines=1; fi ;;
  x86_64|amd64) if version_ge "$major" "$minor" 5 7; then trampolines=1; fi ;;
esac
if [ "$trampolines" = 1 ] && version_ge "$major" "$minor" 6 3 && ! version_ge "$major" "$minor" 6 4; then
  [ "$call_ops" = 1 ] && trampolines=0
fi

ringbuf=0
if version_ge "$major" "$minor" 5 8; then ringbuf=1; fi
fentry=0
if [ "$btf" = 1 ] && [ "$trampolines" = 1 ]; then fentry=1; fi
fmod_ret="$fentry"
# BPF LSM needs the active lsm= list *and* trampolines to attach.
bpf_lsm=0
if [ "$lsm_active" = 1 ] && [ "$trampolines" = 1 ]; then bpf_lsm=1; fi

error_injection=0
if [ -r /sys/kernel/debug/error_injection/list ] && grep -q . /sys/kernel/debug/error_injection/list 2>/dev/null; then
  error_injection=1
elif [ "$(id -u)" -ne 0 ]; then
  # Cannot decide without root; doctor has the final word.
  error_injection=unknown
fi
override=0
if [ "$config_override" = 1 ] && [ "$trampolines" = 1 ] && [ "$error_injection" != 0 ]; then
  override=1
fi
override_return="$override"

cgroup_v2=0
if [ -f /sys/fs/cgroup/cgroup.controllers ]; then cgroup_v2=1; fi

kprobe=0
kprobe_known=1
if [ -r /sys/kernel/debug/tracing/kprobe_events ] || [ -r /sys/kernel/tracing/kprobe_events ]; then
  kprobe=1
elif [ "$(id -u)" -ne 0 ]; then
  # Non-root cannot see tracefs on most distros; doctor (root) decides.
  kprobe_known=0
fi

if [ "$json" = 1 ]; then
  printf '{"release":"%s","arch":"%s","endian":"%s","page_size":%s,"cpus":%s,"btf":%s,"bpf_lsm":%s,"fentry":%s,"fmod_ret":%s,"override_return":%s,"kprobe":%s,"ringbuf":%s,"cgroup_v2":%s}\n' \
    "$release" "$machine" "$byte_order" "$page_size" "$cpus" "$btf" "$bpf_lsm" "$fentry" "$fmod_ret" "$override" "$kprobe" "$ringbuf" "$cgroup_v2"
  exit 0
fi

echo "kernel: $release ($machine, $byte_order endian, ${page_size}-byte pages, $cpus CPUs)"
echo "btf=1 bpf_lsm=$bpf_lsm fentry=$fentry fmod_ret=$fmod_ret override_return=$override kprobe=$kprobe ringbuf=$ringbuf cgroup_v2=$cgroup_v2"
echo "# expected §16 rungs (doctor is authoritative)"
# `expect` is a promise the comparison enforces. Attach-based rungs can only be
# predicted from the kernel build (Debian 6.1 lists bpf in lsm= yet refuses the
# attach), so they are printed as `maybe`; doctor remains authoritative.
echo "expect btf=$btf"
echo "expect ring_buffer=$ringbuf"
if [ "$kprobe_known" = 1 ]; then
  echo "expect kprobe=$kprobe"
else
  echo "unknown kprobe"
fi
for feature in bpf_lsm fentry fmod_ret override_return; do
  eval "value=\$$feature"
  if [ "$value" = 1 ]; then
    echo "maybe $feature=1"
  else
    echo "expect $feature=0"
  fi
done
if [ "$bpf_lsm" = 1 ]; then
  echo "rung files=lsm exec=lsm syscalls=lsm"
elif [ "$fmod_ret" = 1 ]; then
  echo "rung files=fmod_ret exec=fmod_ret syscalls=fmod_ret"
elif [ "$override" = 1 ]; then
  echo "rung files=observe exec=observe syscalls=kprobe_override"
else
  echo "rung files=observe exec=observe syscalls=observe"
fi
echo "rung egress=cgroup_sock_addr devices=cgroup_dev"
