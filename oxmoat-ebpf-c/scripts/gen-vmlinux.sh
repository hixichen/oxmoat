#!/bin/sh
# Regenerate the reference vmlinux headers used to compile oxmoat-ebpf-c.
#
# CO-RE relocates field offsets, but the local header still has to describe the
# target's field names and types (notably `struct pt_regs` and the tracepoint
# record structs). One header per supported arch is therefore committed:
#
#   include/vmlinux_aarch64.h  <- Ubuntu 24.04 6.8 aarch64 (/sys/kernel/btf/vmlinux)
#   include/vmlinux_x86_64.h   <- BTFHub ubuntu/20.04/x86_64 5.11.0-1009-aws.btf
#
# Usage:
#   scripts/gen-vmlinux.sh aarch64 /sys/kernel/btf/vmlinux
#   scripts/gen-vmlinux.sh x86_64  /path/to/5.15.0-xx-generic.btf
#
# Requires bpftool (linux-tools). The second argument is a raw BTF blob or a
# running kernel's /sys/kernel/btf/vmlinux.
set -eu

arch=${1:-}
source=${2:-}
if [ -z "$arch" ] || [ -z "$source" ]; then
	echo "usage: $0 {aarch64|x86_64} <vmlinux-btf-or-file>" >&2
	exit 2
fi
case "$arch" in
aarch64) out="$(dirname "$0")/../include/vmlinux_aarch64.h" ;;
x86_64) out="$(dirname "$0")/../include/vmlinux_x86_64.h" ;;
*)
	echo "unsupported arch: $arch (expected aarch64 or x86_64)" >&2
	exit 2
	;;
esac
command -v bpftool >/dev/null || { echo "bpftool is required" >&2; exit 1; }

bpftool btf dump file "$source" format c >"$out.tmp"
mv "$out.tmp" "$out"
echo "wrote $out ($(wc -l <"$out") lines)"
