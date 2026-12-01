#!/bin/bash
# Select the kernel for the next boot: boot-kernel.sh <version-prefix, e.g. 6.5 or stock>
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
want="$1"
if [ "$want" = stock ]; then
  rel=$(ls /boot/vmlinuz-*-generic | sed 's#/boot/vmlinuz-##' | grep -vE -- '-0[0-9]{5}-' | sort -V | tail -1)
else
  rel=$(ls /boot/vmlinuz-"${want}".0-*-generic 2>/dev/null | sed 's#/boot/vmlinuz-##' | sort -V | tail -1)
fi
[ -n "$rel" ] || { echo "kernel $want not installed" >&2; exit 1; }
entry="Advanced options for Ubuntu>Ubuntu, with Linux $rel"
grep -q "Ubuntu, with Linux $rel'" /boot/grub/grub.cfg || { echo "no grub entry for $rel" >&2; exit 1; }
sed -i 's/^GRUB_DEFAULT=.*/GRUB_DEFAULT=saved/' /etc/default/grub
update-grub >/dev/null 2>&1
grub-set-default "$entry"
echo "$rel"
