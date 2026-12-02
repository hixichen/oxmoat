#!/bin/bash
# Install the matrix kernels (testbed/matrix/kernels.txt) inside the oxmoat-matrix VM.
# Every .deb is verified against the mainline CHECKSUMS file before dpkg sees it.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
[ "$(uname -m)" = aarch64 ] || { echo "arm64 only" >&2; exit 1; }
here="$(cd "$(dirname "$0")" && pwd)"
base=https://kernel.ubuntu.com/mainline
work="$(mktemp -d /tmp/oxmoat-kernels.XXXXXX)"
trap 'rm -rf --one-file-system "$work"' EXIT
# Mainline kernels >= 7.0 hand run-parts two directories (/etc/kernel/postinst.d and
# /usr/share/kernel/postinst.d); Ubuntu 24.04's run-parts 5.17 accepts one ("missing operand").
# Matrix-VM-only shim: run the real run-parts once per existing directory.
if [ ! -x /usr/local/sbin/run-parts ]; then
  cat > /usr/local/sbin/run-parts <<'SHIM'
#!/bin/bash
opts=(); dirs=()
for a in "$@"; do case "$a" in -*) opts+=("$a");; *) dirs+=("$a");; esac; done
[ "${#dirs[@]}" -le 1 ] && exec /bin/run-parts "$@"
for d in "${dirs[@]}"; do [ -d "$d" ] || continue; /bin/run-parts "${opts[@]}" "$d" || exit $?; done
SHIM
  chmod 0755 /usr/local/sbin/run-parts
fi
# /boot on the Ubuntu cloud image is 891 MB; with MODULES=most each mainline initramfs is ~68 MB
# and a dozen kernels do not fit. Every matrix kernel boots the same virtual hardware, so only the
# modules that hardware needs (MODULES=dep, ~1/3 the size) are packed. Regenerate once if changed.
conf=/etc/initramfs-tools/conf.d/oxmoat-matrix.conf
if [ "$(cat "$conf" 2>/dev/null)" != "MODULES=dep" ]; then
  echo "MODULES=dep" > "$conf"
  update-initramfs -u -k all
fi
grep -vE '^\s*(#|$)' "$here/kernels.txt" | while read -r ver dir; do
  [ "$dir" = - ] && continue   # distro kernel (e.g. stock / stock-nolsm): nothing to download
  if dpkg-query -W -f="${Status}" "linux-image-unsigned-${ver}.0-*-generic" 2>/dev/null | grep -q "install ok installed"; then
    echo "== $ver already installed"; continue
  fi
  echo "== $ver ($dir)"
  d="$work/$dir"; mkdir -p "$d"
  curl -fsSL "$base/$dir/arm64/CHECKSUMS" -o "$d/CHECKSUMS"
  curl -fsSL "$base/$dir/arm64/" -o "$d/index.html"
  debs=$(grep -oE 'linux-(image-unsigned|modules)-[0-9.]+-[0-9]+-generic_[^"<>]*_arm64\.deb' "$d/index.html" | sort -u)
  [ "$(echo "$debs" | wc -l)" = 2 ] || { echo "unexpected package list for $dir: $debs" >&2; exit 1; }
  for f in $debs; do
    curl -fsSL "$base/$dir/arm64/$f" -o "$d/$f"
    want=$(awk -v f="$f" 'length($1)==64 && $2==f {print $1; exit}' "$d/CHECKSUMS")
    [ -n "$want" ] || { echo "no sha256 for $f" >&2; exit 1; }
    echo "$want  $d/$f" | sha256sum -c -
  done
  DEBIAN_FRONTEND=noninteractive apt-get install -y "$d"/*.deb
done
# finish any trigger left pending by a kernel postinst (see the run-parts shim above)
dpkg --configure -a
update-grub
grep -E "menuentry '.*Linux [0-9]" /boot/grub/grub.cfg | sed -E "s/.*Linux ([^ ']+).*/\1/" | sort -uV
