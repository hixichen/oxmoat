#!/usr/bin/env bash
# Build a fully static oxmoat for a musl target, with the eBPF object embedded.
#
#   scripts/build-static.sh [--target aarch64-unknown-linux-musl]
#
# Must run on a Linux host: the eBPF object is built by `aya-build` (nightly +
# bpf-linker), and the agent links against musl. Cross-arch builds need a
# target-prefixed cross linker; without one the script fails with a clear
# message instead of producing a broken binary. CI builds each musl target on
# its native runner.
#
# Environment: CARGO_TARGET_DIR (defaults to $ROOT/target), OXMOAT_TARGET.
# Output: $CARGO_TARGET_DIR/<target>/release/oxmoat

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

usage() {
  sed -n '2,15p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

TARGET="${OXMOAT_TARGET:-}"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --target)
      [ "$#" -ge 2 ] || { echo "--target needs a value" >&2; exit 2; }
      TARGET="$2"
      shift 2
      ;;
    --target=*)
      TARGET="${1#--target=}"
      shift
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      echo "unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [ -z "$TARGET" ]; then
  case "$(uname -m)" in
    aarch64 | arm64) TARGET="aarch64-unknown-linux-musl" ;;
    x86_64 | amd64) TARGET="x86_64-unknown-linux-musl" ;;
    *)
      echo "unsupported host architecture: $(uname -m)" >&2
      exit 1
      ;;
  esac
fi

case "$TARGET" in
  aarch64-unknown-linux-musl | x86_64-unknown-linux-musl) ;;
  *)
    echo "unsupported target: $TARGET (expected aarch64-unknown-linux-musl or x86_64-unknown-linux-musl)" >&2
    exit 2
    ;;
esac

if [ "$(uname -s)" != "Linux" ]; then
  echo "error: static Linux binaries must be built on Linux (host is $(uname -s)); use the Lima VM or CI" >&2
  exit 1
fi

HOST_ARCH="$(uname -m)"
TARGET_ARCH="${TARGET%%-*}"
TARGET_ENV="$(echo "$TARGET" | tr 'a-z-' 'A-Z_')"
if [ "$HOST_ARCH" != "$TARGET_ARCH" ]; then
  if command -v "${TARGET_ARCH}-linux-musl-gcc" >/dev/null; then
    CROSS_CC="${TARGET_ARCH}-linux-musl-gcc"
  elif command -v "${TARGET_ARCH}-linux-gnu-gcc" >/dev/null; then
    CROSS_CC="${TARGET_ARCH}-linux-gnu-gcc"
  else
    echo "error: cannot build $TARGET on $HOST_ARCH: no ${TARGET_ARCH}-linux-{musl,gnu}-gcc cross linker" >&2
    echo "       CI builds this target on a native runner; this host can build ${HOST_ARCH}-unknown-linux-musl" >&2
    exit 1
  fi
  export "CARGO_TARGET_${TARGET_ENV}_LINKER=$CROSS_CC"
fi

command -v cargo >/dev/null || { echo "error: cargo not on PATH" >&2; exit 1; }
command -v rustup >/dev/null || { echo "error: rustup not on PATH" >&2; exit 1; }
command -v bpf-linker >/dev/null || { echo "error: bpf-linker not on PATH (needed by aya-build)" >&2; exit 1; }
command -v clang >/dev/null || { echo "error: clang not on PATH (needed for the CO-RE C object, DESIGN §25)" >&2; exit 1; }
command -v bpftool >/dev/null || { echo "error: bpftool not on PATH (needed to statically link the Rust and C objects, DESIGN §25.3)" >&2; exit 1; }
command -v python3 >/dev/null || { echo "error: python3 not on PATH" >&2; exit 1; }
command -v readelf >/dev/null || { echo "error: readelf not on PATH (binutils)" >&2; exit 1; }

if ! rustup target list --installed | grep -qx "$TARGET"; then
  echo "error: rustup target $TARGET is not installed; run: rustup target add $TARGET" >&2
  exit 1
fi
if ! rustup run nightly rustc --version >/dev/null 2>&1; then
  echo "error: the nightly toolchain is required for the eBPF object" >&2
  exit 1
fi

# Native musl builds link with musl-gcc when available; the rustc musl target
# is self-contained but the default `cc` driver is not guaranteed to be musl.
if [ "$HOST_ARCH" = "$TARGET_ARCH" ] && command -v musl-gcc >/dev/null; then
  export "CARGO_TARGET_${TARGET_ENV}_LINKER=musl-gcc"
fi

TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
BIN="$TARGET_DIR/$TARGET/release/oxmoat"

echo "==> building oxmoat for $TARGET (release: lto=thin, strip=debuginfo)"
cargo build --locked --release --target "$TARGET" -p oxmoat

[ -x "$BIN" ] || { echo "error: $BIN was not produced" >&2; exit 1; }

echo "==> verifying static linkage"
file "$BIN"
# Decide from the ELF itself, not from `file`/`ldd` wording: x86_64 musl builds are
# static-pie ("static-pie linked"), which is fully static but not "statically linked".
# Static means: no program interpreter and no NEEDED shared libraries.
if readelf -lW "$BIN" | grep -q 'INTERP'; then
  echo "error: $BIN has a program interpreter (dynamically linked)" >&2
  exit 1
fi
if readelf -dW "$BIN" 2>/dev/null | grep -q '(NEEDED)'; then
  echo "error: $BIN needs shared libraries:" >&2
  readelf -dW "$BIN" | grep '(NEEDED)' >&2
  exit 1
fi

echo "==> verifying the embedded eBPF object keeps .BTF"
# The object lives in the build script's OUT_DIR; several hashes can exist
# after profile/flag changes, so probe newest-first for the bytes embedded in
# the final binary.
mapfile -t OBJECTS < <(
  find "$TARGET_DIR/$TARGET/release/build" -path '*/out/oxmoat-ebpf*' -type f \
    -printf '%T@ %p\n' 2>/dev/null | sort -rn | cut -d' ' -f2-
)
[ "${#OBJECTS[@]}" -gt 0 ] || {
  echo "error: no eBPF object found under $TARGET_DIR/$TARGET/release/build" >&2
  exit 1
}
EMBEDDED=""
for object in "${OBJECTS[@]}"; do
  # `grep` without -q consumes the whole readelf output: with `pipefail`, a
  # short-circuiting grep would make readelf die of SIGPIPE and fail the check.
  if ! readelf -SW "$object" 2>/dev/null | grep -F '.BTF' >/dev/null; then
    continue
  fi
  if python3 - "$BIN" "$object" <<'PY'
import sys

with open(sys.argv[1], "rb") as handle:
    binary = handle.read()
with open(sys.argv[2], "rb") as handle:
    obj = handle.read()
sys.exit(0 if binary.find(obj) >= 0 else 1)
PY
  then
    EMBEDDED="$object"
    break
  fi
done
[ -n "$EMBEDDED" ] || {
  echo "error: no .BTF-carrying eBPF object is embedded in $BIN" >&2
  exit 1
}
echo "    object: $EMBEDDED ($(stat -c %s "$EMBEDDED") bytes)"
readelf -SW "$EMBEDDED" | grep -F '.BTF' >/dev/null
echo "    .BTF present; user-space DWARF stripped (profile.release.strip=debuginfo)"

SIZE="$(stat -c %s "$BIN")"
echo "==> static binary ready"
printf 'binary: %s\n' "$BIN"
printf 'size: %s bytes (%s)\n' "$SIZE" "$(numfmt --to=iec "$SIZE" 2>/dev/null || echo "$SIZE")"
