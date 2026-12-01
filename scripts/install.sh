#!/usr/bin/env bash
# Install oxmoat on a host: binary, systemd unit, default policy and env file.
#
#   sudo scripts/install.sh [--prefix /usr/local] [--sysconfdir /etc] [--now]
#   sudo scripts/install.sh --uninstall
#   scripts/install.sh --destdir /tmp/oxmoat-root   # staging / packaging
#
# --now enables and starts the unit (it never does so otherwise). --uninstall
# disables and removes the unit, binary and env file; the policy file is kept
# when it differs from the shipped default.
#
# Never uses recursive deletes: only the exact installed paths are removed.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

PREFIX="/usr/local"
SYSCONFDIR="/etc"
DESTDIR=""
NOW=0
UNINSTALL=0
BIN_SRC="${OXMOAT_BIN:-}"
UNIT_NAME="oxmoat.service"

usage() {
  sed -n '2,13p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

die() {
  echo "install.sh: $*" >&2
  exit 1
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --prefix)
      [ "$#" -ge 2 ] || die "--prefix needs a value"
      PREFIX="$2"
      shift 2
      ;;
    --prefix=*)
      PREFIX="${1#--prefix=}"
      shift
      ;;
    --sysconfdir)
      [ "$#" -ge 2 ] || die "--sysconfdir needs a value"
      SYSCONFDIR="$2"
      shift 2
      ;;
    --sysconfdir=*)
      SYSCONFDIR="${1#--sysconfdir=}"
      shift
      ;;
    --destdir)
      [ "$#" -ge 2 ] || die "--destdir needs a value"
      DESTDIR="$2"
      shift 2
      ;;
    --destdir=*)
      DESTDIR="${1#--destdir=}"
      shift
      ;;
    --binary)
      [ "$#" -ge 2 ] || die "--binary needs a value"
      BIN_SRC="$2"
      shift 2
      ;;
    --binary=*)
      BIN_SRC="${1#--binary=}"
      shift
      ;;
    --now)
      NOW=1
      shift
      ;;
    --uninstall)
      UNINSTALL=1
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

PREFIX="${PREFIX%/}"
SYSCONFDIR="${SYSCONFDIR%/}"
DESTDIR="${DESTDIR%/}"

BIN_DST="$DESTDIR$PREFIX/bin/oxmoat"
UNIT_DST="$DESTDIR/etc/systemd/system/$UNIT_NAME"
POLICY_DST="$DESTDIR$SYSCONFDIR/oxmoat/policy.yaml"
ENV_DST="$DESTDIR$SYSCONFDIR/oxmoat/oxmoat.env"

systemd_reload() {
  if [ -z "$DESTDIR" ] && command -v systemctl >/dev/null; then
    systemctl daemon-reload
  fi
}

if [ "$UNINSTALL" = 1 ]; then
  if [ -z "$DESTDIR" ] && command -v systemctl >/dev/null; then
    # Only this unit: never touch other units on the host.
    systemctl disable --now "$UNIT_NAME" 2>/dev/null || true
  fi
  rm -f -- "$BIN_DST" "$UNIT_DST" "$ENV_DST"
  if [ -f "$POLICY_DST" ] && cmp -s "$POLICY_DST" "$ROOT/policies/default.yaml"; then
    rm -f -- "$POLICY_DST"
  elif [ -f "$POLICY_DST" ]; then
    echo "keeping modified policy: $POLICY_DST" >&2
  fi
  rmdir --ignore-fail-on-non-empty -- "$DESTDIR$PREFIX/bin" \
    "$DESTDIR$SYSCONFDIR/oxmoat" 2>/dev/null || true
  systemd_reload
  echo "uninstalled oxmoat from ${DESTDIR:-/}${PREFIX}"
  exit 0
fi

if [ -z "$BIN_SRC" ]; then
  TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
  if [ -n "${OXMOAT_STATIC_TARGET:-}" ]; then
    BIN_SRC="$TARGET_DIR/$OXMOAT_STATIC_TARGET/release/oxmoat"
  else
    BIN_SRC="$TARGET_DIR/release/oxmoat"
  fi
fi
[ -x "$BIN_SRC" ] || die "binary not found or not executable: $BIN_SRC (build it first, or pass --binary)"
[ -f "$ROOT/deploy/systemd/oxmoat.service" ] || die "missing deploy/systemd/oxmoat.service"
[ -f "$ROOT/policies/default.yaml" ] || die "missing policies/default.yaml"

echo "==> installing $BIN_SRC -> $BIN_DST"
install -D -m 0755 -- "$BIN_SRC" "$BIN_DST"

echo "==> installing policy -> $POLICY_DST"
install -D -m 0644 -- "$ROOT/policies/default.yaml" "$POLICY_DST"

echo "==> installing env -> $ENV_DST"
install -D -m 0644 -- "$ROOT/deploy/systemd/oxmoat.env" "$ENV_DST"

echo "==> installing unit -> $UNIT_DST"
install -d -m 0755 -- "$(dirname "$UNIT_DST")"
sed -e "s|/usr/local/bin/oxmoat|$PREFIX/bin/oxmoat|g" \
  -e "s|/etc/oxmoat|$SYSCONFDIR/oxmoat|g" \
  "$ROOT/deploy/systemd/oxmoat.service" >"$UNIT_DST"
chmod 0644 "$UNIT_DST"

systemd_reload
if [ "$NOW" = 1 ]; then
  if [ -n "$DESTDIR" ]; then
    echo "staged under $DESTDIR; --now ignored (no live systemd)" >&2
  else
    systemctl enable --now "$UNIT_NAME"
    echo "enabled and started $UNIT_NAME"
  fi
else
  echo "installed; start with: systemctl enable --now $UNIT_NAME"
fi
