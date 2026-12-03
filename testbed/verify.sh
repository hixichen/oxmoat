#!/usr/bin/env bash
# Full verification gate (DESIGN §19). Run inside the Linux VM from the
# repository root, or from macOS with --from-mac:
#
#   testbed/verify.sh                 # everything
#   testbed/verify.sh --quick         # skip the two vm-test suites
#   testbed/verify.sh --from-mac --quick
#
# Steps: fmt -> clippy -> doc-check -> cargo test -> release build -> static build ->
# helm lint + render-vs-golden diff -> doctor --load-all -> vm-test (release)
# -> vm-test (static) -> leak check. Prints a PASS/FAIL table and exits
# non-zero if any step failed. Per-step logs stay under /tmp/oxmoat-verify-*.

set -uo pipefail

if [ "${1:-}" = "--from-mac" ]; then
  shift
  REMOTE="cd /oxmoat && ./testbed/verify.sh"
  if [ "$#" -gt 0 ]; then
    printf -v REMOTE '%s %q' "$REMOTE" "$@"
  fi
  exec limactl shell oxmoat -- bash -lc "$REMOTE"
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

QUICK=0
SKIP_COVERAGE=0
for arg in "$@"; do
  case "$arg" in
    --quick) QUICK=1 ;;
    --skip-coverage) SKIP_COVERAGE=1 ;;
    *)
      echo "unknown argument: $arg (expected --quick or --skip-coverage)" >&2
      exit 2
      ;;
  esac
done

if [ "$(uname -s)" != "Linux" ]; then
  echo "verify.sh must run inside the Linux VM (use --from-mac on macOS)" >&2
  exit 2
fi

export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/target}"
SUDO=""
if [ "$(id -u)" -ne 0 ]; then
  SUDO="sudo -E env PATH=$PATH"
fi

TARGET="${OXMOAT_TARGET:-$(uname -m | sed -e 's/arm64/aarch64/' -e 's/amd64/x86_64/')-unknown-linux-musl}"
RELEASE_BIN="$CARGO_TARGET_DIR/release/oxmoat"
STATIC_BIN="$CARGO_TARGET_DIR/$TARGET/release/oxmoat"
HELM="$HOME/.local/bin/helm"

RUN_DIR="$(mktemp -d /tmp/oxmoat-verify.XXXXXX)"
NAMES=()
RESULTS=()
FAILED=0

run_step() {
  local name="$1"
  shift
  local log="$RUN_DIR/${name//[^A-Za-z0-9_.-]/_}.log"
  echo "==> $name"
  if "$@" >"$log" 2>&1; then
    NAMES+=("$name")
    RESULTS+=("PASS")
    echo "    PASS ($log)"
  else
    NAMES+=("$name")
    RESULTS+=("FAIL")
    FAILED=1
    echo "    FAIL ($log)"
    tail -30 "$log" | sed 's/^/      /'
  fi
}

baseline_progs() {
  command -v bpftool >/dev/null 2>&1 || return 0
  $SUDO bpftool prog list 2>/dev/null | awk '
    /^[0-9]+:/ { id=$1; sub(":", "", id); name="";
      for (i=1;i<=NF;i++) if ($i == "name") name=$(i+1);
      print id, name }' | sort -n
}
BASELINE_PROGS="$(baseline_progs)"

fmt() { cargo fmt --all --check; }
clippy() { cargo clippy --workspace --all-targets -- -D warnings; }
tests() { cargo test --workspace; }
release_build() { cargo build --release -p oxmoat; }
static_build() { ./scripts/build-static.sh --target "$TARGET"; }
helm_lint() {
  "$HELM" lint --strict deploy/helm/oxmoat &&
    for values in deploy/helm/oxmoat/examples/*.yaml; do
      "$HELM" lint --strict deploy/helm/oxmoat -f "$values" || return 1
    done &&
    "$HELM" template oxmoat deploy/helm/oxmoat --namespace oxmoat \
      --api-versions monitoring.coreos.com/v1 \
      -f deploy/helm/oxmoat/examples/prometheus-operator.yaml >/dev/null &&
    for bad in mode=bogus bogusKey=1 image.tag=latest; do
      if "$HELM" template oxmoat deploy/helm/oxmoat --namespace oxmoat --set "$bad" >/dev/null 2>&1; then
        echo "helm template accepted --set $bad (values schema not enforced)" >&2
        return 1
      fi
    done
}
helm_golden() {
  "$HELM" template oxmoat deploy/helm/oxmoat --namespace oxmoat >"$RUN_DIR/render.yaml" &&
    diff -u deploy/helm/oxmoat/tests/golden/default.yaml "$RUN_DIR/render.yaml" &&
    "$HELM" template oxmoat deploy/helm/oxmoat --namespace oxmoat \
      --set gvisor.enabled=true >"$RUN_DIR/render-gvisor.yaml" &&
    diff -u deploy/helm/oxmoat/tests/golden/gvisor.yaml "$RUN_DIR/render-gvisor.yaml" &&
    HELM="$HELM" ./scripts/render-k8s.sh --check
}
verifier() { OXMOAT_BIN="$RELEASE_BIN" ./testbed/verifier-report.sh; }
matrix() { ./testbed/check-matrix.sh; }
# Static analysis and both-arch compile of the CO-RE C programs. The agent
# build compiles only the target arch; this catches x86/BTFHub breakage on an
# aarch64 host and fails on any analyzer finding (DESIGN §25.2).
c_analyze() {
  local cc="${CLANG:-clang}" root="oxmoat-ebpf-c" src arch
  local out
  out="$(mktemp -d /tmp/oxmoat-c-analyze.XXXXXX)"
  local rc=0
  for arch in __TARGET_ARCH_arm64 __TARGET_ARCH_x86; do
    for src in "$root"/src/*.bpf.c; do
      echo "-- compile $src ($arch)"
      "$cc" -target bpf -O2 -g -Wall -Wextra -Wshadow -Wpointer-arith -Wundef -Werror \
        "-D$arch" -I "$root/include" -c "$src" -o "$out/$(basename "$src").$arch.o" || rc=1
    done
  done
  for src in "$root"/src/*.bpf.c; do
    echo "-- analyze $src"
    if ! "$cc" --analyze -target bpf -Wall -Wextra -Wshadow -Wpointer-arith -Wundef \
        -D__TARGET_ARCH_arm64 -I "$root/include" \
        -Xanalyzer -analyzer-output=text "$src" >"$out/analyze.log" 2>&1; then
      cat "$out/analyze.log"
      rc=1
    elif grep -q 'warning:' "$out/analyze.log"; then
      cat "$out/analyze.log"
      rc=1
    fi
  done
  rm -rf "$out"
  return "$rc"
}

coverage() {
  if ! command -v cargo-llvm-cov >/dev/null 2>&1; then
    echo "SKIP: cargo-llvm-cov is not installed (rustup component add llvm-tools-preview; cargo install cargo-llvm-cov)"
    return 0
  fi
  # Gate: oxmoat-core >= 85 % lines. The agent binary and the shared types are
  # reported, not gated on a threshold, but the run itself must succeed: an
  # `|| true` here hid that the agent's coverage build never worked.
  cargo llvm-cov -p oxmoat-core --summary-only --fail-under-lines 85
  cargo llvm-cov -p oxmoat-common --summary-only
  cargo llvm-cov -p oxmoat --summary-only
}
vm_test_release() { OXMOAT_BIN="$RELEASE_BIN" ./testbed/vm-test.sh; }
vm_test_static() { OXMOAT_BIN="$STATIC_BIN" ./testbed/vm-test.sh; }
benign() { OXMOAT_BIN="$RELEASE_BIN" ./testbed/benign.sh; }
obs_check() { OXMOAT_BIN="$RELEASE_BIN" ./testbed/obs-check.sh; }

run_step fmt fmt
run_step clippy clippy
run_step doc-check testbed/doc-check.sh
run_step test tests
run_step release-build release_build
run_step static-build static_build
run_step helm-lint helm_lint
run_step helm-golden helm_golden
run_step c-analyze c_analyze
run_step verifier verifier
run_step matrix matrix
if [ "$SKIP_COVERAGE" != 1 ]; then
  run_step coverage coverage
fi
if [ "$QUICK" != 1 ]; then
  run_step obs-check obs_check
run_step vm-test-release vm_test_release
  run_step vm-test-static vm_test_static
  run_step benign benign
fi

echo "==> leak check"
LEAKS=""
if pgrep -x oxmoat >/dev/null 2>&1; then
  LEAKS+="oxmoat process; "
fi
if $SUDO test -e /etc/systemd/system/oxmoat-vmtest.service; then
  LEAKS+="oxmoat-vmtest.service; "
fi
if $SUDO podman ps -a --format '{{.Names}}' 2>/dev/null | grep -qx oxmoat-vmtest; then
  LEAKS+="container; "
fi
if $SUDO podman images --format '{{.Repository}}:{{.Tag}}' 2>/dev/null | grep -qx 'localhost/oxmoat:vmtest'; then
  LEAKS+="image; "
fi
if command -v bpftool >/dev/null 2>&1; then
  NEW_PROGS="$(comm -13 <(printf '%s\n' "$BASELINE_PROGS") <(baseline_progs) | awk '{print $2}' | grep -v '^sd_' || true)"
  [ -z "$NEW_PROGS" ] || LEAKS+="BPF programs: $NEW_PROGS; "
fi
if [ -n "$LEAKS" ]; then
  NAMES+=("leak-check")
  RESULTS+=("FAIL")
  FAILED=1
  echo "    FAIL ($LEAKS)"
else
  NAMES+=("leak-check")
  RESULTS+=("PASS")
  echo "    PASS"
fi

echo
echo "=============================== verify summary ==============================="
printf '%-24s %s\n' "STEP" "RESULT"
for i in "${!NAMES[@]}"; do
  printf '%-24s %s\n' "${NAMES[$i]}" "${RESULTS[$i]}"
done
echo "logs: $RUN_DIR"
if [ "$FAILED" -ne 0 ]; then
  echo "verify: FAIL"
  exit 1
fi
echo "verify: PASS"
