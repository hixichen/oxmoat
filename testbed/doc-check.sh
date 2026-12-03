#!/usr/bin/env bash
# API documentation gate (any OS with a Rust toolchain).
#
#   testbed/doc-check.sh
#
# 1. rustdoc builds the workspace with warnings as errors (broken intra-doc
#    links, malformed code blocks).
# 2. Every public type, function, method and constant in oxmoat-core and
#    oxmoat-common has documentation. Struct fields and enum variants are
#    exempt: most are self-describing config fields.
set -euo pipefail
cd "$(dirname "$0")/.."

RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace --quiet

missing=0
for crate in oxmoat-core oxmoat-common; do
  items="$(cargo rustdoc -p "$crate" --lib --quiet -- -W missing_docs 2>&1 |
    awk '/^warning: missing documentation for/ {
           kind = $0; sub(/warning: missing documentation for /, "", kind)
           getline; if ($0 ~ /-->/) { sub(/^ *--> /, ""); print kind " | " $0 }
         }' | grep -vE '^a (struct field|variant)' || true)"
  if [ -n "$items" ]; then
    echo "undocumented public items in $crate:" >&2
    printf '  %s\n' "$items" >&2
    missing=$((missing + $(printf '%s\n' "$items" | wc -l)))
  fi
done
if [ "$missing" -gt 0 ]; then
  echo "doc-check: FAIL ($missing undocumented items)" >&2
  exit 1
fi
echo "doc-check: PASS (rustdoc clean; every public item documented)"
