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
# 3. Every policy in policies/ is listed in policies/README.md and
#    docs/POLICY.md, embedded by oxmoat-core/tests/examples.rs, and starts with
#    a comment header.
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
while IFS= read -r file; do
  rel="${file#policies/}"
  for where in policies/README.md docs/POLICY.md; do
    if ! grep -qF "\`$rel\`" "$where"; then
      echo "policy sample $file is not listed in $where" >&2
      missing=$((missing + 1))
    fi
  done
  if ! grep -qF "include_str!(\"../../$file\")" oxmoat-core/tests/examples.rs; then
    echo "policy sample $file is not embedded in oxmoat-core/tests/examples.rs" >&2
    missing=$((missing + 1))
  fi
  if [ "$(head -c 1 "$file")" != "#" ]; then
    echo "policy sample $file has no header comment (what it detects, how to enforce)" >&2
    missing=$((missing + 1))
  fi
done < <(find policies -name '*.yaml' | sort)

if [ "$missing" -gt 0 ]; then
  echo "doc-check: FAIL ($missing problems)" >&2
  exit 1
fi
echo "doc-check: PASS (rustdoc clean; every public item documented; every policy sample catalogued and pinned)"
