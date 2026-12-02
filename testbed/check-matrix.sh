#!/usr/bin/env bash
# Fail when a DESIGN.md feature ID has no row in testbed/TEST-MATRIX.md
# (DESIGN §12.1). Runs anywhere; no VM required.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DESIGN="$ROOT/DESIGN.md"
MATRIX="$ROOT/testbed/TEST-MATRIX.md"
[ -f "$DESIGN" ] && [ -f "$MATRIX" ] || { echo "missing DESIGN.md or TEST-MATRIX.md" >&2; exit 2; }

ids="$(grep -E '^Feature IDs:' "$DESIGN" | head -1 | sed 's/^Feature IDs:[[:space:]]*//' | tr ' ' '\n' | grep -E '^[A-Z][0-9]+$')"
[ -n "$ids" ] || { echo "DESIGN.md has no 'Feature IDs:' line" >&2; exit 2; }

missing=0
while read -r id; do
  [ -n "$id" ] || continue
  if ! grep -qE "^\\|[[:space:]]*$id[[:space:]]*\\|" "$MATRIX"; then
    echo "missing test row for feature $id" >&2
    missing=1
  fi
done <<<"$ids"

# Every row must name at least one concrete test (a non-'-' cell).
if grep -E '^\| [A-Z][0-9]+ ' "$MATRIX" | grep -vqE '\|.*[a-z].*\|'; then
  echo "a feature row has no test reference" >&2
  missing=1
fi

if [ "$missing" -ne 0 ]; then
  echo "check-matrix: FAIL" >&2
  exit 1
fi
echo "check-matrix: PASS ($(printf '%s\n' "$ids" | wc -l | tr -d ' ') feature IDs)"
