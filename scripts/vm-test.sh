#!/usr/bin/env bash
# Forwarding stub: the suite moved to testbed/vm-test.sh (see testbed/README.md).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
exec "$ROOT/testbed/vm-test.sh" "$@"
