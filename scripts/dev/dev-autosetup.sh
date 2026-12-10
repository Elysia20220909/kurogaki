#!/usr/bin/env bash
# Linux / WSL, non-root. See docs/guides/dev-autosetup.md for prerequisites and recovery.
set -euo pipefail
REPO="$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)"
exec python3 "$REPO/scripts/dev/dev_autosetup.py" "$@"
