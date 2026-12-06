#!/usr/bin/env bash
# macOS / Linux launcher for GradeAssist (forwards all arguments to quickstart.py).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if command -v python3 >/dev/null 2>&1; then
    PY=python3
elif command -v python >/dev/null 2>&1; then
    PY=python
else
    echo "Error: Python 3.10+ is required and was not found on PATH." >&2
    exit 1
fi

exec "$PY" "$SCRIPT_DIR/quickstart.py" "$@"
