#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_BIN="${PYTHON_312:-python3.12}"
VENV="$ROOT/.venv-semgrep"

if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
  echo "Python 3.12 is required. Install Python 3.12 and rerun with PYTHON_312=/path/to/python3.12." >&2
  exit 2
fi

"$PYTHON_BIN" -c 'import sys; assert sys.version_info[:2] == (3, 12), f"Expected Python 3.12, got {sys.version.split()[0]}"'
"$PYTHON_BIN" -m venv "$VENV"
"$VENV/bin/python" -m pip install --disable-pip-version-check -r "$ROOT/requirements-semgrep.txt"
"$VENV/bin/semgrep" --version
echo "Set KAVACH_SEMGREP=true and KAVACH_SEMGREP_BIN=.venv-semgrep/bin/semgrep in .env, then restart Kavach."
