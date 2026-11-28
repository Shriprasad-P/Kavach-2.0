#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PYTHON="${PYTHON_312:-python3.12}"

if ! command -v "$PYTHON" >/dev/null 2>&1; then
  echo "Python 3.12 is required. Set PYTHON_312 to its executable path." >&2
  exit 1
fi

"$PYTHON" -m venv "$ROOT/.venv-adk"
"$ROOT/.venv-adk/bin/python" -m pip install --upgrade pip
"$ROOT/.venv-adk/bin/python" -m pip install -r "$ROOT/requirements-adk.txt"

echo "Google ADK installed in $ROOT/.venv-adk"
echo "Set KAVACH_PYTHON=.venv-adk/bin/python in .env and start Ollama locally."
