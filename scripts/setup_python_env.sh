#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
command -v python3 >/dev/null 2>&1 || {
  echo "Missing python3." >&2
  echo "On Ubuntu/Debian, run:" >&2
  echo "  sudo ./scripts/install_system_deps.sh" >&2
  exit 1
}

python3 -m venv "$ROOT/.venv"
# shellcheck disable=SC1091
source "$ROOT/.venv/bin/activate"
python -m pip install --upgrade pip
python -m pip install -r "$ROOT/requirements.txt"

echo "Python environment ready: $ROOT/.venv"
