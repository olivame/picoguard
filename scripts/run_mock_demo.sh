#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
"$ROOT/scripts/bootstrap.sh"

command -v python3 >/dev/null 2>&1 || {
  echo "Missing python3." >&2
  echo "On Ubuntu/Debian, run:" >&2
  echo "  sudo ./scripts/install_system_deps.sh" >&2
  exit 1
}

cd "$ROOT/picoguard-demo"
exec python3 picoguard_demo.py --all
