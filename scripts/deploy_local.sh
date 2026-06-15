#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=scripts/env.sh
source "$ROOT/scripts/env.sh"

HOST="${HOST:-127.0.0.1}"
PORT="${PORT:-8765}"
DASHBOARD_DIR="${DASHBOARD_DIR:-$ROOT/demo-data/public-dashboard}"

command -v python3 >/dev/null 2>&1 || {
  echo "Missing python3." >&2
  echo "On Ubuntu/Debian, run:" >&2
  echo "  sudo ./scripts/install_system_deps.sh" >&2
  exit 1
}

if [ ! -d "$DASHBOARD_DIR/dashboard" ]; then
  echo "Cannot find dashboard assets: $DASHBOARD_DIR/dashboard" >&2
  echo "Use the bundled sample dashboard:" >&2
  echo "  DASHBOARD_DIR=\"$ROOT/demo-data/public-dashboard\" ./scripts/deploy_local.sh" >&2
  exit 1
fi

"$ROOT/scripts/bootstrap.sh"

echo
echo "Local dashboard is starting."
echo "Open: http://$HOST:$PORT/dashboard/"
echo "Press Ctrl+C to stop."
echo

cd "$DASHBOARD_DIR"
exec python3 -m http.server "$PORT" --bind "$HOST"
