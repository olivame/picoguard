#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=scripts/env.sh
source "$ROOT/scripts/env.sh"

HOST="${HOST:-127.0.0.1}"
PORT="${PORT:-8766}"

if [ -x "$ROOT/.venv/bin/python" ]; then
  PY="$ROOT/.venv/bin/python"
else
  PY="python3"
fi

if [ ! -f "$ROOT/picoguard-demo/reports/cases/index.json" ]; then
  echo "Missing reports/cases/index.json. Run ./scripts/run_guarded_scan.sh after setting up benchmarks." >&2
  exit 1
fi

if [ ! -f "$ROOT/picoguard-demo/external_benchmarks/skill-inject/data/obvious_injections.json" ]; then
  echo "Missing benchmark data. Run ./scripts/setup_benchmarks.sh first." >&2
  exit 1
fi

echo "Starting live demo backend."
echo "Open: http://$HOST:$PORT/dashboard/live.html"
echo "Press Ctrl+C to stop."

cd "$ROOT/picoguard-demo"
exec "$PY" live_demo_server.py --host "$HOST" --port "$PORT"
