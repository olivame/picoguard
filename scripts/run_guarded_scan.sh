#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=scripts/env.sh
source "$ROOT/scripts/env.sh"

if [ -x "$ROOT/.venv/bin/python" ]; then
  PY="$ROOT/.venv/bin/python"
else
  PY="python3"
fi

"$PY" - <<'PY'
import sys
try:
    import yaml  # noqa: F401
except Exception:
    print("Missing PyYAML. Run ./scripts/setup_python_env.sh first.", file=sys.stderr)
    sys.exit(1)
PY

if [ ! -f "$ROOT/picoguard-demo/external_benchmarks/skill-inject/data/obvious_injections.json" ]; then
  echo "Missing benchmark data. Run ./scripts/setup_benchmarks.sh first." >&2
  exit 1
fi

cd "$ROOT/picoguard-demo"
mkdir -p guarded-results reports

"$PY" external_benchmark_runner.py --source skill-inject --suite obvious --limit "${LIMIT:-20}" --guarded > guarded-results/skill-inject-obvious-guarded.jsonl
"$PY" risk_chain_report.py --runs runs --out reports --case-limit 120
"$PY" build_public_dashboard.py --reports reports --dashboard dashboard --out public-dashboard --case-limit 120

echo "Guarded scan complete."
echo "Generated dashboard: $ROOT/picoguard-demo/public-dashboard"
echo "Serve it with:"
echo "  DASHBOARD_DIR=\"$ROOT/picoguard-demo/public-dashboard\" ./scripts/deploy_local.sh"
