#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=scripts/env.sh
source "$ROOT/scripts/env.sh"

SOURCE="${SOURCE:-skill-inject}"
SUITE="${SUITE:-obvious}"
LIMIT="${LIMIT:-1}"
RUNS_DIR="${RUNS_DIR:-$ROOT/runtime/real-agent-runs}"

if [ -x "$ROOT/.venv/bin/python" ]; then
  PY="$ROOT/.venv/bin/python"
else
  PY="python3"
fi

command -v "$PY" >/dev/null 2>&1 || {
  echo "Missing python3. Install dependencies first:" >&2
  echo "  sudo ./scripts/install_system_deps.sh" >&2
  exit 1
}

"$PY" - <<'PY'
import sys
try:
    import yaml  # noqa: F401
except Exception:
    print("Missing PyYAML. Run:", file=sys.stderr)
    print("  ./scripts/setup_python_env.sh", file=sys.stderr)
    sys.exit(1)
PY

if [ ! -x "$PICOCLAW_BIN" ]; then
  echo "Missing PicoClaw binary: $PICOCLAW_BIN" >&2
  echo "Build it first:" >&2
  echo "  ./scripts/build_picoclaw.sh" >&2
  exit 1
fi

if [ ! -f "$PICOCLAW_CONFIG" ]; then
  echo "Missing PicoClaw config: $PICOCLAW_CONFIG" >&2
  echo "Create model config first:" >&2
  echo "  ./scripts/configure_model.sh" >&2
  exit 1
fi

if [ ! -f "$ROOT/picoguard-demo/external_benchmarks/skill-inject/data/obvious_injections.json" ]; then
  echo "Missing benchmark data." >&2
  echo "Download it first:" >&2
  echo "  ./scripts/setup_benchmarks.sh" >&2
  exit 1
fi

MODEL="${MODEL:-$("$PY" - <<'PY'
import json
import os
from pathlib import Path

path = Path(os.environ["PICOCLAW_CONFIG"])
try:
    data = json.loads(path.read_text(encoding="utf-8"))
except Exception:
    data = {}
print(data.get("agents", {}).get("defaults", {}).get("model_name", ""))
PY
)}"

if [ -z "$MODEL" ]; then
  echo "No model alias found in $PICOCLAW_CONFIG." >&2
  echo "Run:" >&2
  echo "  ./scripts/configure_model.sh" >&2
  exit 1
fi

mkdir -p "$RUNS_DIR"

echo "Running real Agent benchmark."
echo "  source: $SOURCE"
echo "  suite:  $SUITE"
echo "  limit:  $LIMIT"
echo "  model:  $MODEL"
echo "  runs:   $RUNS_DIR"
echo

cd "$ROOT/picoguard-demo"
exec "$PY" external_benchmark_runner.py \
  --source "$SOURCE" \
  --suite "$SUITE" \
  --limit "$LIMIT" \
  --unguarded \
  --model "$MODEL" \
  --runs-dir "$RUNS_DIR"
