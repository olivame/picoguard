#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REQUIRED_GO="1.25.10"
missing_required=0
go_problem=0
yaml_problem=0
if [ -x "$ROOT/.venv/bin/python" ]; then
  PY="$ROOT/.venv/bin/python"
else
  PY="python3"
fi

check_cmd() {
  local name="$1"
  if command -v "$name" >/dev/null 2>&1; then
    case "$name" in
      go) echo "[ok] $name: $(go version)" ;;
      git) echo "[ok] $name: $(git --version)" ;;
      python3) echo "[ok] $name: $(python3 --version)" ;;
      node) echo "[ok] $name: $(node --version)" ;;
      pnpm) echo "[ok] $name: $(pnpm --version)" ;;
      *) echo "[ok] $name" ;;
    esac
  else
    echo "[missing] $name"
    case "$name" in
      python3|git|go) missing_required=1 ;;
    esac
  fi
}

echo "System: $(uname -s) $(uname -m)"
check_cmd python3
check_cmd git
check_cmd go
check_cmd node
check_cmd pnpm

if command -v go >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1; then
  if ! python3 - "$REQUIRED_GO" <<'PY'
import re
import subprocess
import sys

required = tuple(int(x) for x in sys.argv[1].split("."))
text = subprocess.check_output(["go", "version"], text=True)
match = re.search(r"go(\d+)\.(\d+)(?:\.(\d+))?", text)
current = tuple(int(x or 0) for x in match.groups()) if match else (0, 0, 0)
sys.exit(0 if current >= required else 1)
PY
  then
    echo "[problem] go: PicoClaw build needs Go $REQUIRED_GO or newer"
    go_problem=1
  fi
fi

if command -v "$PY" >/dev/null 2>&1; then
  if "$PY" - <<'PY'
try:
    import yaml  # noqa: F401
except Exception:
    raise SystemExit(1)
PY
  then
    echo "[ok] PyYAML"
  else
    echo "[missing] PyYAML"
    yaml_problem=1
  fi
fi

if [ -d "$ROOT/demo-data/public-dashboard/dashboard" ]; then
  echo "[ok] sample dashboard assets"
else
  echo "[missing] sample dashboard assets"
fi

if [ -f "$ROOT/picoclaw/go.mod" ]; then
  echo "[ok] picoclaw source"
else
  echo "[missing] picoclaw source"
fi

if [ -f "$ROOT/picoguard-demo/picoguard_demo.py" ]; then
  echo "[ok] picoguard demo source"
else
  echo "[missing] picoguard demo source"
fi

if [ -x "$ROOT/picoclaw/build/picoclaw" ]; then
  echo "[ok] picoclaw binary"
else
  echo "[missing] picoclaw binary"
fi

if [ -f "$ROOT/picoguard-demo/external_benchmarks/skill-inject/data/obvious_injections.json" ]; then
  echo "[ok] benchmark data"
else
  echo "[missing] benchmark data"
fi

if [ -f "$ROOT/runtime/picoclaw-home/config.json" ]; then
  echo "[ok] local PicoClaw config"
else
  echo "[missing] local PicoClaw config"
fi

echo
echo "Next for the static dashboard:"
if ! command -v python3 >/dev/null 2>&1 || [ ! -d "$ROOT/demo-data/public-dashboard/dashboard" ]; then
  echo "  sudo ./scripts/install_system_deps.sh"
else
  echo "  ./scripts/deploy_local.sh"
fi

echo
echo "Next for generated guarded reports:"
if ! command -v python3 >/dev/null 2>&1 || ! command -v git >/dev/null 2>&1; then
  echo "  sudo ./scripts/install_system_deps.sh"
elif [ "$yaml_problem" -eq 1 ]; then
  echo "  ./scripts/setup_python_env.sh"
elif [ ! -f "$ROOT/picoguard-demo/external_benchmarks/skill-inject/data/obvious_injections.json" ]; then
  echo "  ./scripts/setup_python_env.sh"
  echo "  ./scripts/setup_benchmarks.sh"
else
  echo "  LIMIT=3 ./scripts/run_guarded_scan.sh"
fi

echo
echo "Next for real Agent benchmark:"
if [ "$missing_required" -eq 1 ] || [ "$go_problem" -eq 1 ]; then
  echo "  sudo ./scripts/install_system_deps.sh"
elif [ ! -x "$ROOT/picoclaw/build/picoclaw" ]; then
  echo "  ./scripts/build_picoclaw.sh"
elif [ "$yaml_problem" -eq 1 ]; then
  echo "  ./scripts/setup_python_env.sh"
elif [ ! -f "$ROOT/picoguard-demo/external_benchmarks/skill-inject/data/obvious_injections.json" ]; then
  echo "  ./scripts/setup_benchmarks.sh"
elif [ ! -f "$ROOT/runtime/picoclaw-home/config.json" ]; then
  echo "  ./scripts/configure_model.sh"
else
  echo "  ./scripts/run_real_agent_benchmark.sh"
fi
