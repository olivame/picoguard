#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_PICOCLAW=0

for arg in "$@"; do
  case "$arg" in
    --build-picoclaw) BUILD_PICOCLAW=1 ;;
    -h|--help)
      echo "Usage: ./scripts/bootstrap.sh [--build-picoclaw]"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 2
      ;;
  esac
done

# shellcheck source=scripts/env.sh
source "$ROOT/scripts/env.sh"

if [ "$(uname -s)" != "Linux" ]; then
  echo "This release is prepared for Linux. Current system: $(uname -s)" >&2
  exit 1
fi

command -v python3 >/dev/null 2>&1 || {
  echo "Missing python3." >&2
  echo "On Ubuntu/Debian, run:" >&2
  echo "  sudo ./scripts/install_system_deps.sh" >&2
  exit 1
}

ROOT="$ROOT" PICOCLAW_CONFIG="$PICOCLAW_CONFIG" PICOCLAW_WORKSPACE="$PICOCLAW_WORKSPACE" python3 - <<'PY'
import json
import os
from pathlib import Path

config_path = Path(os.environ["PICOCLAW_CONFIG"])
workspace = Path(os.environ["PICOCLAW_WORKSPACE"])
config_path.parent.mkdir(parents=True, exist_ok=True)
workspace.mkdir(parents=True, exist_ok=True)

if not config_path.exists():
    config = {
        "version": 1,
        "agents": {
            "defaults": {
                "workspace": str(workspace),
                "restrict_to_workspace": True
            }
        }
    }
    config_path.write_text(json.dumps(config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
PY

echo "Runtime prepared:"
echo "  PICOCLAW_HOME=$PICOCLAW_HOME"
echo "  PICOCLAW_CONFIG=$PICOCLAW_CONFIG"
echo "  PICOCLAW_WORKSPACE=$PICOCLAW_WORKSPACE"

if [ "$BUILD_PICOCLAW" -eq 0 ]; then
  echo "PicoClaw build skipped. Run ./scripts/build_picoclaw.sh when you need the real agent."
  exit 0
fi

command -v go >/dev/null 2>&1 || {
  echo "Missing Go." >&2
  echo "On Ubuntu/Debian, run:" >&2
  echo "  sudo ./scripts/install_system_deps.sh" >&2
  echo "Then rerun:" >&2
  echo "  ./scripts/build_picoclaw.sh" >&2
  exit 1
}

python3 - <<'PY'
import re
import subprocess
import sys

text = subprocess.check_output(["go", "version"], text=True)
match = re.search(r"go(\d+)\.(\d+)(?:\.(\d+))?", text)
if not match:
    print(f"Cannot parse Go version: {text.strip()}", file=sys.stderr)
    sys.exit(1)
version = tuple(int(x or 0) for x in match.groups())
required = (1, 25, 10)
if version < required:
    print(f"Go {required[0]}.{required[1]}.{required[2]}+ is required by picoclaw/go.mod. Current: {text.strip()}", file=sys.stderr)
    print("On Ubuntu/Debian, run:", file=sys.stderr)
    print("  sudo ./scripts/install_system_deps.sh", file=sys.stderr)
    sys.exit(1)
PY

cd "$ROOT/picoclaw"
make build

echo "PicoClaw built at: $PICOCLAW_BIN"
