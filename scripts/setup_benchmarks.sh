#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET="$ROOT/picoguard-demo/external_benchmarks"

command -v git >/dev/null 2>&1 || {
  echo "Missing git." >&2
  echo "On Ubuntu/Debian, run:" >&2
  echo "  sudo ./scripts/install_system_deps.sh" >&2
  exit 1
}

mkdir -p "$TARGET"

clone_if_missing() {
  local url="$1"
  local dir="$2"
  if [ -d "$TARGET/$dir/.git" ]; then
    echo "[skip] $dir already exists"
    return
  fi
  git clone --depth 1 "$url" "$TARGET/$dir"
}

clone_if_missing "https://github.com/agiresearch/ASB.git" "ASB"
clone_if_missing "https://github.com/uiuc-kang-lab/InjecAgent.git" "InjecAgent"
clone_if_missing "https://github.com/aisa-group/skill-inject.git" "skill-inject"

echo "Benchmark data is ready under: $TARGET"
