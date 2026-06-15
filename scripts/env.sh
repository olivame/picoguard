#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [ -f "$ROOT/.env" ]; then
  set -a
  # shellcheck disable=SC1091
  source "$ROOT/.env"
  set +a
fi

export PICOCLAW_HOME="${PICOCLAW_HOME:-$ROOT/runtime/picoclaw-home}"
export PICOCLAW_CONFIG="${PICOCLAW_CONFIG:-$PICOCLAW_HOME/config.json}"
export PICOCLAW_WORKSPACE="${PICOCLAW_WORKSPACE:-$PICOCLAW_HOME/workspace}"
export PICOCLAW_BIN="${PICOCLAW_BIN:-$ROOT/picoclaw/build/picoclaw}"
export GOCACHE="${GOCACHE:-$ROOT/runtime/cache/go-build}"
export GOMODCACHE="${GOMODCACHE:-$ROOT/runtime/cache/go-mod}"
export PYTHONUNBUFFERED=1

mkdir -p "$PICOCLAW_HOME" "$PICOCLAW_WORKSPACE" "$ROOT/runtime/cache"
