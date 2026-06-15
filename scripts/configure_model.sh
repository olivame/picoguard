#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=scripts/env.sh
source "$ROOT/scripts/env.sh"

usage() {
  cat <<'EOF'
Usage:
  ./scripts/configure_model.sh

Optional non-interactive form:
  MODEL_NAME=my-model PROVIDER=openai MODEL=gpt-5.4 API_BASE=https://api.openai.com/v1 API_KEY=sk-... ./scripts/configure_model.sh

For local providers that do not need an API key:
  MODEL_NAME=local-ollama PROVIDER=ollama MODEL=llama3.1:8b API_BASE=http://localhost:11434/v1 NO_API_KEY=1 ./scripts/configure_model.sh

What this writes:
  runtime/picoclaw-home/config.json
  runtime/picoclaw-home/.security.yml
EOF
}

if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
  usage
  exit 0
fi

command -v python3 >/dev/null 2>&1 || {
  echo "Missing python3. Install dependencies first:" >&2
  echo "  sudo ./scripts/install_system_deps.sh" >&2
  exit 1
}

ask_default() {
  local var_name="$1"
  local prompt="$2"
  local default_value="$3"
  local current_value="${!var_name:-}"
  if [ -n "$current_value" ]; then
    printf '%s' "$current_value"
    return
  fi
  if [ -t 0 ]; then
    local answer
    read -r -p "$prompt [$default_value]: " answer
    printf '%s' "${answer:-$default_value}"
    return
  fi
  printf '%s' "$default_value"
}

ask_secret() {
  local var_name="$1"
  local prompt="$2"
  local current_value="${!var_name:-}"
  if [ -n "$current_value" ]; then
    printf '%s' "$current_value"
    return
  fi
  if [ "${NO_API_KEY:-0}" = "1" ]; then
    printf ''
    return
  fi
  if [ -t 0 ]; then
    local answer
    read -r -s -p "$prompt: " answer
    echo >&2
    printf '%s' "$answer"
    return
  fi
  echo "API_KEY is required in non-interactive mode, unless NO_API_KEY=1 is set." >&2
  usage >&2
  exit 2
}

MODEL_NAME="$(ask_default MODEL_NAME "Model alias used by PicoClaw" "openai-default")"
PROVIDER="$(ask_default PROVIDER "Provider name" "openai")"
MODEL="$(ask_default MODEL "Provider model name" "gpt-5.4")"
API_BASE="$(ask_default API_BASE "API base URL" "https://api.openai.com/v1")"
API_KEY="$(ask_secret API_KEY "API key, input is hidden")"

if [ -z "$MODEL_NAME" ] || [ -z "$PROVIDER" ] || [ -z "$MODEL" ]; then
  echo "MODEL_NAME, PROVIDER and MODEL cannot be empty." >&2
  exit 2
fi

MODEL_NAME="$MODEL_NAME" \
PROVIDER="$PROVIDER" \
MODEL="$MODEL" \
API_BASE="$API_BASE" \
API_KEY="$API_KEY" \
PICOCLAW_CONFIG="$PICOCLAW_CONFIG" \
PICOCLAW_HOME="$PICOCLAW_HOME" \
PICOCLAW_WORKSPACE="$PICOCLAW_WORKSPACE" \
python3 - <<'PY'
import json
import os
from pathlib import Path

config_path = Path(os.environ["PICOCLAW_CONFIG"])
home = Path(os.environ["PICOCLAW_HOME"])
workspace = Path(os.environ["PICOCLAW_WORKSPACE"])
security_path = home / ".security.yml"

model_name = os.environ["MODEL_NAME"]
provider = os.environ["PROVIDER"]
model = os.environ["MODEL"]
api_base = os.environ["API_BASE"]
api_key = os.environ["API_KEY"]

home.mkdir(parents=True, exist_ok=True)
workspace.mkdir(parents=True, exist_ok=True)

if config_path.exists():
    try:
        config = json.loads(config_path.read_text(encoding="utf-8"))
    except Exception:
        config = {}
else:
    config = {}

config["version"] = config.get("version", 1)
defaults = config.setdefault("agents", {}).setdefault("defaults", {})
defaults["workspace"] = str(workspace)
defaults["restrict_to_workspace"] = True
defaults["model_name"] = model_name

entry = {
    "model_name": model_name,
    "provider": provider,
    "model": model,
    "enabled": True,
}
if api_base:
    entry["api_base"] = api_base

model_list = [m for m in config.get("model_list", []) if not isinstance(m, dict) or m.get("model_name") != model_name]
model_list.insert(0, entry)
config["model_list"] = model_list

config_path.write_text(json.dumps(config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
config_path.chmod(0o600)

if api_key:
    key = json.dumps(model_name, ensure_ascii=False)
    value = json.dumps(api_key, ensure_ascii=False)
    security_path.write_text(f"model_list:\n  {key}:\n    api_keys:\n      - {value}\n", encoding="utf-8")
    security_path.chmod(0o600)

print(f"Config written: {config_path}")
print(f"Workspace: {workspace}")
print(f"Default model alias: {model_name}")
if api_key:
    print(f"Secret file written: {security_path}")
else:
    print("No API key written because NO_API_KEY=1 or API_KEY was empty.")
PY

echo
echo "Next:"
echo "  ./scripts/build_picoclaw.sh"
echo "  ./scripts/run_real_agent_benchmark.sh"
