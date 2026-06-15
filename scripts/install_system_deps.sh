#!/usr/bin/env bash
set -Eeuo pipefail

GO_VERSION="${GO_VERSION:-1.25.10}"
INSTALL_GO="${INSTALL_GO:-1}"

if [ "$(id -u)" -ne 0 ]; then
  echo "This script installs system packages and Go under /usr/local." >&2
  echo "Run it with sudo:" >&2
  echo "  sudo ./scripts/install_system_deps.sh" >&2
  exit 1
fi

if ! command -v apt-get >/dev/null 2>&1; then
  echo "This installer supports Ubuntu/Debian systems with apt-get." >&2
  echo "For other Linux distributions, install these manually:" >&2
  echo "  python3 python3-venv python3-pip git curl ca-certificates build-essential make" >&2
  echo "  Go ${GO_VERSION} or newer" >&2
  exit 1
fi

echo "Installing system packages..."
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y \
  ca-certificates \
  curl \
  git \
  python3 \
  python3-pip \
  python3-venv \
  build-essential \
  make \
  tar \
  gzip

go_is_new_enough() {
  command -v go >/dev/null 2>&1 || return 1
  python3 - "$GO_VERSION" <<'PY'
import re
import subprocess
import sys

required = tuple(int(x) for x in sys.argv[1].split("."))
text = subprocess.check_output(["go", "version"], text=True)
match = re.search(r"go(\d+)\.(\d+)(?:\.(\d+))?", text)
if not match:
    sys.exit(1)
current = tuple(int(x or 0) for x in match.groups())
sys.exit(0 if current >= required else 1)
PY
}

if [ "$INSTALL_GO" = "0" ]; then
  echo "Skipping Go install because INSTALL_GO=0."
elif go_is_new_enough; then
  echo "Go is already new enough: $(go version)"
else
  case "$(uname -m)" in
    x86_64|amd64) GO_ARCH="amd64" ;;
    aarch64|arm64) GO_ARCH="arm64" ;;
    *)
      echo "Unsupported CPU architecture for automatic Go install: $(uname -m)" >&2
      echo "Install Go ${GO_VERSION}+ manually from https://go.dev/dl/" >&2
      exit 1
      ;;
  esac

  tmp_dir="$(mktemp -d)"
  trap 'rm -rf "$tmp_dir"' EXIT
  archive="$tmp_dir/go${GO_VERSION}.linux-${GO_ARCH}.tar.gz"
  url="https://go.dev/dl/go${GO_VERSION}.linux-${GO_ARCH}.tar.gz"

  echo "Downloading Go ${GO_VERSION} for linux/${GO_ARCH}..."
  curl -fL --retry 3 "$url" -o "$archive"

  if [ -e /usr/local/go ]; then
    backup="/usr/local/go.backup.$(date +%Y%m%d%H%M%S)"
    echo "Moving existing /usr/local/go to $backup"
    mv /usr/local/go "$backup"
  fi

  tar -C /usr/local -xzf "$archive"
  ln -sf /usr/local/go/bin/go /usr/local/bin/go
  ln -sf /usr/local/go/bin/gofmt /usr/local/bin/gofmt
  echo "Installed: $(/usr/local/go/bin/go version)"
fi

echo
echo "System dependencies are ready."
echo "Next:"
echo "  ./scripts/doctor.sh"
