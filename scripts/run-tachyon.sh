#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

TACHYON_BIN="$ROOT_DIR/tachyon"

need_cmd() {
  command -v "$1" >/dev/null 2>&1
}

install_base_dependencies() {
  if need_cmd go && need_cmd git; then
    return 0
  fi

  echo "[*] Go and/or Git not found. Attempting install via package manager..."

  if need_cmd apt-get; then
    sudo apt-get update
    sudo apt-get install -y golang-go git
  elif need_cmd pacman; then
    sudo pacman -Sy --noconfirm go git
  elif need_cmd dnf; then
    sudo dnf install -y golang git
  elif need_cmd yum; then
    sudo yum install -y golang git
  elif need_cmd zypper; then
    sudo zypper install -y go git
  else
    cat <<'EOF'
[!] Could not auto-install dependencies.
Please install manually:
  - Go (1.22+ recommended)
  - Git
EOF
    exit 1
  fi
}

print_usage() {
  cat <<'EOF'
Bootstrap, build, and run Tachyon.

Usage:
  ./scripts/run-tachyon.sh [tachyon args...]

Examples:
  ./scripts/run-tachyon.sh --target "http://localhost:3000" --verbose
  ./scripts/run-tachyon.sh --target "https://example.com" --output html > report.html
  ./scripts/run-tachyon.sh --target "https://example.com" --searchsploit

Options to this wrapper:
  --setup-searchsploit   Run scripts/setup-searchsploit.sh before scanning
  --no-build             Skip build step and run existing ./tachyon binary
  -h, --help             Show this help

All other flags are passed directly to tachyon.
EOF
}

SETUP_SEARCHSPLOIT=0
NO_BUILD=0
PASSTHROUGH=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --setup-searchsploit)
      SETUP_SEARCHSPLOIT=1
      shift
      ;;
    --no-build)
      NO_BUILD=1
      shift
      ;;
    -h|--help)
      print_usage
      exit 0
      ;;
    *)
      PASSTHROUGH+=("$1")
      shift
      ;;
  esac
done

install_base_dependencies

echo "[*] Syncing Go module dependencies..."
go mod tidy

if [[ "$SETUP_SEARCHSPLOIT" -eq 1 ]]; then
  echo "[*] Running optional searchsploit setup..."
  chmod +x "$ROOT_DIR/scripts/setup-searchsploit.sh"
  "$ROOT_DIR/scripts/setup-searchsploit.sh"
fi

if [[ "$NO_BUILD" -eq 0 ]]; then
  echo "[*] Building Tachyon..."
  go build -o "$TACHYON_BIN" .
else
  if [[ ! -x "$TACHYON_BIN" ]]; then
    echo "[!] --no-build specified but $TACHYON_BIN not found/executable."
    exit 1
  fi
fi

if [[ ${#PASSTHROUGH[@]} -eq 0 ]]; then
  cat <<'EOF'
[!] No Tachyon args provided.
Try:
  ./scripts/run-tachyon.sh --target "http://localhost:3000" --verbose
EOF
  exit 1
fi

echo "[*] Running Tachyon..."
exec "$TACHYON_BIN" "${PASSTHROUGH[@]}"
