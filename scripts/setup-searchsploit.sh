#!/usr/bin/env bash
set -euo pipefail

echo "[*] Installing searchsploit (Exploit-DB) dependencies..."

if command -v searchsploit >/dev/null 2>&1; then
  echo "[+] searchsploit already installed: $(command -v searchsploit)"
  exit 0
fi

if command -v apt-get >/dev/null 2>&1; then
  sudo apt-get update
  sudo apt-get install -y exploitdb
elif command -v pacman >/dev/null 2>&1; then
  sudo pacman -Sy --noconfirm exploitdb
elif command -v dnf >/dev/null 2>&1; then
  sudo dnf install -y exploitdb
elif command -v yum >/dev/null 2>&1; then
  sudo yum install -y exploitdb
elif command -v zypper >/dev/null 2>&1; then
  sudo zypper install -y exploitdb
else
  cat <<'EOF'
[!] Could not detect a supported package manager.

Manual install options:
- Kali/Debian/Ubuntu: install package `exploitdb` (provides searchsploit)
- Or install SearchSploit from Exploit-DB:
  https://www.exploit-db.com/searchsploit
EOF
  exit 1
fi

if command -v searchsploit >/dev/null 2>&1; then
  echo "[+] Installed: $(searchsploit -h 2>/dev/null | head -n 1 || true)"
  echo "[+] Path: $(command -v searchsploit)"
else
  echo "[!] Installation finished but searchsploit not found in PATH."
  exit 1
fi

