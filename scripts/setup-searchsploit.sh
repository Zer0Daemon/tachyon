#!/usr/bin/env bash
#
# setup-searchsploit.sh
# =====================
#
# Standalone helper for installing searchsploit (Exploit-DB) and
# syncing its database. The full Tachyon installer (install.sh) calls
# the same logic; this script exists for users who only want the
# Exploit-DB integration without rebuilding/installing the binary.
#
# Usage:
#   ./setup-searchsploit.sh                # install + sync DB
#   ./setup-searchsploit.sh --no-update    # install only, skip `searchsploit -u`
#
# Exits 0 on success, 1 on failure.

set -euo pipefail

SKIP_UPDATE=0
for arg in "$@"; do
    case "$arg" in
        --no-update) SKIP_UPDATE=1 ;;
        -h|--help)
            sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *) echo "[!] unknown arg: $arg" >&2; exit 1 ;;
    esac
done

have() { command -v "$1" >/dev/null 2>&1; }

# DB-populated check (mirrors install.sh). Returns 0 if a recognizable
# Exploit-DB CSV/exploit tree exists.
exploitdb_populated() {
    local candidates=(
        /usr/share/exploitdb
        /opt/exploitdb
        /usr/share/exploit-database
        "${HOME:-/root}/.exploitdb"
    )
    for d in "${candidates[@]}"; do
        if [[ -f "$d/files_exploits.csv" ]] && [[ $(wc -l < "$d/files_exploits.csv" 2>/dev/null || echo 0) -gt 100 ]]; then
            echo "$d"; return 0
        fi
        if [[ -d "$d/exploits" ]] && [[ -n "$(find "$d/exploits" -maxdepth 3 -name '*.txt' -o -name '*.py' -o -name '*.rb' 2>/dev/null | head -1)" ]]; then
            echo "$d"; return 0
        fi
    done
    return 1
}

echo "[*] Installing searchsploit (Exploit-DB) dependencies..."

if have searchsploit; then
    echo "[+] searchsploit already installed: $(command -v searchsploit)"
else
    if have apt-get; then
        sudo apt-get update
        sudo apt-get install -y exploitdb
    elif have pacman; then
        sudo pacman -Sy --noconfirm --needed exploitdb
    elif have dnf; then
        sudo dnf install -y exploitdb
    elif have yum; then
        sudo yum install -y exploitdb
    elif have zypper; then
        sudo zypper --non-interactive install exploitdb
    else
        cat <<'EOF' >&2
[!] Could not detect a supported package manager.

Manual install options:
- Kali/Debian/Ubuntu: install package `exploitdb` (provides searchsploit)
- Arch: pacman -S exploitdb
- Or install SearchSploit from Exploit-DB:
  https://www.exploit-db.com/searchsploit
EOF
        exit 1
    fi

    if ! have searchsploit; then
        echo "[!] Install finished but searchsploit not found in PATH." >&2
        exit 1
    fi
    echo "[+] Installed: $(command -v searchsploit)"
fi

# Sync the DB if it's missing/empty. Exit code from `searchsploit -u`
# isn't trustworthy across distros (it shells out to apt on Kali),
# so we check the filesystem afterwards instead.
if [[ $SKIP_UPDATE -eq 1 ]]; then
    echo "[*] --no-update: skipping 'searchsploit -u'"
elif db_dir="$(exploitdb_populated)"; then
    echo "[+] Exploit-DB already populated at $db_dir — skipping sync"
else
    echo "[*] Syncing Exploit-DB database (this can take a couple minutes)..."
    sudo searchsploit -u 2>&1 | tail -5 | sed 's/^/    /' || true
    if db_dir="$(exploitdb_populated)"; then
        echo "[+] Exploit-DB synced (DB at $db_dir)"
    else
        echo "[!] Exploit-DB still not populated. Try: sudo searchsploit -u" >&2
        echo "[!] Or reinstall the package with your package manager." >&2
        exit 1
    fi
fi

echo "[+] searchsploit ready."
