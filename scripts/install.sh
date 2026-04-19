#!/usr/bin/env bash
#
# install.sh
# ==========
#
# Installer for Tachyon on Debian / Ubuntu / Kali / their derivatives.
#
# What it does:
#   1. Checks the host has the build prerequisites (go, git, make).
#      Installs them via apt if missing and --install-deps was passed.
#   2. Builds the tachyon binary from the current source tree.
#   3. Installs the binary to /usr/local/bin/tachyon (or --prefix).
#   4. Installs searchsploit (package: exploitdb) and runs its
#      database sync so Exploit-DB enrichment works out of the box.
#   5. Creates /etc/tachyon/ for config + scope files, with a starter
#      example scope file copied in.
#   6. Optionally installs a systemd unit for the web UI bound to
#      localhost:8080 (disabled by default; pass --enable-web).
#
# Usage:
#   sudo ./install.sh                                   # default install
#   sudo ./install.sh --install-deps                    # install deps first
#   sudo ./install.sh --prefix /opt/tachyon             # custom prefix
#   sudo ./install.sh --enable-web                      # add systemd unit
#   sudo ./install.sh --no-searchsploit                 # skip exploitdb
#   sudo ./install.sh --uninstall                       # remove everything
#
# Exit codes:
#   0   Success
#   1   Usage / argument error
#   2   Missing prerequisite and --install-deps not passed
#   3   Build failed
#   4   Install step failed
#
# This script is idempotent — running it twice is safe.

set -euo pipefail

# ---- defaults ----
PREFIX="/usr/local"
INSTALL_DEPS=0
ENABLE_WEB=0
SKIP_SEARCHSPLOIT=0
UNINSTALL=0
SOURCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# ---- pretty output ----
if [[ -t 1 ]] && [[ -z "${NO_COLOR:-}" ]]; then
    C_RESET=$'\e[0m'
    C_BOLD=$'\e[1m'
    C_DIM=$'\e[2m'
    C_RED=$'\e[31m'
    C_GREEN=$'\e[32m'
    C_YELLOW=$'\e[33m'
else
    C_RESET=""; C_BOLD=""; C_DIM=""; C_RED=""; C_GREEN=""; C_YELLOW=""
fi

log()  { printf "%s[%s]%s %s\n" "$C_DIM" "tachyon-install" "$C_RESET" "$*"; }
ok()   { printf "%s✓%s %s\n" "$C_GREEN" "$C_RESET" "$*"; }
warn() { printf "%s!%s %s\n" "$C_YELLOW" "$C_RESET" "$*" >&2; }
die()  { printf "%s✗%s %s\n" "$C_RED" "$C_RESET" "$*" >&2; exit 1; }

usage() {
    cat <<EOF
${C_BOLD}Tachyon installer for Debian-family systems${C_RESET}

Usage:
  sudo ./install.sh [options]

Options:
  --install-deps      apt-install go/git/make if any are missing
  --prefix <path>     Install prefix (default: /usr/local)
  --enable-web        Install and enable a systemd unit for the web UI
                      (binds 127.0.0.1:8080, generates a fresh token)
  --no-searchsploit   Skip exploitdb install and DB sync
  --uninstall         Remove the binary, systemd unit, and /etc/tachyon
  -h, --help          Show this help
EOF
}

# ---- arg parsing ----
while [[ $# -gt 0 ]]; do
    case "$1" in
        --install-deps)    INSTALL_DEPS=1; shift ;;
        --prefix)          PREFIX="$2"; shift 2 ;;
        --enable-web)      ENABLE_WEB=1; shift ;;
        --no-searchsploit) SKIP_SEARCHSPLOIT=1; shift ;;
        --uninstall)       UNINSTALL=1; shift ;;
        -h|--help)         usage; exit 0 ;;
        *) usage; die "unknown option: $1" ;;
    esac
done

# ---- helpers ----
need_root() {
    if [[ $EUID -ne 0 ]]; then
        die "must run as root (try: sudo $0 $*)"
    fi
}

have() { command -v "$1" >/dev/null 2>&1; }

is_debian_family() {
    [[ -f /etc/debian_version ]] || grep -qiE 'debian|ubuntu|kali' /etc/os-release 2>/dev/null
}

# ---- uninstall path ----
if [[ $UNINSTALL -eq 1 ]]; then
    need_root
    log "Uninstalling Tachyon"
    rm -f "$PREFIX/bin/tachyon"  && ok "removed binary"
    rm -rf /etc/tachyon          && ok "removed /etc/tachyon"
    if [[ -f /etc/systemd/system/tachyon-web.service ]]; then
        systemctl disable --now tachyon-web.service 2>/dev/null || true
        rm -f /etc/systemd/system/tachyon-web.service
        systemctl daemon-reload
        ok "removed systemd unit"
    fi
    ok "Tachyon uninstalled. searchsploit and its DB were left in place."
    exit 0
fi

# ---- preflight ----
need_root
log "Tachyon installer starting"
log "Source dir: $SOURCE_DIR"
log "Install prefix: $PREFIX"

if ! is_debian_family; then
    warn "This script is tuned for Debian/Ubuntu/Kali. On other distros use the"
    warn "generic Makefile or: go build -o tachyon ."
fi

# ---- prerequisites ----
missing=()
for tool in go git make; do
    have "$tool" || missing+=("$tool")
done

if [[ ${#missing[@]} -gt 0 ]]; then
    if [[ $INSTALL_DEPS -eq 1 ]]; then
        log "Installing missing prerequisites: ${missing[*]}"
        apt-get update -qq
        apt-get install -y -qq golang-go git make || die "apt install failed"
        ok "prerequisites installed"
    else
        die "missing: ${missing[*]}. Re-run with --install-deps or install them yourself."
    fi
fi

go_version="$(go version | awk '{print $3}' | sed 's/^go//')"
log "Using Go $go_version"

# Minimum Go version check. Tachyon's go.mod requires 1.22.
go_major=$(echo "$go_version" | cut -d. -f1)
go_minor=$(echo "$go_version" | cut -d. -f2)
if [[ $go_major -lt 1 ]] || [[ $go_major -eq 1 && $go_minor -lt 22 ]]; then
    die "Tachyon requires Go 1.22+ (found $go_version). Upgrade with: sudo apt install -t $(lsb_release -cs)-backports golang-go"
fi

# ---- build ----
cd "$SOURCE_DIR"
log "Running go mod tidy"
go mod tidy 2>&1 | sed 's/^/    /' || die "go mod tidy failed"

log "Building tachyon (this can take ~30s)"
mkdir -p "$SOURCE_DIR/build"
if ! go build -trimpath -ldflags="-s -w" -o "$SOURCE_DIR/build/tachyon" .; then
    exit 3
fi
ok "build complete: $(du -h "$SOURCE_DIR/build/tachyon" | cut -f1) binary"

# ---- install binary ----
install -D -m 0755 "$SOURCE_DIR/build/tachyon" "$PREFIX/bin/tachyon"
ok "installed $PREFIX/bin/tachyon"

# Quick smoke test: binary must at least print --version without error.
if ! "$PREFIX/bin/tachyon" --version >/dev/null 2>&1; then
    warn "binary installed but --version failed — check your PATH includes $PREFIX/bin"
fi

# ---- config dir ----
install -d -m 0755 /etc/tachyon
install -d -m 0755 /etc/tachyon/scope
install -d -m 0755 /etc/tachyon/signatures

# Copy example scope file if it exists in source.
if [[ -f "$SOURCE_DIR/examples/scope-example.yaml" ]]; then
    install -m 0644 "$SOURCE_DIR/examples/scope-example.yaml" /etc/tachyon/scope/example.yaml
    ok "installed /etc/tachyon/scope/example.yaml"
fi

# ---- searchsploit ----
#
# Locate the Exploit-DB CSV/files directory. This is the most reliable signal
# that the DB is populated — `searchsploit -u` exit codes and output formats
# vary across Kali/Debian versions and the new Python rewrite.
find_exploitdb_dir() {
    local candidates=(
        /usr/share/exploitdb
        /opt/exploitdb
        /usr/share/exploit-database
        "${HOME:-/root}/.exploitdb"
    )
    for d in "${candidates[@]}"; do
        if [[ -f "$d/files_exploits.csv" ]] || [[ -d "$d/exploits" ]]; then
            echo "$d"
            return 0
        fi
    done
    return 1
}

# Returns 0 if the DB looks populated (CSV exists with > 100 lines, or
# exploits dir has content), 1 otherwise.
exploitdb_populated() {
    local dir
    dir="$(find_exploitdb_dir)" || return 1
    if [[ -f "$dir/files_exploits.csv" ]] && [[ $(wc -l < "$dir/files_exploits.csv" 2>/dev/null || echo 0) -gt 100 ]]; then
        return 0
    fi
    if [[ -d "$dir/exploits" ]] && [[ -n "$(find "$dir/exploits" -maxdepth 3 -name '*.txt' -o -name '*.py' -o -name '*.rb' 2>/dev/null | head -1)" ]]; then
        return 0
    fi
    return 1
}

if [[ $SKIP_SEARCHSPLOIT -eq 1 ]]; then
    warn "skipping searchsploit install (--no-searchsploit)"
elif have searchsploit; then
    ok "searchsploit already installed: $(command -v searchsploit)"
    if exploitdb_populated; then
        ok "Exploit-DB already populated at $(find_exploitdb_dir) — skipping sync"
    else
        log "Syncing Exploit-DB database (searchsploit -u)"
        # `searchsploit -u` calls apt under the hood on Kali/Debian; held-back
        # packages cause non-zero exit even when exploitdb itself is current.
        # Don't trust the exit code — verify by checking the DB after.
        searchsploit -u 2>&1 | tail -5 | sed 's/^/    /' || true
        if exploitdb_populated; then
            ok "database synced"
        else
            warn "Exploit-DB still not populated after searchsploit -u"
            warn "try: sudo apt install --reinstall exploitdb"
        fi
    fi
else
    log "Installing exploitdb package (provides searchsploit)"
    apt-get install -y -qq exploitdb || {
        warn "apt install exploitdb failed — Tachyon will still work, but E-001 enrichment will be disabled"
        SKIP_SEARCHSPLOIT=1
    }
    if [[ $SKIP_SEARCHSPLOIT -eq 0 ]]; then
        ok "installed searchsploit"
        if ! exploitdb_populated; then
            log "Syncing Exploit-DB database (first sync, ~2 min)"
            searchsploit -u 2>&1 | tail -5 | sed 's/^/    /' || true
        fi
        if exploitdb_populated; then
            ok "searchsploit ready (DB at $(find_exploitdb_dir))"
        else
            warn "searchsploit installed but DB not populated — run: sudo searchsploit -u"
        fi
    fi
fi

# ---- systemd unit (optional) ----
if [[ $ENABLE_WEB -eq 1 ]]; then
    log "Installing systemd unit for web UI"
    token="$(head -c 24 /dev/urandom | xxd -p)"
    cat > /etc/systemd/system/tachyon-web.service <<EOF
[Unit]
Description=Tachyon Web UI
After=network.target

[Service]
Type=simple
ExecStart=$PREFIX/bin/tachyon --web --bind 127.0.0.1 --port 8080 --web-token $token
Restart=on-failure
RestartSec=5
# Hardening: deny everything the scanner doesn't need.
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ReadWritePaths=/etc/tachyon

[Install]
WantedBy=multi-user.target
EOF
    chmod 0644 /etc/systemd/system/tachyon-web.service
    systemctl daemon-reload
    systemctl enable --now tachyon-web.service
    sleep 1
    if systemctl is-active --quiet tachyon-web.service; then
        ok "tachyon-web.service running on 127.0.0.1:8080"
        echo ""
        printf "  %sWeb UI token%s: %s\n" "$C_BOLD" "$C_RESET" "$token"
        printf "  %sOpen:%s         http://127.0.0.1:8080/?token=%s\n" "$C_BOLD" "$C_RESET" "$token"
        echo ""
    else
        warn "tachyon-web.service failed to start — run: journalctl -u tachyon-web.service -n 50"
    fi
fi

# ---- summary ----
echo ""
printf "%s──── Install complete ────────────────────────────────%s\n" "$C_BOLD" "$C_RESET"
printf "  %sBinary:%s        %s\n" "$C_DIM" "$C_RESET" "$PREFIX/bin/tachyon"
printf "  %sConfig dir:%s    /etc/tachyon\n" "$C_DIM" "$C_RESET"
if [[ $SKIP_SEARCHSPLOIT -eq 0 ]] && have searchsploit; then
    printf "  %sExploit-DB:%s    available ($(command -v searchsploit))\n" "$C_DIM" "$C_RESET"
fi
if [[ $ENABLE_WEB -eq 1 ]]; then
    printf "  %sWeb UI:%s        enabled on 127.0.0.1:8080\n" "$C_DIM" "$C_RESET"
fi
echo ""
printf "  Try it out:\n"
printf "    %stachyon --help%s\n" "$C_BOLD" "$C_RESET"
printf "    %stachyon --target http://localhost:3000 --verbose%s\n" "$C_BOLD" "$C_RESET"
printf "    %stachyon --target https://app.example.com --scope /etc/tachyon/scope/example.yaml%s\n" "$C_BOLD" "$C_RESET"
echo ""
