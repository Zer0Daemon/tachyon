#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

PORT="${PORT:-8099}"
TARGET="http://127.0.0.1:${PORT}"
SITE_DIR="$(mktemp -d)"
SERVER_LOG="$(mktemp)"
SERVER_GO="$(mktemp --suffix=.go)"
SERVER_PID=""

cleanup() {
  if [[ -n "$SERVER_PID" ]]; then
    kill "$SERVER_PID" >/dev/null 2>&1 || true
  fi
  rm -rf "$SITE_DIR" "$SERVER_LOG" "$SERVER_GO"
}
trap cleanup EXIT

cat >"$SITE_DIR/index.html" <<'HTML'
<!doctype html>
<html>
  <head><title>Tachyon Local Smoke Target</title></head>
  <body>
    <h1>Tachyon Local Smoke Target</h1>
    <a href="/search.html?q=hello">Search page</a>
    <form action="/search.html" method="get">
      <input name="q" value="hello">
      <button type="submit">Search</button>
    </form>
  </body>
</html>
HTML

cat >"$SITE_DIR/search.html" <<'HTML'
<!doctype html>
<html>
  <head><title>Search</title></head>
  <body>
    <h1>Search</h1>
    <p>Static local test page for safe scanner verification.</p>
  </body>
</html>
HTML

cat >"$SERVER_GO" <<'GO'
package main

import (
        "flag"
        "fmt"
        "net/http"
)

func main() {
        dir := flag.String("dir", ".", "")
        port := flag.String("port", "8099", "")
        flag.Parse()
        mux := http.NewServeMux()
        mux.Handle("/", http.FileServer(http.Dir(*dir)))
        addr := ":" + *port
        fmt.Println("serving", *dir, "on", addr)
        if err := http.ListenAndServe(addr, mux); err != nil {
                panic(err)
        }
}
GO

go run "$SERVER_GO" -dir "$SITE_DIR" -port "$PORT" >"$SERVER_LOG" 2>&1 &
SERVER_PID="$!"
sleep 2

if ! kill -0 "$SERVER_PID" >/dev/null 2>&1; then
  echo "[!] Local test server failed to start."
  cat "$SERVER_LOG"
  exit 1
fi

echo "[*] Local test target running at $TARGET"
echo "[*] Running Tachyon safe smoke scan..."
go run . --target "$TARGET" --timeout 10s --max-requests 60 --threads 4 --no-searchsploit
