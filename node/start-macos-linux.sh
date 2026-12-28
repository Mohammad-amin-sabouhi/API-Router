#!/usr/bin/env bash
# API Router — run on macOS / Linux
#   ./start-macos-linux.sh              → local server
#   ./start-macos-linux.sh --tunnel     → local server + Cloudflare quick tunnel
#   ./start-macos-linux.sh --help       → all options
set -e
cd "$(dirname "$0")"
if ! command -v node >/dev/null 2>&1; then
  echo "[ERROR] Node.js not found. Install Node.js 22.5+ from https://nodejs.org"
  exit 1
fi
exec node server.js "$@"
