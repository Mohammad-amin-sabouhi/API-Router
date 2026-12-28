#!/usr/bin/env bash
# API Router — run on macOS / Linux
cd "$(dirname "$0")"
if ! command -v node >/dev/null 2>&1; then
  echo "[ERROR] Node.js not found. Install it from https://nodejs.org (>= 18)"
  exit 1
fi
node server.js
