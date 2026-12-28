#!/usr/bin/env bash
# =====================================================================
# API Router — quick installer / updater for macOS & Linux
#
#   curl -fsSL https://raw.githubusercontent.com/Mohammad-amin-sabouhi/API-Router/main/install.sh | bash
#   curl -fsSL .../install.sh | bash -s -- --run
#
# Options:
#   --dir <path>       install directory (default: ./api-router)
#   --repo <owner/repo> GitHub repo (default: Mohammad-amin-sabouhi/API-Router)
#   --branch <name>    branch (default: main)
#   --run              start the server after installing
#   -h, --help         show this help
#
# After installing, run `api-router` in any terminal to start the server and
# open the admin panel (installed to ~/.local/bin, added to PATH if needed).
#
# Env: INSTALL_DIR, API_ROUTER_REPO, API_ROUTER_BRANCH, INSTALL_RUN=1, API_ROUTER_BIN_DIR
# =====================================================================
set -euo pipefail

REPO="${API_ROUTER_REPO:-Mohammad-amin-sabouhi/API-Router}"
BRANCH="${API_ROUTER_BRANCH:-main}"
INSTALL_DIR="${INSTALL_DIR:-$PWD/api-router}"
RUN_AFTER="${INSTALL_RUN:-0}"

while [ $# -gt 0 ]; do
  case "$1" in
    --dir) INSTALL_DIR="${2:-}"; shift 2 ;;
    --dir=*) INSTALL_DIR="${1#*=}"; shift ;;
    --repo) REPO="${2:-}"; shift 2 ;;
    --repo=*) REPO="${1#*=}"; shift ;;
    --branch) BRANCH="${2:-}"; shift 2 ;;
    --branch=*) BRANCH="${1#*=}"; shift ;;
    --run) RUN_AFTER=1; shift ;;
    -h|--help)
      if [ -f "$0" ]; then sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'; else echo "Usage: install.sh [--dir <path>] [--repo <owner/repo>] [--branch <name>] [--run]"; fi
      exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

say()  { printf '  %s\n' "$*"; }
fail() { printf '\n  [ERROR] %s\n\n' "$*" >&2; exit 1; }

# ---------- requirements ----------
command -v node >/dev/null 2>&1 || fail "Node.js not found. Install Node.js 22.5+ from https://nodejs.org and run this again."
if ! node -e "const [a,b]=process.versions.node.split('.').map(Number); process.exit(a>22||(a===22&&b>=5)?0:1)"; then
  fail "Node.js $(node -v) is too old — API Router needs Node.js 22.5 or newer."
fi

TMP="$(mktemp -d 2>/dev/null || mktemp -d -t api-router)"
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT

# native curl on Git Bash/MSYS needs a Windows path for -o
winpath() { if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else printf '%s' "$1"; fi; }

if command -v curl >/dev/null 2>&1; then
  DL() { curl -fsSL --retry 2 --connect-timeout 15 "$1" -o "$(winpath "$2")"; }
  GET() { curl -fsSL --retry 2 --connect-timeout 15 "$1"; }
elif command -v wget >/dev/null 2>&1; then
  DL() { wget -q -O "$2" "$1"; }
  GET() { wget -q -O - "$1"; }
else
  fail "curl or wget is required to download API Router."
fi

say "Querying GitHub for $REPO ($BRANCH)…"
SHA="$(GET "https://api.github.com/repos/$REPO/commits/$BRANCH" 2>/dev/null | sed -n 's/.*"sha"[[:space:]]*:[[:space:]]*"\([0-9a-f]\{40\}\)".*/\1/p' | head -n 1 || true)"
if [ -n "$SHA" ]; then say "Latest commit: ${SHA:0:7}"; else say "GitHub API unavailable — downloading latest archive directly."; fi

say "Downloading source archive…"
TARBALL="$TMP/repo.tar.gz"
if [ -n "$SHA" ]; then
  DL "https://codeload.github.com/$REPO/tar.gz/$SHA" "$TARBALL" || DL "https://codeload.github.com/$REPO/tar.gz/refs/heads/$BRANCH" "$TARBALL" || DL "https://github.com/$REPO/archive/refs/heads/$BRANCH.tar.gz" "$TARBALL" || fail "Download failed. Check your internet connection or proxy."
else
  DL "https://codeload.github.com/$REPO/tar.gz/refs/heads/$BRANCH" "$TARBALL" || DL "https://github.com/$REPO/archive/refs/heads/$BRANCH.tar.gz" "$TARBALL" || fail "Download failed. Check your internet connection or proxy."
fi

mkdir -p "$TMP/src"
tar -xzf "$TARBALL" -C "$TMP/src" || fail "Could not extract the downloaded archive."
SRC="$(find "$TMP/src" -type d -name node | head -n 1 || true)"
[ -n "$SRC" ] && [ -f "$SRC/server.js" ] || fail "Archive does not contain the node/ server files."

UPDATING=0
if [ -f "$INSTALL_DIR/server.js" ]; then UPDATING=1; fi

say "$([ "$UPDATING" = 1 ] && echo 'Updating' || echo 'Installing') API Router in $INSTALL_DIR …"
mkdir -p "$INSTALL_DIR"
INSTALL_DIR="$(cd "$INSTALL_DIR" && pwd)"
# copy app files; the archive has no data/ folder, so existing data/ is preserved
cp -R "$SRC"/. "$INSTALL_DIR"/
chmod +x "$INSTALL_DIR/start-macos-linux.sh" 2>/dev/null || true

VER="$(cd "$INSTALL_DIR" && node -p "require('./package.json').version" 2>/dev/null || echo unknown)"
(cd "$INSTALL_DIR" && node -e "const fs=require('fs');fs.writeFileSync('.version.json',JSON.stringify({version:process.argv[1],commit:process.argv[2]||'',updatedAt:new Date().toISOString()},null,2))" "$VER" "$SHA")

# ---------- global `api-router` command ----------
BIN_DIR="${API_ROUTER_BIN_DIR:-$HOME/.local/bin}"
mkdir -p "$BIN_DIR"
QDIR="$(printf '%q' "$INSTALL_DIR")"
cat > "$BIN_DIR/api-router" <<EOF
#!/usr/bin/env bash
# API Router launcher — starts the local server and opens the admin panel.
DIR=$QDIR
if [ ! -f "\$DIR/server.js" ]; then
  echo "API Router is not installed at \$DIR. Re-run the installer." >&2
  exit 1
fi
cd "\$DIR"
exec node server.js --open "\$@"
EOF
chmod +x "$BIN_DIR/api-router"

PATH_OK=1
case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *) PATH_OK=0 ;;
esac
if [ "$PATH_OK" = 0 ]; then
  if [ "$BIN_DIR" = "$HOME/.local/bin" ]; then ADD_DIR='$HOME/.local/bin'; else ADD_DIR="$BIN_DIR"; fi
  PATH_LINE="export PATH=\"$ADD_DIR:\$PATH\""
  TOUCHED=0
  for rc in "$HOME/.bashrc" "$HOME/.zshrc" "$HOME/.profile"; do
    if [ -f "$rc" ]; then
      TOUCHED=1
      if ! grep -qF "$ADD_DIR" "$rc" 2>/dev/null; then
        printf '\n# API Router\n%s\n' "$PATH_LINE" >> "$rc"
      fi
    fi
  done
  if [ "$TOUCHED" = 0 ]; then
    case "${SHELL:-}" in
      *zsh) RC="$HOME/.zshrc" ;;
      *bash) RC="$HOME/.bashrc" ;;
      *) RC="$HOME/.profile" ;;
    esac
    printf '\n# API Router\n%s\n' "$PATH_LINE" >> "$RC"
  fi
fi

say ""
say "API Router v$VER $([ "$UPDATING" = 1 ] && echo 'updated' || echo 'installed') successfully."
say "Folder:   $INSTALL_DIR"
say "Command:  api-router   (starts the server and opens the panel)"
if [ "$PATH_OK" = 0 ]; then
  say "          open a new terminal first, then run: api-router"
fi
say "Run:      cd \"$INSTALL_DIR\" && node server.js"
say "Or:       cd \"$INSTALL_DIR\" && ./start-macos-linux.sh"
say "Panel:    http://localhost:8787/#Admin"
say "Updates:  checked automatically on every start (disable with --no-update)"
say ""

if [ "$RUN_AFTER" = "1" ]; then
  cd "$INSTALL_DIR"
  exec node server.js --open
fi
