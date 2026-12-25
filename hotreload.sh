#!/bin/bash
# Codered dev hot-reload: webpack watch + auto-reloading Extension Development Host.
# Edit any file in src/, save, and the dev host window reloads itself.
set -euo pipefail
cd "$(dirname "$0")"

# Use $CODE if set, then `code` on PATH, then wherever macOS has VS Code installed.
CODE="${CODE:-$(command -v code || true)}"
if [ -z "$CODE" ] && command -v mdfind >/dev/null; then
  APP="$(mdfind "kMDItemCFBundleIdentifier == 'com.microsoft.VSCode'" | sed -n 1p)"
  [ -n "$APP" ] && CODE="$APP/Contents/Resources/app/bin/code"
fi
if [ ! -x "$CODE" ]; then
  echo "VS Code not found. Set CODE=/path/to/code and try again." >&2
  exit 1
fi

echo "== Codered dev hot-reload =="
echo "1. Starting webpack watch (first build takes a few seconds)..."
npm run watch &
WATCH_PID=$!
trap 'echo; echo "Stopping watch..."; kill $WATCH_PID 2>/dev/null || true' EXIT INT TERM

sleep 3

echo "2. Opening Extension Development Host..."
# Optional: ./hotreload.sh /path/to/project opens that project in the new window.
"$CODE" --extensionDevelopmentPath="$(pwd)" "$@"

echo
echo "Ready. Save any file in src/ -> webpack rebuilds -> dev host reloads automatically."
echo "Press Ctrl+C to stop."
wait $WATCH_PID
