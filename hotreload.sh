#!/bin/bash
# Codered dev hot-reload: webpack watch + auto-reloading Extension Development Host.
# Edit any file in src/, save, and the dev host window reloads itself.
set -euo pipefail
cd "$(dirname "$0")"

CODE="/Users/shivdtt/Downloads/Visual Studio Code 22.20.14.app/Contents/Resources/app/bin/code"

echo "== Codered dev hot-reload =="
echo "1. Starting webpack watch (first build takes a few seconds)..."
npm run watch &
WATCH_PID=$!
trap 'echo; echo "Stopping watch..."; kill $WATCH_PID 2>/dev/null || true' EXIT INT TERM

sleep 3

echo "2. Opening Extension Development Host with sample-project..."
"$CODE" --extensionDevelopmentPath="$(pwd)" "$(pwd)/sample-project"

echo
echo "Ready. Save any file in src/ -> webpack rebuilds -> dev host reloads automatically."
echo "Press Ctrl+C to stop."
wait $WATCH_PID
