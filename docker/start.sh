#!/bin/bash
set -euo pipefail

pids=()
trap 'kill "${pids[@]}" 2>/dev/null || true' EXIT
trap 'exit 0' TERM INT

export XAUTHORITY="$HOME/.Xauthority"
touch "$XAUTHORITY"
xauth add "$DISPLAY" MIT-MAGIC-COOKIE-1 "$(mcookie)"
Xvfb "$DISPLAY" -screen 0 1440x900x24 -nolisten tcp -auth "$XAUTHORITY" &
pids+=("$!")

for ((attempt = 0; attempt < 50; attempt++)); do
  [[ -S /tmp/.X11-unix/X99 ]] && break
  sleep 0.1
done
[[ -S /tmp/.X11-unix/X99 ]]

x11vnc -display "$DISPLAY" -auth "$XAUTHORITY" -localhost -nopw -forever -shared -rfbport 5900 &
pids+=("$!")
websockify --web /usr/share/novnc 0.0.0.0:6080 127.0.0.1:5900 &
pids+=("$!")
python3 /app/docker/relay.py &
pids+=("$!")
python3 -m http.server 8765 --bind 127.0.0.1 --directory /app/fixture &
pids+=("$!")
chromium --no-sandbox --no-first-run --no-default-browser-check \
  --user-data-dir="$HOME/manual-chromium" \
  --load-extension=/app/chrome-diagnostic \
  --window-size=1440,900 http://localhost:8765 &
pids+=("$!")

wait -n "${pids[@]}"
