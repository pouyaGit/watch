#!/usr/bin/env bash
# Ensure the OpenBot Electron browser exposes its local DevTools endpoint.
# Idempotent; runs as root from a systemd ExecStartPre drop-in.
set -euo pipefail
FILE=/opt/OpenBot/hosted/openbot-hosted-server
PORT=9223
[ -f "$FILE" ] || exit 0
if grep -q "remote-debugging-port=$PORT" "$FILE"; then
  exit 0
fi
cp -a "$FILE" "/var/lib/bughunt/state/openbot-hosted-server.bak-$(date +%s)"
python3 - "$FILE" "$PORT" <<'PY'
import sys
from pathlib import Path
path = Path(sys.argv[1])
port = sys.argv[2]
text = path.read_text()
old = "/opt/OpenBot/app/openbot --password-store=gnome-libsecret)"
new = (f"/opt/OpenBot/app/openbot --password-store=gnome-libsecret "
       f"--remote-debugging-port={port} --remote-debugging-address=127.0.0.1)")
if old not in text:
    print("launch line not found; leaving OpenBot untouched", file=sys.stderr)
    raise SystemExit(0)
path.write_text(text.replace(old, new, 1))
PY
echo "OpenBot CDP endpoint enabled on 127.0.0.1:$PORT"
