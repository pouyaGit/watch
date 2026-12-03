#!/bin/sh
# Build the small setuid helper used by the Agent shell hook.  Idempotent:
# rebuild only when the source is newer than the installed binary.
set -eu
SRC=/opt/watch/bug-hunters/deploy/watch-enter-egress.c
BIN=/usr/local/sbin/watch-enter-egress
if [ ! -x "$BIN" ] || [ "$SRC" -nt "$BIN" ]; then
    gcc -O2 -Wall -Wextra -o "$BIN" "$SRC"
fi
chown root:openbot "$BIN"
chmod 4750 "$BIN"
