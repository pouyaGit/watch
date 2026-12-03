#!/usr/bin/env bash
# Bound /opt/watch/logs: gzip large logs >7d, delete anything (incl .gz) >45d.
set -euo pipefail
LOGDIR="${WATCH_LOG_DIR:-/opt/watch/logs}"
# compress stale large text logs not held open
find "$LOGDIR" -type f -mtime +7 -size +20M \
  ! -name "*.gz" \( -name "*.log" -o -name "*.txt" -o -name "*.json" \) \
  -exec gzip -q {} \; 2>/dev/null || true
# delete very old archives / logs
find "$LOGDIR" -type f -mtime +45 -delete 2>/dev/null || true
# drop empty dirs
find "$LOGDIR" -mindepth 1 -type d -empty -delete 2>/dev/null || true
