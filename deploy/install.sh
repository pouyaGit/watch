#!/usr/bin/env bash
# Install or refresh the bug-hunter supporting services. Safe to re-run.
set -euo pipefail
ROOT=/opt/watch/bug-hunters
UNITS="bughunt-broker.service bughunt-tick.service bughunt-tick.timer bughunt-monitor.service bughunt-monitor.timer"

install -d -m 0750 -g openbot /etc/bughunt
install -d -m 0750 /var/lib/bughunt
install -d -m 0700 /var/lib/bughunt/profiles /var/lib/bughunt/state \
  /var/lib/bughunt/logs /var/lib/bughunt/evidence /var/lib/bughunt/vault
install -d -m 2770 -o root -g openbot /opt/watch/reports/bug-hunters \
  /opt/watch/reports/bug-hunters/deployment /opt/watch/reports/bug-hunters/findings \
  /opt/watch/reports/bug-hunters/daily /opt/watch/reports/bug-hunters/evidence
# Repair ownership drift on upgrades.  setgid keeps all evidence group-owned by
# openbot even when it is created by the root-run findings publisher.
chown root:openbot /opt/watch/reports/bug-hunters \
  /opt/watch/reports/bug-hunters/deployment /opt/watch/reports/bug-hunters/findings \
  /opt/watch/reports/bug-hunters/daily /opt/watch/reports/bug-hunters/evidence
find /opt/watch/reports/bug-hunters -type d -exec chgrp openbot {} + \
  -exec chmod 2770 {} +
find /opt/watch/reports/bug-hunters -type f -exec chgrp openbot {} + \
  -exec chmod g+rw,o-rwx {} +

for unit in $UNITS; do
  install -m 0644 "$ROOT/deploy/$unit" "/etc/systemd/system/$unit"
done
install -m 0755 "$ROOT/deploy/ensure-openbot-cdp.sh" "$ROOT/deploy/ensure-openbot-cdp.sh"
install -d -m 0755 /etc/systemd/system/openbot.service.d
install -m 0644 "$ROOT/deploy/50-bughunt-cdp.conf" /etc/systemd/system/openbot.service.d/50-bughunt-cdp.conf
systemctl daemon-reload
systemctl enable --now bughunt-broker.service
systemctl enable --now bughunt-tick.timer
systemctl enable --now bughunt-monitor.timer
sleep 2
systemctl --no-pager --lines=5 status bughunt-broker.service || true
systemctl list-timers --all --no-pager | grep bughunt || true
