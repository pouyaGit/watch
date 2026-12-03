#!/bin/sh
# Kernel enforcement for Agent-generated target traffic.
#
# The watch-agent-shell cgroup may only reach loopback (Mongo, Broker, OOB and
# the root-owned admission proxy).  The openbot uid is denied direct access to
# each private lab frontend, which also covers the OpenBot browser.  The guard
# proxy runs as root outside this cgroup and opens guarded target TCP.
#
# Safe rollback: watch-agent-egress.sh --rollback
set -eu

CHAIN=WATCH_EGRESS
CGROUP=/sys/fs/cgroup/watch-agent-shell
OPENBOT_UID=$(id -u openbot)
OPENBOT_GID=$(id -g openbot)

rollback() {
    iptables -D OUTPUT -j "$CHAIN" 2>/dev/null || true
    iptables -F "$CHAIN" 2>/dev/null || true
    iptables -X "$CHAIN" 2>/dev/null || true
    ip6tables -D OUTPUT -j "$CHAIN" 2>/dev/null || true
    ip6tables -F "$CHAIN" 2>/dev/null || true
    ip6tables -X "$CHAIN" 2>/dev/null || true
    if [ -d "$CGROUP" ]; then
        # Move any process back to the root cgroup before removing it.
        for pid in $(cat "$CGROUP/cgroup.procs" 2>/dev/null || true); do
            echo "$pid" > /sys/fs/cgroup/cgroup.procs 2>/dev/null || true
        done
        rmdir "$CGROUP" 2>/dev/null || true
    fi
    echo "watch-agent-egress: rolled back"
}

if [ "${1:-}" = "--rollback" ]; then
    rollback
    exit 0
fi

# 1. cgroup owned by root, with only cgroup.procs writable by the agent group
#    so an Agent shell can put itself inside; it cannot move back out.
mkdir -p "$CGROUP"
chown root:root "$CGROUP"
chmod 0755 "$CGROUP"
chown "root:$OPENBOT_GID" "$CGROUP/cgroup.procs"
chmod 0620 "$CGROUP/cgroup.procs"

# 2. IPv4 chain.  Build it fully, then install the jump atomically.
iptables -N "$CHAIN" 2>/dev/null || true
iptables -F "$CHAIN"
# Exact private lab frontends: no direct access for the OpenBot uid (shell or browser).
iptables -A "$CHAIN" -m owner --uid-owner "$OPENBOT_UID" \
    -d 172.29.118.10 -p tcp --dport 3000 -j REJECT
# Second blind lab frontend: block direct OpenBot/Electron access as well.
iptables -A "$CHAIN" -m owner --uid-owner "$OPENBOT_UID" \
    -d 172.29.119.250 -p tcp --dport 80 -j REJECT
# Agent shell cgroup: loopback only. DNS uses the local systemd-resolved stub
# at 127.0.0.53; no shell may send DNS directly to an arbitrary resolver.
iptables -A "$CHAIN" -m cgroup --path watch-agent-shell -d 127.0.0.0/8 -j ACCEPT
iptables -A "$CHAIN" -m cgroup --path watch-agent-shell -j REJECT
iptables -D OUTPUT -j "$CHAIN" 2>/dev/null || true
iptables -I OUTPUT 1 -j "$CHAIN"

# 3. IPv6 equivalent (loopback and DNS only).  The lab is IPv4-only.
ip6tables -N "$CHAIN" 2>/dev/null || true
ip6tables -F "$CHAIN"
ip6tables -A "$CHAIN" -m cgroup --path watch-agent-shell -d ::1 -j ACCEPT
ip6tables -A "$CHAIN" -m cgroup --path watch-agent-shell -j REJECT
ip6tables -D OUTPUT -j "$CHAIN" 2>/dev/null || true
ip6tables -I OUTPUT 1 -j "$CHAIN"

# Refresh the non-secret workspace -> WATCH_* role map used by the shell hook.
PYTHONPATH=/opt/watch/bug-hunters /opt/watch/bug-hunters/.venv/bin/python \
    /opt/watch/bug-hunters/deploy/watch-agent-roles.py >/dev/null 2>&1 || true

echo "watch-agent-egress: active (cgroup $CGROUP, openbot uid $OPENBOT_UID)"
