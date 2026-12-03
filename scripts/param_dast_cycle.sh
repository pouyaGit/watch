#!/usr/bin/env bash
# One param-DAST cycle: scan a bounded batch of in-scope parameterised endpoints
# with nuclei -dast, then feed the new candidates into the bug-hunter queue as
# high-priority validation tasks. Bounded + resumable; safe to run on a timer.
set -uo pipefail
# Single-flight: never let two DAST cycles run at once (timer + a manual run).
exec 9>/run/watch-param-dast.lock
if ! flock -n 9; then
    echo "param-dast: another cycle is already running; skipping" >&2
    exit 0
fi
cd /opt/watch/bug-hunters || exit 1
set -a
[ -r /etc/bughunt/openbot-native-db.env ] && . /etc/bughunt/openbot-native-db.env
[ -r /etc/bughunt/agent.env ] && . /etc/bughunt/agent.env
# SOCKS5 egress for WAF-blocked hosts (wien etc.); lanes route per-host.
[ -r /etc/bughunt/proxy.env ] && . /etc/bughunt/proxy.env
set +a
PY=/opt/watch/bug-hunters/.venv/bin/python

# 1) scan (bounded; env knobs PARAM_DAST_BATCH / RATE / MAX_MINUTES / SEVERITY)
"$PY" /opt/watch/scripts/param_dast_lane.py --batch "${PARAM_DAST_BATCH:-80}" --apply || true

# 2) convert new candidates into specialist validation tasks
"$PY" -m bughunt.dast_feed --apply --limit "${PARAM_DAST_FEED_LIMIT:-40}" || true

# 3) IDOR/BOLA (WAF-irrelevant): queue prioritised read-only observations of
# object-reference endpoints so the pipeline can chain to cross-account tests.
"$PY" -m bughunt.idor_lane --apply --limit "${IDOR_LANE_LIMIT:-25}" \
    --per-program "${IDOR_LANE_PER_PROGRAM:-12}" || true

# 4) DOM-XSS / postMessage (WAF-irrelevant, client-side): analyse fetchable JS
# with jsflow, then queue WATCH_XSS tasks for the browser-reproduced candidates.
"$PY" /opt/watch/scripts/dom_xss_lane.py --batch "${DOM_BATCH:-100}" --apply || true
"$PY" -m bughunt.dom_feed --apply --limit "${DOM_FEED_LIMIT:-30}" || true
