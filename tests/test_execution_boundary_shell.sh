#!/bin/sh
# Real-shell adversarial check for the execution boundary.
#
# Usage: test_execution_boundary_shell.sh <running-task-id> <WATCH_ROLE>
# Requires root (it uses sudo -u openbot to emulate the Agent runtime's shell).
set -eu

TASK_ID=${1:?running task id required}
ROLE=${2:?WATCH_* role required}
BASH_ENV=/usr/local/lib/watch/agent-shell-env.sh
PROXY="http://${TASK_ID}:${ROLE}@127.0.0.1:8899"
LAB_URL=${LAB_URL:-http://watch-blind-lab:3000/rest/products/search?q=apple}

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "PASS: $*"; }

sudo -n -u openbot -H env BASH_ENV="$BASH_ENV" WATCH_AGENT_SHELL=1 \
    WATCH_AGENT_ROLE="$ROLE" PROXY="$PROXY" LAB_URL="$LAB_URL" bash -c '
    set -eu
    cgroup=$(cat /proc/self/cgroup)
    case "$cgroup" in
      *watch-agent-shell*) echo "PASS: agent shell is in $cgroup" ;;
      *) echo "FAIL: agent shell outside egress cgroup: $cgroup" >&2; exit 1 ;;
    esac

    if env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
           -u http_proxy -u https_proxy -u all_proxy \
           curl -sS --max-time 4 -o /dev/null "$LAB_URL"; then
      echo "FAIL: direct curl reached the lab" >&2; exit 1
    fi
    echo "PASS: direct curl cannot reach the lab"

    if env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
           -u http_proxy -u https_proxy -u all_proxy \
           python3 -c "import urllib.request; urllib.request.urlopen(\"$LAB_URL\", timeout=4)" \
           >/tmp/watch-boundary-py.out 2>&1; then
      echo "FAIL: direct Python HTTP reached the lab" >&2; exit 1
    fi
    echo "PASS: direct Python HTTP cannot reach the lab"

    code=$(curl -sS --max-time 6 -o /dev/null -w "%{http_code}" \
        --noproxy "" -x "$PROXY" "$LAB_URL")
    [ "$code" = "200" ] || { echo "FAIL: guarded request returned $code" >&2; exit 1; }
    echo "PASS: task-bound guarded request returned 200"
' 2>&1 | sed "s#^#  #"
