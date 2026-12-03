#!/usr/bin/env bash
# Remove the local HTTPS fixture, its account/session and the test-only trust.
set -uo pipefail
ROOT=/opt/watch/bug-hunters
[ -f /tmp/fixture-https.pid ] && kill "$(cat /tmp/fixture-https.pid)" 2>/dev/null || true
pkill -f fixture_multistep.py 2>/dev/null || true
rm -f /tmp/fixture-https.pid /tmp/fixture_login_account.json /tmp/fixture-ca.crt
"$ROOT/.venv/bin/python" - <<'PY'
from bughunt import db
tids=[t['task_id'] for t in db.tasks().find({'program_name':'fixture.local'},{'task_id':1})]
db.tasks().delete_many({'task_id':{'$in':tids}})
db.task_events().delete_many({'task_id':{'$in':tids}})
db.db()['login_attempts'].delete_many({'target':'fixture.local'})
db.db()['login_secret_events'].delete_many({})
db.auth_requests().delete_many({'target':'fixture.local'})
db.auth_sessions().delete_many({'target':'fixture.local'})
db.auth_accounts().delete_many({'target':'fixture.local'})
db.notifications().delete_many({})
PY
rm -rf /opt/watch/reports/bug-hunters/evidence/fixture.local-primary
rm -f /usr/local/share/ca-certificates/bughunt-fixture-ca.crt
update-ca-certificates >/dev/null 2>&1 || true
su -s /bin/bash openbot -c 'certutil -d sql:/var/lib/openbot/.pki/nssdb -D -n "BugHunt Fixture CA" 2>/dev/null' || true
sed -i '/fixture\.local/d' /etc/hosts
echo "fixture removed"
