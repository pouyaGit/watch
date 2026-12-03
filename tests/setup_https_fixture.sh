#!/usr/bin/env bash
# Provision the local HTTPS fixture used by the dynamic-login tests.
# Test-only: adds a local CA to the system/NSS stores and fixture.local to /etc/hosts.
set -euo pipefail
ROOT=/opt/watch/bug-hunters
TLS=/var/lib/bughunt/fixture-tls
mkdir -p "$TLS"
if [ ! -f "$TLS/ca.crt" ]; then
  openssl genrsa -out "$TLS/ca.key" 2048 >/dev/null 2>&1
  openssl req -x509 -new -nodes -key "$TLS/ca.key" -sha256 -days 3650 \
    -subj "/CN=BugHunt Fixture CA" -out "$TLS/ca.crt" >/dev/null 2>&1
  openssl genrsa -out "$TLS/server.key" 2048 >/dev/null 2>&1
  openssl req -new -key "$TLS/server.key" -out "$TLS/server.csr" \
    -subj "/CN=fixture.local" >/dev/null 2>&1
  printf "subjectAltName=DNS:fixture.local\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n" > "$TLS/ext.cnf"
  openssl x509 -req -in "$TLS/server.csr" -CA "$TLS/ca.crt" -CAkey "$TLS/ca.key" \
    -CAcreateserial -out "$TLS/server.crt" -days 365 -sha256 -extfile "$TLS/ext.cnf" >/dev/null 2>&1
  chmod 600 "$TLS/ca.key" "$TLS/server.key"
fi
cp "$TLS/ca.crt" /usr/local/share/ca-certificates/bughunt-fixture-ca.crt
update-ca-certificates >/dev/null 2>&1 || true
grep -q 'fixture.local' /etc/hosts || echo '127.0.0.1 fixture.local' >> /etc/hosts
cp "$TLS/ca.crt" /tmp/fixture-ca.crt; chmod 644 /tmp/fixture-ca.crt
su -s /bin/bash openbot -c 'mkdir -p /var/lib/openbot/.pki/nssdb; certutil -d sql:/var/lib/openbot/.pki/nssdb -A -t "C,," -n "BugHunt Fixture CA" -i /tmp/fixture-ca.crt 2>/dev/null || true'
if ! curl -sk https://fixture.local:8799/health >/dev/null 2>&1; then
  nohup "$ROOT/.venv/bin/python" "$ROOT/tests/fixture_multistep.py" > /tmp/fixture-https.log 2>&1 &
  echo $! > /tmp/fixture-https.pid
  sleep 1
fi
cat > /tmp/fixture_login_account.json <<'JSON'
{"target":"fixture.local","account":"primary","username":"tester@example.test","password":"fixture-password","login_url":"https://fixture.local:8799/login","check_url":"https://fixture.local:8799/check","logged_out_url_contains":"/login","otp_mode":"gmail","otp_source":"fixture","gmail_allowlist":["fixture.local"],"allowed_hosts":["fixture.local"],"allow_private_hosts":true,"ttl_hours":1,"max_attempts_per_15m":2,"max_attempts_per_day":5}
JSON
"$ROOT/bin/bb-auth" account add --file /tmp/fixture_login_account.json >/dev/null
"$ROOT/.venv/bin/python" - <<'PY'
import json, ssl, urllib.request, http.cookiejar
BASE='https://fixture.local:8799'
ctx=ssl._create_unverified_context()
opener=urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx),
                                   urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
import urllib.parse
for path, data in (('/login', {'email':'tester@example.test'}),
                   ('/password', {'password':'fixture-password'}),
                   ('/otp', {'otp':'482913'})):
    opener.open(urllib.request.Request(BASE+path, data=urllib.parse.urlencode(data).encode()), timeout=10).read()
sid=None
for c in opener.handlers:
    if isinstance(c, urllib.request.HTTPCookieProcessor):
        for ck in c.cookiejar:
            if ck.name=='sid': sid=ck.value
state={'cookies':[{'name':'sid','value':sid,'domain':'fixture.local','path':'/','expires':-1,'httpOnly':False,'secure':True,'sameSite':'Lax'}],'origins':[]}
token=open('/etc/bughunt/admin.token').read().strip()
req=urllib.request.Request('http://127.0.0.1:8787/v1/sessions/import',
    data=json.dumps({'target':'fixture.local','account':'primary','storage_state':state,'ttl_hours':1}).encode(),
    method='POST')
req.add_header('Authorization','Bearer '+token); req.add_header('Content-Type','application/json')
print(urllib.request.urlopen(req, timeout=30).read().decode())
PY
echo "fixture ready: https://fixture.local:8799"
