# Watch OTP static HTTPS deployment

Public URLs:

- https://otp.pouya.xyz/
- https://otp.pouya.xyz/privacy

This standalone service serves public information pages; it does not access the
Broker, Gmail, Vault, MongoDB, or authentication sessions.

## Installed locations

- Static files: `/srv/watch-otp/`
- Configuration: `/etc/watch-otp/Caddyfile`
- Binary: `/usr/local/bin/watch-otp-caddy` (official Caddy v2.11.9; release SHA512 verified)
- Unit: `/etc/systemd/system/watch-otp-caddy.service`
- Certificate/account state: `/var/lib/watch-otp-caddy/data/caddy/`

The unit is enabled at boot. Caddy obtains and renews certificates automatically
using Let's Encrypt and TLS-ALPN-01 on TCP 443. HTTP-01 and automatic HTTP redirects
are explicitly disabled. Only HTTP/1.1 and HTTP/2 are enabled, so no UDP listener
is needed. Caddy's admin endpoint and configuration autosave are disabled.
Certificate state persists through service restarts using systemd StateDirectory.
No separate renewal timer or cron job is required.

The public privacy policy reflects `bughunt/gmail_otp.py`, `bughunt/db.py`, and
`bughunt/vault.py`; keep it aligned with future changes to data handling. No public
contact email was supplied during deployment, so it directs authorized users to
their existing operator support channel.

## Routine operations

Read status and certificate maintenance logs:

```sh
systemctl status watch-otp-caddy.service
journalctl -u watch-otp-caddy.service
```

Static content updates need only installation of the changed public files into
`/srv/watch-otp/`; no service restart is needed. Validate configuration changes
before restarting this service alone:

```sh
/usr/local/bin/watch-otp-caddy validate --config /etc/watch-otp/Caddyfile --adapter caddyfile
systemctl restart watch-otp-caddy.service
```

Keep certificate state intact. This service has no dependency on the Scheduler
or other Watch units. Do not change the port-80 OOB service to manage this site.

Relevant Caddy documentation:

- https://caddyserver.com/docs/caddyfile/options#auto-https
- https://caddyserver.com/docs/caddyfile/directives/tls#acme
- https://caddyserver.com/docs/automatic-https

Deployment verification and independent probe evidence are recorded in
`operations-artifacts/watch-otp-20261118/`.
