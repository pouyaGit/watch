# Dell accounts — trusted-device login

> **Update 2026-11-02:** The two Dell accounts use the optional Playwright
> backend (`login_backend=playwright_dell`) inside the existing Broker, while
> WATCH_AUTH_SESSION owns the OpenBot task. The Playwright method is the one
> proven by the Hermes `dell-login-playwright` skill. Login URL is
> `https://www.dell.com/myaccount/en-us` (consumer), not `/account` (Premier).
> A fresh `new_context` is used for each login (the proven Hermes path); a
> persistent profile is optional via `playwright_profile_mode=persistent` and is
> not used for a fresh Dell login. Valid `storage_state` is reused for
> authenticated requests. The OpenBot profile IDs below are historical and are
> not used by this backend.

Two Dell accounts are configured on the existing Authentication Broker. This is
an owner-authorized login flow; do not run it until the owner asks.

## Accounts

| Broker account | Username | Gmail mailbox | Browser profile |
|---|---|---|---|
| `www.dell.com / totti` | `pouya.totti@gmail.com` | `digicert2` | `Dell Totti` (`1c20e26030754017e957a43c8a8b5bc0`) |
| `www.dell.com / behnia` | `pouya.behnia@gmail.com` | `primary` | `Dell Behnia` (`747d7de9bf5cadf840422321dc120bd0`) |

- Login URL: `https://www.dell.com/myaccount/en-us` (consumer flow)
- Authentication origin: `www.dell.com`
- Allowed host: exact `=www.dell.com` (a Dell session is not valid for
  `careers.dell.com` or another Dell subdomain)
- Session TTL recorded by the Broker: 720 hours (the trusted-device window)
- Artificial attempt-count quotas are disabled. Credential submissions are
  still counted for audit. One active attempt per account, real lockouts,
  operational cooldowns, incorrect-password detection, OTP expiry handling,
  and Dell-side HTTP 429/Retry-After stops remain in force.

## Gmail OTP

- Sender: `Dell.MyAccount.Automated@Dell.com`
- Subject: `Dell One-time Password`
- Code: six digits, 10-minute expiry
- Each account reads only its configured mailbox. There is no fallback.
- The OTP phrase extractor now handles Dell's "Your one-time password ... is:"
  layout even when the HTML contains CSS/style numbers.
- DigiCert account subject hints and mailboxes were not changed.

## Browser isolation and trusted device

OpenBot named browser profiles are persistent `persist:` partitions. The Broker
switches WATCH_AUTH_SESSION to the account's profile before dispatch and skips
host-cookie clearing for profile accounts, so the trusted-device cookie survives
a later login/restart. Shared-profile accounts (DigiCert/Wien) keep the old
clear-before-login behavior.

Local verification proved cookie isolation: profile A retained `probe=A` while
profile B held `probe=B`, and switching back to A restored `probe=A`.

The role file requires the agent to:

1. detect `Don't ask for codes on this device` by role/name/text, not CSS;
2. check it with `set_checked` if unchecked, then verify with a fresh snapshot;
3. record `--trusted-device checked|unchecked|not_present|unknown` on the
   authenticated state;
4. commit the session from the account's own profile.

A checked checkbox is recorded as evidence, **not** as proof that Dell granted
30 days. The Broker stores the profile id and the observed checkbox state; the
real proof is the persisted profile cookie and a later session check.

## Readiness checks run locally

- Gmail mailbox `primary` and `digicert2`: active.
- Dell sender/subject query returned messages in both mailboxes.
- Dell OTP extraction returned a six-digit code for all sampled Dell messages.
- Checkbox fixture: WATCH_AUTH_SESSION found it by role/name, checked it, and
  confirmed `checked` in a fresh snapshot.
- Profile isolation: passed.
- Broker accounts: both have a password in the Broker Vault, admission is
  allowed, and the exact `www.dell.com` host check passes while
  `careers.dell.com` and `www.dell.com.evil.test` are refused.
- No real Dell login was started; no OTP quota was consumed.

## Owner command

After the owner explicitly authorizes the real login:

```bash
cd /opt/watch/bug-hunters
sudo ./bin/bb-auth login --target www.dell.com --account totti
# then, separately, when the first attempt is finished:
sudo ./bin/bb-auth login --target www.dell.com --account behnia
```

Do not run both at once. Dell may show CAPTCHA/passkey/device verification on a
datacenter IP; the agent must request takeover rather than bypass it.

## Notes

- Dell can bind the session to the browser fingerprint; this flow keeps the
  same OpenBot Chromium profile rather than exporting cookies to another
  browser or curl.
- Do not create a second ZAP/browser/Broker instance for this flow.
- Do not print or store cookies, OTPs or passwords in reports.
