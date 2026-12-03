"""Offline cookie usability checks; never refresh, navigate or expose values.

The known DigiCert account access cookie is required for the account portal.
ONE cookie names must be observed during an explicitly approved application
launch; auxiliary cookies cannot attest authentication. Metadata is a bound
snapshot, while the Broker rechecks the actual encrypted state before each hop.
"""
from __future__ import annotations

import math
import re
from datetime import datetime, timezone
from http.cookiejar import Cookie, CookieJar, DefaultCookiePolicy
from urllib.parse import urlsplit
from urllib.request import Request

DIGICERT_ORIGIN = 'accounts.digicert.com'
DIGICERT_PORTAL = 'accounts.digicert.com'
DIGICERT_APPLICATION = 'one.digicert.com'
DIGICERT_ACCESS = 'access.token.accounts.prod.us'
VERSION = 'cookie-material-v1'
_AUXILIARY = re.compile(
    r'^(?:visid_incap|incap_ses|nlbi|__cf|cf_|_ga(?:_|$)|_gid$|_gat|'
    r'_gcl|_fbp$|amplitude|mp_|optanon|onetrust|lang$|i18next$|'
    r'xsrf-token$|csrf|session_active$|refresh[._-]?token|awsalb|'
    r'bigipserver|arraffinity|routeid$|serverid$)', re.I)


def auxiliary(name: str) -> bool:
    # First-party CSRF/antiforgery cookies are not authentication credentials.
    # Wien prefixes its csrf cookie and ASP.NET nests Antiforgery in the name;
    # their expiry must not become a fabricated session-authentication expiry.
    return bool(_AUXILIARY.match(name) or re.search(
        r'(?:^|[._-])(?:csrf|xsrf|antiforgery)(?:[._-]|$)', name, re.I))


def cookie_jar(state: dict, *, ignore_expiry: bool = False) -> CookieJar:
    jar = CookieJar(policy=DefaultCookiePolicy(
        strict_ns_domain=DefaultCookiePolicy.DomainStrictNonDomain))
    for item in state.get('cookies') or []:
        domain = str(item.get('domain') or '')
        expiry = item.get('expires')
        if expiry is not None and not math.isfinite(float(expiry)):
            raise ValueError('AUTH_MATERIAL_INVALID')
        expires = int(expiry) if expiry is not None and float(expiry) >= 0 else None
        jar.set_cookie(Cookie(0, str(item.get('name') or ''), str(item.get('value') or ''),
            None, False, domain, domain.startswith('.'), domain.startswith('.'),
            item.get('path') or '/', True, bool(item.get('secure')),
            None if ignore_expiry else expires, expires is None,
            None, None, {'HttpOnly': bool(item.get('httpOnly'))}, False))
    return jar


def eligible(state: dict, url: str, now: datetime, *, ignore_expiry=False) -> list:
    jar = cookie_jar(state, ignore_expiry=ignore_expiry)
    # CookieJar's selection routines use these timestamps, normally set by
    # add_cookie_header. Set them explicitly for deterministic offline checks.
    jar._now = jar._policy._now = int(now.timestamp())
    return jar._cookies_for_request(Request(url))


def assess(state: dict, url: str, *, origin: str, account: str,
           required_names=(), application: bool = False, portal: bool = False,
           now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    scope = 'portal' if portal else 'application' if application else 'origin'
    base = {'version': VERSION, 'origin': origin, 'account': account,
            'host': urlsplit(url).hostname, 'scope_url': url.split('?', 1)[0].split('#', 1)[0],
            'assessed_at': now, 'usable_until': None, 'cookie_names': [],
            'application': application, 'portal': portal, 'scope': scope,
            'usable': False}
    if application and portal:
        return {**base, 'reason': 'AUTH_MATERIAL_INVALID'}
    if portal and base['host'] != DIGICERT_PORTAL:
        return {**base, 'reason': 'AUTH_MATERIAL_SCOPE_MISMATCH'}
    try:
        live = eligible(state, url, now)
        scoped = eligible(state, url, now, ignore_expiry=True)
    except (ValueError, TypeError, OverflowError):
        return {**base, 'reason': 'AUTH_MATERIAL_INVALID'}
    required = tuple(required_names)
    if not required and origin == DIGICERT_ORIGIN and not application:
        required = (DIGICERT_ACCESS,)
    def candidate(c):
        # URL eligibility above preserves original host-only and parent-domain
        # scope. An application may legitimately use a parent-domain cookie;
        # its exact destination is authorized separately by the native launch.
        return bool(c.value) and not auxiliary(c.name)
    scoped = [c for c in scoped if candidate(c)]
    live = [c for c in live if candidate(c)]
    if required:
        if any(auxiliary(name) for name in required):
            return {**base, 'reason': 'AUTH_MATERIAL_AUXILIARY_ONLY'}
        if any(not any(c.name == n for c in scoped) for n in required):
            return {**base, 'reason': 'AUTH_MATERIAL_MISSING_OR_SCOPE_MISMATCH'}
        live = [c for c in live if c.name in required]
        if any(not any(c.name == n for c in live) for n in required):
            # Derive the expired deadline from the actual original cookies.
            old = [c for c in eligible_with_expiry(state, url, now) if c.name in required]
            deadlines = [c.expires for c in old if c.expires is not None]
            return {**base, 'reason': 'AUTH_MATERIAL_EXPIRED',
                    'cookie_names': list(required),
                    'usable_until': datetime.fromtimestamp(min(deadlines), timezone.utc)
                    if deadlines else None}
    elif not live:
        has_auth_candidate = any(not auxiliary(str(c.get('name') or ''))
                                 for c in state.get('cookies') or [])
        return {**base, 'reason': ('AUTH_MATERIAL_EXPIRED' if scoped else
            'AUTH_MATERIAL_MISSING_OR_SCOPE_MISMATCH' if has_auth_candidate else
            'AUTH_MATERIAL_AUXILIARY_ONLY')}
    deadlines = [c.expires for c in live if c.expires is not None]
    return {**base, 'usable': True, 'reason': None,
            'cookie_names': sorted({c.name for c in live}),
            'usable_until': datetime.fromtimestamp(min(deadlines), timezone.utc) if deadlines else None}


def eligible_with_expiry(state: dict, url: str, now: datetime) -> list:
    """Scoped cookies including expired entries, with original expiry retained."""
    keys = {(c.name, c.domain, c.path) for c in eligible(state, url, now, ignore_expiry=True)}
    return [c for c in cookie_jar(state) if (c.name, c.domain, c.path) in keys]


def metadata_reason(session: dict, origin: str, account: str, now: datetime) -> str | None:
    material = session.get('auth_material')
    if material is None:
        return 'AUTH_MATERIAL_UNASSESSED' if origin == DIGICERT_ORIGIN else None
    if (material.get('version') != VERSION or material.get('origin') != origin or
            material.get('account') != account or
            (material.get('application') and material.get('portal')) or
            (material.get('application') and origin == DIGICERT_ORIGIN and
             material.get('host') != DIGICERT_APPLICATION) or
            (material.get('portal') and material.get('host') != DIGICERT_PORTAL)):
        return 'AUTH_MATERIAL_BINDING_MISMATCH'
    deadline = material.get('usable_until')
    if deadline is not None and (not isinstance(deadline, datetime) or
            deadline.replace(tzinfo=None) <= now.replace(tzinfo=None)):
        return 'AUTH_MATERIAL_EXPIRED'
    if not material.get('usable') or not material.get('cookie_names'):
        return material.get('reason') or 'AUTH_MATERIAL_MISSING'
    return None
