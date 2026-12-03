"""Periodic authentication health: expiry detection and automatic re-login.

Runs as root (admin token).  It never prints or stores secrets.  Manual-OTP
accounts are not retried automatically; they wait for the owner.
"""
from __future__ import annotations

import json
from pathlib import Path

from . import auth, config, db, login, notify


def _admin_call(path: str, payload: dict | None = None, timeout: int = 180) -> dict:
    import urllib.error
    import urllib.request

    token = Path("/etc/bughunt/admin.token").read_text().strip()
    url = config.get("BUGHUNT_BROKER_URL").rstrip("/") + path
    data = None if payload is None else json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data, method="POST" if data is not None else "GET")
    req.add_header("Authorization", f"Bearer {token}")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode() or "{}")
    except urllib.error.HTTPError as exc:
        try:
            return json.loads(exc.read().decode() or "{}")
        except Exception:
            return {"error": f"HTTP {exc.code}"}
    except Exception as exc:
        return {"error": str(exc)}


def _definitive_expiry(result: dict) -> bool:
    """Only explicit session-loss evidence may mark a committed session expired."""
    reason = str(result.get("reason") or "").lower()
    observation = str(result.get("auth_observation") or "").lower()
    return bool(
        str(result.get("access_class") or "") == "SESSION_EXPIRED" or
        reason in {"session_expired", "login page detected", "no session"} or
        reason.startswith("login_redirect") or
        reason.startswith("auth_error") or
        reason.startswith("no_cookies_for_host") or
        observation in {"login_redirect", "session_expired"})


def monitor() -> dict:
    health = auth.broker_call("/health", timeout=5)
    if health.get("status") == "ok" and not health.get("cdp"):
        notify.queue(kind="critical_failure", title="OpenBot browser bridge unavailable",
                     body="CDP is not reachable on 127.0.0.1:9223. Browser login cannot run. "
                          "Check the openbot.service drop-in and the launch script.",
                     ref={"component": "cdp"}, dedupe_minutes=60)
    checked = 0
    expired = 0
    relogged = 0
    renewal_requested = 0
    skipped = 0
    for session in auth.sessions(limit=200):
        status = str(session.get("status") or "")
        # A session whose AUTOMATIC REFRESH terminally failed needs the same
        # full re-login as an expired one: auth_required = credential missing /
        # expired; blocked_by_policy = the refresh guard rejected the lease or
        # credential. The old monitor only handled "expired", so a program whose
        # refresh died (e.g. digicert's imauth-cookie refresh) sat in
        # auth_required / blocked_by_policy indefinitely with no login ever
        # requested. Gate on an AUTH_REFRESH_ reason so a non-refresh policy
        # block is not turned into a login loop.
        refresh_dead = (
            status in {"auth_required", "blocked_by_policy"} and
            str((session.get("renewal") or {}).get("last_reason") or "")
            .startswith("AUTH_REFRESH_"))
        if status == "expired" or refresh_dead:
            # An expired session needs an owner-visible login request even when
            # OTP is manual.  The old monitor skipped every non-active session,
            # so Wien silently fell out of the six-account set overnight and no
            # request/notification was ever created.
            target = session.get("target") or ""
            account = session.get("account") or ""
            if not target or not account:
                skipped += 1
                continue
            # A retired native state cannot be reused, but it is precisely the
            # reason a fresh owner login is needed.  Do not silently skip it.
            pending = db.auth_requests().find_one({
                "target": target, "account": account,
                "status": {"$in": ["pending", "in_progress", "awaiting_otp",
                                   "awaiting_manual"]}})
            if pending:
                skipped += 1
                continue
            account_doc = db.auth_accounts().find_one(
                {"target": target, "account": account}) or {}
            otp_mode = str(account_doc.get("otp_mode") or
                           account_doc.get("otp_source") or "none").lower()
            auto = (account_doc.get("auto_login") is not False and
                    otp_mode not in {"manual", "disabled"})
            try:
                auth.create_request(
                    task_id="", target=target, account=account,
                    reason="session_expired_owner_login_required",
                    requested_by="monitor", auto_login=auto)
                renewal_requested += 1
                if not auto:
                    try:
                        notify.queue(
                            kind="auth_required",
                            title="Session expired: owner login required",
                            body=(f"{target} ({account}) expired and its OTP source is "
                                  f"{otp_mode or 'manual'}. Complete the login in the "
                                  "owner queue; it will not auto-renew."),
                            ref={"target": target, "account": account},
                            dedupe_minutes=360)
                    except Exception:
                        pass
            except Exception:
                skipped += 1
            continue
        if status != "active":
            continue
        checked += 1
        result = auth.broker_call(
            f"/v1/sessions/{session['target']}/{session['account']}/check", "POST", {})
        if result.get("error") or result.get("http_status"):
            # A broker error says nothing about the session. Never expire a
            # working session because the check itself failed.
            skipped += 1
            continue
        if result.get("active") is False:
            if _definitive_expiry(result):
                expired += 1
                auth.mark_expired(session["session_id"])
            else:
                # An endpoint 401/403/Akamai denial or an identity-unconfirmed
                # 200 page is not proof that the stored session is gone.
                skipped += 1

    for req in auth.pending_requests(limit=50):
        account = db.auth_accounts().find_one({"target": req["target"],
                                               "account": req["account"]})
        if not account:
            skipped += 1
            continue
        detail = req.get("detail") or {}
        if (req.get("auto_login") is False or detail.get("auto_login") is False or
                account.get("auto_login") is False or
                (account.get("otp_source") or account.get("otp_mode") or "none").lower()
                in {"manual", "disabled"}):
            skipped += 1
            continue
        next_at = req.get("next_login_at") or detail.get("next_login_at")
        if next_at and next_at.replace(tzinfo=None) > db.utcnow().replace(tzinfo=None):
            skipped += 1
            continue
        try:
            admission = login.admission(req["target"], req["account"])
        except login.LoginRefused as exc:
            auth.defer_login(req["request_id"], reason=str(exc),
                             next_login_at=exc.next_attempt_at,
                             permanent=bool(exc.permanent),
                             detail={"login_code": exc.code})
            skipped += 1
            continue
        if not admission.get("allowed"):
            if admission.get("code") == "session_already_active":
                auth.update_request(req["request_id"], "completed",
                                    {"source": "session_reuse"})
            else:
                auth.defer_login(req["request_id"],
                                 reason=admission.get("reason") or admission.get("code"),
                                 next_login_at=admission.get("next_attempt_at"),
                                 permanent=bool(admission.get("permanent")),
                                 detail={"login_code": admission.get("code")})
            skipped += 1
            continue
        result = _admin_call("/v1/login/start",
                             {"target": req["target"], "account": req["account"],
                              "request_id": req.get("request_id")})
        if result.get("ok"):
            relogged += 1
        else:
            skipped += 1
            notify.queue(kind="interactive_login", title="Automatic login did not succeed",
                         body=f"{req['target']} ({req['account']}): "
                              f"{result.get('reason', result.get('detail', 'unknown'))}",
                         ref={"request_id": req.get("request_id")}, dedupe_minutes=120)
    return {"checked": checked, "expired": expired, "relogged": relogged,
            "renewal_requested": renewal_requested,
            "skipped": skipped, "at": db.iso()}
