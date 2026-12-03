"""``bb-auth`` - root-only administration of the Authentication Broker.

Nothing here is available to an agent: it reads the admin token, writes
credentials into the encrypted vault, and can submit a one-time code.
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from pathlib import Path

from . import auth, config, db, gmail_otp, vault


def _admin_token() -> str:
    return open("/etc/bughunt/admin.token", encoding="utf-8").read().strip()


def _call(path: str, method: str = "GET", payload: dict | None = None,
          timeout: int = 180) -> dict:
    import urllib.error
    import urllib.request

    url = config.get("BUGHUNT_BROKER_URL").rstrip("/") + path
    data = None if payload is None else json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", f"Bearer {_admin_token()}")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode()
            return json.loads(body) if body else {}
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")
        try:
            out = json.loads(body)
        except Exception:
            out = {"error": body[:500]}
        out["http_status"] = exc.code
        return out
    except Exception as exc:
        return {"error": str(exc)}


def cmd_account_add(args) -> None:
    if args.file:
        data = json.loads(Path(args.file).read_text())
    else:
        data = {
            "target": input("Target domain (e.g. digicert.com): ").strip(),
            "account": input("Account label (e.g. main, tester2): ").strip(),
            "username": input("Username/email: ").strip(),
            "password": getpass.getpass("Password (not echoed): "),
            "login_url": input("Login URL: ").strip(),
            "check_url": input("Authenticated check URL (optional): ").strip(),
            "username_selector": input("Username selector [auto]: ").strip() or
                                 'input[type="email"], input[name="username"], #username',
            "password_selector": input("Password selector [auto]: ").strip() or
                                 'input[type="password"], #password',
            "submit_selector": input("Submit selector [auto]: ").strip() or
                               'button[type="submit"], input[type="submit"]',
            "otp_mode": input("OTP mode gmail/totp/manual [gmail]: ").strip() or "gmail",
            "otp_source": input("OTP source gmail/totp/fixture/manual [gmail]: ").strip() or "gmail",
            "gmail_mailbox_id": input("Gmail mailbox id [primary]: ").strip() or "primary",
            "gmail_allowlist": [x.strip() for x in
                                input("Allowed OTP senders (comma): ").split(",") if x.strip()],
        }
    for key in ("target", "account", "username", "password", "login_url"):
        if not data.get(key):
            sys.exit(f"missing field: {key}")
    if args.allowed_hosts:
        data["allowed_hosts"] = args.allowed_hosts.split(",")
    if args.allow_private:
        data["allow_private_hosts"] = True
    result = _call("/v1/accounts", "POST", data)
    print(json.dumps(result, indent=2))


def cmd_account_list(args) -> None:
    print(json.dumps(_call("/v1/accounts"), indent=2))


def cmd_account_remove(args) -> None:
    print(json.dumps(_call(f"/v1/accounts/{args.target}/{args.account}", "DELETE"), indent=2))


def cmd_account_set_mailbox(args) -> None:
    print(json.dumps(_call(f"/v1/accounts/{args.target}/{args.account}/mailbox",
                           "POST", {"mailbox_id": args.mailbox}), indent=2))


def cmd_gmail_list(args) -> None:
    print(json.dumps({"mailboxes": gmail_otp.list_public()}, indent=2, default=str))


def cmd_gmail_add(args) -> None:
    if gmail_otp.get_mailbox(args.mailbox_id) and not args.force:
        sys.exit(f"mailbox {args.mailbox_id} already exists; use --force")
    allow = [x.strip().lower() for x in (args.allowlist or "").split(",") if x.strip()]
    if args.token_file:
        path = gmail_otp.register_mailbox(
            mailbox_id=args.mailbox_id, token_file=args.token_file,
            label=args.label or args.mailbox_id, email_hint=args.email_hint or "",
            credentials=args.credentials, allowlist_values=allow or None,
            replace_token=args.force)
        print(json.dumps({"ok": True, "mailbox": gmail_otp.public_mailbox(
            gmail_otp.get_mailbox(args.mailbox_id))}, indent=2, default=str))
        return
    path = gmail_otp.authorize_interactive(
        port=args.port, mailbox_id=args.mailbox_id,
        label=args.label or args.mailbox_id, email_hint=args.email_hint or "",
        allowlist_values=allow or None, credentials=args.credentials,
        force=args.force)
    print(json.dumps({"ok": True, "token_written": True,
                      "mailbox": gmail_otp.public_mailbox(
                          gmail_otp.get_mailbox(args.mailbox_id))}, indent=2,
                     default=str))


def cmd_gmail_test(args) -> None:
    print(json.dumps(gmail_otp.test_mailbox(args.mailbox_id), indent=2, default=str))


def cmd_gmail_remove(args) -> None:
    print(json.dumps({"ok": gmail_otp.remove_mailbox(
        args.mailbox_id, delete_token=args.delete_token)}, indent=2))


def cmd_login(args) -> None:
    print(json.dumps(_call("/v1/login/start", "POST",
                           {"target": args.target, "account": args.account,
                            "request_id": args.request_id}), indent=2))


def cmd_playwright_continue(args) -> None:
    print(json.dumps(_call(
        f"/v1/login/playwright/{args.attempt_id}/continue", "POST",
        {"captcha_solution": args.captcha or ""}, timeout=300), indent=2))


def cmd_playwright_status(args) -> None:
    print(json.dumps(_call(f"/v1/login/playwright/{args.attempt_id}"),
                     indent=2))


def cmd_playwright_retry_otp(args) -> None:
    print(json.dumps(_call(
        f"/v1/login/playwright/{args.attempt_id}/retry-otp", "POST", {},
        timeout=300), indent=2))


def cmd_playwright_answer(args) -> None:
    print(json.dumps(_call(
        f"/v1/login/playwright/{args.attempt_id}/answer", "POST",
        {"answer": args.answer}, timeout=60), indent=2))


def cmd_playwright_abort(args) -> None:
    print(json.dumps(_call(
        f"/v1/login/playwright/{args.attempt_id}/abort", "POST",
        {"reason": args.reason or "owner cancellation"}, timeout=60), indent=2))


def cmd_playwright_reset_lock(args) -> None:
    print(json.dumps(_call(
        f"/v1/login/playwright/{args.target}/{args.account}/reset-lock", "POST",
        {"reason": args.reason or "owner lock reset"}, timeout=60), indent=2))


def cmd_playwright_captcha(args) -> None:
    import urllib.request

    url = (config.get("BUGHUNT_BROKER_URL").rstrip("/") +
           f"/v1/login/playwright/{args.attempt_id}/captcha")
    request = urllib.request.Request(url)
    request.add_header("Authorization", f"Bearer {_admin_token()}")
    with urllib.request.urlopen(request, timeout=60) as response:
        data = response.read()
    target = Path(args.out)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    target.chmod(0o600)
    print(json.dumps({"path": str(target), "bytes": len(data)}, indent=2))


def cmd_interactive(args) -> None:
    print(json.dumps(_call("/v1/login/interactive", "POST",
                           {"target": args.target, "account": args.account,
                            "request_id": args.request_id}), indent=2))


def cmd_reconcile_session_identity(args) -> None:
    from . import login
    result = login.reconcile_committed_identity(
        args.target, args.account, actor="bb-auth-session-identity-reconcile")
    print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
    if not result.get("ok"):
        raise SystemExit(1)


def cmd_import(args) -> None:
    state = json.loads(Path(args.file).read_text())
    print(json.dumps(_call("/v1/sessions/import", "POST", {
        "target": args.target, "account": args.account, "storage_state": state,
        "ttl_hours": args.ttl}, timeout=60), indent=2))


def cmd_invalidate(args) -> None:
    print(json.dumps(_call(f"/v1/sessions/{args.target}/{args.account}/invalidate",
                           "POST", {}), indent=2))


def _pending_for(target: str, account: str, method: str) -> dict | None:
    status = _call("/v1/openbot/status")
    for item in status.get("pending_secrets", []):
        origin = item.get("origin") or ""
        host = origin.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
        if host == target or host.endswith("." + target):
            if not method or item.get("method") == method:
                return item
    return None


def cmd_secret(args) -> None:
    method = args.method
    item = None
    if args.request_id and args.agent_id:
        item = {"request_id": args.request_id, "agent_id": args.agent_id,
                "method": method, "origin": ""}
    else:
        item = _pending_for(args.target, args.account, method)
    if not item:
        sys.exit("no pending secure request for this target/account")
    secret = args.secret or getpass.getpass("Secret (not echoed): ")
    print(json.dumps(_call("/v1/openbot/respond-secret", "POST", {
        "request_id": item["request_id"], "agent_id": item["agent_id"],
        "target": args.target, "account": args.account, "method": method,
        "secret": secret.strip(), "decision": "submit"}, timeout=60), indent=2))


def cmd_otp(args) -> None:
    args.method = "otp"
    args.secret = args.code
    if args.request_id and args.agent_id:
        cmd_secret(args)
        return
    item = _pending_for(args.target, args.account, "otp")
    if item:
        cmd_secret(args)
        return
    code = args.code or getpass.getpass("One-time code (not echoed): ")
    print(json.dumps(_call("/v1/otp/submit", "POST", {
        "target": args.target, "account": args.account,
        "attempt_id": args.attempt_id, "code": code.strip()}, timeout=30), indent=2))


def cmd_gmail(args) -> None:
    token = gmail_otp.authorize_interactive(port=args.port)
    print(f"Gmail OAuth token written to {token}")


def cmd_enable_automation(args) -> None:
    from playwright.sync_api import sync_playwright
    from . import cdp

    agent = __import__("bughunt.openbot", fromlist=["resolve"]).resolve("WATCH_AUTH_SESSION")
    if not agent:
        sys.exit("WATCH_AUTH_SESSION is not mapped")
    if not cdp.cdp_available():
        sys.exit("OpenBot CDP is not available")
    with sync_playwright() as p:
        browser = p.chromium.connect_over_cdp(cdp.CDP_URL)
        app = [page for context in browser.contexts for page in context.pages
               if page.url.startswith(cdp.APP_URL_PREFIX)][0]
        app.evaluate(
            "async (p)=>{ await window.openbot.agent.updateAgent(p); return true; }",
            {"agentId": agent["agent_id"], "allowAutomation": True},
        )
    print(f"Local scripts enabled for {agent['name']} ({agent['agent_id']})")


def cmd_status(args) -> None:
    print(json.dumps({
        "broker": auth.broker_call("/health", timeout=5),
        "gmail_configured": gmail_otp.configured(),
        "allowlist": gmail_otp.allowlist(),
        "accounts": _call("/v1/accounts").get("accounts", []),
        "mailboxes": gmail_otp.list_public(),
        "sessions": auth.sessions(),
    }, indent=2, default=str))


def build() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="bb-auth")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("account"); asub = a.add_subparsers(dest="action", required=True)
    q = asub.add_parser("add"); q.add_argument("--file"); q.add_argument("--allowed-hosts")
    q.add_argument("--allow-private", action="store_true"); q.set_defaults(func=cmd_account_add)
    q = asub.add_parser("list"); q.set_defaults(func=cmd_account_list)
    q = asub.add_parser("remove"); q.add_argument("target"); q.add_argument("account"); q.set_defaults(func=cmd_account_remove)
    q = asub.add_parser("set-mailbox"); q.add_argument("--target", required=True)
    q.add_argument("--account", required=True); q.add_argument("--mailbox", required=True)
    q.set_defaults(func=cmd_account_set_mailbox)

    g = sub.add_parser("gmail"); gsub = g.add_subparsers(dest="action", required=True)
    q = gsub.add_parser("list"); q.set_defaults(func=cmd_gmail_list)
    q = gsub.add_parser("add"); q.add_argument("--id", dest="mailbox_id", required=True)
    q.add_argument("--label"); q.add_argument("--email-hint"); q.add_argument("--port", type=int, default=8766)
    q.add_argument("--credentials"); q.add_argument("--allowlist")
    q.add_argument("--token-file", help="Import a token authorized on another machine")
    q.add_argument("--force", action="store_true"); q.set_defaults(func=cmd_gmail_add)
    q = gsub.add_parser("test"); q.add_argument("--id", dest="mailbox_id", required=True); q.set_defaults(func=cmd_gmail_test)
    q = gsub.add_parser("remove"); q.add_argument("--id", dest="mailbox_id", required=True)
    q.add_argument("--delete-token", action="store_true"); q.set_defaults(func=cmd_gmail_remove)
    q = sub.add_parser("login"); q.add_argument("--target", required=True); q.add_argument("--account", required=True); q.add_argument("--request-id"); q.set_defaults(func=cmd_login)
    q = sub.add_parser("playwright-continue"); q.add_argument("--attempt-id", required=True); q.add_argument("--captcha"); q.set_defaults(func=cmd_playwright_continue)
    q = sub.add_parser("playwright-status"); q.add_argument("--attempt-id", required=True); q.set_defaults(func=cmd_playwright_status)
    q = sub.add_parser("playwright-retry-otp"); q.add_argument("--attempt-id", required=True); q.set_defaults(func=cmd_playwright_retry_otp)
    q = sub.add_parser("playwright-captcha"); q.add_argument("--attempt-id", required=True); q.add_argument("--out", default="/tmp/dell-captcha.png"); q.set_defaults(func=cmd_playwright_captcha)
    q = sub.add_parser("playwright-answer"); q.add_argument("--attempt-id", required=True); q.add_argument("--answer", required=True); q.set_defaults(func=cmd_playwright_answer)
    q = sub.add_parser("playwright-abort"); q.add_argument("--attempt-id", required=True); q.add_argument("--reason"); q.set_defaults(func=cmd_playwright_abort)
    q = sub.add_parser("playwright-reset-lock"); q.add_argument("--target", required=True); q.add_argument("--account", required=True); q.add_argument("--reason"); q.set_defaults(func=cmd_playwright_reset_lock)
    q = sub.add_parser("interactive"); q.add_argument("--target", required=True); q.add_argument("--account", required=True); q.add_argument("--request-id"); q.set_defaults(func=cmd_interactive)
    q = sub.add_parser("reconcile-session-identity")
    q.add_argument("--target", required=True); q.add_argument("--account", required=True)
    q.set_defaults(func=cmd_reconcile_session_identity)
    q = sub.add_parser("import"); q.add_argument("--target", required=True); q.add_argument("--account", required=True); q.add_argument("--file", required=True); q.add_argument("--ttl", type=int, default=12); q.set_defaults(func=cmd_import)
    q = sub.add_parser("invalidate"); q.add_argument("--target", required=True); q.add_argument("--account", required=True); q.set_defaults(func=cmd_invalidate)
    q = sub.add_parser("otp"); q.add_argument("--target", required=True)
    q.add_argument("--account", required=True); q.add_argument("--attempt-id")
    q.add_argument("--code"); q.add_argument("--request-id"); q.add_argument("--agent-id")
    q.set_defaults(func=cmd_otp)
    q = sub.add_parser("secret"); q.add_argument("--target", required=True)
    q.add_argument("--account", required=True)
    q.add_argument("--method", default="otp", choices=["password", "otp", "authenticator"])
    q.add_argument("--secret"); q.add_argument("--request-id"); q.add_argument("--agent-id")
    q.set_defaults(func=cmd_secret)
    q = sub.add_parser("gmail-authorize"); q.add_argument("--port", type=int, default=8765)
    q.set_defaults(func=cmd_gmail)
    q = sub.add_parser("enable-automation"); q.set_defaults(func=cmd_enable_automation)
    q = sub.add_parser("status"); q.set_defaults(func=cmd_status)
    return p


def main(argv: list[str] | None = None) -> None:
    args = build().parse_args(argv)
    db.ensure_indexes()
    gmail_otp.ensure_default_mailbox()
    args.func(args)
