"""Real-time "fresh attack surface" alerts — be first on new surface.

Thin helpers over database.telegram.send_message for the signals that matter
most for being first: a new login/admin panel, a host that just went live or
flipped to 200, a new in-scope domain, and a fresh confirmed finding. Every
function is best-effort (never raises) so it can't break a recon write path.
"""
from __future__ import annotations

import re

try:
    from database.telegram import send_message
except Exception:  # pragma: no cover
    def send_message(_):  # type: ignore
        return False

# Titles/paths that strongly suggest an authenticated / high-value entry point.
_PANEL_RE = re.compile(
    r"\b(log[\s-]?in|sign[\s-]?in|admin|administrator|dashboard|portal|console|"
    r"account|auth|sso|oauth|identity|manage(?:r|ment)?|backend|cpanel|webmail|"
    r"grafana|kibana|jenkins|gitlab|phpmyadmin|adminer|keycloak|okta)\b", re.I)


def _esc(v) -> str:
    s = str(v or "")
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def looks_like_panel(title: str = "", url: str = "", tech=None) -> str:
    """Return a short reason string if this looks like a login/admin panel, else ''."""
    hay = " ".join([str(title or ""), str(url or ""), " ".join(tech or [])])
    m = _PANEL_RE.search(hay)
    return m.group(0).lower() if m else ""


def _send(msg: str):
    try:
        send_message(msg)
    except Exception:
        pass


def notify_new_panel(program, host, title="", url="", reason=""):
    _send(f"👀 <b>New panel surface</b> ({_esc(reason)})\n<code>{_esc(host)}</code>\n"
          f"{_esc(title)[:80]}\n{_esc(url)[:120]}\nProgram: {_esc(program)}")


def notify_status_flip(program, host, old, new):
    _send(f"🔁 <b>Status change</b> {_esc(old)} → <b>{_esc(new)}</b>\n"
          f"<code>{_esc(host)}</code>\nProgram: {_esc(program)}")


def notify_scope_added(program, domains):
    doms = "\n".join(f"  + <code>{_esc(d)}</code>" for d in domains)
    _send(f"🆕 <b>Scope expanded</b> — be first!\nProgram: <b>{_esc(program)}</b>\n{doms}")


def notify_fresh_finding(program, host, name, severity, detail=""):
    _send(f"🚨 <b>Fresh finding</b> [{_esc(severity)}] {_esc(name)}\n"
          f"<code>{_esc(host)}</code>\n{_esc(detail)[:160]}\nProgram: {_esc(program)}")
