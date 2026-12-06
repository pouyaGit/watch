"""Fresh-surface "be first" dashboard (/ui/surface) + JSON API (/api/surface).

A focused, real-time view of NEW attack surface — the same signals the Telegram
alerts fire on: scope expansions, new login/admin panels, freshly-live hosts and
the recent surface-change feed, plus fresh findings. HTTP wiring only; data comes
from the ChangeEvent timeline, Http (freshness) and Finding collections.
"""
from datetime import datetime, timedelta

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse

from backend.surface_alerts import looks_like_panel
from backend.templating import templates
from database.change_events import ChangeEvent, event_label
from database.db import Finding, Http, Programs

router = APIRouter()

SURFACE_EVENTS = ["scope_added", "panel_surface", "new_live", "new_http",
                  "new_endpoint", "new_parameter", "status_changed",
                  "js_changed", "js_new_file", "ip_changed", "cdn_changed"]


def _programs():
    try:
        return sorted({p.program_name for p in Programs.objects.only("program_name")})
    except Exception:
        return []


def _host(d):
    return d.subdomain or ""


def _ago(dt):
    if not dt:
        return ""
    secs = (datetime.now() - dt).total_seconds()
    if secs < 3600:
        return f"{int(secs // 60)}m ago"
    if secs < 86400:
        return f"{int(secs // 3600)}h ago"
    return f"{int(secs // 86400)}d ago"


def _gather(program):
    now = datetime.now()
    d24, d7, d48 = now - timedelta(hours=24), now - timedelta(days=7), now - timedelta(hours=48)
    base = {"program_name": program} if program else {}

    scope_rows = list(ChangeEvent.objects(event_type="scope_added", created_date__gte=d7, **base)
                      .order_by("-created_date")[:60])
    fresh = list(Http.objects(created_date__gte=d24, **base).order_by("-created_date")
                 .only("program_name", "subdomain", "url", "final_url", "status_code",
                       "title", "tech", "created_date", "fresh_triaged_at")[:400])
    panels = [h for h in fresh if looks_like_panel(h.title, h.url, h.tech)]
    feed = list(ChangeEvent.objects(event_type__in=SURFACE_EVENTS, created_date__gte=d48, **base)
                .order_by("-created_date")[:200])
    findings = list(Finding.objects(first_seen__gte=d24, **base).order_by("-first_seen")
                    .only("program_name", "severity", "name", "source", "target", "first_seen")[:60])

    scopes = [{"program": e.program_name, "domain": e.new_value, "ago": _ago(e.created_date)}
              for e in scope_rows]
    panel_rows = [{"program": h.program_name, "host": _host(h), "title": (h.title or "")[:70],
                   "status": h.status_code, "reason": looks_like_panel(h.title, h.url, h.tech),
                   "url": h.final_url or h.url, "ago": _ago(h.created_date)} for h in panels]
    fresh_rows = [{"program": h.program_name, "host": _host(h), "status": h.status_code,
                   "title": (h.title or "")[:60], "tech": ", ".join((h.tech or [])[:3]),
                   "triaged": bool(h.fresh_triaged_at), "ago": _ago(h.created_date)} for h in fresh[:200]]
    feed_rows = [{"program": e.program_name, "label": event_label(e.event_type),
                  "subdomain": e.subdomain or "", "value": (e.new_value or "")[:80],
                  "ago": _ago(e.created_date)} for e in feed]
    finding_rows = [{"program": f.program_name, "severity": f.severity, "name": f.name,
                     "source": f.source, "target": (f.target or "")[:80], "ago": _ago(f.first_seen)}
                    for f in findings]
    kpis = {"fresh_hosts": len(fresh), "panels": len(panels),
            "scope_changes": len(scopes), "fresh_findings": len(findings)}
    return {"kpis": kpis, "scopes": scopes, "panels": panel_rows,
            "fresh": fresh_rows, "feed": feed_rows, "findings": finding_rows}


@router.get("/ui/surface", response_class=HTMLResponse)
def ui_surface(request: Request, program: str = None):
    data = _gather(program)
    return templates.TemplateResponse(request, "surface.html", {
        "active": "surface", "programs": _programs(),
        "selected_program": program or "", **data,
    })


@router.get("/api/surface")
def api_surface(program: str = None):
    return JSONResponse(_gather(program))
