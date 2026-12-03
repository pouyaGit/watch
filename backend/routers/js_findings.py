"""JS findings: deep-extraction dashboard (/ui/js-findings) and JSON API (/api/js-findings).

Shows the secrets and high-signal endpoints that backend/js_findings.py pulled out
of the monitored JS blobs. Logic lives in backend/js_findings.py; this is HTTP wiring.
"""
import os
import subprocess
import sys
from urllib.parse import quote

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from backend import js_findings
from backend.templating import templates
from backend.tasks_registry import PROJECT_ROOT
from database.db import Programs

router = APIRouter()

SCAN_LOG = os.path.join(PROJECT_ROOT, "logs", "js_extract.log")
SCAN_SCRIPT = os.path.join(PROJECT_ROOT, "scripts", "js_extract_run.py")


def _program_names():
    try:
        return sorted({p.program_name for p in Programs.objects.only("program_name")})
    except Exception:
        return []


def _spawn_scan(program):
    cmd = [sys.executable, SCAN_SCRIPT]
    if program:
        cmd += ["--program", program]
    with open(SCAN_LOG, "ab") as out:
        subprocess.Popen(cmd, cwd=PROJECT_ROOT, stdout=out, stderr=subprocess.STDOUT,
                         stdin=subprocess.DEVNULL, start_new_session=True)


def _finding_json(f):
    return {
        "id": str(f.id), "program_name": f.program_name, "kind": f.kind,
        "category": f.category, "confidence": f.confidence,
        "value": f.value, "value_masked": f.value_masked or f.value,
        "context": f.context, "js_url": f.js_url, "host": f.host,
        "occurrences": f.occurrences,
        "first_seen": f.first_seen.isoformat() if f.first_seen else None,
        "last_seen": f.last_seen.isoformat() if f.last_seen else None,
    }


def _query(program, kind):
    q = {}
    if program:
        q["program_name"] = program
    if kind in ("secret", "endpoint"):
        q["kind"] = kind
    return JsFinding_objects(q)


def JsFinding_objects(q):
    # secrets first (by confidence), then most-recent
    return js_findings.JsFinding.objects(**q).order_by("kind", "-last_seen")


@router.get("/ui/js-findings", response_class=HTMLResponse)
def ui_js_findings(request: Request, program: str = None, kind: str = None,
                   ok: str = None, err: str = None):
    rows = list(_query(program, kind)[:1000])
    secrets = [f for f in rows if f.kind == "secret"]
    endpoints = [f for f in rows if f.kind == "endpoint"]
    return templates.TemplateResponse(request, "js_findings.html", {
        "active": "jsfind", "programs": _program_names(),
        "selected_program": program or "", "selected_kind": kind or "",
        "secrets": [_finding_json(f) for f in secrets],
        "endpoints": [_finding_json(f) for f in endpoints],
        "secret_count": len(secrets), "endpoint_count": len(endpoints),
        "ok": ok, "err": err,
    })


@router.post("/ui/js-findings/scan")
async def ui_js_findings_scan(request: Request):
    form = await request.form()
    program = (form.get("program") or "").strip() or None
    _spawn_scan(program)
    loc = "/ui/js-findings" + (f"?program={quote(program)}" if program else "")
    return RedirectResponse(f"{loc}{'&' if '?' in loc else '?'}ok={quote('Scan started — refresh in a moment')}",
                            status_code=303)


@router.get("/api/js-findings")
def api_js_findings(program: str = None, kind: str = None, limit: int = 1000):
    rows = list(_query(program, kind)[:max(1, min(limit, 5000))])
    return JSONResponse({"count": len(rows), "findings": [_finding_json(f) for f in rows]})


@router.post("/api/js-findings/scan")
def api_js_findings_scan(program: str = None):
    _spawn_scan(program)
    return JSONResponse({"detail": "scan started", "program": program or "all"})
