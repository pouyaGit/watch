"""Content discovery dashboard (/ui/content) and JSON API (/api/content).

Logic in backend/content_discovery.py; this is HTTP wiring (mirrors the other
recon routers). ACTIVE lane, so scans are per-program and on-demand only.
"""
import os
import subprocess
import sys
from urllib.parse import quote

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from backend import content_discovery
from backend.templating import templates
from backend.tasks_registry import PROJECT_ROOT
from database.db import Programs

router = APIRouter()
SCAN_LOG = os.path.join(PROJECT_ROOT, "logs", "content_discovery.log")
SCAN_SCRIPT = os.path.join(PROJECT_ROOT, "scripts", "content_discovery_run.py")


def _programs():
    try:
        return sorted({p.program_name for p in Programs.objects.only("program_name")})
    except Exception:
        return []


def _spawn(program, no_raft=False):
    cmd = [sys.executable, SCAN_SCRIPT]
    if program:
        cmd += ["--program", program]
    if no_raft:
        cmd += ["--no-raft"]
    with open(SCAN_LOG, "ab") as out:
        subprocess.Popen(cmd, cwd=PROJECT_ROOT, stdout=out, stderr=subprocess.STDOUT,
                         stdin=subprocess.DEVNULL, start_new_session=True)


def _json(f):
    return {"id": str(f.id), "program_name": f.program_name, "subdomain": f.subdomain,
            "url": f.url, "path": f.path, "status": f.status, "length": f.length,
            "words": f.words, "lines": f.lines, "redirect": f.redirect,
            "sensitive": bool(f.sensitive), "source": f.source,
            "last_seen": f.last_seen.isoformat() if f.last_seen else None}


def _q(program, sensitive):
    query = {}
    if program:
        query["program_name"] = program
    if sensitive:
        query["sensitive"] = True
    return content_discovery.ContentFinding.objects(**query).order_by("-sensitive", "-last_seen")


@router.get("/ui/content", response_class=HTMLResponse)
def ui_content(request: Request, program: str = None, sensitive: int = 0,
               ok: str = None, err: str = None):
    rows = list(_q(program, bool(sensitive))[:2000])
    return templates.TemplateResponse(request, "content_discovery.html", {
        "active": "content", "programs": _programs(),
        "selected_program": program or "", "sensitive": sensitive,
        "rows": [_json(f) for f in rows], "count": len(rows),
        "sensitive_count": sum(1 for f in rows if f.sensitive),
        "ok": ok, "err": err,
    })


@router.post("/ui/content/scan")
async def ui_content_scan(request: Request):
    form = await request.form()
    program = (form.get("program") or "").strip() or None
    if not program:
        return RedirectResponse("/ui/content?err=" + quote("Pick a program — this active lane runs per-target"), status_code=303)
    _spawn(program, no_raft=bool(form.get("no_raft")))
    loc = f"/ui/content?program={quote(program)}&"
    return RedirectResponse(f"{loc}ok={quote('Content scan started — refresh in a few minutes')}", status_code=303)


@router.get("/api/content")
def api_content(program: str = None, sensitive: int = 0, limit: int = 2000):
    rows = list(_q(program, bool(sensitive))[:max(1, min(limit, 10000))])
    return JSONResponse({"count": len(rows), "findings": [_json(f) for f in rows]})


@router.post("/api/content/scan")
def api_content_scan(program: str = None, no_raft: int = 0):
    if not program:
        return JSONResponse({"error": "program is required (active lane is per-target)"}, status_code=400)
    _spawn(program, no_raft=bool(no_raft))
    return JSONResponse({"detail": "scan started", "program": program})
