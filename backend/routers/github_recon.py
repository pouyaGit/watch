"""GitHub recon dashboard (/ui/github) and JSON API (/api/github).

Logic in backend/github_recon.py; this is HTTP wiring (mirrors js_findings router).
"""
import os
import subprocess
import sys
from urllib.parse import quote

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from backend import github_recon
from backend.templating import templates
from backend.tasks_registry import PROJECT_ROOT
from database.db import Programs

router = APIRouter()

SCAN_LOG = os.path.join(PROJECT_ROOT, "logs", "github_recon.log")
SCAN_SCRIPT = os.path.join(PROJECT_ROOT, "scripts", "github_recon_run.py")


def _programs():
    try:
        return sorted({p.program_name for p in Programs.objects.only("program_name")})
    except Exception:
        return []


def _spawn(program):
    cmd = [sys.executable, SCAN_SCRIPT]
    if program:
        cmd += ["--program", program]
    with open(SCAN_LOG, "ab") as out:
        subprocess.Popen(cmd, cwd=PROJECT_ROOT, stdout=out, stderr=subprocess.STDOUT,
                         stdin=subprocess.DEVNULL, start_new_session=True)


def _json(f):
    return {"id": str(f.id), "program_name": f.program_name, "domain": f.domain,
            "repo": f.repo, "file_path": f.file_path, "html_url": f.html_url,
            "kind": f.kind, "category": f.category, "confidence": f.confidence,
            "org_owned": bool(getattr(f, "org_owned", False)),
            "value": f.value, "value_masked": f.value_masked or f.value,
            "query": f.query,
            "last_seen": f.last_seen.isoformat() if f.last_seen else None}


def _q(program, kind):
    query = {}
    if program:
        query["program_name"] = program
    if kind in ("mention", "secret", "endpoint"):
        query["kind"] = kind
    # org-owned repos first, then freshest
    return github_recon.GithubFinding.objects(**query).order_by("-org_owned", "kind", "-last_seen")


@router.get("/ui/github", response_class=HTMLResponse)
def ui_github(request: Request, program: str = None, kind: str = None,
              ok: str = None, err: str = None):
    rows = list(_q(program, kind)[:1000])
    secrets = [f for f in rows if f.kind == "secret"]
    endpoints = [f for f in rows if f.kind == "endpoint"]
    mentions = [f for f in rows if f.kind == "mention"]
    return templates.TemplateResponse(request, "github_recon.html", {
        "active": "github", "programs": _programs(),
        "selected_program": program or "", "selected_kind": kind or "",
        "has_token": bool(github_recon.token()),
        "secrets": [_json(f) for f in secrets],
        "endpoints": [_json(f) for f in endpoints],
        "mentions": [_json(f) for f in mentions],
        "secret_count": len(secrets), "endpoint_count": len(endpoints),
        "mention_count": len(mentions), "ok": ok, "err": err,
    })


@router.post("/ui/github/scan")
async def ui_github_scan(request: Request):
    form = await request.form()
    program = (form.get("program") or "").strip() or None
    if not github_recon.token():
        return RedirectResponse("/ui/github?err=" + quote("No GitHub token configured"), status_code=303)
    _spawn(program)
    loc = "/ui/github" + (f"?program={quote(program)}&" if program else "?")
    return RedirectResponse(f"{loc}ok={quote('GitHub scan started — refresh in a minute')}", status_code=303)


@router.get("/api/github")
def api_github(program: str = None, kind: str = None, limit: int = 1000):
    rows = list(_q(program, kind)[:max(1, min(limit, 5000))])
    return JSONResponse({"count": len(rows), "has_token": bool(github_recon.token()),
                         "findings": [_json(f) for f in rows]})


@router.post("/api/github/scan")
def api_github_scan(program: str = None):
    if not github_recon.token():
        return JSONResponse({"error": "no GITHUB_TOKEN configured"}, status_code=400)
    _spawn(program)
    return JSONResponse({"detail": "scan started", "program": program or "all"})
