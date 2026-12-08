"""gf pattern dashboard (/ui/gf) + pattern editor API. Mirrors the other
recon routers (see content_discovery.py)."""
import os
import subprocess
import sys
from urllib.parse import quote

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from backend import gf_scan
from backend.templating import templates
from backend.tasks_registry import PROJECT_ROOT
from database.db import Programs

router = APIRouter()
SCAN_LOG = os.path.join(PROJECT_ROOT, "logs", "gf_scan.log")
SCAN_SCRIPT = os.path.join(PROJECT_ROOT, "scripts", "gf_scan_run.py")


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


@router.get("/ui/gf", response_class=HTMLResponse)
def ui_gf(request: Request, program: str = None, pattern: str = None,
          ok: str = None, err: str = None):
    query = {}
    if program:
        query["program_name"] = program
    if pattern:
        query["pattern"] = pattern
    rows = list(gf_scan.GfMatch.objects(**query).order_by("-first_seen")[:3000])
    return templates.TemplateResponse(request, "gf.html", {
        "active": "gf", "programs": _programs(),
        "selected_program": program or "", "selected_pattern": pattern or "",
        "patterns": gf_scan.list_pattern_names(),
        "pattern_texts": {n: gf_scan.read_pattern(n) for n in gf_scan.list_pattern_names()},
        "counts": gf_scan.pattern_counts(),
        "rows": [{"program": r.program_name, "subdomain": r.subdomain,
                  "url": r.url, "pattern": r.pattern} for r in rows],
        "count": len(rows), "ok": ok, "err": err,
    })


@router.post("/ui/gf/scan")
async def ui_gf_scan(request: Request):
    form = await request.form()
    program = (form.get("program") or "").strip() or None
    _spawn(program)
    loc = f"/ui/gf?program={quote(program)}&" if program else "/ui/gf?"
    return RedirectResponse(f"{loc}ok={quote('gf scan started — refresh in a bit')}",
                            status_code=303)


@router.get("/api/gf/pattern/{name}")
def api_gf_pattern_get(name: str):
    try:
        return JSONResponse({"name": name, "text": gf_scan.read_pattern(name)})
    except (FileNotFoundError, ValueError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=404)


@router.post("/api/gf/pattern/{name}")
async def api_gf_pattern_save(name: str, request: Request):
    body = await request.body()
    try:
        gf_scan.write_pattern(name, body.decode("utf-8"))
    except (ValueError, Exception) as exc:  # noqa: BLE001
        return JSONResponse({"error": str(exc)}, status_code=400)
    return JSONResponse({"detail": "saved", "name": name})


@router.post("/api/gf/pattern/{name}/delete")
def api_gf_pattern_delete(name: str):
    try:
        gf_scan.delete_pattern(name)
    except (FileNotFoundError, ValueError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=404)
    return JSONResponse({"detail": "deleted", "name": name})
