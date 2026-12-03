"""ASN/CIDR dashboard (/ui/asn) and JSON API (/api/asn). HTTP wiring only."""
import os
import subprocess
import sys
from urllib.parse import quote

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from backend import asn_recon
from backend.templating import templates
from backend.tasks_registry import PROJECT_ROOT
from database.db import Programs

router = APIRouter()
SCAN_LOG = os.path.join(PROJECT_ROOT, "logs", "asn_recon.log")
SCAN_SCRIPT = os.path.join(PROJECT_ROOT, "scripts", "asn_recon_run.py")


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


def _json(r):
    return {"id": str(r.id), "program_name": r.program_name, "asn": r.asn,
            "org_name": r.org_name, "prefix": r.prefix, "country": r.country,
            "is_cloud": r.is_cloud, "seed_ips": r.seed_ips[:5],
            "last_seen": r.last_seen.isoformat() if r.last_seen else None}


def _q(program, owned_only):
    query = {}
    if program:
        query["program_name"] = program
    if owned_only:
        query["is_cloud"] = False
    return asn_recon.AsnRange.objects(**query).order_by("is_cloud", "asn", "prefix")


@router.get("/ui/asn", response_class=HTMLResponse)
def ui_asn(request: Request, program: str = None, owned: int = 0, ok: str = None, err: str = None):
    rows = list(_q(program, bool(owned))[:2000])
    owned_rows = [r for r in rows if not r.is_cloud]
    cloud_rows = [r for r in rows if r.is_cloud]
    return templates.TemplateResponse(request, "asn_recon.html", {
        "active": "asn", "programs": _programs(),
        "selected_program": program or "", "owned": owned,
        "owned_rows": [_json(r) for r in owned_rows],
        "cloud_rows": [_json(r) for r in cloud_rows],
        "owned_count": len(owned_rows), "cloud_count": len(cloud_rows),
        "ok": ok, "err": err,
    })


@router.post("/ui/asn/scan")
async def ui_asn_scan(request: Request):
    form = await request.form()
    program = (form.get("program") or "").strip() or None
    _spawn(program)
    loc = "/ui/asn" + (f"?program={quote(program)}&" if program else "?")
    return RedirectResponse(f"{loc}ok={quote('ASN scan started — refresh in a minute')}", status_code=303)


@router.get("/api/asn")
def api_asn(program: str = None, owned: int = 0, limit: int = 2000):
    rows = list(_q(program, bool(owned))[:max(1, min(limit, 10000))])
    return JSONResponse({"count": len(rows), "ranges": [_json(r) for r in rows]})


@router.post("/api/asn/scan")
def api_asn_scan(program: str = None):
    _spawn(program)
    return JSONResponse({"detail": "scan started", "program": program or "all"})
