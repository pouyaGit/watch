"""OOB lanes dashboard (/ui/oob) — a focused view of blind-XSS, blind-SSRF
(incl. cloud-metadata) and LFI probes/findings: what's been planted, which
plants/probes fired, and the full evidence trail. Data comes from the lane
collections (blind_xss_plants, ssrf_probes, lfi_probes) and Finding.
"""
from datetime import datetime, timedelta

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse

from backend.templating import templates
from database.db import Finding, Programs

try:
    from scripts.blind_xss_plant_run import BlindXssPlant
    from scripts.ssrf_probe_run import SsrfProbe
    from scripts.lfi_probe_run import LfiProbe
except Exception:
    import sys
    sys.path.insert(0, "/opt/watch/scripts")
    from blind_xss_plant_run import BlindXssPlant
    from ssrf_probe_run import SsrfProbe
    from lfi_probe_run import LfiProbe


router = APIRouter()
OOB_SOURCES = ("xss-blind", "ssrf", "lfi")


def _programs():
    try:
        return sorted({p.program_name for p in Programs.objects.only("program_name")})
    except Exception:
        return []


def _ago(dt):
    if not dt:
        return ""
    s = (datetime.now() - dt).total_seconds()
    if s < 3600:
        return f"{int(s // 60)}m ago"
    if s < 86400:
        return f"{int(s // 3600)}h ago"
    return f"{int(s // 86400)}d ago"


def _gather(program):
    base = {"program_name": program} if program else {}
    now = datetime.now()
    d30 = now - timedelta(days=30)
    # Plant / probe totals
    xss_plants = BlindXssPlant.objects(**base).count()
    ssrf_probes = SsrfProbe.objects(**base).count()
    lfi_probes = LfiProbe.objects(**base).count()
    # Fired? = how many cids/targets have a matching Finding
    findings = list(Finding.objects(source__in=list(OOB_SOURCES), **base)
                    .order_by("-first_seen")[:200])
    # Recent plants (last 30d)
    recent_plants = list(BlindXssPlant.objects(planted_at__gte=d30, **base)
                         .order_by("-planted_at")[:60])
    recent_ssrf = list(SsrfProbe.objects(planted_at__gte=d30, **base)
                       .order_by("-planted_at")[:60])
    recent_lfi = list(LfiProbe.objects(planted_at__gte=d30, **base)
                      .order_by("-planted_at")[:60])
    # by-source counter
    by_source = {"xss-blind": 0, "ssrf": 0, "lfi": 0}
    for f in findings:
        by_source[f.source] = by_source.get(f.source, 0) + 1
    # finding rows
    finding_rows = [{
        "program": f.program_name, "name": f.name, "severity": f.severity,
        "source": f.source, "target": (f.target or "")[:90],
        "extra": dict(f.extra or {}), "ago": _ago(f.first_seen),
    } for f in findings]
    xss_rows = [{
        "program": p.program_name, "target": (p.target or "")[:80],
        "host": p.host or "", "where": p.where or "", "method": p.method or "",
        "status": p.status_code or "", "ago": _ago(p.planted_at),
    } for p in recent_plants]
    ssrf_rows = [{
        "program": p.program_name, "target": (p.target or "")[:80],
        "host": p.host or "", "where": p.where or "",
        "variant": p.variant or "", "method": p.method or "",
        "status": p.status_code or "", "ago": _ago(p.planted_at),
    } for p in recent_ssrf]
    lfi_rows = [{
        "program": p.program_name, "target": (p.target or "")[:80],
        "host": p.host or "", "where": p.where or "",
        "variant": p.variant or "", "file": p.probe_file or "",
        "hit": p.hit or "", "status": p.status_code or "",
        "ago": _ago(p.planted_at),
    } for p in recent_lfi]
    kpis = {
        "xss_plants": xss_plants, "ssrf_probes": ssrf_probes,
        "lfi_probes": lfi_probes,
        "findings_total": len(findings),
        "by_source": by_source,
    }
    return {"kpis": kpis, "findings": finding_rows,
            "xss_rows": xss_rows, "ssrf_rows": ssrf_rows, "lfi_rows": lfi_rows}


@router.get("/ui/oob", response_class=HTMLResponse)
def ui_oob(request: Request, program: str = None):
    data = _gather(program)
    return templates.TemplateResponse(request, "oob.html", {
        "active": "oob", "programs": _programs(),
        "selected_program": program or "", **data,
    })


@router.get("/api/oob")
def api_oob(program: str = None):
    return JSONResponse(_gather(program))
