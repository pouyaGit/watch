"""JavaScript monitor: dashboard pages (/ui/js...) and JSON API (/api/js...).

Logic lives in backend/js_monitor.py; this module is only HTTP wiring.
"""
import os
import subprocess
import sys
from urllib.parse import quote

from bson import ObjectId
from bson.errors import InvalidId
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse

from backend import js_monitor
from backend.helpers import read_params
from backend.templating import templates
from backend.tasks_registry import PROJECT_ROOT
from database.change_events import ChangeEvent, event_label
from database.db import Programs

router = APIRouter()

JS_EVENT_TYPES = ["js_new_file", "js_changed"]
SCAN_LOG = os.path.join(PROJECT_ROOT, "logs", "js_monitor.log")
SCAN_SCRIPT = os.path.join(PROJECT_ROOT, "scripts", "js_monitor_run.py")


# ----------------------------------------------------------------- helpers
def _is_form(request):
    return "application/x-www-form-urlencoded" in request.headers.get("content-type", "") \
        or "multipart/form-data" in request.headers.get("content-type", "")


def _ok(request, message, location, status=200, payload=None):
    if _is_form(request):
        return RedirectResponse(f"{location}?ok={quote(message)}", status_code=303)
    return JSONResponse(payload or {"detail": message}, status_code=status)


def _fail(request, message, location="/ui/js", status=400):
    if _is_form(request):
        return RedirectResponse(f"{location}?err={quote(message)}", status_code=303)
    return JSONResponse({"detail": message}, status_code=status)


def _oid(value):
    try:
        return ObjectId(value)
    except (InvalidId, TypeError):
        return None


def _file_or_none(file_id):
    oid = _oid(file_id)
    return js_monitor.JsFile.objects(id=oid).first() if oid else None


def _file_json(f):
    return {
        "id": str(f.id),
        "program": f.program_name,
        "url": f.url,
        "host": f.host or "",
        "path": f.path or "",
        "source": f.source,
        "enabled": bool(f.enabled),
        "last_status": f.last_status or "",
        "last_http_status": f.last_http_status,
        "last_error": f.last_error or "",
        "last_checked_at": f.last_checked_at.isoformat() if f.last_checked_at else None,
        "last_changed_at": f.last_changed_at.isoformat() if f.last_changed_at else None,
        "next_check_at": f.next_check_at.isoformat() if f.next_check_at else None,
        "version_count": f.version_count or 0,
        "change_count": f.change_count or 0,
        "size": f.size or 0,
        "sha256": f.sha256 or "",
    }


def _version_json(v):
    return {
        "id": str(v.id),
        "sha256": v.sha256,
        "size": v.size,
        "fetched_at": v.fetched_at.isoformat() if v.fetched_at else None,
        "is_initial": bool(v.is_initial),
        "added_chars": v.added_chars,
        "removed_chars": v.removed_chars,
        "added_endpoints": list(v.added_endpoints or []),
        "added_hosts": list(v.added_hosts or []),
    }


def _program_names():
    return [p.program_name for p in Programs.objects().order_by("program_name")]


def _spawn_scan(program, force):
    cmd = [sys.executable, SCAN_SCRIPT, "--program", program]
    if force:
        cmd.append("--force")
    os.makedirs(os.path.dirname(SCAN_LOG), exist_ok=True)
    with open(SCAN_LOG, "ab") as out:
        subprocess.Popen(cmd, cwd=PROJECT_ROOT, stdout=out, stderr=subprocess.STDOUT,
                         stdin=subprocess.DEVNULL, start_new_session=True)


def _add(program, url):
    f, created = js_monitor.add_file(program, url, source="manual")
    return f, created


def _pick_versions(versions, a_id, b_id):
    """Resolve the (old, new) version pair for the diff view. Defaults to the latest two."""
    by_id = {str(v.id): v for v in versions}
    new = by_id.get(b_id) if b_id else None
    old = by_id.get(a_id) if a_id else None
    if new is None and versions:
        new = versions[0]
    if old is None and new is not None:
        idx = versions.index(new)
        old = versions[idx + 1] if idx + 1 < len(versions) else None
    return old, new


def _diff_payload(f, old_v, new_v):
    if new_v is None:
        return {"rows": [], "truncated": False, "old": None, "new": None, "note": "no versions stored yet"}
    new_text = js_monitor.read_blob(new_v.sha256)
    if new_text is None:
        return {"rows": [], "truncated": False, "old": None, "new": _version_json(new_v),
                "note": "stored body is no longer on disk (pruned)"}
    if old_v is None:
        return {"rows": [], "truncated": False, "old": None, "new": _version_json(new_v),
                "note": "first recorded version; nothing to diff against"}
    old_text = js_monitor.read_blob(old_v.sha256)
    if old_text is None:
        return {"rows": [], "truncated": False, "old": _version_json(old_v), "new": _version_json(new_v),
                "note": "previous body is no longer on disk (pruned)"}
    rows, truncated = js_monitor.build_diff_rows(old_text, new_text)
    return {"rows": rows, "truncated": truncated, "old": _version_json(old_v),
            "new": _version_json(new_v), "note": ""}


# ----------------------------------------------------------------- UI
@router.get("/ui/js", response_class=HTMLResponse)
def ui_js(request: Request, program: str = None, changed: int = 0, ok: str = None, err: str = None):
    q = js_monitor.JsFile.objects()
    if program:
        q = q.filter(program_name=program)
    if changed:
        q = q.filter(change_count__gt=0)
    files = list(q.order_by("-last_changed_at", "-discovered_at").limit(500))
    ev_q = ChangeEvent.objects(event_type__in=JS_EVENT_TYPES)
    if program:
        ev_q = ev_q.filter(program_name=program)
    events = [{
        "time": e.created_date, "program": e.program_name, "host": e.subdomain or "",
        "label": event_label(e.event_type), "detail": e.new_value or "",
    } for e in ev_q.order_by("-created_date").limit(40)]
    return templates.TemplateResponse(request, "js_monitor.html", {
        "active": "js", "files": files, "program": program or "", "changed": bool(changed),
        "programs": _program_names(), "events": events,
        "total": js_monitor.JsFile.objects(**({"program_name": program} if program else {})).count(),
        "ok": ok, "err": err,
    })


@router.post("/ui/js/add")
async def ui_js_add(request: Request):
    try:
        data = await read_params(request)
    except ValueError as exc:
        return _fail(request, str(exc))
    program = (data.get("program") or "").strip()
    url = (data.get("url") or "").strip()
    if not Programs.objects(program_name=program).first():
        return _fail(request, "unknown target")
    try:
        f, created = _add(program, url)
    except ValueError as exc:
        return _fail(request, str(exc))
    msg = "added" if created else "already watched"
    return _ok(request, msg, "/ui/js", status=201 if created else 200, payload=_file_json(f))


@router.post("/ui/js/scan")
async def ui_js_scan(request: Request):
    try:
        data = await read_params(request)
    except ValueError as exc:
        return _fail(request, str(exc))
    program = (data.get("program") or "").strip()
    if not Programs.objects(program_name=program).first():
        return _fail(request, "unknown target")
    _spawn_scan(program, force=True)
    return _ok(request, f"scan started for {program} (results appear within a few minutes)",
                "/ui/js", payload={"detail": "scan started", "program": program})


@router.get("/ui/js/{file_id}", response_class=HTMLResponse)
def ui_js_file(file_id: str, request: Request, a: str = None, b: str = None):
    f = _file_or_none(file_id)
    if f is None:
        return HTMLResponse("file not found", status_code=404)
    versions = list(js_monitor.JsVersion.objects(file_id=f.id).order_by("-fetched_at").limit(100))
    old_v, new_v = _pick_versions(versions, a, b)
    diff = _diff_payload(f, old_v, new_v)
    return templates.TemplateResponse(request, "js_file.html", {
        "active": "js", "f": f, "versions": versions, "diff": diff,
        "old_id": str(old_v.id) if old_v else "", "new_id": str(new_v.id) if new_v else "",
    })


@router.post("/ui/js/{file_id}/toggle")
async def ui_js_toggle(file_id: str, request: Request):
    f = _file_or_none(file_id)
    if f is None:
        return _fail(request, "file not found", status=404)
    f.enabled = not f.enabled
    f.save()
    state = "enabled" if f.enabled else "disabled"
    return _ok(request, f"{state}", f"/ui/js/{file_id}", payload=_file_json(f))


@router.post("/ui/js/{file_id}/delete")
async def ui_js_delete(file_id: str, request: Request):
    f = _file_or_none(file_id)
    if f is None:
        return _fail(request, "file not found", status=404)
    js_monitor.delete_file(f)
    return _ok(request, "deleted", "/ui/js", payload={"deleted": file_id})


@router.get("/ui/js/version/{version_id}/raw", response_class=PlainTextResponse)
def ui_js_version_raw(version_id: str):
    oid = _oid(version_id)
    v = js_monitor.JsVersion.objects(id=oid).first() if oid else None
    if v is None:
        return PlainTextResponse("version not found", status_code=404)
    text = js_monitor.read_blob(v.sha256)
    if text is None:
        return PlainTextResponse("stored body is no longer on disk", status_code=404)
    return PlainTextResponse(text, headers={"X-Content-Type-Options": "nosniff"})


# ----------------------------------------------------------------- JSON API
@router.get("/api/js/files")
def api_js_files(program: str = None, changed: int = 0, limit: int = 500):
    q = js_monitor.JsFile.objects()
    if program:
        q = q.filter(program_name=program)
    if changed:
        q = q.filter(change_count__gt=0)
    limit = max(1, min(limit, 2000))
    return {"files": [_file_json(f) for f in q.order_by("-last_changed_at", "-discovered_at").limit(limit)]}


@router.post("/api/js/files")
async def api_js_add(request: Request):
    try:
        data = await read_params(request)
    except ValueError as exc:
        return _fail(request, str(exc))
    program = (data.get("program") or "").strip()
    url = (data.get("url") or "").strip()
    if not Programs.objects(program_name=program).first():
        return _fail(request, "unknown target", status=404)
    try:
        f, created = _add(program, url)
    except ValueError as exc:
        return _fail(request, str(exc))
    return _ok(request, "added" if created else "already watched", "/ui/js",
               status=201 if created else 200, payload=_file_json(f))


@router.get("/api/js/files/{file_id}")
def api_js_file(file_id: str):
    f = _file_or_none(file_id)
    if f is None:
        return JSONResponse({"detail": "file not found"}, status_code=404)
    versions = js_monitor.JsVersion.objects(file_id=f.id).order_by("-fetched_at").limit(100)
    return {"file": _file_json(f), "versions": [_version_json(v) for v in versions]}


@router.get("/api/js/files/{file_id}/diff")
def api_js_diff(file_id: str, a: str = None, b: str = None):
    f = _file_or_none(file_id)
    if f is None:
        return JSONResponse({"detail": "file not found"}, status_code=404)
    versions = list(js_monitor.JsVersion.objects(file_id=f.id).order_by("-fetched_at").limit(100))
    old_v, new_v = _pick_versions(versions, a, b)
    return _diff_payload(f, old_v, new_v)


@router.post("/api/js/scan")
async def api_js_scan(request: Request):
    try:
        data = await read_params(request)
    except ValueError as exc:
        return _fail(request, str(exc))
    program = (data.get("program") or "").strip()
    if not Programs.objects(program_name=program).first():
        return _fail(request, "unknown target", status=404)
    _spawn_scan(program, force=True)
    return JSONResponse({"detail": "scan started", "program": program}, status_code=202)
