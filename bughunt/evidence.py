"""Read observations from HTTP artifacts, never from hypothesis/result prose.

Legacy labeled transcripts stay readable. An excerpt proves presence, but not
absence, unless it contains the complete JSON response. SOURCE references let
an old notes file point back to the original transport artifact.
"""
from __future__ import annotations

import hashlib
import html
import json
import re
from datetime import timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, unquote, urlparse

from . import config

VERSION = "observed-evidence-v2"
ROLES = {"baseline", "control", "security_probe", "discovery"}
_REQUEST = re.compile(r"(?m)^\s*(?:REQUEST:\s*)?(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(https?://\S+|/\S*)")


def _reference_role(text: str, start: int) -> str:
    """Read a source reference's role from its enclosing evidence heading."""
    previous = text.rfind("SOURCE:", 0, start)
    section = text[previous + len("SOURCE:") if previous >= 0 else 0:start]
    for line in reversed(section.splitlines()):
        label = line.strip().lower()
        if re.match(r"^baseline(?:\s|\(|:|$)", label):
            return "baseline"
        if re.match(r"^control(?:\s|\(|:|$)", label):
            return "control"
        if re.match(r"^discovery(?:\s|\(|:|$)", label):
            return "discovery"
        if re.match(r"^(?:test|probe)(?:\s|:)", label):
            return "security_probe"
    return ""


def artifacts(paths) -> list[tuple[Path, str, str]]:
    pending = [(Path(str(p)), "") for p in paths or []]
    positions: dict[str, int] = {}
    out: list[tuple[Path, str, str]] = []
    while pending and len(out) < 50:
        path, inherited_role = pending.pop(0)
        if not path.is_absolute() and not path.exists():
            path = config.REPORTS / path
        try:
            if path.is_dir():
                pending.extend((p, inherited_role) for p in
                               sorted(p for p in path.rglob("*") if p.is_file())[:50])
                continue
            key = str(path.resolve())
            if key in positions:
                index = positions[key]
                old_path, old_text, old_role = out[index]
                if inherited_role and not old_role:
                    out[index] = (old_path, old_text, inherited_role)
                continue
            text = path.read_text(encoding="utf-8", errors="replace")[:200000]
        except OSError:
            continue
        positions[key] = len(out)
        out.append((path, text, inherited_role))
        for match in re.finditer(r"(?m)^SOURCE:\s*(/[^\n]+)", text):
            source = Path(match.group(1).strip())
            if source.is_relative_to(config.REPORTS / "evidence"):
                pending.append((source, _reference_role(text, match.start())))
    return out


def _field(block: str, name: str) -> str:
    matches = re.findall(rf"(?m)^{name}:[ \t]*([^\n]*)", block)
    return matches[-1].strip() if matches else ""


def _broker_body(block: str) -> dict[str, Any]:
    """Extract the Broker transcript's raw response body and completeness.

    The authenticated Broker transport writes::

        GET <url>
        status: 200
        guard_admission: {...}
        transport: broker-dell-browser-context
        context_reused: True
        navigation_used: False
        headers: {...}
        <blank line>
        <raw body>

    ``transport:`` is the marker that distinguishes this shape from the intel
    observer format, which labels its body ``RESPONSE_BODY_JSON``.  The body
    begins after the first blank line and runs to the end of the block.  It is
    complete when the declared ``content-length`` matches the retained byte
    length, or when the retained body is itself parseable JSON — the Broker
    truncates at ``max_bytes`` and never claims completeness it does not have.
    """
    # Current Broker transcripts include a ``transport: broker-*`` marker.
    # Older/peer-continuation artifacts predate that marker but still contain
    # the same unambiguous shape: lowercase status/headers plus a blank-line
    # body.  Accept the Guard receipt marker as an equivalent broker transcript
    # so a genuine two-account body is not discarded as "no application
    # response" solely because one marker line was missing.
    if not re.search(r"(?m)^(?:transport:\s*broker-|guard_requests:\s*\[)", block):
        return {"present": False, "body": "", "complete": False, "headers": ""}
    parts = re.split(r"\n[ \t]*\n", block, maxsplit=1)
    if len(parts) < 2:
        return {"present": False, "body": "", "complete": False, "headers": ""}
    head, body = parts[0], parts[1]
    body = body.strip()
    if not body:
        return {"present": False, "body": "", "complete": False, "headers": ""}
    complete = False
    declared = re.search(r"(?im)^content-length:\s*\"?(\d+)\"?", head)
    try:
        json.loads(body)
        complete = True
    except (TypeError, ValueError):
        # Not JSON: fall back to the declared length when it matches exactly.
        if declared:
            complete = int(declared.group(1)) == len(body.encode("utf-8"))
    headers = re.search(r"(?m)^headers:[ \t]*([^\n]*)", head)
    return {"present": True, "body": body, "complete": complete,
            "headers": headers.group(1).strip() if headers else ""}


def _header_time(headers_value: str) -> str:
    """The observation time the response itself carries, when it has one.

    A Broker transcript records no ``TIMESTAMP:`` line; its only authentic time
    is the HTTP ``Date`` the origin returned.  Using it keeps the observation
    timestamp tied to the recorded exchange instead of inventing one.
    """
    if not headers_value:
        return ""
    try:
        headers = json.loads(headers_value)
    except (TypeError, ValueError):
        return ""
    if not isinstance(headers, dict):
        return ""
    for name, value in headers.items():
        if str(name).lower() == "date":
            raw = str(value).strip()
            # HTTP Date is RFC 7231 ("Thu, 12 Nov 2026 07:54:12 GMT").  The
            # freshness/evidence readers parse ISO, so normalize here rather
            # than teaching every consumer a second date grammar.
            try:
                from email.utils import parsedate_to_datetime
                parsed = parsedate_to_datetime(raw)
                if parsed is not None:
                    if parsed.tzinfo is not None:
                        parsed = parsed.astimezone(tz=timezone.utc).replace(tzinfo=None)
                    return parsed.isoformat(sep=" ")
            except (TypeError, ValueError, OverflowError):
                pass
            return raw
    return ""


def exchanges(paths) -> list[dict[str, Any]]:
    out = []
    for path, text, inherited_role in artifacts(paths):
        try:
            capture = json.loads(text)
        except (ValueError, TypeError):
            capture = {}
        if isinstance(capture, dict) and isinstance(capture.get("captures"), list):
            for index, item in enumerate(capture["captures"]):
                if not isinstance(item, dict) or not item.get("url") or not item.get("status"):
                    continue
                body = str(item.get("response_body") or item.get("excerpt") or "")
                complete = bool(item.get("response_body_complete"))
                try:
                    json.loads(body)
                    complete = True
                except ValueError:
                    pass
                out.append({"method": str(item.get("method") or "GET").upper(),
                            "url": item["url"], "status": item["status"],
                            "request_body": item.get("request_body") or "",
                            "request_content_type": item.get("request_content_type") or "",
                            "response_body": body, "body_complete": complete,
                            "body_sha256": item.get("response_sha256") or "",
                            "headers": json.dumps({"content-type": item.get("content_type") or ""}),
                            "role": inherited_role or "discovery", "at": capture.get("captured_at") or "",
                            "task_id": capture.get("task_id") or "", "evidence_path": str(path),
                            "artifact_path": str(path), "diagnosis": item.get("diagnosis") or {},
                            "exchange_id": hashlib.sha256(f"{path}|capture|{index}".encode()).hexdigest()[:24]})
            continue
        matches = list(_REQUEST.finditer(text))
        declared_roles = re.findall(r"(?m)^OBSERVATION_ROLE:[ \t]*(\S+)", text)
        artifact_role = declared_roles[0] if len(declared_roles) == 1 else inherited_role
        previous_end = 0
        for i, match in enumerate(matches):
            prefix = text[previous_end:match.start()]
            block = text[match.end():matches[i + 1].start() if i + 1 < len(matches) else len(text)]
            status = re.search(r"(?im)^(?:STATUS:\s*|HTTP(?:/\d(?:\.\d)?)?\s+)([1-5]\d\d)", block)
            if not status:
                continue
            body = _field(block, "BODY")
            excerpt = _field(block, "BODY_EXCERPT")
            complete = bool(body and "excerpt" not in body.lower() and "..." not in body)
            if not body:
                fragment = re.search(r"(?im)^body fragment:[ \t]*([^\n]*)", block)
                body = excerpt or (fragment.group(1) if fragment else "")
                # A full JSON value is useful even if the logger calls its
                # bounded field an excerpt (e.g. {"message":"Invalid profile"}).
                try:
                    json.loads(body)
                    complete = True
                except (TypeError, ValueError):
                    complete = False
            raw_body = _field(block, "RESPONSE_BODY_JSON")
            if raw_body:
                try:
                    body = json.loads(raw_body)
                    complete = _field(block, "BODY_COMPLETE") == "true"
                except (TypeError, ValueError):
                    body, complete = "", False
            if not body:
                # The Broker's authenticated transport writes its own transcript
                # shape: lowercase ``status:``/``headers:``/``transport:`` fields,
                # then the raw response body after a blank line.  That shape has
                # no ``RESPONSE_BODY_JSON``/``BODY_COMPLETE`` labels, so this
                # parser used to return an empty body and an empty timestamp for
                # every one of them — the fresh authenticated Dell
                # ``getusercontext`` 200 (T-20261112-b10fd9) was unreadable even
                # though the artifact held the full JSON with real values.
                broker = _broker_body(block)
                if broker["present"]:
                    body, complete = broker["body"], broker["complete"]
            request_body = _field(block, "REQUEST_BODY")
            role = ""
            status_positions = [m.end() for m in re.finditer(r"(?im)^STATUS:[ \t]*[1-5]\d\d", prefix)]
            response_end = max(status_positions, default=-1)
            local_roles = list(re.finditer(r"(?m)^OBSERVATION_ROLE:[ \t]*(\S+)", prefix))
            if local_roles and local_roles[-1].start() > response_end:
                role = local_roles[-1].group(1)
            elif artifact_role:
                role = artifact_role
            elif not role and i == 0:
                role = artifact_role
            if role not in ROLES:
                # Legacy transcripts conventionally record baseline first and
                # actual probes afterward. Explicit roles take precedence.
                role = "baseline" if i == 0 else "security_probe"
            source = _field(block, "SOURCE")
            headers_value = _field(block, "HEADERS")
            observed_at = _field(text[:match.start()], "TIMESTAMP")
            if not headers_value:
                # Broker transcript: headers are a lowercase ``headers:`` line.
                broker_headers = re.search(r"(?m)^headers:[ \t]*([^\n]*)", block)
                if broker_headers:
                    headers_value = broker_headers.group(1).strip()
            if not observed_at:
                # No TIMESTAMP: line in a Broker transcript; the exchange's own
                # HTTP Date is the authentic observation time.
                observed_at = _header_time(headers_value)
            row = {
                "method": match.group(1), "url": match.group(2),
                "request_body": request_body, "status": int(status.group(1)),
                "response_body": body, "body_complete": complete,
                "body_sha256": _field(block, "BODY_SHA256"),
                "headers": headers_value,
                "role": role if role in ROLES else "",
                "at": observed_at,
                "evidence_path": source or str(path),
                "artifact_path": str(path),
                "diagnosis": _field(block, "DIAGNOSIS"),
                # Broker transcripts label the owner as ``TASK:`` (the intel
                # observer uses ``TASK_ID:``).  Reading only the latter left
                # every Broker exchange with an empty task attribution even
                # though the first line named it.
                "task_id": (_field(prefix, "TASK_ID") or
                            _field(text[:match.start()], "TASK_ID") or
                            _field(prefix, "TASK") or
                            _field(text[:match.start()], "TASK")),
                "request_content_type": _field(block, "REQUEST_CONTENT_TYPE"),
                "transport": _field(block, "TRANSPORT"),
            }
            if not row["transport"]:
                broker_transport = re.search(r"(?m)^transport:[ \t]*([^\n]*)", block)
                if broker_transport:
                    row["transport"] = broker_transport.group(1).strip()
            try:
                row["semantic_response"] = json.loads(_field(block, "SEMANTIC_RESPONSE") or "{}")
            except ValueError:
                row["semantic_response"] = {}
            # Prefer transport originals over abbreviated notes for the same
            # source. Notes are still retained by the task's evidence list.
            if not source:
                out = [old for old in out if old["evidence_path"] != str(path)
                       or old["artifact_path"] == str(path)]
            row["exchange_id"] = hashlib.sha256(
                f"{row['evidence_path']}|{i}|{row['method']}|{row['url']}|{request_body}".encode()).hexdigest()[:24]
            out.append(row)
            previous_end = match.end()
    return out


def _flatten(value, prefix="") -> dict[str, Any]:
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            out.update(_flatten(item, f"{prefix}.{key}" if prefix else str(key)))
        return out
    if isinstance(value, list):
        out = {}
        for i, item in enumerate(value):
            out.update(_flatten(item, f"{prefix}[{i}]"))
        return out
    return {prefix.lower(): value}


def inputs(row: dict) -> dict[tuple[str, str], Any]:
    out = {("query", name.lower()): value for name, value in
           parse_qsl(urlparse(row.get("url") or "").query, keep_blank_values=True)}
    raw = row.get("request_body") or ""
    try:
        body = _flatten(json.loads(raw))
    except (TypeError, ValueError):
        body = {name.lower(): value for name, value in parse_qsl(raw, keep_blank_values=True)}
    out.update({("body", name): value for name, value in body.items()})
    return out


_TASK_ARTIFACT_INDEX: dict[str, float] = {}
_TASK_ARTIFACT_CACHE: dict[str, list[str]] = {}

_NON_PROBE_ROLES = {"baseline", "control", "security_probe"}
_ARTIFACT_HEADER = re.compile(r"^TASK_ID:\s*(\S+)\s*$", re.M)
_ARTIFACT_ROLE = re.compile(r"^OBSERVATION_ROLE:\s*(\S+)\s*$", re.M)
_ARTIFACT_REQUEST = re.compile(r"^REQUEST:\s*([A-Z]+)\s+(\S+)", re.M)


def _same_task_artifacts(task_id: str) -> list[str]:
    """Retained artifacts that declare this task and a baseline/control role.

    A specialist may pass only one artifact to ``--evidence`` while the
    counterpart exchanges are written to the same evidence directory.  The
    artifacts themselves declare ``TASK_ID`` and ``OBSERVATION_ROLE``, so this
    is a *declared* provenance link, not a guess: it recovers only files that
    name this task and carry one of the measured roles.

    Bounded: the directory scan is cached for the life of the process and the
    result is capped.
    """
    task_id = str(task_id or "").strip()
    if not task_id:
        return []
    root = config.REPORTS / "evidence" / "intel"
    try:
        stamp = root.stat().st_mtime
    except OSError:
        return []
    if _TASK_ARTIFACT_INDEX.get("__mtime__") != stamp:
        index: dict[str, list[str]] = {}
        try:
            paths = sorted(root.glob("*.txt"))
        except OSError:
            paths = []
        for path in paths:
            try:
                head = path.read_text(encoding="utf-8", errors="replace")[:800]
            except OSError:
                continue
            task_match = _ARTIFACT_HEADER.search(head)
            role_match = _ARTIFACT_ROLE.search(head)
            if not task_match or not role_match:
                continue
            if role_match.group(1) not in _NON_PROBE_ROLES:
                continue
            index.setdefault(task_match.group(1), []).append(str(path))
        _TASK_ARTIFACT_CACHE.clear()
        _TASK_ARTIFACT_CACHE.update(
            {key: values[:20] for key, values in index.items()})
        _TASK_ARTIFACT_INDEX.clear()
        _TASK_ARTIFACT_INDEX["__mtime__"] = stamp
    return _TASK_ARTIFACT_CACHE.get(task_id, [])


def _coverage_entries(details: dict) -> list[dict] | list:
    """Read ``test_coverage`` whether it is structured or a JSON string.

    Agents frequently pass ``test_coverage`` as a JSON-encoded *string* (and
    sometimes with prose appended after the object).  Previously only a dict or
    list was read, so the baseline/control artifact paths inside it were
    invisible: T-20261112-cf9d25 and T-20261112-99a5f6 each cited one artifact
    while the other two sat on disk, and validity then reported "no measured
    processing control" for tests that had in fact measured one.
    """
    structured = details.get("test_coverage")
    if isinstance(structured, dict):
        return structured.get("tests") or []
    if isinstance(structured, list):
        return structured
    if isinstance(structured, str) and structured.strip():
        text = structured.strip()
        # Accept a leading JSON value followed by trailing prose.
        decoder = json.JSONDecoder()
        try:
            value, _end = decoder.raw_decode(text)
        except ValueError:
            return []
        if isinstance(value, dict):
            return value.get("tests") or []
        if isinstance(value, list):
            return value
    return []


def evidence_paths(task: dict) -> list[str]:
    """All declared evidence, including structured per-test references.

    Agents often put the baseline/probe pair under
    ``details.test_coverage.tests[].evidence`` while passing only one artifact
    to ``--evidence``.  The pair is still real; validity and handoff must see
    both instead of declaring the test inattributable.
    """
    result = task.get("result") if isinstance(task.get("result"), dict) else {}
    paths = list(result.get("evidence") or [])
    details = result.get("details") or {}
    for entry in _coverage_entries(details):
        if isinstance(entry, dict):
            paths.extend(entry.get("evidence") or [])
    paths.extend(details.get("oracle_evidence") or [])
    declared = [str(path) for path in paths if path]
    # Include counterpart artifacts this task itself declared on disk.  Only
    # measured roles (baseline/control/security_probe) qualify, and only files
    # whose own header names this task, so an unrelated file is never adopted.
    if declared:
        declared.extend(_same_task_artifacts(str(task.get("task_id") or "")))
    return list(dict.fromkeys(declared))


def test_scopes(task: dict, rows: list[dict] | None = None) -> list[dict]:
    """One scope per actually changed input; baseline siblings never inherit it."""
    rows = rows if rows is not None else exchanges(evidence_paths(task))
    endpoint = urlparse(task.get("endpoint") or "")
    baselines = {}
    out = []
    for row in rows:
        url = urlparse(row["url"])
        if endpoint.path and url.path.lower().rstrip("/") != endpoint.path.lower().rstrip("/"):
            continue
        if endpoint.hostname and url.hostname and endpoint.hostname.lower() != url.hostname.lower():
            continue
        key = (row["method"], url.path.lower())
        if row.get("role") == "baseline" or key not in baselines:
            baselines[key] = row
            continue
        if row.get("role") in {"control", "discovery"}:
            continue
        baseline = baselines[key]
        before, after = inputs(baseline), inputs(row)
        changed = [field for field in before.keys() | after.keys() if before.get(field) != after.get(field)]
        if len(changed) != 1:
            # An unexplained multi-input mutation cannot yield independent
            # negatives for each input. A structured result can narrow it.
            continue
        location, parameter = changed[0]
        out.append({"parameter": parameter, "location": location,
                    "method": row["method"], "value": after.get(changed[0]),
                    "baseline": baseline, "probe": row,
                    "evidence": [baseline["evidence_path"], row["evidence_path"]]})
    # Structured coverage specifies scope, but still needs a concrete exchange
    # and a request mutation. It cannot assert observed reflection/execution.
    details = (task.get("result") or {}).get("details") or {}
    structured = details.get("test_coverage")
    entries = structured.get("tests", []) if isinstance(structured, dict) else structured if isinstance(structured, list) else []
    for scope in out:
        for entry in entries:
            if (isinstance(entry, dict) and str(entry.get("parameter") or "").lower() == scope["parameter"]
                    and entry.get("location") == scope["location"]
                    and entry.get("method", scope["method"]) == scope["method"]
                    and entry.get("behavior")):
                scope["behavior"] = str(entry["behavior"])
    return out


def xss_observation(scope: dict) -> dict:
    """Classify the measured response for this mutation, with bounded claims."""
    probe, baseline = scope["probe"], scope["baseline"]
    value = str(scope.get("value") or "")
    # Use a supplied marker only when it occurs in the actual request value.
    marker_match = re.search(r"(?:WATCH[A-Za-z0-9_]+|STAGE\d+[A-Za-z0-9_]+)", value)
    marker = marker_match.group(0) if marker_match else value if len(value) >= 6 else ""
    body = probe.get("response_body") or ""
    decoded = html.unescape(unquote(body))
    reflected = bool(marker and marker in decoded)
    encoded = reflected and (value not in body and value in decoded)
    rejected = (baseline["status"] in range(200, 300) and probe["status"] in (400, 422)
                and probe.get("body_complete") and bool(body) and not reflected
                and bool(re.search(r"invalid|validation|not allowed|unsupported", body, re.I)))
    return {"reflected": reflected, "encoded": encoded, "executed": False,
            "marker": marker, "marker_absent": bool(marker and probe.get("body_complete") and not reflected),
            "input_rejected": bool(rejected), "response_complete": bool(probe.get("body_complete"))}


def validation_rejection(scope: dict) -> dict:
    """A measured typed-input rejection, including HTTP-200 error envelopes."""
    probe = scope["probe"]
    body = probe.get("response_body") or ""
    try:
        data = json.loads(body)
    except (TypeError, ValueError):
        data = {}
    errors = data.get("errors") if isinstance(data, dict) else None
    target = any(scope["parameter"].lower() in str(key).lower() or
                 scope["parameter"].lower() in " ".join(map(str, messages)).lower()
                 for key, messages in errors.items()) if isinstance(errors, dict) else False
    text = json.dumps(data).lower() if data else body.lower()
    invalid = bool(re.search(r"could not be converted|invalid|validation error|is required", text))
    inner_status = int(data.get("status") or probe["status"]) if isinstance(data, dict) else probe["status"]
    baseline = scope["baseline"]
    rejected = bool(target and invalid and 400 <= inner_status < 500 and probe.get("body_complete")
                    and application_response(baseline) and not prerequisite_failure(probe))
    return {"input_rejected": rejected, "response_status": inner_status,
            "response_complete": bool(probe.get("body_complete")),
            "error_targets_parameter": target,
            "body_sha256": probe.get("body_sha256"), "exchange_id": probe.get("exchange_id")}


def prerequisite_failure(row: dict) -> str:
    """Transport success and a live JSON endpoint do not prove input processing."""
    body = str(row.get("response_body") or "")
    if row.get("status") == 407 or row.get("transport") == "not_sent":
        return "transport_guard_prerequisite_rejected"
    diagnosis = row.get("diagnosis") or {}
    if ("BLOCKED_WAF" in str(diagnosis) or re.search(
            r"cloudflare managed challenge|managed challenge|access denied|request blocked|"
            r"captcha|challenge-platform|cf-chl", body, re.I)):
        return "access_or_waf_prerequisite_rejected"
    if row.get("status") in (401, 403):
        return "authentication_or_access_required"
    if row.get("status") == 429:
        return "rate_limited"
    if re.search(r"\b(?:user_not_valid|unauthenticated|not_authenticated|unauthorized|"
                 r"authentication_required|authorization_error|invalid_session|session_expired|"
                 r"login_required|invalid_credentials)\b", body, re.I):
        return "authentication_prerequisite_rejected"
    if re.search(r"(?:authentication|login|sign[ -]?in) (?:is )?required|"
                 r"no authentication data|session (?:is not active|expired)", body, re.I):
        return "authentication_prerequisite_rejected"
    if re.search(r"access denied|request blocked|captcha|challenge-platform|cf-chl", body, re.I):
        return "access_or_waf_prerequisite_rejected"
    return ""


def application_response(row: dict) -> bool:
    if prerequisite_failure(row) or not 200 <= int(row.get("status") or 0) < 300:
        return False
    body = str(row.get("response_body") or "")
    try:
        payload = json.loads(body)
    except (ValueError, TypeError):
        return bool(body) and not re.search(r'<(?:title|h1)[^>]*>\s*(?:login|sign in)|'
                                           r'<div[^>]+id=["\'](?:root|app)["\'][^>]*>\s*</div>', body, re.I)
    return not (isinstance(payload, dict) and (payload.get("errors") or payload.get("error")))


def json_oracle(row: dict, path: str):
    """Read a semantic value from the actual response, never result prose."""
    summary = row.get("semantic_response") or {}
    if path and isinstance(summary, dict) and path in summary:
        return summary[path]
    if not row.get("body_complete") or not path:
        raise ValueError("complete response and JSON path required")
    value = json.loads(row.get("response_body") or "")
    for part in path.split("."):
        value = value[int(part)] if isinstance(value, list) else value[part]
    return value
