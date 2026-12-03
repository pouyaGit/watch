"""Safe two-account authorization comparisons through the Task-bound Broker.

The helper performs a positive owner control and a negative cross-account
read.  It reports a possible access-control violation only when the response
contains the same controlled object identity; a status-code difference alone is
never treated as IDOR/BOLA.

Both requests require a running native Task, its real delivery identity, the
two explicit native request-plan receipts, separate encrypted account sessions
and one shared Task/run budget.  No cookie or token is copied between accounts.
"""
from __future__ import annotations

import json
import secrets
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from . import auth, config, db, guard


def _json(value: Any) -> Any:
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(str(value or ""))
    except (TypeError, ValueError):
        return None


def _shape(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): _shape(item) for key, item in sorted(value.items()) if key != "_id"}
    if isinstance(value, list):
        return [_shape(item) for item in value[:10]]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return type(value).__name__


def _values(value: Any, fields: list[str]) -> dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    return {field: value.get(field) for field in fields if field in value}


def _request(target: str, account: str, url: str, *, task_id: str,
             agent_id: str, delivery_id: str, approval_sha256: str,
             max_bytes: int = 60000) -> dict[str, Any]:
    """One Task-bound authenticated GET; the Broker owns the session cookie."""
    if not task_id or not agent_id or not delivery_id or not approval_sha256:
        raise PermissionError('task_agent_delivery_and_native_plan_required')
    return auth.broker_call('/v1/request', 'POST', {
        'target': target, 'account': account, 'method': 'GET', 'url': url,
        'headers': {}, 'body': None, 'follow_redirects': False,
        'max_bytes': max_bytes, 'task_id': task_id, 'agent_id': agent_id,
        'delivery_id': delivery_id, 'approval_sha256': approval_sha256,
    }, timeout=90)


def _request_spec(*, target: str, account: str, url: str, task_id: str,
                  agent_id: str, delivery_id: str, max_bytes: int = 60000) -> dict[str, Any]:
    return {'target': target, 'account': account, 'method': 'GET', 'url': url,
            'headers': {}, 'body': None, 'follow_redirects': False,
            'max_bytes': max_bytes, 'task_id': task_id, 'agent_id': agent_id,
            'delivery_id': delivery_id}


def compare_binding(*, target: str, url: str, owner_account: str,
                    other_account: str, task_id: str, agent_id: str,
                    delivery_id: str, identity_fields: list[str] | None = None,
                    control_url: str | None = None,
                    max_bytes: int = 60000) -> dict[str, Any]:
    """Return the two native request-plan receipts needed for a comparison."""
    prepared = _prepared(target=target, url=url, owner_account=owner_account,
                         other_account=other_account, identity_fields=identity_fields,
                         control_url=control_url, max_bytes=max_bytes)
    if not prepared.get('ok'):
        return prepared
    owner_spec = _request_spec(target=prepared['owner']['origin'],
                               account=owner_account,
                               url=prepared['owner_url'],
                               task_id=task_id, agent_id=agent_id,
                               delivery_id=delivery_id, max_bytes=max_bytes)
    other_spec = _request_spec(target=prepared['other']['origin'],
                               account=other_account, url=url,
                               task_id=task_id, agent_id=agent_id,
                               delivery_id=delivery_id, max_bytes=max_bytes)
    return {'ok': True, 'owner': owner_spec, 'other': other_spec,
            'owner_url': prepared['owner_url'], 'other_url': url,
            'owner_approval_sha256': guard.request_digest(owner_spec),
            'other_approval_sha256': guard.request_digest(other_spec),
            'prepare_commands': [guard.request_plan_command(owner_spec),
                                 guard.request_plan_command(other_spec)],
            'target': prepared['target'], 'program': prepared['program'],
            'owner_account': owner_account, 'other_account': other_account,
            'request_count': 0,
            'next': 'Run both prepare commands as native tool calls, then run '
                    'bb auth compare with the two printed approval digests.'}


def _prepared(*, target: str, url: str, owner_account: str,
              other_account: str, identity_fields: list[str] | None = None,
              control_url: str | None = None,
              max_bytes: int = 60000) -> dict[str, Any]:
    target = (target or '').strip().lower()
    fields = [field.strip() for field in
              (identity_fields or ['id', 'object_id', 'resource_id', 'user_id',
                                   'account_id', 'owner_id', 'tenant_id']) if field.strip()]
    owner = auth.resolve_identity(target, owner_account)
    other = auth.resolve_identity(target, other_account)
    if not owner or not other:
        return {'ok': False, 'result': 'BLOCKED_AUTH',
                'reason': 'both configured identities are required'}
    if (owner_account == other_account or
            owner.get('program') != other.get('program')):
        return {'ok': False, 'result': 'BLOCKED_AUTH',
                'reason': 'accounts must be distinct identities in one program'}
    if (owner.get('origin') or '').lower() != (other.get('origin') or '').lower():
        return {'ok': False, 'result': 'BLOCKED_AUTH',
                'reason': 'both identities must share the Task authentication origin'}
    program = owner.get('program') or ''
    host = (urlparse(url).hostname or target).lower()
    if not auth.host_in_program_scope(program, host):
        return {'ok': False, 'result': 'BLOCKED_SCOPE',
                'reason': 'target is outside the program scope'}
    owner_url = control_url or url
    owner_host = (urlparse(owner_url).hostname or '').lower()
    if (owner_host != host or
            urlparse(owner_url).path.rstrip('/') != urlparse(url).path.rstrip('/')):
        return {'ok': False, 'result': 'INCONCLUSIVE',
                'reason': 'owner control and other probe must use the same host and path'}
    if not auth.session_active(str(owner.get('origin') or target), owner_account):
        return {'ok': False, 'result': 'BLOCKED_AUTH',
                'reason': f'no active session for {owner_account}'}
    if not auth.session_active(str(other.get('origin') or target), other_account):
        return {'ok': False, 'result': 'BLOCKED_AUTH',
                'reason': f'no active session for {other_account}'}
    return {'ok': True, 'target': target, 'program': program,
            'owner': owner, 'other': other, 'owner_url': owner_url,
            'fields': fields, 'max_bytes': max_bytes}


_WAF_MARKERS = ("incapsula", "cloudflare", "akamai", "imperva", "request blocked",
                "access denied", "web application firewall", "waf", "captcha")


def _waf_blocked(status: Any, body: Any) -> bool:
    if status not in (403, 406, 429):
        return False
    text = str(body or "").lower()
    return any(marker in text for marker in _WAF_MARKERS)


def classify(*, owner_status: Any, other_status: Any, owner_body: Any,
             other_body: Any, same_identity: bool,
             identity_observed: bool | None = None) -> dict[str, Any]:
    """Classify one authorization comparison without confusing denial with 404.

    A failed positive control is an invalid test, not a negative result.  A
    404 on the probe means the object/endpoint was not found, not that access
    control is correct.
    """
    owner_ok = isinstance(owner_status, int) and 200 <= owner_status < 300
    other_ok = isinstance(other_status, int) and 200 <= other_status < 300
    if not owner_ok:
        if owner_status in (401, 403):
            if _waf_blocked(owner_status, owner_body):
                return {"result": "BLOCKED_WAF", "conclusion": "INCONCLUSIVE",
                        "reason": "owner baseline blocked by a WAF"}
            return {"result": "BLOCKED_AUTH", "conclusion": "BLOCKED_AUTH",
                    "reason": "owner session could not read its own object"}
        if owner_status in (404, 410):
            return {"result": "ENDPOINT_NOT_FOUND", "conclusion": "ENDPOINT_NOT_FOUND",
                    "reason": "owner baseline object/endpoint does not exist"}
        if owner_status in (301, 302, 303, 307, 308):
            return {"result": "INCONCLUSIVE", "conclusion": "INCONCLUSIVE",
                    "reason": "owner baseline redirected; follow it before testing"}
        return {"result": "INCONCLUSIVE", "conclusion": "INCONCLUSIVE",
                "reason": f"owner baseline returned {owner_status}"}
    if other_ok and same_identity:
        return {"result": "POSSIBLE_CROSS_ACCOUNT_ACCESS", "conclusion": "CANDIDATE",
                "reason": "second identity received the owner's object identity"}
    if other_ok:
        if identity_observed is False:
            return {"result": "INCONCLUSIVE", "conclusion": "INCONCLUSIVE",
                    "reason": "second identity received a response but no object identity field was observed"}
        return {"result": "NO_CROSS_ACCOUNT_ACCESS", "conclusion": "TESTED_NEGATIVE",
                "reason": "second identity received a response but not the owner object"}
    if other_status == 401:
        return {"result": "BLOCKED_AUTH", "conclusion": "BLOCKED_AUTH",
                "reason": "second identity session is not authenticated; re-check the account"}

    if _waf_blocked(other_status, other_body):
        return {"result": "BLOCKED_WAF", "conclusion": "INCONCLUSIVE",
                "reason": "probe blocked by a WAF, not by authorization"}
    if identity_observed is False and other_status == 403:
        return {"result": "INCONCLUSIVE", "conclusion": "INCONCLUSIVE",
                "reason": "owner response did not expose an object identity field; cannot prove the object"}
    if other_status == 403:
        return {"result": "NO_CROSS_ACCOUNT_ACCESS", "conclusion": "TESTED_NEGATIVE",
                "reason": "second identity was explicitly denied"}
    if other_status in (404, 410):
        return {"result": "ENDPOINT_NOT_FOUND", "conclusion": "ENDPOINT_NOT_FOUND",
                "reason": "probe object/endpoint does not exist; not a denial"}
    if other_status in (301, 302, 303, 307, 308):
        return {"result": "INCONCLUSIVE", "conclusion": "INCONCLUSIVE",
                "reason": "probe redirected; object identity not established"}
    return {"result": "INCONCLUSIVE", "conclusion": "INCONCLUSIVE",
            "reason": f"probe returned {other_status}"}


def compare(*, target: str, url: str, owner_account: str, other_account: str,
            task_id: str, agent_id: str, delivery_id: str,
            owner_approval_sha256: str, other_approval_sha256: str,
            identity_fields: list[str] | None = None,
            control_url: str | None = None,
            max_bytes: int = 60000) -> dict[str, Any]:
    prepared = _prepared(target=target, url=url, owner_account=owner_account,
                         other_account=other_account, identity_fields=identity_fields,
                         control_url=control_url, max_bytes=max_bytes)
    if not prepared.get('ok'):
        return prepared
    fields = prepared['fields']
    program = prepared['program']
    host = (urlparse(url).hostname or '').lower()
    owner_url = prepared['owner_url']
    owner_response = _request(
        prepared['owner']['origin'], owner_account, owner_url,
        task_id=task_id, agent_id=agent_id, delivery_id=delivery_id,
        approval_sha256=owner_approval_sha256, max_bytes=max_bytes)
    if owner_response.get('http_status') or owner_response.get('error'):
        return {'ok': False, 'result': 'TOOL_ERROR',
                'reason': str(owner_response.get('error') or
                              owner_response.get('detail') or 'owner request failed')[:500],
                'broker_status': owner_response.get('http_status'),
                'request_count': 0}
    other_response = _request(
        prepared['other']['origin'], other_account, url,
        task_id=task_id, agent_id=agent_id, delivery_id=delivery_id,
        approval_sha256=other_approval_sha256, max_bytes=max_bytes)
    if other_response.get('http_status') or other_response.get('error'):
        return {'ok': False, 'result': 'TOOL_ERROR',
                'reason': str(other_response.get('error') or
                              other_response.get('detail') or 'other request failed')[:500],
                'broker_status': other_response.get('http_status'),
                'request_count': 1}
    owner_body = _json(owner_response.get('body'))
    other_body = _json(other_response.get('body'))
    owner_ids = _values(owner_body, fields)
    other_ids = _values(other_body, fields)
    same_identity = bool(owner_ids and other_ids and owner_ids == other_ids)
    owner_status = owner_response.get('status')
    other_status = other_response.get('status')
    verdict = classify(owner_status=owner_status, other_status=other_status,
                       owner_body=owner_body, other_body=other_body,
                       same_identity=same_identity,
                       identity_observed=bool(owner_ids))
    result = verdict['result']
    conclusion = verdict['conclusion']

    config.ensure_dirs()
    path = config.REPORTS / 'evidence' / 'authorization-comparisons'
    path.mkdir(parents=True, exist_ok=True)
    evidence = path / f"{db.utcnow():%Y%m%dT%H%M%S}-{secrets.token_hex(3)}.txt"
    evidence.write_text(
        "AUTHORIZATION_COMPARISON\n"
        f"task: {task_id}\nprogram: {program}\ntarget: {prepared['target']}\nhost: {host}\n"
        f"owner_account: {owner_account}\nother_account: {other_account}\n"
        f"OWNER_CONTROL GET {owner_url}\nOWNER_RESPONSE status: {owner_status}\n"
        f"OWNER_EVIDENCE {owner_response.get('evidence_path')}\n"
        f"OWNER_SHAPE {json.dumps(_shape(owner_body), ensure_ascii=False)[:6000]}\n"
        f"OTHER_PROBE GET {url}\nOTHER_RESPONSE status: {other_status}\n"
        f"OTHER_EVIDENCE {other_response.get('evidence_path')}\n"
        f"OTHER_SHAPE {json.dumps(_shape(other_body), ensure_ascii=False)[:6000]}\n"
        f"IDENTITY_FIELDS {json.dumps(fields)}\n"
        f"OWNER_IDENTITIES {json.dumps(owner_ids, ensure_ascii=False)}\n"
        f"OTHER_IDENTITIES {json.dumps(other_ids, ensure_ascii=False)}\n"
        f"RESULT {result}\nCONCLUSION {conclusion}\n"
        f"REASON {verdict['reason']}\n",
        encoding="utf-8")
    evidence.chmod(0o640)
    return {
        "ok": True, "result": result, "conclusion": conclusion,
        "reason": verdict["reason"], "program": program,
        "target": prepared['target'], "url": url,
        "owner_account": owner_account, "other_account": other_account,
        "task_id": task_id,
        "positive_control": {"status": owner_status, "shape": _shape(owner_body),
                              "identity": owner_ids,
                              "evidence": owner_response.get("evidence_path")},
        "negative_control": {"status": other_status, "shape": _shape(other_body),
                              "identity": other_ids,
                              "evidence": other_response.get("evidence_path")},
        "comparison": {"status_equal": owner_status == other_status,
                       "structure_equal": _shape(owner_body) == _shape(other_body),
                       "object_identity_equal": same_identity,
                       "identity_observed": bool(owner_ids),
                       "sensitive_fields": fields},
        "evidence_path": str(evidence), "request_count": 2,
        "guard_request_ids": [
            *(owner_response.get("guard_request_ids") or []),
            *(other_response.get("guard_request_ids") or [])],
        "note": "A response difference alone is not an authorization finding.",
    }
