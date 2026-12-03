"""Broker-owned renewal of the observed DigiCert account-portal cookie pair.

The route/method were observed in the native portal on 2026-11-10. No guessed
endpoint, application session, password fallback, or caller-supplied token.
"""
from __future__ import annotations
import math
import re
import secrets
from datetime import datetime, timedelta, timezone
from email.message import Message
from types import SimpleNamespace
from urllib.request import Request
from urllib.parse import unquote

from . import auth, auth_material, config, db, guard, run_budget, tasks, vault

ORIGIN = 'accounts.digicert.com'
URL = 'https://accounts.digicert.com/app/imauth/api/v1/refresh'
COOKIE = 'refresh.token.accounts.prod.us'
MECHANISM = 'digicert-imauth-cookie-refresh-v1'
LEAD_SECONDS = 120
CONTINUATION_LEAD = timedelta(minutes=30)
ADMIN_LIFETIME = timedelta(hours=12)

def _future(value, now):
    return isinstance(value, datetime) and value.replace(tzinfo=None) > now.replace(tzinfo=None)

def credentials(state, now=None):
    now = now or db.utcnow()
    if not isinstance(state, dict):
        raise ValueError('AUTH_REFRESH_ENCRYPTED_STATE_MISSING')
    rows = [c for c in auth_material.eligible(state, URL, now) if c.name == COOKIE and c.value]
    if len(rows) != 1 or rows[0].expires is None:
        raise ValueError('AUTH_REFRESH_CREDENTIAL_MISSING_OR_EXPIRED')
    return datetime.fromtimestamp(rows[0].expires, timezone.utc)

def enrollment(attempt, material, state, expires):
    """A separate bounded lifecycle Task, tied to the approved successful login."""
    if (attempt.get('target') != ORIGIN or not material.get('portal') or
            (attempt.get('portal_approval') or {}).get('host') != ORIGIN):
        return None
    try:
        refresh_expiry = credentials(state)
    except ValueError:
        return None
    parent = tasks.get(attempt['task_id']) or {}
    metadata = {'approved_login_attempt': attempt['attempt_id'],
                'parent_login_task': attempt['task_id'], 'mechanism': MECHANISM}
    run_id = run_budget.run_id_for_task(parent)
    if run_id:
        metadata['run_id'] = run_id
    task, _ = tasks.create(program=attempt['program'], asset=ORIGIN, endpoint=URL,
        category='AUTH_SESSION_REFRESH', agent_role='WATCH_AUTH_SESSION',
        title=f"Automatic portal renewal: {attempt['account']} ({attempt['attempt_id']})",
        brief='Broker-only legitimate portal session renewal; no login retries or hunting.',
        parameter=attempt['attempt_id'], auth_required=True, auth_target=ORIGIN,
        auth_account=attempt['account'], created_by='broker-session-lifecycle',
        parent_task_id=attempt['task_id'], max_requests=200,
        timeout_minutes=max(1, math.ceil((expires-db.utcnow()).total_seconds()/60)),
        metadata=metadata)
    now = db.utcnow()
    delivery = 'broker-session-refresh:' + attempt['attempt_id']
    db.tasks().update_one({'task_id': task['task_id']}, {'$set': {
        'status': 'session_lifecycle', 'method': 'POST', 'agent_id': attempt['agent_id'],
        'delivery_id': delivery, 'deadline': expires, 'lease_until': expires,
        'started_at': now, 'quality_gate_passed': True, 'scope_hosts': [ORIGIN]}})
    # An attached owner run must explicitly contain the child Task as well.
    if run_id:
        result = db.db()[run_budget.COLLECTION].update_one(
            {'run_id': run_id, 'status': 'open', 'task_ids': parent.get('task_id')},
            {'$addToSet': {'task_ids': task['task_id']}})
        if result.matched_count != 1:
            raise ValueError('AUTH_REFRESH_RUN_ATTACHMENT_FAILED')
    return {'enabled': True, 'mechanism': MECHANISM, 'task_id': task['task_id'],
            'login_attempt_id': attempt['attempt_id'], 'generation': 0,
            'parent_login_task': attempt['task_id'],
            'initial_access_expires_at': material['usable_until'],
            'refresh_expires_at': refresh_expiry, 'status': 'ready',
            'browser_profile_id': attempt.get('browser_profile_id')}

def attach_existing(attempt_id):
    """Owner operation for a session committed before deployment; no network."""
    from . import login
    attempt = login.get(attempt_id) or {}
    session = db.auth_sessions().find_one({'target': ORIGIN, 'account': attempt.get('account')}) or {}
    if (attempt.get('state') != 'AUTHENTICATED' or not attempt.get('session') or
        session.get('session_id') != (attempt.get('session') or {}).get('session_id') or
        session.get('browser_profile_id') != attempt.get('browser_profile_id') or
        not session.get('native_state_retired') or session.get('status') != 'active'):
        raise ValueError('AUTH_REFRESH_LOGIN_BINDING_MISMATCH')
    if session.get('renewal'):
        return session['renewal']
    state = vault.get_state(session.get('storage_state_handle') or session['session_id'])
    result = enrollment(attempt, session['auth_material'], state, session['expires_at'].replace(tzinfo=timezone.utc))
    db.auth_sessions().update_one({'target': ORIGIN, 'account': attempt['account'],
        'session_id': session['session_id']}, {'$set': {'renewal': result}})
    return result

def _retry_delay(renewal, now, attempts):
    delay = min(300, 5 * (2 ** min(attempts - 1, 6)))
    expiry = renewal.get('refresh_expires_at')
    if isinstance(expiry, datetime):
        remaining = (expiry.replace(tzinfo=None)-now.replace(tzinfo=None)).total_seconds()
        # Stay within the actual credential window; do not extend or reuse it.
        delay = min(delay, max(1, min(30, int(remaining / 2))))
    return delay


def _failed(query, reason, status=None):
    now = db.utcnow()
    row = db.auth_sessions().find_one(query) or {}
    renewal = row.get('renewal') or {}
    permanent_auth = (reason in {'AUTH_REFRESH_CREDENTIAL_MISSING_OR_EXPIRED',
        'AUTH_REFRESH_ADMINISTRATIVE_SESSION_EXPIRED'} or
        (status is not None and 400 <= int(status) < 500 and int(status) not in {408, 425, 429}) or
        reason == 'AUTH_REFRESH_NO_FRESH_ACCESS_MATERIAL')
    transient_guard = reason == 'AUTH_REFRESH_GUARD_resource_guard_unavailable_or_paused'
    if transient_guard:
        attempts = int(renewal.get('transient_failures') or 0) + 1
        delay = _retry_delay(renewal, now, attempts)
        update = {'status': 'active', 'renewal.status': 'temporarily_unavailable',
            'renewal.retry_after': now + timedelta(seconds=delay),
            'renewal.transient_failures': attempts,
            'renewal.last_reason': reason, 'renewal.last_attempt_at': now}
    elif permanent_auth:
        update = {'status': 'auth_required', 'renewal.status': 'auth_required',
            'renewal.last_reason': reason, 'renewal.last_attempt_at': now}
    elif reason.startswith('AUTH_REFRESH_GUARD_'):
        update = {'status': 'blocked_by_policy', 'renewal.status': 'blocked_by_policy',
            'renewal.last_reason': reason, 'renewal.last_attempt_at': now}
    else:
        # Unexpected Broker/Vault/runtime faults are recoverable, but bounded
        # backoff keeps the 1.5s watcher from turning them into a retry loop.
        attempts = int(renewal.get('transient_failures') or 0) + 1
        delay = _retry_delay(renewal, now, attempts)
        update = {'status': 'active', 'renewal.status': 'temporarily_unavailable',
            'renewal.retry_after': now + timedelta(seconds=delay),
            'renewal.transient_failures': attempts,
            'renewal.last_reason': reason, 'renewal.last_attempt_at': now}
    if status is not None:
        update['renewal.last_http_status'] = status
    db.auth_sessions().update_one(query, {'$set': update,
        '$unset': {'renewal.lease_token': '', 'renewal.lease_until': ''}})
    return {'ok': False, 'reason': reason, 'status': status}


def _continue_lifecycle(session, current_task):
    """Create one fresh bounded Task from the same still-valid owner login."""
    now = db.utcnow()
    until = now + ADMIN_LIFETIME
    attempt_id = (session.get('renewal') or {}).get('login_attempt_id')
    attempt = db.db()['login_attempts'].find_one({'attempt_id': attempt_id}) or {}
    parent_login_task = (session.get('renewal') or {}).get('parent_login_task') or attempt.get('task_id')
    if (attempt.get('state') != 'AUTHENTICATED' or attempt.get('account') != session.get('account') or
            attempt.get('target') != ORIGIN or attempt.get('task_id') != parent_login_task or
            attempt.get('browser_profile_id') != session.get('browser_profile_id') or
            (attempt.get('session') or {}).get('session_id') != session.get('session_id') or
            not (attempt.get('portal_approval') or {}).get('source', '').startswith('owner')):
        raise ValueError('AUTH_REFRESH_CONTINUATION_OWNER_BINDING_MISMATCH')
    metadata = {'approved_login_attempt': attempt_id,
        'parent_login_task': attempt['task_id'],
        'previous_refresh_task': current_task.get('task_id'), 'mechanism': MECHANISM}
    run_id = (current_task.get('metadata') or {}).get('run_id')
    if run_id:
        metadata['run_id'] = run_id
    task, _ = tasks.create(program=current_task.get('program_name') or 'digicert',
        asset=ORIGIN, endpoint=URL, category='AUTH_SESSION_REFRESH',
        agent_role='WATCH_AUTH_SESSION',
        title=f"Automatic portal renewal continuation: {session.get('account')} ({attempt_id})",
        brief='Broker-only bounded continuation of the owner-approved portal renewal lifecycle.',
        parameter=attempt_id, auth_required=True, auth_target=ORIGIN,
        auth_account=session['account'], created_by='broker-session-lifecycle',
        parent_task_id=current_task['task_id'], max_requests=200,
        timeout_minutes=12*60, force=True, metadata=metadata)
    db.tasks().update_one({'task_id': task['task_id']}, {'$set': {
        'status': 'session_lifecycle', 'method': 'POST', 'agent_id': current_task.get('agent_id'),
        'delivery_id': 'broker-session-refresh:'+attempt_id+':'+task['task_id'],
        'deadline': until, 'lease_until': until, 'started_at': now,
        'quality_gate_passed': True, 'scope_hosts': [ORIGIN]}})
    if run_id:
        result = db.db()[run_budget.COLLECTION].update_one(
            {'run_id': run_id, 'status': 'open', 'task_ids': current_task.get('task_id')},
            {'$addToSet': {'task_ids': task['task_id']}})
        if result.matched_count != 1:
            db.tasks().update_one({'task_id': task['task_id'],
                'status': 'session_lifecycle'}, {'$set': {'status': 'cancelled',
                'last_note': 'continuation blocked: originating run budget is closed'}})
            raise ValueError('AUTH_REFRESH_RUN_ATTACHMENT_FAILED')
    return task, until

def renew(origin, account, *, force=False):
    """Caller holds the Broker account transport lock. A DB lease fences processes."""
    now = db.utcnow()
    base = {'target': origin, 'account': account}
    session = db.auth_sessions().find_one(base) or {}
    policy = session.get('renewal') or {}
    if policy.get('retry_after') and _future(policy.get('retry_after'), now):
        return {'ok': False, 'status': 'temporarily_unavailable',
                'reason': policy.get('last_reason') or 'AUTH_REFRESH_BACKOFF'}
    if (origin != ORIGIN or session.get('session_scope') != 'portal' or
            not session.get('portal') or not session.get('native_state_retired') or
            policy.get('mechanism') != MECHANISM or not policy.get('enabled') or
            policy.get('status') in {'failed', 'auth_required', 'blocked_by_policy'} or
            session.get('status') != 'active'):
        return {'ok': False, 'reason': 'AUTH_REFRESH_NOT_ENROLLED'}
    canonical = auth.session_key(origin, account)
    handle = session.get('storage_state_handle') or session.get('session_id') or ''
    material = session.get('auth_material') or {}
    if (session.get('session_id') != canonical or
            not (handle == canonical or re.fullmatch(re.escape(canonical)+r'-renewal-[0-9a-f]{32}', handle)) or
            material.get('origin') != origin or material.get('account') != account or
            material.get('host') != origin or not material.get('portal')):
        return _failed(base, 'AUTH_REFRESH_ACCOUNT_BINDING_MISMATCH')
    if not _future(session.get('expires_at'), now):
        return _failed(base, 'AUTH_REFRESH_ADMINISTRATIVE_SESSION_EXPIRED')
    expiry = (session.get('auth_material') or {}).get('usable_until')
    if not force and _future(expiry, now+timedelta(seconds=LEAD_SECONDS)):
        return {'ok': True, 'status': 'not_due'}
    nonce = secrets.token_hex(16)
    lease = db.auth_sessions().find_one_and_update({**base, 'status': 'active',
        'renewal.generation': policy['generation'],
        '$or': [{'renewal.lease_until': {'$exists': False}}, {'renewal.lease_until': {'$lte': now}}]},
        {'$set': {'renewal.lease_token': nonce, 'renewal.lease_until': now+timedelta(seconds=90)}})
    if not lease:
        return {'ok': False, 'reason': 'AUTH_REFRESH_IN_PROGRESS'}
    query = {**base, 'renewal.lease_token': nonce}
    try:
        state = vault.get_state(session.get('storage_state_handle') or session['session_id'])
        credentials(state, now)
        acc = db.auth_accounts().find_one(base) or {}
        if (not acc.get('browser_profile_id') or acc['browser_profile_id'] != session.get('browser_profile_id') or
                policy.get('browser_profile_id') != acc['browser_profile_id']):
            raise ValueError('AUTH_REFRESH_PROFILE_BINDING_MISMATCH')
        task = tasks.get(policy['task_id']) or {}
        jar = auth_material.cookie_jar(state)
        request = Request(URL, method='POST')
        jar.add_cookie_header(request)
        headers = {'Cookie': request.get_header('Cookie'),
                   'User-Agent': config.get('BUGHUNT_BROWSER_USER_AGENT'),
                   'Origin': 'https://'+ORIGIN, 'Referer': 'https://'+ORIGIN+'/app/account/my-services',
                   'Accept': 'application/json', 'Content-Type': 'application/json'}
        xsrf = [c.value for c in auth_material.eligible(state, URL, now) if c.name == 'XSRF-TOKEN']
        if len(xsrf) == 1:
            headers['X-XSRF-TOKEN'] = unquote(xsrf[0])
        binding = {'purpose': 'session_refresh', 'task_id': policy['task_id'],
            'agent_id': task.get('agent_id'), 'delivery_id': task.get('delivery_id'),
            'origin': origin, 'account': account, 'url': URL, 'method': 'POST',
            'refresh_nonce': nonce}
        result = guard.broker_exchange(binding, headers=headers, body=b'')
        status = int(result['status'])
        if status != 200:
            return _failed(query, 'AUTH_REFRESH_HTTP_'+str(status), status)
        response_headers = Message()
        for name, value in result['headers']:
            response_headers.add_header(name, value)
        jar.extract_cookies(SimpleNamespace(info=lambda: response_headers), request)
        from .broker import _cookie_state
        renewed = _cookie_state(jar, state)
        material = auth_material.assess(renewed, session['auth_material']['scope_url'],
            origin=origin, account=account, portal=True, now=db.utcnow())
        refresh_expiry = credentials(renewed)
        old_access = next((c for c in state['cookies'] if c['name'] == auth_material.DIGICERT_ACCESS), {})
        new_access = next((c for c in renewed['cookies'] if c['name'] == auth_material.DIGICERT_ACCESS), {})
        if (not material['usable'] or not material.get('usable_until') or
                material['usable_until'].replace(tzinfo=None) <= expiry.replace(tzinfo=None) or
                not new_access.get('value') or new_access.get('value') == old_access.get('value')):
            return _failed(query, 'AUTH_REFRESH_NO_FRESH_ACCESS_MATERIAL', status)
        current_deadline = session.get('expires_at')
        used = max(int((task.get('budget') or {}).get('requests_used') or 0),
                   int(task.get('request_count') or 0))
        limit = int((task.get('budget') or {}).get('max_requests') or 200)
        continuation = None
        if (current_deadline and current_deadline.replace(tzinfo=None) <=
                (db.utcnow()+CONTINUATION_LEAD).replace(tzinfo=None)) or used >= limit-10:
            continuation = _continue_lifecycle(session, task)
        # A new immutable encrypted generation is published by one metadata CAS.
        # Readers see the old complete state or the new complete state.
        handle = session['session_id']+'-renewal-'+nonce
        vault.put_state(handle, renewed)
        committed = db.auth_sessions().update_one(query, {'$set': {
            'storage_state_handle': handle, 'auth_material': material, 'updated_at': db.utcnow(),
            'renewal.refresh_expires_at': refresh_expiry, 'renewal.last_success_at': db.utcnow(),
            'renewal.previous_access_expires_at': expiry, 'renewal.last_http_status': status,
            'renewal.status': 'ready', 'renewal.last_reason': None,
            'renewal.transient_failures': 0,
            'renewal.last_guard_request_id': result['request_id']},
            '$inc': {'renewal.generation': 1},
            '$unset': {'renewal.lease_token': '', 'renewal.lease_until': ''}})
        if continuation:
            next_task, next_deadline = continuation
            switched = db.auth_sessions().update_one({**base,
                'renewal.generation': policy['generation']+1,
                'renewal.task_id': policy['task_id']}, {'$set': {
                    'renewal.task_id': next_task['task_id'],
                    'renewal.status': 'ready', 'renewal.admin_continued_at': db.utcnow(),
                    'renewal.previous_task_id': task['task_id'],
                    'expires_at': next_deadline, 'updated_at': db.utcnow()}})
            if switched.matched_count != 1:
                db.tasks().update_one({'task_id': next_task['task_id'],
                    'status': 'session_lifecycle'}, {'$set': {'status': 'cancelled',
                    'last_note': 'continuation pointer compare-and-set failed'}})
                raise ValueError('AUTH_REFRESH_CONTINUATION_COMMIT_FENCE_LOST')
            db.tasks().update_one({'task_id': task['task_id'],
                'status': 'session_lifecycle'}, {'$set': {
                    'status': 'completed', 'finished_at': db.utcnow(),
                    'updated_at': db.utcnow(), 'lease_until': None,
                    'result': {'status': 'completed',
                        'summary': 'bounded renewal lifecycle continued under original owner-approved session',
                        'continuation_task_id': next_task['task_id'],
                        'at': db.utcnow()}}})
        if committed.matched_count != 1:
            vault.delete('state-'+handle)
            raise ValueError('AUTH_REFRESH_COMMIT_FENCE_LOST')
        # Retain bounded encrypted generations so a concurrent metadata-only
        # reader can finish reading the previous complete snapshot.
        return {'ok': True, 'status': 'renewed', 'account': account,
                'previous_access_expires_at': expiry, 'access_expires_at': material['usable_until'],
                'refresh_expires_at': refresh_expiry, 'generation': policy['generation']+1,
                'guard_request_id': result['request_id']}
    except guard.AdmissionDenied as exc:
        return _failed(query, 'AUTH_REFRESH_GUARD_'+exc.code)
    except ValueError as exc:
        reason = str(exc) if str(exc).startswith('AUTH_REFRESH_') else 'AUTH_REFRESH_INVALID_MATERIAL'
        return _failed(query, reason)
    except SystemExit:
        return _failed(query, 'AUTH_REFRESH_ENCRYPTED_STATE_UNAVAILABLE')
    except Exception as exc:
        return _failed(query, 'AUTH_REFRESH_INTERNAL_'+type(exc).__name__)
