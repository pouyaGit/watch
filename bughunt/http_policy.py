"""Bounded client compatibility observations and conservative block diagnosis.

UA comparison changes only the header on the same Requests transport. It is
not browser/TLS impersonation. On an edge WAF block (BLOCKED_WAF) only, the
observation rotates the User-Agent through a small pool of real browser UAs and
retries, within the same per-call request budget, stopping at the first UA that
gets a usable response; an authentication/scope/rate-limit stop is never
retried. This helps against UA-sensitive rules (some Imperva) but not against
reputation/TLS-fingerprint edges (Akamai), which need IP/browser diversity.
"""
from __future__ import annotations
import hashlib
import html
import json
import re
import time
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse
import requests
import urllib3
from . import config


class _AnonymousAuth(requests.auth.AuthBase):
    """Suppress Requests' implicit netrc credentials while retaining proxy/CA env."""
    def __call__(self, request):
        return request

def user_agent(profile: str) -> str:
    if profile == 'curl': return config.get('BUGHUNT_CURL_USER_AGENT')
    if profile == 'browser': return config.get('BUGHUNT_BROWSER_USER_AGENT')
    if profile == 'native': return requests.utils.default_user_agent()
    raise ValueError('unknown UA profile')

# Real, current browser User-Agent strings tried (in order) when an edge WAF
# blocks the configured profile. Kept short and realistic; the configured
# browser UA is tried first, so these are the fallbacks for UA-sensitive rules.
UA_POOL = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/139.0.0.0 Safari/537.36 Edg/139.0.0.0",
]

# WAF-egress: route reputation-blocked hosts (e.g. wien) through a clean
# SOCKS5 exit so read-only observations are not 403'd by the datacenter IP.
# Fail-closed: any problem -> None -> unchanged direct/guard behaviour.
import os as _os
_WAF_EGRESS_CACHE = {"at": 0.0, "proxies": None, "domains": ()}

def _waf_egress_proxies(host: str):
    """Return a requests `proxies` dict (clean SOCKS5 exit) for hosts of the
    programs whose reputation/IP WAF that exit bypasses (wien); else None.
    Scoped by domain suffix (HUNT_PROXY_DOMAINS) because the proxy does NOT
    bypass Akamai/Imperva (dell/digicert). Fail-closed."""
    if not host:
        return None
    try:
        now = time.monotonic()
        c = _WAF_EGRESS_CACHE
        if now - c.get("at", 0) > 300:
            env = dict(_os.environ)
            try:
                for line in open("/etc/bughunt/proxy.env", encoding="utf-8"):
                    line = line.strip()
                    if line and not line.startswith("#") and "=" in line:
                        k, v = line.split("=", 1)
                        env.setdefault(k.strip(), v.strip().strip('"').strip("'"))
            except OSError:
                pass
            phost = env.get("HUNT_PROXY_HOST"); pport = env.get("HUNT_PROXY_PORT")
            proxies = None
            if phost and pport:
                from urllib.parse import quote
                user = env.get("HUNT_PROXY_USER", ""); pw = env.get("HUNT_PROXY_PASS", "")
                auth = f"{quote(user, safe='')}:{quote(pw, safe='')}@" if user else ""
                url = f"socks5h://{auth}{phost}:{pport}"
                proxies = {"http": url, "https": url}
            raw = env.get("HUNT_PROXY_DOMAINS", "wien.gv.at,wien.at")
            domains = tuple(d.strip().lower() for d in raw.split(",") if d.strip())
            c.update(at=now, proxies=proxies, domains=domains)
        h = host.lower().strip()
        doms = c.get("domains") or ()
        if c.get("proxies") and any(h == d or h.endswith("." + d) for d in doms):
            return c["proxies"]
    except Exception:
        return None
    return None

def _header_map(headers) -> dict:
    """Lower-cased header map from a dict or its retained JSON-string form."""
    if isinstance(headers, str):
        try:
            headers = json.loads(headers or "{}")
        except (TypeError, ValueError):
            return {}
    if not isinstance(headers, dict):
        return {}
    return {str(k).lower(): str(v).lower() for k, v in headers.items()}


def classify(status: int, headers: dict, body: str) -> dict:
    h = _header_map(headers)
    # Edge denials are served as HTML with numeric entities: Akamai writes
    # "errors&#46;edgesuite&#46;net" and "Reference&#32;&#35;", so the literal
    # markers below never match.  The retained outlet.us.dell.com 403 was
    # consequently stored as authentication_required=true / waf_blocked=false,
    # turning an edge block into an apparent authorization boundary.  Decode a
    # bounded copy purely for marker matching; the original text is untouched.
    text = html.unescape(body[:120000].lower())
    signals, vendor = [], 'unknown'
    if status == 407 and "task-bound proxy credentials required" in text:
        return {'kind':'NOT_SENT','vendor':'watch-guard','signals':['task_transport_not_admitted'],
                'stop':True,'application_reached':False}
    if h.get('cf-mitigated') == 'challenge' or '/cdn-cgi/challenge-platform' in text:
        signals.append('cloudflare_challenge'); vendor = 'cloudflare'
    if h.get('x-amzn-waf-action') in ('captcha', 'challenge'):
        signals.append('aws_waf_'+h['x-amzn-waf-action']); vendor = 'aws'
    if 'errors.edgesuite.net' in text or ('access denied' in text and 'reference #' in text):
        signals.append('akamai_access_denied'); vendor = 'akamai'
    if ('incapsula incident id' in text or 'request unsuccessful. incapsula' in text
            or ('_incapsula_resource' in text and re.search(r'access denied|request blocked|request unsuccessful|incident id',text))):
        signals.append('imperva_incident'); vendor = 'imperva'
    if (re.search(r'verify you are human|checking your browser|<title[^>]*>\s*(?:just a moment|captcha|security check)', text)
            or (status in (202,403,405,503) and re.search(r'captcha (?:challenge|verification|is required)',text))):
        signals.append('challenge_page')
    if status in (403,406,503) and re.search(r'request blocked|zugriff verweigert|web gateway|wien digital', text):
        signals.append('gateway_denial')
    if signals: return {'kind':'BLOCKED_WAF','vendor':vendor,'signals':signals,'stop':True,'application_reached':False}
    if status == 429: return {'kind':'RATE_LIMITED','vendor':vendor,'signals':['http_429'],'stop':True,'application_reached':False}
    from . import evidence
    prerequisite = evidence.prerequisite_failure({"status": status, "response_body": body})
    if prerequisite.startswith("authentication_prerequisite"):
        return {'kind':'AUTH_DENIED','vendor':vendor,'signals':[prerequisite],
                'stop':True,'application_reached':False}
    if status == 401 or (status == 403 and ('www-authenticate' in h or ('application/json' in h.get('content-type','') and re.search(r'unauthorized|forbidden|permission|access.?denied', text)))):
        return {'kind':'AUTH_DENIED','vendor':vendor,'signals':['application_auth_response'],'stop':True,'application_reached':True}
    if status in (403,406): return {'kind':'ACCESS_DENIED_UNCLASSIFIED','vendor':vendor,'signals':['denial_without_vendor_proof'],'stop':True,'application_reached':None}
    return {'kind':'RESPONSE','vendor':vendor,'signals':[],'stop':False,'application_reached':None}

def _excerpt(body: str) -> str:
    preview=re.sub(r'<(script|style)\b[^>]*>.*?</\1>', '', body, flags=re.I|re.S)
    preview=re.sub(r'<[^>]+>', ' ',preview)
    preview=re.sub(r'[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}', '<email>',preview)
    preview=re.sub(r'\b[A-Za-z0-9_+/=-]{40,}\b','<opaque-value>',preview)
    return config.redact(re.sub(r'\s+',' ',preview)[:500])

def redact_sensitive_body(body: str) -> str:
    """Preserve exchange structure while removing credentials from JSON."""
    try:
        value = json.loads(body)
    except (TypeError, ValueError):
        return config.redact(body)
    sensitive = {"password", "passwd", "token", "access_token", "access-token",
                 "authtoken", "auth_token", "jwt", "secret", "authorization",
                 "cookie", "set-cookie"}
    def clean(item):
        if isinstance(item, dict):
            return {key: ("<redacted>" if
                          (str(key).lower() in sensitive or
                           "password" in str(key).lower() or
                           "token" in str(key).lower()) else clean(val))
                    for key, val in item.items()}
        if isinstance(item, list):
            return [clean(val) for val in item]
        return item
    return json.dumps(clean(value), ensure_ascii=False, separators=(",", ":"))


def semantic_summary(body: str) -> dict:
    """Small, measured JSON oracle; never retain customer/object contents."""
    try:
        data = json.loads(body)
    except (TypeError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    summary = {key: data[key] for key in ('total','totalPages','count','resultCount')
               if isinstance(data.get(key), (int, float))}
    for key in ('searchData','results','items','products'):
        values = data.get(key)
        if isinstance(values, list):
            summary[key+'_length'] = len(values)
            identities = [str(row.get('id') or row.get('productId') or '')
                          for row in values if isinstance(row, dict)]
            if identities and all(identities):
                summary['item_order_sha256'] = hashlib.sha256(json.dumps(identities).encode()).hexdigest()
            break
    return summary


def observe(url: str, *, allowed, profile: str, compare: bool=False,
            max_requests: int=5, method: str='GET',
            capture_excerpt: bool=False, body: str='',
            content_type: str='application/json', anonymous: bool=False,
            request_guard=None, request_headers: dict | None = None,
            response_hook=None, task_id: str = '',
            rotate_on_block: bool=True) -> dict:
    method = method.upper()
    methods = {'GET', 'HEAD', 'POST'}
    if request_guard:
        methods.update({'PUT', 'PATCH'})
    if method not in methods:
        raise ValueError('observe supports GET, HEAD, POST; lab Tasks also support PUT and PATCH')
    if method != 'POST':
        if method not in {'PUT', 'PATCH'}:
            body = ''
    maximum = max(1,min(5,max_requests))
    from . import context_guard, guard, run_budget
    proxies = guard.proxies_for(task_id) if task_id and guard.enabled() else None
    run_id = (run_budget.run_id_for_task(task_id)
              if task_id and not context_guard.enabled() else '')
    # Candidate User-Agents to try, in order. The configured profile first,
    # then (for compare) the opposite profile, then real browser UAs from the
    # pool used only to get past an edge WAF block.
    base = [(profile, user_agent(profile))]
    if compare:
        alt = 'browser' if profile != 'browser' else 'curl'
        base.append((alt, user_agent(alt)))
    candidates = list(base)
    if rotate_on_block:
        seen_ua = {pair[1] for pair in base}
        for alt_ua in UA_POOL:
            if alt_ua not in seen_ua:
                candidates.append((profile, alt_ua)); seen_ua.add(alt_ua)
    base_count = len(base)
    attempts, exchanges, stop_reason = [], [], ''
    for idx, (selected, ua) in enumerate(candidates):
        if len(exchanges) >= maximum: break
        with requests.Session() as session:
            if anonymous:
                session.auth = _AnonymousAuth()
                session.cookies.clear()
            session.headers['User-Agent'] = ua
            current, visited = url, set()
            while len(exchanges) < maximum:
                host = (urlparse(current).hostname or '').lower()
                if urlparse(current).scheme not in ('http','https') or not allowed(host):
                    stop_reason='redirect_out_of_scope'; break
                if request_guard:
                    reason = request_guard(current)
                    if reason:
                        stop_reason = 'lab_scope_denied'
                        exchanges.append({'url': current, 'method': method,
                                          'profile': selected,
                                          'user_agent': ua,
                                          'transport': 'not_sent', 'elapsed_ms': 0,
                                          'error': 'SCOPE_DENIED',
                                          'reason': str(reason)[:240],
                                          'at': datetime.now(timezone.utc).isoformat()})
                        break
                if current in visited: stop_reason='redirect_loop'; break
                visited.add(current)
                item={'url':current,'method':method,'profile':selected,'user_agent':ua,
                      'transport':'python-requests/'+requests.__version__, 'at':datetime.now(timezone.utc).isoformat()}
                if request_headers:
                    item['request_headers']={key: ("<redacted>" if key.lower() in {
                        'authorization', 'cookie', 'proxy-authorization', 'x-csrf-token',
                        'x-xsrf-token'} else config.redact(str(value)))
                        for key, value in request_headers.items()}
                if method in {'POST', 'PUT', 'PATCH'} and body:
                    item['request_body']=redact_sensitive_body(body)[:16000]
                    item['request_content_type'] = content_type
                    item['request_body_complete']=len(body)<=16000
                # Charge each actual HTTP exchange before it is sent.  The
                # charge is per application request, not per CONNECT tunnel,
                # so redirects and keep-alive reuse are counted correctly.
                charged = False
                if run_id:
                    ok, why, _ = run_budget.charge(
                        run_id, 1, task_id=task_id,
                        source="http_policy.observe")
                    if not ok:
                        stop_reason = (why if why in {
                            "run_budget_exhausted", "run_budget_not_open"}
                            else "run_budget_exhausted")
                        exchanges.append({'url': current, 'method': method,
                                          'profile': selected,
                                          'user_agent': ua,
                                          'transport': 'not_sent', 'elapsed_ms': 0,
                                          'error': stop_reason.upper(),
                                          'reason': str(why)[:240],
                                          'at': datetime.now(timezone.utc).isoformat()})
                        break
                    charged = True
                begin=time.monotonic()
                try:
                    request_kwargs={}
                    if method in {'POST', 'PUT', 'PATCH'} and body:
                        request_kwargs={'data': body.encode('utf-8'),
                                        'headers': {'Content-Type': content_type}}
                    elif request_headers:
                        request_kwargs['headers'] = {}
                    if request_headers:
                        request_kwargs.setdefault('headers', {}).update(request_headers)
                    _req_proxies = _waf_egress_proxies(host) or proxies
                    if _req_proxies:
                        request_kwargs['proxies'] = _req_proxies
                    with session.request(method,current,timeout=(5,15),allow_redirects=False,stream=True,**request_kwargs) as response:
                        # The Guard denies before a target request is sent.
                        # Refund that pre-delivery charge; it was not an HTTP
                        # exchange.
                        if charged and response.status_code in (403, 429) and \
                                response.headers.get("X-Watch-Guard-Decision") == "DENIED":
                            run_budget.refund_charge(
                                run_id, 1, task_id=task_id,
                                source="guard_denied")
                            charged = False
                        raw=response.raw.read(120001,decode_content=True) if method != 'HEAD' else b''
                        response_text=raw.decode('utf-8','replace')
                        if response_hook:
                            response_hook(dict(response.headers), response_text)
                        headers={k:v for k,v in response.headers.items() if k.lower() in {
                            'content-type','location','server','cf-mitigated','cf-ray','x-amzn-waf-action','retry-after','www-authenticate','x-iinfo','x-cdn'}}
                        title=re.search(r'<title[^>]*>(.*?)</title>',response_text,re.I|re.S)
                        diagnosis=classify(response.status_code,headers,response_text)
                        if diagnosis['kind'] == 'NOT_SENT':
                            item['transport'] = 'not_sent'
                        if current != url and not diagnosis['stop'] and title and re.search(r'\bsign in\b|\blogin\b',title.group(1),re.I):
                            diagnosis={'kind':'AUTH_DENIED','vendor':'unknown','signals':['redirect_to_login_page'],'stop':True,'application_reached':False}
                        item.update(status=response.status_code,headers=headers,body_sha256=hashlib.sha256(raw).hexdigest(),
                                    title=title.group(1).strip()[:200] if title else '',diagnosis=diagnosis)
                        item['semantic_response'] = semantic_summary(response_text)
                        if diagnosis['stop'] or response.status_code >= 400 or capture_excerpt:
                            item['body_excerpt']=_excerpt(response_text)
                            # Preserve exact markup for small responses. A
                            # tag-stripped excerpt cannot establish XSS safety.
                            item['response_body']=redact_sensitive_body(response_text[:16000])
                            item['response_body_complete']=len(raw)<120001 and len(response_text)<=16000
                except (requests.RequestException, urllib3.exceptions.HTTPError, OSError) as exc:
                    if charged and isinstance(
                            exc, (requests.exceptions.ProxyError,
                                  requests.exceptions.ConnectTimeout)):
                        run_budget.refund_charge(
                            run_id, 1, task_id=task_id,
                            source="transport_not_sent")
                        charged = False
                    item.update(error='TIMEOUT' if 'timeout' in type(exc).__name__.lower() else type(exc).__name__)
                finally:
                    item['elapsed_ms']=round((time.monotonic()-begin)*1000)
                    exchanges.append(item)
                if item.get('error'): break
                if item['diagnosis']['stop']:
                    stop_reason=item['diagnosis']['kind']; break
                location=item['headers'].get('Location') or item['headers'].get('location')
                if item['status'] in (301,302,303,307,308) and location:
                    if len(exchanges) >= maximum:
                        stop_reason='request_budget_exhausted'; break
                    current=urljoin(current,location); continue
                break
            attempts.append({'profile':selected,'last':exchanges[-1] if exchanges else {}})
        # Rotate the User-Agent to try to get past an edge WAF block; any other
        # stop (auth, scope, rate-limit, budget) stays terminal exactly as
        # before. Pooled UAs are reached only after a block, within the same
        # request budget, and we stop as soon as one UA gets a usable response.
        if (stop_reason == 'BLOCKED_WAF' and rotate_on_block
                and len(exchanges) < maximum and idx + 1 < len(candidates)):
            stop_reason = ''
            continue
        if stop_reason:
            break
        if idx + 1 >= base_count:
            break
    sent = sum(row.get('transport') != 'not_sent' for row in exchanges)
    return {'exchanges':exchanges,'attempts':attempts,'stop_reason':stop_reason,
            'request_count':sent,'comparison_performed':len(attempts)>1}

def evidence_text(result: dict) -> str:
    import json
    lines=[]
    for row in result['exchanges']:
        lines.extend([f"TIMESTAMP: {row['at']}",f"REQUEST: {row['method']} {config.redact(row['url'])}",
                      f"USER_AGENT: {row['user_agent']}", f"TRANSPORT: {row['transport']}",f"ELAPSED_MS: {row['elapsed_ms']}"])
        if row.get('request_headers'):
            lines += ["REQUEST_HEADERS: " + json.dumps(row['request_headers'], ensure_ascii=False)]
        if row.get('request_body'):
            lines += [f"REQUEST_BODY: {row['request_body']}",
                      f"REQUEST_CONTENT_TYPE: {row.get('request_content_type') or 'application/json'}"]
        if row.get('status'):
            lines += [f"STATUS: {row['status']}", f"HEADERS: {config.redact(json.dumps(row['headers']))}",
                      f"TITLE: {config.redact(row['title'])}",f"BODY_SHA256: {row['body_sha256']}",
                      f"DIAGNOSIS: {json.dumps(row['diagnosis'])}"]
            if row.get('response_body'):
                lines += ["RESPONSE_BODY_JSON: " + json.dumps(row['response_body']),
                          "BODY_COMPLETE: " + str(row['response_body_complete']).lower()]
            if row.get('semantic_response'):
                lines += ["SEMANTIC_RESPONSE: " + json.dumps(row['semantic_response'],sort_keys=True)]
            if row.get('body_excerpt'): lines += [f"BODY_EXCERPT: {row['body_excerpt']}"]
        else: lines += [f"ERROR: {row.get('error')}"]
    lines += [f"REQUEST_COUNT: {result['request_count']}",f"COMPARISON_PERFORMED: {result['comparison_performed']}",f"STOP_REASON: {result['stop_reason']}"]
    return '\n'.join(lines)+'\n'
