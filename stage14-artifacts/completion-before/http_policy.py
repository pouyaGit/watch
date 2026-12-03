"""Bounded client compatibility observations and conservative block diagnosis.

UA comparison changes only the header on the same Requests transport. It is
not browser/TLS impersonation and never retries an access denial or challenge.
"""
from __future__ import annotations
import hashlib
import json
import re
import time
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse
import requests
import urllib3
from . import config

def user_agent(profile: str) -> str:
    if profile == 'curl': return config.get('BUGHUNT_CURL_USER_AGENT')
    if profile == 'browser': return config.get('BUGHUNT_BROWSER_USER_AGENT')
    if profile == 'native': return requests.utils.default_user_agent()
    raise ValueError('unknown UA profile')

def classify(status: int, headers: dict, body: str) -> dict:
    h = {str(k).lower(): str(v).lower() for k,v in headers.items()}
    text = body[:120000].lower()
    signals, vendor = [], 'unknown'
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
            content_type: str='application/json') -> dict:
    method = method.upper()
    if method not in ('GET','HEAD','POST'): raise ValueError('observe supports GET, HEAD and POST only')
    if method != 'POST':
        body = '' 
    maximum = max(1,min(5,max_requests))
    profiles = [profile]
    if compare: profiles.append('browser' if profile != 'browser' else 'curl')
    attempts, exchanges, stop_reason = [], [], ''
    for selected in profiles:
        if len(exchanges) >= maximum: break
        with requests.Session() as session:
            session.headers['User-Agent'] = user_agent(selected)
            current, visited = url, set()
            while len(exchanges) < maximum:
                host = (urlparse(current).hostname or '').lower()
                if urlparse(current).scheme not in ('http','https') or not allowed(host):
                    stop_reason='redirect_out_of_scope'; break
                if current in visited: stop_reason='redirect_loop'; break
                visited.add(current)
                item={'url':current,'method':method,'profile':selected,'user_agent':user_agent(selected),
                      'transport':'python-requests/'+requests.__version__, 'at':datetime.now(timezone.utc).isoformat()}
                if method == 'POST' and body:
                    item['request_body']=config.redact(body)[:16000]
                    item['request_body_complete']=len(body)<=16000
                begin=time.monotonic()
                try:
                    request_kwargs={}
                    if method == 'POST' and body:
                        request_kwargs={'data': body.encode('utf-8'),
                                        'headers': {'Content-Type': content_type}}
                    with session.request(method,current,timeout=(5,15),allow_redirects=False,stream=True,**request_kwargs) as response:
                        raw=response.raw.read(120001,decode_content=True) if method != 'HEAD' else b''
                        response_text=raw.decode('utf-8','replace')
                        headers={k:v for k,v in response.headers.items() if k.lower() in {
                            'content-type','location','server','cf-mitigated','cf-ray','x-amzn-waf-action','retry-after','www-authenticate','x-iinfo','x-cdn'}}
                        title=re.search(r'<title[^>]*>(.*?)</title>',response_text,re.I|re.S)
                        diagnosis=classify(response.status_code,headers,response_text)
                        if current != url and not diagnosis['stop'] and title and re.search(r'\bsign in\b|\blogin\b',title.group(1),re.I):
                            diagnosis={'kind':'AUTH_DENIED','vendor':'unknown','signals':['redirect_to_login_page'],'stop':True,'application_reached':False}
                        item.update(status=response.status_code,headers=headers,body_sha256=hashlib.sha256(raw).hexdigest(),
                                    title=title.group(1).strip()[:200] if title else '',diagnosis=diagnosis)
                        item['semantic_response'] = semantic_summary(response_text)
                        if diagnosis['stop'] or response.status_code >= 400 or capture_excerpt:
                            item['body_excerpt']=_excerpt(response_text)
                            # Preserve exact markup for small responses. A
                            # tag-stripped excerpt cannot establish XSS safety.
                            item['response_body']=config.redact(response_text[:16000])
                            item['response_body_complete']=len(raw)<120001 and len(response_text)<=16000
                except (requests.RequestException, urllib3.exceptions.HTTPError, OSError) as exc:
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
        if stop_reason: break
    return {'exchanges':exchanges,'attempts':attempts,'stop_reason':stop_reason,
            'request_count':len(exchanges),'comparison_performed':len(attempts)>1}

def evidence_text(result: dict) -> str:
    import json
    lines=[]
    for row in result['exchanges']:
        lines.extend([f"TIMESTAMP: {row['at']}",f"REQUEST: {row['method']} {config.redact(row['url'])}",
                      f"USER_AGENT: {row['user_agent']}", f"TRANSPORT: {row['transport']}",f"ELAPSED_MS: {row['elapsed_ms']}"])
        if row.get('request_body'):
            lines += [f"REQUEST_BODY: {row['request_body']}"]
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
