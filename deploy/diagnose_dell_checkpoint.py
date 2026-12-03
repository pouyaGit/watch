"""Bounded read-only checkpoint diagnostic; never login or verify/commit."""
import json
import re
import sys
import traceback
import time
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, "/opt/watch/bug-hunters")
from bughunt import db, dell_playwright, dell_recovery
from bughunt.dell_identity import safe_url, navigation_allowed

ATTEMPT = "LA-20261103-85de00"
OUT = Path("/opt/watch/reports/bug-hunters/evidence/T-20261103-6fb4d3/checkpoint-diagnostic.json")


def main():
    attempt = db.db()["login_attempts"].find_one({"attempt_id": ATTEMPT})
    acc = db.auth_accounts().find_one({"target": attempt["target"], "account": attempt["account"]})
    checkpoint = dell_recovery.load(attempt, acc)
    backend = dell_playwright.DellPlaywrightBackend()
    result = {"attempt_id": ATTEMPT, "new_login": False, "identity_verification_run": False,
              "original_context_touched": False, "responses": [], "blocked": []}

    def inspect():
        ctx, page = backend._launch(acc, storage_state=checkpoint["storage_state"])
        page.set_default_timeout(3000)
        def guard(route, request):
            if request.method not in {"GET", "HEAD"} or (request.is_navigation_request() and
                    request.frame == page.main_frame and not navigation_allowed(request.url)):
                if len(result["blocked"]) < 24:
                    result["blocked"].append({"method": request.method, "url": safe_url(request.url)})
                route.abort()
            else:
                route.fallback()
        def finished(request):
            try:
                parsed = urlsplit(request.url)
                if parsed.hostname != "www.dell.com" or not re.search(r"account|profile|getusercontext", parsed.path, re.I):
                    return
                response = request.response()
                row = {"method": request.method, "url": safe_url(request.url), "status": response.status}
                if parsed.path.endswith("/getusercontext") and request.method == "GET" and response.status == 200:
                    data = response.json()
                    row["isAuthenticated"] = data.get("isAuthenticated")
                    row["authenticatedStatus"] = data.get("authenticatedStatus")
                if len(result["responses"]) < 40:
                    result["responses"].append(row)
            except Exception as exc:
                result["response_read_error"] = type(exc).__name__
        page.route("**/*", guard)
        page.on("requestfinished", finished)
        try:
            response = page.goto(checkpoint["url"], wait_until="domcontentloaded", timeout=20000)
            result["document_status"] = response.status if response else None
            page.wait_for_timeout(3500)
            result["url"] = safe_url(page.url)
            result["title"] = page.title()
            result["frames"] = [{"url": safe_url(f.url), "main": f == page.main_frame} for f in page.frames]
            result["dom"] = page.evaluate("""() => ({readyState:document.readyState,
                navigation:[...document.querySelectorAll('a,button')]
                    .filter(el=>/account settings|profile settings|edit profile/i.test(el.innerText||el.getAttribute('aria-label')||''))
                    .slice(0,20).map(el=>{const r=el.getBoundingClientRect();let u;
                        try{u=new URL(el.getAttribute('href')||'',location.href)}catch{}
                        const top=document.elementFromPoint(r.x+r.width/2,r.y+r.height/2);
                        return {tag:el.tagName,label:(el.innerText||el.getAttribute('aria-label')||'').slice(0,120),
                        type:el.getAttribute('type'),href:u?u.origin+u.pathname:null,
                        visible:r.width>0&&r.height>0,disabled:!!el.disabled,
                        coveringTag:top&&!el.contains(top)?top.tagName:null,
                        coveringLabel:top&&!el.contains(top)?(top.getAttribute('aria-label')||top.className||'').toString().slice(0,100):null}})})""")
            for role in ("link", "button"):
                locators = page.get_by_role(role, name=re.compile(r"^Account Settings$", re.I))
                for i in range(min(locators.count(), 4)):
                    loc = locators.nth(i)
                    if not loc.is_visible():
                        continue
                    trial = {"role": role, "index": i}
                    try:
                        loc.click(trial=True, timeout=8000)
                        trial["actionable"] = True
                    except Exception as exc:
                        trial.update({"actionable": False, "error_type": type(exc).__name__,
                                      "traceback": re.sub(r"https?://[^\s]+", "<url>", traceback.format_exc())[-7000:]})
                    result.setdefault("click_trials", []).append(trial)
            if "--profile" in sys.argv:
                stage = "profile_settings_click"
                started = time.monotonic()
                try:
                    links = page.get_by_role("link", name=re.compile(r"^Profile Settings$", re.I))
                    for i in range(min(links.count(), 5)):
                        if links.nth(i).is_visible():
                            links.nth(i).click(timeout=8000, no_wait_after=True)
                            break
                    stage = "profile_domcontentloaded"
                    page.wait_for_load_state("domcontentloaded", timeout=8000)
                    page.wait_for_timeout(2000)
                    stage = "profile_metadata"
                    result["profile"] = page.evaluate("""() => ({
                        path:location.pathname,readyState:document.readyState,
                        headings:[...document.querySelectorAll('h1,h2,h3')].map(e=>e.innerText).filter(t=>/profile|account/i.test(t)).slice(0,12),
                        inputs:[...document.querySelectorAll('input')].slice(0,20).map(e=>({type:e.type,id:e.id,name:e.name,visible:e.getBoundingClientRect().height>0,disabled:e.disabled})),
                        navigation:[...document.querySelectorAll('a,button')].filter(e=>/edit profile|profile settings/i.test(e.innerText||e.getAttribute('aria-label')||'')).slice(0,12)
                          .map(e=>({tag:e.tagName,label:(e.innerText||e.getAttribute('aria-label')||'').slice(0,100),type:e.getAttribute('type'),visible:e.getBoundingClientRect().height>0}))})""")
                except Exception as exc:
                    result["profile_error"] = {"stage": stage, "elapsed_ms": int((time.monotonic()-started)*1000),
                        "error_type": type(exc).__name__,
                        "traceback": re.sub(r"https?://[^\s]+", "<url>", traceback.format_exc())[-9000:]}
            if "--trace-original" in sys.argv:
                from bughunt.dell_identity import inspect_profile
                # This is a diagnostic of the unchanged walker, not account
                # verification: input values are never read, a non-account
                # sentinel is used, and no commit/state methods are called.
                class LocatorProxy:
                    def __init__(self, locator, label): self.locator,self.label=locator,label
                    def nth(self, i): return LocatorProxy(self.locator.nth(i), self.label+f"[{i}]")
                    def input_value(self): return ""
                    def __getattr__(self, name):
                        value=getattr(self.locator,name)
                        if not callable(value): return value
                        def call(*args, **kwargs):
                            started=time.monotonic()
                            row={"stage":self.label+"."+name}
                            try:return value(*args,**kwargs)
                            except Exception as exc:
                                row["error_type"]=type(exc).__name__
                                raise
                            finally:
                                row["elapsed_ms"]=int((time.monotonic()-started)*1000)
                                result.setdefault("walker_stages",[]).append(row)
                        return call
                class PageProxy:
                    def __getattr__(self, name): return getattr(page,name)
                    def get_by_role(self, role, **kwargs):
                        return LocatorProxy(page.get_by_role(role,**kwargs),"role:"+role+":"+str(kwargs.get('name')))
                    def locator(self, selector): return LocatorProxy(page.locator(selector),"email_fields")
                try:
                    proof=inspect_profile(PageProxy(),"diagnostic-non-account@example.invalid",ATTEMPT,
                        lambda:{"stage":backend._inspect_page(page,None,{**acc,"identity_marker":"diagnostic-non-account@example.invalid"})["stage"]})
                    result["walker_result"]={k:proof.get(k) for k in ["status","reason","trail"]}
                except Exception as exc:
                    result["walker_error"]={"type":type(exc).__name__,
                        "traceback":re.sub(r"https?://[^\s]+","<url>",traceback.format_exc())[-11000:]}
        finally:
            page.remove_listener("requestfinished", finished)
            page.unroute("**/*", guard)

    try:
        backend._worker.call(inspect, timeout=65)
    except Exception as exc:
        result.update({"error_type": type(exc).__name__,
                       "traceback": re.sub(r"https?://[^\s]+", "<url>", traceback.format_exc())[-7000:]})
    finally:
        backend.shutdown()
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(result, ensure_ascii=False, indent=2))
    OUT.chmod(0o640)
    print(json.dumps(result, ensure_ascii=False), flush=True)


if __name__ == "__main__":
    main()
