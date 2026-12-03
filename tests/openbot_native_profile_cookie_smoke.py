"""Opt-in installed OpenBot integration. Loopback HTTP, mocked metadata DB and isolated real encrypted Vault, no login."""
import os, sys, tempfile, threading, time, json
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from datetime import timedelta
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def main():
    with tempfile.TemporaryDirectory(prefix='native-cookie-fixture-') as td:
        os.environ['BUGHUNT_VAULT'] = td
        from cryptography.fernet import Fernet
        keyfile=Path(td)/'fixture.key'; keyfile.write_bytes(Fernet.generate_key()); keyfile.chmod(0o600)
        os.environ['BUGHUNT_VAULT_KEY_FILE']=str(keyfile)
        from bughunt import cdp, db, auth, auth_material, login, openbot, vault
        aid = 'agent-7bfd4908-caf9-4f9d-bf6d-b4a7d9b5681c'
        assert not openbot.agent_has_active_turn(aid), 'active auth turn; fixture refused'
        assert not cdp._page_targets(), 'target tabs present; fixture refused'
        original = cdp._app_eval('async id=>await window.openbot.agent.getAgentBrowserProfile(id)', aid)
        profiles, tabs, results = [], [], []
        def check(name, condition):
            assert condition, name
            results.append(name)
            print('PASS', name, flush=True)
        class Fixture(BaseHTTPRequestHandler):
            def log_message(self, *args): pass
            def do_GET(self):
                self.send_response(200)
                if self.path.startswith('/set/'):
                    tag=self.path.rsplit('/',1)[-1]
                    for value in (f'fixture_http={tag}; Path=/; HttpOnly; Max-Age=60',
                                  f'fixture_plain={tag}; Path=/; Max-Age=60',
                                  f'fixture_secure={tag}; Path=/; Secure; HttpOnly; Max-Age=60',
                                  'fixture_expired=gone; Path=/; Max-Age=-1',
                                  f'fixture_path={tag}; Path=/private; Max-Age=60'):
                        self.send_header('Set-Cookie',value)
                self.end_headers(); self.wfile.write(b'<html><body>generic services menu</body></html>' if self.path=='/generic' else b'<html><body>fixture-principal</body></html>')
        server=ThreadingHTTPServer(('127.0.0.1',0),Fixture)
        threading.Thread(target=server.serve_forever,daemon=True).start()
        base=f'http://127.0.0.1:{server.server_port}'
        def open_tab(path):
            tab=cdp._app_eval('async p=>await window.openbot.browser.open(p)',
                {'url':base+path,'ownerAgentId':aid,'ownerThreadId':'openbot-thread-'+aid})
            tabs.append(tab['id'])
            for _ in range(40):
                targets=cdp._page_targets('127.0.0.1')
                if targets:
                    with cdp._TargetSession(targets[0]) as session:
                        if cdp._page_state(session).get('text',''):return targets[0]
                time.sleep(.1)
            raise AssertionError('native page not loaded')
        def capture(target):
            with cdp._TargetSession(target) as session:
                page=cdp._page_state(session)
                binding=cdp._bound_tab_binding('127.0.0.1',aid,page['url'])
                raw=session.cookies()
                network=session.send('Network.getCookies',{'urls':[base+'/']})['cookies']
                storage=session.send('Storage.getCookies').get('cookies',[])
            check('registry owner matches actual agent',binding['owner_agent_id']==aid)
            # Storage.getCookies may inspect the default browser context; never use it as a fallback.
            print('METADATA',json.dumps({'network_cookie_count':len(network),'storage_cookie_count':len(storage)}))
            return {'cookies':[cdp._normalise_cookie(c) for c in raw],'origins':[]}
        try:
            for name in ('A','B'):
                profiles.append(cdp.create_browser_profile('Local cookie fixture '+name)['id'])
            cdp.set_agent_browser_profile(aid, profiles[0])
            target=open_tab('/set/A'); state_a=capture(target)
            check('HttpOnly and ordinary cookie retrieval',all(any(c['name']==n for c in state_a['cookies']) for n in ('fixture_http','fixture_plain')))
            check('HttpOnly attribute preserved',next(c for c in state_a['cookies'] if c['name']=='fixture_http')['httpOnly'])
            check('expired browser cookie absent',not any(c['name']=='fixture_expired' for c in state_a['cookies']))
            check('Secure attribute preserved',any(c['name']=='fixture_secure' and c['secure'] for c in state_a['cookies']))
            cdp.close_tab(tabs.pop())
            target=open_tab('/generic')
            with cdp._TargetSession(target) as session:
                check('native generic page lacks principal while cookies remain', 'fixture-principal' not in cdp._page_state(session)['text'] and bool(session.cookies()))
            cdp.close_tab(tabs.pop())
            cdp.set_agent_browser_profile(aid,profiles[1]); target=open_tab('/blank')
            empty=capture(target)
            check('profile B cannot see profile A cookies',not empty['cookies'])
            check('missing material refused',not auth_material.assess(empty,base+'/',origin='127.0.0.1',account='B')['usable'])
            cdp.close_tab(tabs.pop())
            for tag,profile in [('B',profiles[1]),('A',profiles[0])]:
                cdp.set_agent_browser_profile(aid,profile)
                target=open_tab('/set/'+tag); state=capture(target)
                check('profile '+tag+' retains only its own values',all(c['value']==tag for c in state['cookies']))
                check('path mismatch refused',not auth_material.assess(state,base+'/',origin='127.0.0.1',account=tag,required_names=['fixture_path'])['usable'])
                future=auth_material.assess(state,base+'/',origin='127.0.0.1',account=tag,required_names=['fixture_http'],now=db.utcnow()+timedelta(minutes=2))
                check('captured actual expiry refused',future['reason']=='AUTH_MATERIAL_EXPIRED')
                now=db.utcnow(); attempt='fixture-native-'+tag
                from unittest import mock
                from contextlib import ExitStack
                from cryptography.fernet import Fernet
                doc={'attempt_id':attempt,'target':'127.0.0.1','origin':'127.0.0.1','account':tag,'login_url':base+'/','state':'AUTHENTICATED','identity_marker':'fixture-principal','identity_evidence':'fixture-principal','created_at':now,'history':[],'task_id':'fixture-native-task-'+tag,'test_mode':True}
                sessions=mock.Mock(); sessions.find_one.return_value=None
                requests=mock.Mock(); requests.find.return_value=[]
                with ExitStack() as stack:
                    for patch in (
                        mock.patch.object(login,'get',return_value=doc),
                        mock.patch.object(login,'_account',return_value={'ttl_hours':1,'browser_profile_id':profile}),
                        mock.patch.object(db,'auth_sessions',return_value=sessions),
                        mock.patch.object(db,'auth_requests',return_value=requests),
                        mock.patch.object(db,'db',return_value={'login_attempts':mock.Mock()}),
                        mock.patch.object(login.tasks,'resume_after_auth',return_value=0),
                        mock.patch.object(login,'_release_account'),
                        mock.patch.object(login,'_finalize_binding',
                            return_value=({'ttl_hours':1,'browser_profile_id':profile}, {})),
                        mock.patch.object(login,'promote_next'),
                    ): stack.enter_context(patch)
                    login.commit(attempt, storage_state=cdp.storage_state_for('127.0.0.1'))
                saved=vault.get_state(auth.session_key('127.0.0.1',tag))
                check('encrypted fixture commit '+tag,bool(saved and saved['cookies']))
                check('native retirement '+tag,not cdp._page_targets('127.0.0.1') and not cdp._registry_rows_on_host('127.0.0.1'))
                tabs.clear()
            print('NATIVE PROFILE COOKIE SMOKE OK',len(results),'checks')
        finally:
            for tab in tabs: cdp.close_tab(tab)
            cdp._app_eval('async p=>await window.openbot.agent.updateAgentBrowserProfile(p)',{'agentId':aid,'profile':original})
            for profile in profiles:
                cdp._app_eval('async id=>await window.openbot.agent.deleteBrowserProfile(id)',profile)
            server.shutdown()

if __name__=='__main__': main()
