"""Bounded idle recovery for OpenBot memory, called by the existing timer.

No worker is killed and no cookie/profile/session is removed. The root-owned
history limits recovery across process restarts, including manual recovery.
"""
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import urllib.request

from . import db, login, openbot

ROOT=Path('/var/lib/bughunt/runtime-recovery')


def pressure_persistent(samples, now):
    recent=[]
    for row in sorted(samples,key=lambda r:r['at'],reverse=True):
        at=row['at'].replace(tzinfo=None)
        if (now.replace(tzinfo=None)-at).total_seconds()>1800:break
        renderer=max([p.get('rss_kib',0) for p in row.get('renderers',[])] or [0])
        cgroup=int(row.get('openbot_memory_current',0) or 0)
        ceiling=int(row.get('dispatch_ceiling',2) or 0)
        # Recycle the Electron UI before it reaches the old 6 GB / 4 GB
        # thresholds.  The observed leak grows one renderer past 1.5 GB while
        # Dispatch is still healthy; waiting for a global OOM or a 0 ceiling is
        # too late.  A transient ceiling drop alone does not justify a restart.
        severe=(cgroup>=4*1024**3 or renderer>=1536*1024 or
                (ceiling==0 and (cgroup>=3*1024**3 or renderer>=1024*1024)))
        if not severe:
            break
        recent.append(at)
    return bool(len(recent)>=3 and
                (now.replace(tzinfo=None)-recent[0]).total_seconds()<=360 and
                (recent[0]-recent[-1]).total_seconds()>=900)


def recovery_budget(actions, now):
    times=[datetime.fromisoformat(a['at']).replace(tzinfo=None) for a in actions]
    recent=[t for t in times if (now.replace(tzinfo=None)-t).total_seconds()<86400]
    return len(recent)<3 and (not times or (now.replace(tzinfo=None)-max(times)).total_seconds()>=14400)


def idle_snapshot():
    if db.db()['login_attempts'].count_documents({'state':{'$nin':list(login.TERMINAL)}}):
        return False,'active_login'
    if db.tasks().count_documents({'status':{'$in':['assigned','running']}}):
        return False,'active_task'
    con=sqlite3.connect('file:'+str(openbot.OPENBOT_DB)+'?mode=ro',uri=True)
    try:
        if con.execute('select 1 from projection_threads where active_turn_id is not null limit 1').fetchone():
            return False,'active_turn'
        if con.execute("select 1 from projection_deliveries where status in ('queued','starting','running') limit 1").fetchone():
            return False,'pending_delivery'
    finally:con.close()
    from websockets.sync.client import connect
    targets=json.load(urllib.request.urlopen('http://127.0.0.1:9223/json/list',timeout=3))
    pages=[t for t in targets if t.get('type')=='page']
    allowed={'openbot-app://app/index.html','openbot-app://app/team-webrtc.html'}
    if any(t.get('url') not in allowed for t in pages):return False,'external_or_sensitive_tab'
    app=next((t for t in pages if t.get('url')=='openbot-app://app/index.html'),None)
    if not app:return False,'app_unavailable'
    with connect(app['webSocketDebuggerUrl'],open_timeout=3,close_timeout=1) as ws:
        # Only counts cross the inspection boundary, never profile contents.
        expression="""(async()=>{const s=await window.openbot.agent.getRuntimeSnapshot();
            return ['activeTurns','work','pendingPrompts','pendingApprovals','pendingBrowserTakeovers']
                .every(k=>Array.isArray(s[k])&&s[k].length===0)})()"""
        ws.send(json.dumps({'id':1,'method':'Runtime.evaluate','params':{
            'expression':expression,'awaitPromise':True,'returnByValue':True,'timeout':2500}}))
        while True:
            result=json.loads(ws.recv(timeout=4))
            if result.get('id')==1:break
        if result.get('result',{}).get('result',{}).get('value') is not True:return False,'runtime_not_idle_or_unknown'
    return True,'idle'


def run():
    if os.geteuid()!=0:return {'action':'skipped','reason':'root_required'}
    now=db.utcnow()
    samples=list(db.db()['resource_samples'].find({}, {'_id':0,'at':1,'dispatch_ceiling':1,
        'openbot_memory_current':1,'renderers':1}).sort('at',-1).limit(32))
    if not pressure_persistent(samples,now):return {'action':'skipped','reason':'no_persistent_openbot_pressure'}
    ROOT.mkdir(mode=0o700,parents=True,exist_ok=True)
    history=ROOT/'history.json'
    state=json.loads(history.read_text()) if history.exists() else {'actions':[]}
    if not recovery_budget(state['actions'],now):return {'action':'skipped','reason':'recovery_budget_or_cooldown'}
    idle,reason=idle_snapshot()
    if not idle:return {'action':'deferred','reason':reason}
    size=openbot.OPENBOT_DB.stat().st_size
    if shutil.disk_usage(ROOT).free < max(2*size,2*1024**3):return {'action':'deferred','reason':'insufficient_backup_disk'}
    path=ROOT/('openbot-'+now.strftime('%Y%m%dT%H%M%SZ')+'.db')
    source=sqlite3.connect('file:'+str(openbot.OPENBOT_DB)+'?mode=ro',uri=True)
    destination=sqlite3.connect(path)
    try:source.backup(destination,pages=1024)
    finally:destination.close();source.close()
    path.chmod(0o600)
    # Recheck after copying: a new owner operation may have begun meanwhile.
    idle,reason=idle_snapshot()
    if not idle:
        path.unlink()
        return {'action':'deferred','reason':reason}
    pid=subprocess.check_output(['systemctl','show','openbot.service','-p','MainPID','--value'],text=True).strip()
    state['actions'].append({'at':now.isoformat(),'pid':pid,'backup':str(path),'automatic':True})
    state['actions']=state['actions'][-10:]
    temporary=ROOT/'history.tmp'
    with temporary.open('w') as stream:
        json.dump(state,stream);stream.flush();os.fsync(stream.fileno())
    temporary.chmod(0o600);temporary.replace(history)
    # One queued graceful restart. No stop/kill loop or retry on failure.
    result=subprocess.run(['systemctl','--no-block','restart','openbot.service'],capture_output=True,text=True,timeout=5)
    for old in sorted(ROOT.glob('openbot-*.db'),reverse=True)[2:]:old.unlink()
    audit={'action':'restart_queued' if result.returncode==0 else 'restart_failed',
           'at':now.isoformat(),'previous_pid':pid,'backup':str(path),'returncode':result.returncode}
    db.set_state('openbot_resource_recovery',audit)
    return audit
