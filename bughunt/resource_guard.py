"""Lightweight read-only resource telemetry, sampled by the existing tick."""
from __future__ import annotations
import json
from pathlib import Path
import re
import urllib.request
from . import db, tasks

def dispatch_ceiling(sample: dict) -> int:
    """Reduce new dispatch first; never terminate existing work."""
    available=sample.get('mem_available_kib',10**9)
    psi=sample.get('memory_psi_full_avg10',0)
    renderer=max([p['rss_kib'] for p in sample.get('renderers',[])] or [0])
    cgroup=sample.get('openbot_memory_current',0)
    if available<768*1024 or psi>=5 or renderer>=4*1024*1024 or cgroup>=6*1024**3:return 0
    if available<1536*1024 or psi>=1 or renderer>=3*1024*1024 or cgroup>=5*1024**3:return 1
    return 2

def sample() -> dict:
    mem={k:int(v) for k,v in re.findall(r'^(\w+):\s+(\d+) kB',Path('/proc/meminfo').read_text(),re.M)}
    vm=dict(line.split() for line in Path('/proc/vmstat').read_text().splitlines())
    renderers=[]
    for p in Path('/proc').iterdir():
        if not p.name.isdigit():continue
        try:
            group=p.joinpath('cgroup').read_text()
            if '/openbot.service' not in group:continue
            cmd=p.joinpath('cmdline').read_bytes()
            if b'--type=renderer' not in cmd:continue
            status=p.joinpath('status').read_text()
            renderers.append({'pid':int(p.name),'rss_kib':int(re.search(r'^VmRSS:\s+(\d+)',status,re.M).group(1))})
        except (OSError,AttributeError):continue
    cg=Path('/sys/fs/cgroup/system.slice/openbot.service')
    events=dict(line.split() for line in (cg/'memory.events').read_text().splitlines())
    pressure=Path('/proc/pressure/memory').read_text()
    row={'at':db.utcnow(),'mem_available_kib':mem['MemAvailable'],
         'swap_used_kib':mem['SwapTotal']-mem['SwapFree'],'swap_in_pages':int(vm['pswpin']),
         'swap_out_pages':int(vm['pswpout']),'global_oom_kill':int(vm['oom_kill']),
         'openbot_oom_kill':int(events.get('oom_kill',0)),
         'openbot_memory_current':int((cg/'memory.current').read_text()),'renderers':renderers,
         'memory_psi':pressure,'memory_psi_full_avg10':float(re.search(r'full avg10=([\d.]+)',pressure).group(1))}
    previous=db.db()['resource_samples'].find_one({},sort=[('at',-1)])
    if previous:
        row['swap_in_pages_delta']=max(0,row['swap_in_pages']-previous['swap_in_pages'])
        row['swap_out_pages_delta']=max(0,row['swap_out_pages']-previous['swap_out_pages'])
    try:
        version=json.load(urllib.request.urlopen('http://127.0.0.1:9223/json/version',timeout=2))
        from websockets.sync.client import connect
        with connect(version['webSocketDebuggerUrl'],open_timeout=2,close_timeout=1) as ws:
            ws.send(json.dumps({'id':1,'method':'Target.getTargets'}))
            reply=json.loads(ws.recv(timeout=2))
            targets=reply.get('result',{}).get('targetInfos',[])
            row['tabs']=sum(t['type']=='page' for t in targets)
            ws.send(json.dumps({'id':2,'method':'Target.getBrowserContexts'}))
            reply=json.loads(ws.recv(timeout=2))
            row['nondefault_browser_contexts']=len(reply.get('result',{}).get('browserContextIds',[]))
            row['browser_contexts_including_default']=row['nondefault_browser_contexts']+1
    except Exception as exc:row['cdp_count_error']=type(exc).__name__
    row['queue']=tasks.stats()
    row['dispatch_ceiling']=dispatch_ceiling(row)
    # Bound retention automatically; no new monitoring service/process.
    db.db()['resource_samples'].create_index('at',expireAfterSeconds=604800)
    db.db()['resource_samples'].insert_one(row)
    db.set_state('resource_guard',row)
    return row
