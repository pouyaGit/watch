"""Read-only overnight evidence audit, with a fixed pre-repair cutoff."""
import json
import re
import sqlite3
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
sys.path.insert(0,'/opt/watch/bug-hunters')
from bughunt import db, openbot, coverage, tasks

START=datetime(2026,11,3,19,30)
END=datetime(2026,11,4,5,23,33)
WINDOW={'$gte':START,'$lte':END}
OUT=Path('/opt/watch/reports/bug-hunters/overnight-audit-before-20261104.json')

def run():
    rows=list(db.tasks().find({}))
    created=[r for r in rows if START <= r.get('created_at',datetime.min) <= END]
    finished=[r for r in rows if START <= (r.get('finished_at') or datetime.min) <= END]
    useful=[r for r in finished if not r.get('test_mode') and
        (r.get('category')=='WATCH_ENRICHMENT' or r.get('category') not in tasks.NON_HUNT_CATEGORIES)]
    events=list(db.task_events().find({'at':WINDOW}))
    observations=list(db.db()['http_observations'].find({'at':WINDOW}))
    samples=list(db.db()['resource_samples'].find({'at':WINDOW}).sort('at',1))
    timeline=[];linked=set()
    for t in useful:
        result=t.get('result') or {};paths=result.get('evidence') or []
        linked.update(paths)
        obs=[o for o in observations if o.get('evidence_path') in paths]
        if not obs and t.get('started_at'):
            obs=[o for o in observations if o.get('host')==t.get('asset') and
                 t['started_at'] <= o['at'] <= t['finished_at']]
        timeline.append({'task_id':t['task_id'],'role':t.get('agent_role'),'host':t.get('asset'),
            'started_at':t.get('started_at'),'finished_at':t.get('finished_at'),
            'status':t['status'],'conclusion':result.get('conclusion'),
            'validation_outcome':result.get('validation_outcome'),
            'request_attempts_telemetry':sum(o.get('request_attempts',0) for o in obs),
            'http_responses_telemetry':sum(o.get('responses_received',0) for o in obs),
            'evidence_request_count':(result.get('evidence_audit') or {}).get('request_count',0),
            'evidence_paths':paths,'summary':result.get('summary')})
    timeline.sort(key=lambda r:r['finished_at'])
    files=[]
    root=Path('/opt/watch/reports/bug-hunters/evidence')
    for p in root.rglob('*'):
        if p.is_file() and START.replace(tzinfo=timezone.utc).timestamp() <= p.stat().st_mtime <= END.replace(tzinfo=timezone.utc).timestamp():
            files.append(str(p))
    con=sqlite3.connect('file:'+str(openbot.OPENBOT_DB)+'?mode=ro',uri=True);con.row_factory=sqlite3.Row
    startiso=START.isoformat();endiso=END.isoformat()
    routines=[dict(r) for r in con.execute('select agent_id,routine_name,status,count(*) n,max(updated_at) last from projection_routine_runs where created_at>=? and created_at<=? group by agent_id,routine_name,status',(startiso,endiso))]
    agents=[]
    for a in openbot.roster():
        assigned=[t for t in useful if t.get('agent_id')==a['id']]
        deliveries=[dict(r) for r in con.execute('select status,count(*) n,max(created_at) last from projection_deliveries where recipient_agent_id=? and created_at>=? and created_at<=? group by status',(a['id'],startiso,endiso))]
        agents.append({'name':a['name'],'id':a['id'],'target_operation_tasks':len(assigned),
            'productive_task_ids':[t['task_id'] for t in assigned],
            'last_productive_at':max([t['finished_at'] for t in assigned],default=None),
            'deliveries_including_admin_and_information':deliveries,
            'routines':[r for r in routines if r['agent_id']==a['id']]})
    journal=subprocess.check_output(['journalctl','-u','bughunt-tick.service','--since','2026-11-03 23:00:00',
        '--until','2026-11-04 08:53:33','--no-pager','-o','json'],text=True)
    inv=defaultdict(list);messages=Counter()
    for line in journal.splitlines():
        row=json.loads(line);m=row.get('MESSAGE','');key=row.get('_SYSTEMD_INVOCATION_ID')
        if key:inv[key].append(m)
        if m.startswith('Finished bughunt-tick.service'):messages['systemd_finished']+=1
        if 'Failed with result' in m:messages['systemd_failed']+=1
        if 'timed out' in m:messages['timeout_lines']+=1
    ticks=Counter();skip=Counter()
    for key,lines in inv.items():
        text='\n'.join(lines)
        lo,hi=text.find('{'),text.rfind('}')
        try:payload=json.loads(text[lo:hi+1])
        except Exception:
            if '# Bug-hunter tick ' in text:
                ticks['normal_tick']+=1
                if '## Task packets' not in text:ticks['zero_dispatch']+=1
                if 'Capacity scheduler: resource_guard_danger.' in text:skip['resource_guard_danger']+=1
                if 'no_eligible_target' in text:skip['no_eligible_target']+=1
            elif 'A tick is already running.' in text:ticks['busy_skip']+=1
            else:ticks['unparsed_invocations']+=1
            continue
        ticks['parsed_invocations']+=1
        if payload.get('busy'):ticks['busy_skip']+=1
        else:
            ticks['normal_tick']+=1
            if not payload.get('dispatch'):ticks['zero_dispatch']+=1
            c=payload.get('capacity') or {};reason=c.get('skipped')
            if isinstance(reason,str):skip[reason]+=1
            elif isinstance(reason,dict):skip.update(reason.values())
    oldpath=Path('/opt/watch/reports/bug-hunters/target-funnel-20261103.json')
    old=json.loads(oldpath.read_text()) if oldpath.exists() else {}
    consumed=Counter();oldkeys=set()
    for item in old.get('candidates',[]):
        host=item['subdomain'];norm=item['normalized_path'];cat=item['category'];oldkeys.add((host,norm))
        matching=[t for t in rows if t.get('asset')==host and coverage.normalize_path(t.get('endpoint') or '')==norm]
        direct=[t for t in matching if t.get('category')==cat]
        discovery=[t for t in matching if t.get('category')=='WATCH_ENRICHMENT']
        if direct:
            consumed['direct_task_exists']+=1
            if any((t.get('result') or {}).get('evidence_audit',{}).get('tested_with_evidence') for t in direct):consumed['direct_task_with_http_evidence']+=1
        elif discovery:consumed['discovery_only_no_specialist_task']+=1
        else:consumed['no_matching_task']+=1
    transitions=[];last=None
    for s in samples:
        if s.get('dispatch_ceiling')!=last:
            transitions.append({'at':s['at'],'ceiling':s['dispatch_ceiling']});last=s['dispatch_ceiling']
    result={'start_utc':START,'end_utc':END,'pre_repair_cutoff':True,'window_hours':(END-START).total_seconds()/3600,
        'task_counts':{'created':len(created),'created_by_category':dict(Counter(t.get('category') for t in created)),
            'events':dict(Counter(e['kind'] for e in events)), 'finished_by_status':dict(Counter(t['status'] for t in finished)),
            'target_operation_tasks':len(useful),
            'tasks_with_http_responses':sum(row['http_responses_telemetry']>0 for row in timeline),
            'security_tasks':sum(t.get('category') not in tasks.NON_HUNT_CATEGORIES for t in useful)},
        'http':{'observations':len(observations),'request_attempts':sum(o.get('request_attempts',0) for o in observations),
            'responses_received':sum(o.get('responses_received',0) for o in observations),
            'statuses':dict(Counter(str(e.get('status')) for o in observations for e in o.get('exchanges',[]) if e.get('status'))),
            'errors':dict(Counter(str(e.get('error')) for o in observations for e in o.get('exchanges',[]) if e.get('error')))},
        'new_evidence_files':files,'timeline':timeline,'agents':agents,'routine_runs':routines,
        'timer_journal':{'systemd':dict(messages),'ticks':dict(ticks),'capacity_skip_reasons':dict(skip)},
        'resource_sample_counts':dict(Counter(str(s['dispatch_ceiling']) for s in samples)), 'resource_transitions':transitions,
        'findings_created':db.findings().count_documents({'created_at':WINDOW}),
        'candidate_tasks':sum((t.get('result') or {}).get('conclusion') in ['CANDIDATE','CONFIRMED_VULNERABILITY'] for t in finished),
        'research_notes':list(db.research().find({'created_at':WINDOW},{'_id':0,'title':1,'topic':1,'created_at':1,'program':1,'host':1})),
        'previous_candidate_disposition':{'original_hypotheses':len(old.get('candidates',[])), 'unique_endpoints':len(oldkeys),'counts':dict(consumed)},
        'review_total':db.tasks().count_documents({'status':'needs_review'}),
        'overnight_review':sum(t['status']=='needs_review' for t in finished)}
    OUT.write_text(json.dumps(result,default=str,ensure_ascii=False,indent=2));OUT.chmod(0o640)
    print(json.dumps({k:v for k,v in result.items() if k not in ['new_evidence_files','agents','timeline','routine_runs','resource_transitions']},default=str,ensure_ascii=False))

if __name__=='__main__':run()
