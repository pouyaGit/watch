"""Read-only, reproducible operations audit; never changes historical evidence."""
from __future__ import annotations
import argparse
from collections import Counter
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
import sys
sys.path.insert(0, '/opt/watch/bug-hunters')
from bughunt import config, coverage, db, openbot, tasks

def audit(end: datetime) -> dict:
    end = end.replace(tzinfo=None)
    start = end - timedelta(hours=2)
    window = {'$gte': start, '$lte': end}
    rows = list(db.tasks().find({'test_mode': {'$ne': True}}))
    finished = [r for r in rows if start <= (r.get('finished_at') or datetime.min) <= end]
    started = [r for r in rows if start <= (r.get('started_at') or datetime.min) <= end]
    events = list(db.task_events().find({'at': window}))
    paths = set()
    for r in finished:
        for raw in (r.get('result') or {}).get('evidence') or []:
            p = Path(raw)
            if p.is_file(): paths.add(p)
            elif p.is_dir(): paths.update(x for x in p.rglob('*') if x.is_file())
    # Include unlinked observations: old enrichment tasks omitted evidence refs.
    for p in (config.REPORTS / 'evidence').rglob('*'):
        if p.is_file() and start.replace(tzinfo=timezone.utc).timestamp() <= p.stat().st_mtime <= end.replace(tzinfo=timezone.utc).timestamp():
            paths.add(p)
    statuses, requests, timeouts, tools, uas = Counter(), 0, 0, Counter(), Counter()
    for p in paths:
        try: text = p.read_text(errors='replace')[:400000]
        except OSError: continue
        requests += len(re.findall(r'(?im)^\s*(?:REQUEST[: ]+)?(?:GET|POST|HEAD|OPTIONS|PUT|PATCH|DELETE)\s+https?://', text))
        # Initial response lines only; FINAL_STATUS and redirect prose are not
        # counted again. Legacy/free-form formats make this a lower bound.
        statuses.update(re.findall(r'(?im)^(?:STATUS:\s*|HTTP(?:/\d(?:\.\d)?)?\s+)([1-5]\d\d)', text))
        timeouts += len(re.findall(r'(?im)^(?:ERROR|RESULT|REASON).*\b(?:ReadTimeout|ConnectTimeout|timeout|timed out)\b', text))
        uas.update(re.findall(r'(?im)^USER_AGENT:\s*(.+)', text))
        for tool in ('zap', 'dalfox', 'nuclei', 'ffuf', 'x8'):
            if re.search(r'(?i)\b'+tool+r'\b',text): tools[tool] += 1
    spans=[]
    for r in rows:
        if r.get('category') in tasks.NON_HUNT_CATEGORIES: continue
        if not r.get('finished_at') and r.get('status') != 'running': continue
        a,b=r.get('started_at'),r.get('finished_at') or end
        if a and a<end and b>start: spans.append((max(a,start),min(b,end)))
    points=sorted({start,end,*[p for s in spans for p in s]})
    idle=sum((b-a).total_seconds() for a,b in zip(points,points[1:]) if not any(x<b and y>a for x,y in spans))
    busy=sum((b-a).total_seconds() for a,b in spans)
    duplicates=Counter((r.get('asset'),coverage.normalize_path(r.get('endpoint') or '/'),r.get('category')) for r in started)
    bad=[]
    for r in finished:
        result=r.get('result') or {}; details=result.get('details') or {}
        if r.get('category') in ('WATCH_ENRICHMENT',) or r.get('category') not in tasks.NON_HUNT_CATEGORIES:
            missing=coverage.result_contract_missing(details)
            if missing or not result.get('evidence'): bad.append({'task_id':r['task_id'],'missing':missing,'evidence_refs':len(result.get('evidence') or [])})
    mapping=openbot.mapping()
    tool_calls=Counter()
    gateway=Counter()
    start_seconds=start.replace(tzinfo=timezone.utc).timestamp()
    end_seconds=end.replace(tzinfo=timezone.utc).timestamp()
    for row in openbot._query('SELECT s.item_json FROM provider_history_staging s JOIN provider_history_turns t ON s.session_id=t.session_id AND s.turn_id=t.turn_id WHERE t.turn_started_at>=? AND t.turn_started_at<=?',(start_seconds,end_seconds)):
        item=json.loads(row['item_json'])
        if item.get('type')!='toolCall': continue
        tool_calls['all']+=1
        command=(item.get('arguments') or {}).get('command') or ''
        for tool in ('curl','dalfox','nuclei','ffuf','x8'):
            if re.search(r'(?m)^\s*(?:/[^\s]+/)?'+tool+r'\s',command): tool_calls['executed_'+tool+'_commands']+=1
    for name in ('zap','dalfox'):
        log=Path('/opt/watch/mcp/logs')/f'{name}-gateway.jsonl'
        if not log.exists(): continue
        for line in log.open():
            try:
                row=json.loads(line); stamp=datetime.fromisoformat(row['at']).timestamp()
            except (ValueError,KeyError): continue
            if start_seconds <= stamp <= end_seconds:
                gateway[name+':'+str(row.get('tool'))+':'+str(row.get('decision'))]+=1
    return {'start_utc':str(start),'end_utc':str(end),'created':sum(start <= r['created_at'] <= end for r in rows),
        'events':dict(Counter(e['kind'] for e in events)), 'started_tasks':len(started),'finished_tasks':len(finished),
        'roles_finished':dict(Counter(r.get('agent_role') for r in finished)),
        'conclusions':dict(Counter((r.get('result') or {}).get('conclusion') for r in finished)),
        'findings_created':db.findings().count_documents({'created_at':window,'test_mode':{'$ne':True}}),
        'evidence_files':len(paths),'evidence_paths':sorted(map(str,paths)),
        'http_request_lines_lower_bound':requests,'initial_http_statuses_lower_bound':dict(statuses),
        'timeout_markers_lower_bound':timeouts,'tool_evidence_file_mentions':dict(tools),'recorded_user_agents':dict(uas),
        'provider_tool_calls':dict(tool_calls),'gateway_tools':dict(gateway),
        'specialist_roles_started':sorted({r['agent_role'] for r in started if r.get('category') not in tasks.NON_HUNT_CATEGORIES}),
        'both_hunting_workers_idle_minutes':round(idle/60,2),'unused_hunting_slot_minutes':round((14400-busy)/60,2),
        'repeated_endpoint_category':[{ 'host':h,'path':p,'category':c,'runs':n} for (h,p,c),n in duplicates.items() if n>1],
        'incomplete_completions':bad,'queue_snapshot_at':db.iso(),'queue':tasks.stats(),
        'live_agent_count':len(openbot.live_agents()),'active_agent_turns':{role:bool(openbot.active_turn_id(m['agent_id'])) for role,m in mapping.items()}}

if __name__ == '__main__':
    p=argparse.ArgumentParser(); p.add_argument('--end',required=True); p.add_argument('--output')
    args=p.parse_args(); result=audit(datetime.fromisoformat(args.end).astimezone(timezone.utc))
    payload=json.dumps(result,ensure_ascii=False,indent=2,default=str)
    if args.output: Path(args.output).write_text(payload+'\n')
    print(json.dumps({k:v for k,v in result.items() if k!='evidence_paths'},ensure_ascii=False,default=str))
