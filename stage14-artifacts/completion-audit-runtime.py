"""Read-only Stage14 runtime/OOB audit. No HTTP, DB writes, or service changes."""
from __future__ import annotations
import hashlib, ipaddress, json, os, re, subprocess
from datetime import datetime, timezone, timedelta
from pathlib import Path
from urllib.parse import urlsplit
from bughunt import config, db

ROOT=Path('/opt/watch/bug-hunters')
OUT=ROOT/'stage14-artifacts'
NOW=datetime.now(timezone.utc)

def serial(v):
    if isinstance(v,datetime):return v.replace(tzinfo=v.tzinfo or timezone.utc).isoformat()
    return str(v)

def cmd(args):
    p=subprocess.run(args,text=True,capture_output=True,check=False)
    return {'returncode':p.returncode,'stdout':p.stdout.strip(),'stderr':p.stderr.strip()}

def choose(d,keys):return {k:d[k] for k in keys if k in d}

def state(key):
    r=db.db()['state'].find_one({'_id':key},{'_id':0}) or {}
    return r

D=db.db()
task_keys=['task_id','program_name','asset','endpoint','method','category','agent_role','status','attempts','max_attempts','budget','created_by','test_mode','created_at','updated_at','assigned_at','started_at','finished_at','deadline','lease_until','parent_task_id','quality_gate_passed','result.status','result.at','result.tested','result.validation_outcome','result.conclusion','result.evidence','result.output_reference','metadata.kind','metadata.mode','metadata.stage','metadata.request_id','metadata.tested','metadata.validation','metadata.output_reference','tested','validation']
task_projection={k:1 for k in task_keys};task_projection['_id']=0
task=D['tasks'].find_one({'task_id':'T-20261105-ccb361'},task_projection)
counts={str(r['_id']):r['n'] for r in D['tasks'].aggregate([{'$group':{'_id':'$status','n':{'$sum':1}}}])}
roles=[r['role'] for r in D['agents'].find({}, {'_id':0,'role':1}).sort('role',1)]
active_keys=['task_id','program_name','asset','category','agent_role','status','assigned_at','started_at','updated_at','deadline','test_mode']
active=list(D['tasks'].find({'status':{'$in':['running','assigned']}},{'_id':0,**{k:1 for k in active_keys}}).sort('updated_at',-1).limit(20))
resource=state('resource_guard')
latest_samples=list(D['resource_samples'].find({}, {'_id':0}).sort('at',-1).limit(10))
resource_keys=['at','mem_available_kib','swap_used_kib','openbot_memory_current','openbot_oom_kill','global_oom_kill','memory_psi_full_avg10','dispatch_ceiling','tabs','browser_contexts_including_default','swap_in_pages_delta','swap_out_pages_delta']
latest_samples=[{**choose(r,resource_keys),'queue':choose(r.get('queue',{}),['running','assigned','counts'])} for r in latest_samples]
lastcap=state('capacity_last'); cap=lastcap.get('value') or {}
capkeys=['snapshot_id','snapshot_at','at','ready_before','ready_target','slots','selected','created','created_items','selected_items','candidate_skips','reasons','skipped','dry_run','memory_level','cap_mode','next_eligible_at','parity','filter_counts','scan_offsets','available_roles']
tickaudit=state('systemd_tick_audit'); ticks=(tickaudit.get('value') or [])[-10:]
tickkeys=['tick_id','at','source','systemd_invocation_id','snapshot_id','capacity_skip','scheduler_selected_ids','created_task_ids','dispatch_task_ids','queue_counts','running','assigned','memory_level','dispatch_ceiling','parity_discrepancies']
ticks=[choose(t,tickkeys) for t in ticks]
original=D['tasks'].find_one({'task_id':'T-20261105-fc20e1'},{'_id':0,'task_id':1,'status':1,'finished_at':1,'result.conclusion':1,'result.at':1,'result.evidence':1})
cooldowns=list(D['coverage'].find({'host':'www.digicert.com','outcome':'waf_block'},{'_id':0,'key':0}).sort('until',-1).limit(5))
for c in cooldowns:
    until=c.get('until');c['active_at_audit']=bool(until and until.replace(tzinfo=timezone.utc)>NOW)

# Read process/cgroup telemetry only; do not call resource_guard.sample(), which writes Mongo.
mem={k:int(v) for k,v in re.findall(r'^(\w+):\s+(\d+) kB',Path('/proc/meminfo').read_text(),re.M)}
current_memory={'at':NOW,'mem_available_kib':mem.get('MemAvailable'),'swap_used_kib':mem.get('SwapTotal',0)-mem.get('SwapFree',0),'memory_psi':Path('/proc/pressure/memory').read_text().strip()}
for filename in ['memory.current','memory.events']:
    p=Path('/sys/fs/cgroup/system.slice/openbot.service')/filename
    try:current_memory[filename]=p.read_text().strip()
    except OSError as e:current_memory[filename]={'error':type(e).__name__}
services={name:cmd(['systemctl','show',name,'--property=ActiveState,SubState,MainPID,ActiveEnterTimestamp,Result,ExecMainStartTimestamp,ExecMainExitTimestamp,NextElapseUSecRealtime,LastTriggerUSec','--no-pager']) for name in ['openbot.service','bughunt-tick.timer','bughunt-tick.service','bughunt-oob.service','bughunt-broker.service']}
# Projection only: key names and known nonsecret value from running OOB process.
oob_pid=0
for line in services['bughunt-oob.service']['stdout'].splitlines():
    if line.startswith('MainPID='):oob_pid=int(line.split('=',1)[1] or '0')
effective_oob={}
if oob_pid:
    try:
        for raw in Path(f'/proc/{oob_pid}/environ').read_bytes().split(b'\0'):
            if raw.startswith(b'BUGHUNT_OOB_PUBLIC_BASE_URL='):
                effective_oob['BUGHUNT_OOB_PUBLIC_BASE_URL']=raw.split(b'=',1)[1].decode(errors='replace')
    except OSError as e:effective_oob['read_error']=type(e).__name__

runtime={'schema_version':1,'at':NOW,'task_id':'T-20261105-ccb361','read_only':True,'target_requests_sent':0,'api_probes_sent':0,'browser_launches':0,'service_changes':0,'database_writes':0,'task':task,'paused':state('paused'),'pause_meta':state('paused_meta'),'roles':roles,'role_count':len(roles),'worker_limits':{'configured_max_running':config.get_int('BUGHUNT_MAX_RUNNING',2),'hard_hunting_limit':2,'configured_max_per_program':config.get_int('BUGHUNT_MAX_PER_PROGRAM',1)},'queue_counts':counts,'currently_running_or_assigned':active,'original_waf_task':original,'digicert_waf_cooldowns':cooldowns,'resource_guard':{'updated_at':resource.get('updated_at'),'value':choose(resource.get('value') or {},resource_keys+['renderers','queue','memory_psi'])},'recent_resource_samples':latest_samples,'memory_now':current_memory,'scheduler':{'last_tick_at':state('last_tick_at'),'last_tick_summary':state('last_tick_summary'),'last_maintenance_at':state('last_maintenance_at'),'capacity_last':{'updated_at':lastcap.get('updated_at'),'value':choose(cap,capkeys)},'natural_tick_audit_updated_at':tickaudit.get('updated_at'),'natural_ticks':ticks,'not_invoked_by_this_audit':True},'services':services,'limitations':['bb status/readiness commands were not called because their implementations make local API calls; only stored Mongo metadata and /proc/systemd telemetry were read.','This snapshot does not prove current target reachability or live authenticated session usability.']}

# Infer infrastructure acceptance using exactly the read predicate, without importing receiver startup.
selftests=list(D['tasks'].find({'metadata.mode':'oob-infrastructure-self-test','status':'completed'},{'_id':0,'task_id':1,'status':1,'finished_at':1}))
ids=[r['task_id'] for r in selftests if r.get('task_id')]
selftest_event=D['oob_events'].find_one({'task_id':{'$in':ids},'source_external':True,'report_log_written':True},{'_id':0,'event_id':1,'task_id':1,'candidate_id':1,'protocol':1,'received_at':1,'source_external':1,'report_log_written':1,'evidence_path':1},sort=[('received_at',-1)]) if ids else None
event_protocol_counts={str(r['_id']):r['n'] for r in D['oob_events'].aggregate([{'$group':{'_id':'$protocol','n':{'$sum':1}}}])}
# No callback capabilities, token digests, source addresses, or request content are exported.
unit=Path('/etc/systemd/system/bughunt-oob.service')
unitlines=[{'line':i,'text':s} for i,s in enumerate(unit.read_text().splitlines(),1) if s.startswith(('Description=','Environment=BUGHUNT_OOB_PUBLIC_BASE_URL=','ExecStart='))]
base=effective_oob.get('BUGHUNT_OOB_PUBLIC_BASE_URL','')
if not base:
    row=next((r['text'] for r in unitlines if r['text'].startswith('Environment=BUGHUNT_OOB_PUBLIC_BASE_URL=')),'')
    base=row.split('=',2)[-1] if row else ''
parsed=urlsplit(base)
try:ipaddress.ip_address(parsed.hostname or '');is_ip=True
except ValueError:is_ip=False
keys=['BUGHUNT_OOB_PUBLIC_BASE_URL','BUGHUNT_OOB_DOMAIN','BUGHUNT_OOB_DNS_ZONE','BUGHUNT_OOB_DNS_SERVER','BUGHUNT_OOB_TLS_HOSTNAME']
configvalues={k:config.get(k) for k in keys}
refs=[{'file':'bughunt/oob_receiver.py','lines':[32,85,87,88,163,178,220,321,339,441],'meaning':'HTTP origin validation, random path capability, HTTP-only stored protocol, HTTP route, fixed port 80; event has no DNS, hostname or TLS fields.'},{'file':'agents/WATCH_SSRF.md','lines':[32,38,39],'meaning':'HTTP-only event contract and explicit DNS dependency on owner-controlled domain/delegation.'},{'file':'systemd/bughunt-oob.service','lines':[16,17],'meaning':'HTTP IP origin and port-80 uvicorn command.'}]
oob={'schema_version':1,'at':NOW,'task_id':'T-20261105-ccb361','read_only':True,'no_target_or_callback_request_sent':True,'existing_runtime':{'service_state':services['bughunt-oob.service'],'public_origin':base,'origin_scheme':parsed.scheme,'origin_hostname':parsed.hostname,'origin_is_ip_literal':is_ip,'selected_nonsecret_process_configuration':effective_oob,'installed_unit':{'path':str(unit),'sha256':hashlib.sha256(unit.read_bytes()).hexdigest(),'nonsecret_lines':unitlines},'selected_nonsecret_cli_configuration':configvalues},'correlation':{'unique_http_path_token':True,'callback_shape':base+'/h/<redacted-random-token>','unique_hostname_per_test':False,'dns_observable_per_test':False,'tls_observable_per_test':False,'configured_protocol':'http','configured_listener_port':80,'token_ttl_hours':24,'token_protocol_field':'http','event_fields':['event_id','task_id','candidate_id','target','endpoint','parameter','input_location','protocol','method','source_ip','source_external','received_at','evidence_path','report_log_written'],'interpretation':'Current IP-literal HTTP path capability correlates received HTTP requests only. It creates no per-test hostname and cannot correlate DNS resolution or TLS handshakes. A missing HTTP event says nothing about DNS resolution or upstream network activity.'},'controlled_domain_and_dns_configuration':{'owner_controlled_domain':'NOT_CONFIGURED_IN_INSPECTED_OOB_CODE_UNIT_AND_SELECTED_CONFIG','domain_name':None,'dns_delegation':'NOT_CONFIGURED_IN_INSPECTED_OOB_SURFACE; external ownership/delegation UNKNOWN','authoritative_query_observation':'ABSENT_FROM_INSPECTED_RECEIVER_CODE_AND_EVENT_SCHEMA','wildcard_or_per_test_hostname_generation':'ABSENT_FROM_INSPECTED_RECEIVER_CODE','tls_certificate_or_sni_collection':'ABSENT_FROM_INSPECTED_RECEIVER_CODE_AND_UNIT','external_infrastructure_ownership':'UNKNOWN; no DNS lookup, domain API, registrar, or remote observation performed','requirements_for_dns_correlation':['An explicitly owner-controlled domain/zone','Verified delegation or observable authoritative DNS logs under operator control','Unique per-test hostname labels mapped to Task/Candidate','Authoritative query collection and timestamped evidence','For TLS correlation, an owned TLS endpoint and handshake/SNI evidence with per-test labels']},'http_infrastructure_acceptance_from_existing_mongo':{'predicate':'completed oob-infrastructure-self-test task AND matching source_external=true AND report_log_written=true event','passed':bool(selftest_event),'completed_selftest_tasks':selftests,'latest_qualifying_event':selftest_event,'event_protocol_counts':event_protocol_counts,'limitation':'Historical HTTP self-test acceptance is not fresh live verification and does not establish DNS/TLS readiness.'},'source_references':refs,'scope_of_inspection':['bughunt/oob_receiver.py','agents/WATCH_SSRF.md','systemd/bughunt-oob.service','/etc/systemd/system/bughunt-oob.service','selected nonsecret OOB config keys through config.get','selected OOB public origin key in running service environment','read-only oob task/event aggregate projections'],'secrets_policy':'No Vault files, credentials, callback tokens/digests, cookie/session data, or environment dump exported.'}
for name,payload in [('completion-runtime-before.json',runtime),('completion-oob-readiness.json',oob)]:
 path=OUT/name;path.write_text(json.dumps(payload,indent=2,ensure_ascii=False,default=serial)+'\n');path.chmod(0o640)
print(json.dumps({'at':NOW,'task_status':(task or {}).get('status'),'role_count':len(roles),'worker_limit':config.get_int('BUGHUNT_MAX_RUNNING',2),'active_count':len(active),'resource_dispatch_ceiling':(resource.get('value') or {}).get('dispatch_ceiling'),'openbot_memory_current':(resource.get('value') or {}).get('openbot_memory_current'),'last_tick':db.get_state('last_tick_at'),'natural_ticks_recorded':len(ticks),'digicert_cooldown':cooldowns,'oob_origin':base,'oob_selftest_accepted':bool(selftest_event),'oob_protocols':event_protocol_counts,'outputs':[str(OUT/'completion-runtime-before.json'),str(OUT/'completion-oob-readiness.json')]},default=serial))
