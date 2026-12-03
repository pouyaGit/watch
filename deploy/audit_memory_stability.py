"""Bounded read-only memory sampling. Does not kill, restart or reclaim."""
from __future__ import annotations
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import time

CGROUPS={
    'openbot':'/sys/fs/cgroup/system.slice/openbot.service',
    'broker':'/sys/fs/cgroup/system.slice/bughunt-broker.service',
    'recon_heavy':'/sys/fs/cgroup/watch.slice/watch-heavy.slice/watch-heavy.service',
    'recon_param':'/sys/fs/cgroup/watch.slice/watch-param.slice/watch-param.service',
}

def sample():
    mem={k:int(v) for k,v in re.findall(r'^(\w+):\s+(\d+) kB',Path('/proc/meminfo').read_text(),re.M)}
    counters={k:int(v) for k,v in (line.split() for line in Path('/proc/vmstat').read_text().splitlines()) if k in ('pswpin','pswpout','oom_kill')}
    processes=[]
    for directory in Path('/proc').iterdir():
        if not directory.name.isdigit():continue
        try:
            status=directory.joinpath('status').read_text()
            rss=re.search(r'^VmRSS:\s+(\d+)',status,re.M)
            if not rss:continue
            processes.append({'pid':int(directory.name),
                'ppid':int(re.search(r'^PPid:\s+(\d+)',status,re.M).group(1)),
                'name':re.search(r'^Name:\s+(.+)',status,re.M).group(1),
                'rss_kib':int(rss.group(1)),
                'swap_kib':int((re.search(r'^VmSwap:\s+(\d+)',status,re.M) or [None,0])[1])})
        except (OSError,AttributeError):continue
    groups={}
    for name,base in CGROUPS.items():
        groups[name]={}
        for field in ('memory.current','memory.peak','memory.swap.current','memory.high','memory.max','memory.events','memory.pressure','pids.current'):
            try:groups[name][field]=Path(base,field).read_text().strip()
            except OSError:pass
    return {'at':datetime.now(timezone.utc).isoformat(),
        'mem_available_kib':mem['MemAvailable'],'mem_total_kib':mem['MemTotal'],
        'swap_used_kib':mem['SwapTotal']-mem['SwapFree'],
        'loadavg':Path('/proc/loadavg').read_text().strip(),
        'pressure':{k:Path('/proc/pressure',k).read_text().strip() for k in ('memory','cpu','io')},
        'counters':counters,'cgroups':groups,'process_count':len(processes),
        'top_processes':sorted(processes,key=lambda p:p['rss_kib'],reverse=True)[:20],
        'browser_processes':sum(p['name'] in ('chrome','openbot') for p in processes)}

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--samples',type=int,default=3)
    parser.add_argument('--interval',type=float,default=5);parser.add_argument('--output',required=True)
    args=parser.parse_args();rows=[]
    for i in range(max(1,min(10,args.samples))):
        if i:time.sleep(max(0,min(10,args.interval)))
        rows.append(sample())
    path=Path(args.output);path.write_text(json.dumps(rows,indent=2)+'\n');path.chmod(0o640)
    print(json.dumps({'output':str(path),'samples':len(rows),'first':{k:rows[0][k] for k in ('at','mem_available_kib','swap_used_kib','counters')},'last':{k:rows[-1][k] for k in ('at','mem_available_kib','swap_used_kib','counters')}}))
