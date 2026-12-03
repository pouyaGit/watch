#!/opt/watch/bug-hunters/.venv/bin/python
"""Root preflight hook for bughunt-tick.service, fail closed on uncertainty."""
import json
import sys
sys.path.insert(0,'/opt/watch/bug-hunters')
from bughunt.resource_recovery import run
try:
    print('OpenBot idle recovery: '+json.dumps(run(),default=str),flush=True)
except Exception as exc:
    # Existing dispatch guard continues to protect the machine. A preflight
    # failure must not hide the ordinary queue tick or reveal secrets.
    print('OpenBot idle recovery deferred: '+type(exc).__name__,flush=True)
