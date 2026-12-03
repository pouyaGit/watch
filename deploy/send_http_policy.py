"""Send the owner-requested HTTP/WAF policy update to existing OpenBot agents."""
import json
from pathlib import Path
import sys
sys.path.insert(0,'/opt/watch/bug-hunters')
from bughunt import openbot, db, tick

message='''Operator policy update. Read /opt/watch/bug-hunters/agents/HTTP_WAF_POLICY.md before your next existing TASK. The default Observe UA is centrally curl/8.5.0 on explicitly recorded Requests transport; --ua-profile browser|native is fixed, and --compare-ua is one permitted compatibility comparison only, never a retry after WAF/CAPTCHA/429. Native browser UA belongs to its Browser Context; do not modify Vault, sessions or private profiles. bb intel observe records UA, timestamps, every redirect, block signals and actual request count. WAF evidence means BLOCKED_WAF, not TESTED_NEGATIVE; unknown 403 means ACCESS_DENIED_UNCLASSIFIED. Stop results need stop_reason/observed_behavior/test_coverage/confidence + real evidence; omit unsent baseline/test. Successful HTTP/discovery needs the full eight fields and real evidence (DISCOVERY_COMPLETE for discovery). Non-HTTP work uses output_reference instead of fake HTTP requests. CLI now returns actual stored status. Cite one applicable Research policy rule in the next task result. Coordinator: respect cooldowns, continue other in-scope unauthenticated work, maximum two hunting workers; summarize review backlog once. This message authorizes no target traffic or new task by itself.'''

if __name__=='__main__':
    deliveries=[]
    for role,agent in openbot.mapping().items():
        if role=='WATCH_SECURITY_RESEARCH': continue
        sent=openbot.send_message(agent['agent_id'],message,client_message_id='operator-http-waf-policy-20261103-v2:'+role)
        deliveries.append({'role':role,'delivery_id':tick.delivery_id_from(sent),'error':sent.get('error')})
    path=Path('/opt/watch/reports/bug-hunters/http-policy-deliveries-20261103.json')
    path.write_text(json.dumps({'at':db.iso(),'deliveries':deliveries},indent=2)+'\n')
    path.chmod(0o640)
    print(json.dumps(deliveries))
