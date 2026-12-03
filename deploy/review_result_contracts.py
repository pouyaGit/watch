"""Flag legacy invalid completions for review; preserve results and evidence."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys
sys.path.insert(0,'/opt/watch/bug-hunters')
from bughunt import db, coverage

def run(apply=False):
    rows=[]
    for task in db.tasks().find({'status':'completed','test_mode':{'$ne':True},
                               'category':{'$nin':['AUTH_LOGIN','VALIDATION']}}):
        result=task.get('result') or {}; details=result.get('details') or {}
        audit=coverage.audit_evidence(result.get('evidence') or [],details)
        conclusion=coverage.conclusion_for(task,status='completed',summary=result.get('summary') or '',audit=audit,details=details)
        contract=coverage.completion_contract(task,details,audit,conclusion)
        if contract['complete']: continue
        rows.append({'task_id':task['task_id'],'previous_status':task['status'],
                     'previous_updated_at':task.get('updated_at'),'contract':contract})
    if apply and rows:
        backup=Path('/opt/watch/reports/bug-hunters')/f'result-review-backup-{db.utcnow():%Y%m%dT%H%M%S%f}.json'
        backup.write_text(json.dumps(rows,ensure_ascii=False,indent=2,default=str)+'\n')
        backup.chmod(0o640)
        for row in rows:
            changed=db.tasks().update_one({'task_id':row['task_id'],'status':'completed'},
                {'$set':{'status':'needs_review','completion_review':{**row['contract'],'at':db.utcnow(),
                'reason':'legacy_result_contract_incomplete','backup_path':str(backup)}}})
            if changed.modified_count: db.event(row['task_id'],'completion_review_required',row['contract'],actor='operator-audit')
    return {'count':len(rows),'applied':apply,'rows':rows}

if __name__=='__main__':
    p=argparse.ArgumentParser(); p.add_argument('--apply',action='store_true'); args=p.parse_args()
    print(json.dumps(run(args.apply),ensure_ascii=False,default=str))
