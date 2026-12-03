"""Isolated metadata seam for native/sequence tests; never selects a production DB."""
import copy
from types import SimpleNamespace

MISSING = object()

def field(doc, key):
    value=doc
    for bit in key.split('.'):
        if not isinstance(value,dict) or bit not in value:return MISSING
        value=value[bit]
    return value

def put(doc,key,value):
    bits=key.split('.');target=doc
    for bit in bits[:-1]:target=target.setdefault(bit,{})
    target[bits[-1]]=copy.deepcopy(value)

class Store:
    def __init__(self,*docs):self.docs=[copy.deepcopy(d) for d in docs]
    def matches(self,doc,query):
        for key,expected in query.items():
            if key=='$or':
                if not any(self.matches(doc,part) for part in (expected or [])):return False
                continue
            actual=field(doc,key)
            if isinstance(expected,dict):
                for op,value in expected.items():
                    if op=='$exists' and (actual is not MISSING)!=value:return False
                    if op=='$ne' and actual is not MISSING and actual==value:return False
                    if op=='$gte' and (actual is MISSING or actual<value):return False
                    if op=='$lte' and (actual is MISSING or actual>value):return False
                    if op=='$gt' and (actual is MISSING or actual<=value):return False
                    if op=='$lt' and (actual is MISSING or actual>=value):return False
                    if op=='$in' and (actual is MISSING or actual not in value):return False
                    if op=='$nin' and (actual is not MISSING and actual in value):return False
            elif expected is None:
                if actual is not MISSING and actual is not None:return False
            elif actual is MISSING or actual!=expected:return False
        return True
    def find_one(self,query):return next((copy.deepcopy(d) for d in self.docs if self.matches(d,query)),None)
    def update_one(self,query,update,upsert=False):
        doc=next((d for d in self.docs if self.matches(d,query)),None)
        if doc is None:
            if not upsert:return SimpleNamespace(modified_count=0)
            doc={k:v for k,v in query.items() if not isinstance(v,dict)};self.docs.append(doc)
        before=copy.deepcopy(doc)
        for k,v in update.get('$set',{}).items():put(doc,k,v)
        for k,v in update.get('$setOnInsert',{}).items():
            if field(doc,k) is MISSING:put(doc,k,v)
        for k,v in update.get('$inc',{}).items():
            old=field(doc,k);put(doc,k,(0 if old is MISSING else old)+v)
        for k,v in update.get('$push',{}).items():
            old=field(doc,k);old=[] if old is MISSING else old
            if isinstance(v,dict) and '$each' in v:old+=copy.deepcopy(v['$each']);old=old[v.get('$slice',-len(old)):]
            else:old.append(copy.deepcopy(v))
            put(doc,k,old)
        for k in update.get('$unset',{}):doc.pop(k,None)
        return SimpleNamespace(modified_count=int(doc!=before))
    def find(self,query=None,*args,**kwargs):
        rows=[copy.deepcopy(d) for d in self.docs
              if query is None or self.matches(d,query)]
        return _Cursor(rows)


class _Cursor:
    def __init__(self,rows):self.rows=rows
    def sort(self,key,direction=1):
        self.rows.sort(key=lambda d:field(d,key) if field(d,key) is not MISSING else None,
                       reverse=direction<0)
        return self
    def limit(self,n):self.rows=self.rows[:n];return self
    def __iter__(self):return iter(self.rows)
