"""Preview public CVE messages. A send requires a short-lived, single-use preview."""
import json
import os
import re
import secrets
import threading
import time
from urllib.parse import urlsplit
from urllib.request import build_opener, HTTPRedirectHandler, Request

import outlook_draft

_pending={}
_lock=threading.Lock()


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None


def destination():
    endpoint=os.environ.get('PULSE_TEAMS_WORKFLOW_URL','').strip()
    label=os.environ.get('PULSE_TEAMS_DESTINATION','').strip()
    if not endpoint or not label:
        return None
    parts=urlsplit(endpoint)
    if (parts.scheme!='https' or parts.port not in (443,None) or parts.username is not None
            or not (parts.hostname or '').endswith(('.environment.api.powerplatform.com','.logic.azure.com'))
            or '/workflows/' not in parts.path or '/triggers/' not in parts.path or not parts.path.endswith('/invoke')):
        return None
    return endpoint,label


def public_record(key,snapshot):
    if not re.fullmatch(r'CVE-\d{4}-\d{4,}',key):
        raise ValueError('Invalid CVE')
    x=next((v for v in snapshot()['items'] if v['id']==key and not v.get('news')),None)
    if not x:
        raise ValueError('Unknown CVE')
    try:
        record=outlook_draft.detail(key)
    except (OSError,ValueError,TypeError):
        record={}
    return x,record


def preview(key,snapshot):
    x,record=public_record(key,snapshot)
    try:
        draft=outlook_draft.compose(x,record)
    except (ValueError,TypeError,AttributeError,KeyError,IndexError):
        draft=outlook_draft.compose(x,{})
    headline=draft['subject']
    body=draft['body'].split('\r\n\r\n',1)[-1].replace('\r\n','\n')
    result={'text':headline+'\n\n'+body}
    target=destination()
    if target and len(result['text'].encode())<12000:
        token=secrets.token_urlsafe(32)
        now=time.monotonic()
        with _lock:
            for k in list(_pending):
                if _pending[k][0]<=now: _pending.pop(k)
            if len(_pending)>=50: _pending.pop(next(iter(_pending)))
            _pending[token]=(now+300,target,headline,body)
        result.update(token=token,label=target[1])
    return result


def card(title,body):
    rows=[{'type':'TextBlock','text':title,'weight':'Bolder','size':'Medium','wrap':True}]
    for part in body.split('\n\n'):
        rows.append({'type':'TextBlock','text':part,'wrap':True})
    return {'type':'message','attachments':[{'contentType':'application/vnd.microsoft.card.adaptive',
        'contentUrl':None,'content':{'type':'AdaptiveCard','version':'1.4','body':rows}}]}


def send(token):
    with _lock:
        item=_pending.pop(token,None)
    if not item or item[0]<=time.monotonic() or item[1]!=destination():
        raise ValueError('Preview expired')
    _,(url,_),title,body=item
    payload=json.dumps(card(title,body),ensure_ascii=False).encode()
    request=Request(url,data=payload,headers={'Content-Type':'application/json'})
    try:
        with build_opener(NoRedirect()).open(request,timeout=10) as response:
            return {'accepted':200<=response.status<300}
    except (OSError,ValueError):
        return {'accepted':False}


def exposure_details(record,x):
    context=record.get('context')
    sentence=context.get('sentence') if isinstance(context,dict) else None
    exposure=record.get('exposure')
    result={}
    for field,text in [('exposure',exposure),('context',sentence)]:
        if isinstance(text,str) and text.strip().lower() not in ('','unknown','unclear','null','none','n/a'):
            result[field]=outlook_draft.clean(text,500)
    scores=record.get('scores') or []
    if isinstance(scores,dict): scores=[scores]
    if not isinstance(scores,list): scores=[]
    candidates=[s for s in scores if isinstance(s,dict) and isinstance(s.get('vector'),str)
                and s['vector'].startswith(('CVSS:4.0/','CVSS:3.1/','CVSS:3.0/'))]
    if candidates:
        score=next((s for s in candidates if s.get('cvss')==x.get('score')),candidates[0])
        result['vector']=score['vector'][:500]
        result['vectorScore']=score.get('cvss')
    return result


def versions(key,snapshot):
    x,record=public_record(key,snapshot)
    details=exposure_details(record,x)
    results=[]
    for product in record.get('affected') or []:
        if not isinstance(product,dict):continue
        ranges=[]
        for r in product.get('ranges') or []:
            if not isinstance(r,dict):continue
            label=outlook_draft.range_text(r)
            if not label:continue
            row={}
            for field,bound in [('introduced','versionStartIncluding'),('fixed','versionEndExcluding'),('lastAffected','versionEndIncluding')]:
                v=outlook_draft.version(r.get(field))
                if v and not (v=='0' and field=='introduced'): row[bound]=v
            lower=row.get('versionStartIncluding')
            before=row.get('versionEndExcluding')
            through=row.get('versionEndIncluding')
            if not (before or through): continue
            row['label']=('Version '+through if through and lower==through else
                          (('From '+lower+' · ') if lower else '')+('Earlier than '+before if before else 'Through '+through+' inclusive'))
            ranges.append(row)
        if ranges:
            results.append({'product':outlook_draft.clean(product.get('product')),'ranges':ranges})
    return {'products':results,'available':bool(record),**details}

