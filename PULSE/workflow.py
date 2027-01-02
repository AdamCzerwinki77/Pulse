"""Local Pulse workflow and Windows desktop reminders."""
import datetime as dt
import json
import re
import sqlite3
import subprocess
import threading
import time

import logging
import uuid
import matcher
import notify

STATES = ('New','Investigating','Patch pending','Resolved','Not affected','Accepted risk')
lock = threading.Lock()

def install(c):
    c.executescript('''
    CREATE TABLE IF NOT EXISTS trend(id TEXT, day TEXT, score REAL, PRIMARY KEY(id,day));
    CREATE TABLE IF NOT EXISTS cases(id TEXT PRIMARY KEY, payload TEXT);
    CREATE TABLE IF NOT EXISTS preferences(name TEXT PRIMARY KEY, payload TEXT);
    ''')
    c.execute("""INSERT OR IGNORE INTO trend SELECT e.id,s.stamp,e.probability
                 FROM epss e JOIN status s ON s.src='FIRST EPSS' WHERE length(s.stamp)=10""")

def read(c,table,key,default):
    query={'cases':'SELECT payload FROM cases WHERE id=?','preferences':'SELECT payload FROM preferences WHERE name=?'}[table]
    row=c.execute(query,(key,)).fetchone()
    return json.loads(row[0]) if row else default

def put(c,key,value):
    c.execute('INSERT OR REPLACE INTO preferences VALUES(?,?)',(key,json.dumps(value)))

def report_state(value):
    code,fix,score=value['code'],value['fix'],value['score']
    if (not isinstance(code,list) or len(code)>20 or not all(isinstance(t,str) and len(t)<=100 for t in code)
            or not isinstance(fix,str) or len(fix)>4000 or isinstance(score,bool)
            or not (score is None or isinstance(score,(int,float)) and 0<=score<=10)):
        raise ValueError('Invalid report')
    return dict(kev=bool(value['kev']),exploited=bool(value['exploited']),vcKev=bool(value['vcKev']),code=code,fix=fix,score=score)

def edit(c,body,feed=None):
    key=body['id']
    if not re.fullmatch(r'CVE-\d{4}-\d{4,}',key) or not (feed or c).execute('SELECT 1 FROM items WHERE id=?',(key,)).fetchone():
        raise ValueError('Unknown CVE')
    c.execute('BEGIN IMMEDIATE')
    state=read(c,'cases',key,{'stage':'New','pinned':False,'jira':'','log':[]})
    changes=[]
    if 'pinned' in body:
        state['pinned']=bool(body['pinned'])
        changes.append('Bookmarked' if state['pinned'] else 'Bookmark removed')
    if 'stage' in body:
        stage=body['stage']
        note=body.get('note','').strip()
        jira=body.get('jira','').strip()
        if stage not in STATES or len(note)>4000 or len(jira)>1024 or (jira and not re.fullmatch(r'https://[^\s]+',jira)):
            raise ValueError('Invalid status, note or HTTPS ticket URL')
        if state['stage']!=stage:
            changes.append(state['stage']+' → '+stage)
            state['stage']=stage
        if jira!=state['jira']:
            changes.append('Ticket updated' if jira else 'Ticket removed')
            state['jira']=jira
        if note: changes.append(note)
    if 'reported' in body:
        # What was known when the CVE was reported: the page compares it to show later changes.
        if body['reported'] is None:
            if state.pop('reported',None): changes.append('Report mark removed')
        else:
            seen=report_state(body['reported'])
            old=state.get('reported')
            if not old or old['seen']!=seen:
                changes.append('Marked as reported' if not old else 'Report updated')
                state['reported']={'at':int(time.time()*1000),'seen':seen}
    if 'external' in body:
        # When another channel (Defender, SOCRadar, CERT Polska) reported this CVE: used for lead time.
        ext=body['external']
        source=str(ext.get('source',''))
        if source not in ('Microsoft Defender','SOCRadar','CERT Polska','Other'): raise ValueError('Unknown source')
        at=ext.get('at')
        external=state.setdefault('external',{})
        if at is None:
            if external.pop(source,None) is not None: changes.append('Removed: reported by '+source)
        else:
            at=int(at)
            if not 1_500_000_000_000<at<int(time.time()*1000)+86400000: raise ValueError('Invalid time')
            external[source]=at
            changes.append('Reported by '+source+' · '+dt.datetime.fromtimestamp(at/1000).strftime('%Y-%m-%d %H:%M'))
    if changes:
        state['log'].append([int(time.time()*1000),'\n'.join(changes)])
        c.execute('INSERT OR REPLACE INTO cases VALUES(?,?)',(key,json.dumps(state)))
    return state

def enrich(c,items,private=None):
    for key,day,score in c.execute("SELECT id,day,score FROM trend WHERE day>=date((SELECT max(day) FROM trend),'-29 days') ORDER BY id,day"):
        if key in items: items[key].setdefault('trend',[]).append((day,score))
    if private is not None: c=private
    for key,payload in c.execute('SELECT id,payload FROM cases'):
        if key in items: items[key]['work']=json.loads(payload)
    return read(c,'preferences','alerts',{'enabled':False})

import sys
from pathlib import Path
open_tab=threading.Condition()
open_request=dict(hash=None)

def ask_open_tab(target,wait=3):
    """Offer a clicked alert to the PULSE tab in front. True when the tab has taken it."""
    if not re.fullmatch(r'#(?:alert-group=[a-f0-9]{32}|cve=CVE-[0-9]{4}-[0-9]{4,})',str(target)): return False
    with open_tab:
        open_request['hash']=target
        taken=open_tab.wait_for(lambda: open_request['hash']!=target,wait)
        if not taken: open_request['hash']=None
        return taken

def take_open_tab():
    with open_tab:
        target,open_request['hash']=open_request['hash'],None
        open_tab.notify_all()
        return target

slots=set()
slot_lock=threading.Lock()

def banner(payload):
    with slot_lock:
        slot=next((i for i in range(3) if i not in slots),None)
        if slot is None: raise OSError('Too many open alerts')
        slots.add(slot)
    ready=threading.Event()
    outcome={}
    def worker():
        try:
            with subprocess.Popen([sys.executable,'-B',str(Path(__file__).with_name('banner.py'))],
                                  stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                                  creationflags=subprocess.CREATE_NO_WINDOW) as proc:
                proc.stdin.write((json.dumps(dict(payload,slot=slot))+'\n').encode())
                proc.stdin.flush()
                result=proc.stdout.readline()
                if result: outcome.update(json.loads(result))
                else: outcome['error']=proc.stderr.read().decode(errors='replace')[-350:]
                ready.set()
                for line in proc.stdout:
                    answer=ask_open_tab(json.loads(line).get('open'))
                    proc.stdin.write(b'1\n' if answer else b'0\n')
                    proc.stdin.flush()
                proc.wait()
        except (OSError,ValueError) as e:
            logging.getLogger('pulse').warning('banner %r',e)
        finally:
            ready.set()
            with slot_lock: slots.discard(slot)
    threading.Thread(target=worker,daemon=True).start()
    if not ready.wait(9):
        # Slow to start, for example while it is being scanned. It will still appear, so
        # calling this a failure would show the same alert again after every check.
        logging.getLogger('pulse').warning('banner slow to start')
        return {'visible':True,'slow':True}
    if not outcome.get('visible'):
        raise OSError(outcome.get('error','Desktop banner unavailable'))
    return outcome

def short(value,n):
    s=' '.join(str(value).split())
    return s if len(s)<=n else s[:n-1].rstrip()+'…'

def summary(x,count):
    extra=f'  (+{count-1} more)' if count>1 else ''
    if x.get('news'):
        link=next((u for u in x.get('links',{}).values() if str(u).startswith('https://')),'')
        source=next(iter(x.get('links',{})),'News')
        return dict(kind='NEWS · '+short(source,24).upper()+extra,title=short(', '.join(x.get('newsHit') or [])[:60] or 'Security news',60),
                    message=short(x.get('title') or x.get('desc') or 'Security news',110),urgent=True,url=link)
    reason='CISA KEV' if x.get('kev') else 'Exploited · vendor' if x.get('exploited') else 'VulnCheck KEV' if x.get('vcKev') else 'Public exploit' if x.get('exploitCode') else 'Critical' if (x.get('score') or 0)>=9 else 'High EPSS' if (x.get('epss') or 0)>=.5 else 'Watchlist' if x.get('matched') else 'Bookmark update'
    score=' · CVSS '+str(x['score']) if x.get('score') is not None else ''
    if x.get('epss') is not None: score+=f" · EPSS {x['epss']:.1%}"
    return dict(cve=x['id'],kind=reason.upper()+extra,title=x['id']+' · '+short(x.get('product') or 'Security update',36),
                message=short(x.get('title') or x.get('desc') or reason,95)+score,urgent=reason!='Bookmark update')

FORMAT_KEY,FORMAT='__format','2.11-rev2'
TRIES_KEY,TRIES,RETRY='__tries',3,240  # failed deliveries: {id: [tries, time of the last one]}

def grouped_alert(c, top, entries):
    payload=summary(top,len(entries))
    if len(entries)==1:
        return payload
    group=uuid.uuid4().hex
    articles=[]
    for x in sorted(entries,key=lambda r:r.get('date') or '',reverse=True):
        source,url=next(iter(x.get('links',{}).items()),('',''))
        articles.append(dict(title=x.get('title') or x['id'],source=source,url=url,
                             date=x.get('date'),cve=None if x.get('news') else x['id']))
    put(c,'alert-group:'+group,articles)
    c.commit()
    payload.update(group=group,groupCount=len(entries),kind='PULSE · Grouped alert',
                   title=f'{len(entries)} articles' if all(x.get('news') for x in entries) else f'{len(entries)} updates')
    return payload

def alert_cycle(db,snapshot,body,deliver=notify.deliver):
    """Compare the current records with the profile baseline and show one banner.

    Matching runs here, on the server, with the watchlist the browser last saved,
    so banners keep working while the PULSE tab is closed or asleep."""
    profile=body.get('profile','')
    if not re.fullmatch(r'[a-f0-9-]{36}',profile): raise ValueError('Invalid profile')
    config_key='alerts:'+profile
    baseline_key='baseline:'+profile
    watch_key='watchlist:'+profile
    settings=None if body.get('check') else {'enabled':bool(body['enabled']),'news':bool(body.get('news',True))}
    with lock, db() as c:
        earlier=None
        if isinstance(body.get('watchlist'),dict):
            saved=body['watchlist']
            if len(json.dumps(saved))>1500000: raise ValueError('Watchlist too large')
            earlier=matcher.Watchlist(read(c,'preferences',watch_key,None))
            # A tab opened before the rules changed still sends the old ones. Taking them would
            # announce the same entries again every time two tabs take turns. Releases up to
            # 2.21 send no stamp, so their checks cannot tell which rules are newer.
            stored,at=read(c,'preferences',watch_key,None),body.get('watchlistAt')
            if type(at) is not int: at=-1 if settings is None else 0
            if not stored or at>=(stored.get('at') or 0):
                put(c,watch_key,{'rules':saved.get('rules') or {},'muted':saved.get('muted') or [],'at':max(at,0)})
        watch=matcher.Watchlist(read(c,'preferences',watch_key,None))
        previous=read(c,'preferences',config_key,{'enabled':True})
        config=previous if settings is None else settings
        if 'newsPreferences' in previous:
            config['newsPreferences']=previous['newsPreferences']
        if settings is not None and 'newsPreferences' in body:
            config['newsPreferences']=matcher.news_preferences(body['newsPreferences'])
        config.setdefault('news',True)
        if not config['enabled']:
            if settings is not None: put(c,config_key,config)
            return config
        old=read(c,'preferences',baseline_key,None) or {}
        # A new release can change how records are fingerprinted: start a fresh baseline
        # silently instead of announcing every tracked CVE as updated.
        first=old.get(FORMAT_KEY)!=FORMAT
        current={FORMAT_KEY:FORMAT}
        changed,fresh=[],set()
        now=time.time()
        tries=old.get(TRIES_KEY) or {}
        def undo(key):
            if key in old: current[key]=old[key]
            else: current.pop(key,None)
        def waiting(key):
            # A few open tabs can check many times a minute. Give the desktop time to recover.
            if settings is not None or now-tries.get(key,[0,0])[1]>=RETRY: return False
            undo(key)
            return True
        for x in snapshot()['items']:
            key=x['id']
            # An announced entry stays known when it stops matching, so it is not new when it returns.
            if key in old and (old[key]==['news'] or old[key][3]): current[key]=old[key]
            if x.get('news'):
                if not config['news']: continue
                hit=matcher.news_hit(x,watch,preferences=config.get('newsPreferences'))
                if not hit: continue
                x['newsHit']=hit
                current[key]=['news']
                if key not in old and not waiting(key): changed.append(x)
                continue
            direct,blocked,_=matcher.classify(x,watch)
            x['matched']=direct
            hot=matcher.urgent(x)
            pin=x.get('work',{}).get('pinned',False)
            if (pin and blocked) or not (pin or direct): continue
            prev=old.get(key)
            if prev==['news']: prev=None
            # Announced once stays announced, also for a bookmark that is below the threshold for a while.
            current[key]=[x['rev'],hot,x.get('epss'),direct or bool(prev and prev[3])]
            if body.get('saveNews') and earlier:
                was,held,_=matcher.classify(x,earlier)
                if not was and not (pin and not held): fresh.add(key)
            if (direct and (not prev or not prev[3])) or (prev and (prev[:2]!=current[key][:2] or
                  (prev[2] is not None and x.get('epss') is not None and x['epss']-prev[2]>=.09999999))):
                if not waiting(key): changed.append(x)
        if settings is not None and previous.get('enabled') and body.get('saveNews') and not first:
            # Saving alert preferences must not acknowledge pending CVE changes. Entries
            # that only the new rules cover start from now and are not announced.
            current={**{k:v for k,v in old.items() if v!=['news']},
                     **{k:v for k,v in current.items() if v==['news'] or k in fresh}}
        pending={k:v for k,v in tries.items() if k not in {x['id'] for x in changed} and now-v[1]<RETRY}
        if pending and settings is None: current[TRIES_KEY]=pending
        if changed and settings is None and not first:
            # Saved before anything is shown: a later error must not repeat a visible alert.
            put(c,baseline_key,current)
            c.commit()
            failed=False
            incidents=[x for x in changed if x.get('news')]
            others=[x for x in changed if not x.get('news')]
            for entries in (incidents,others):
                if not entries: continue
                if entries is incidents: top=max(entries,key=lambda x:matcher.published(x))
                else: top=max(entries,key=lambda x:(bool(x.get('kev') or x.get('exploited') or x.get('vcKev')),bool(x.get('exploitCode')),x.get('score') or 0,x.get('epss') or 0))
                try: deliver(db,grouped_alert(c,top,entries),banner)
                except (OSError,subprocess.SubprocessError,sqlite3.Error) as e:
                    logging.getLogger('pulse').warning('alert not shown %r',e)
                    c.rollback()
                    failed=True
                    for x in entries:
                        count=tries.get(x['id'],[0,0])[0]+1
                        if count<TRIES:
                            undo(x['id'])
                            pending[x['id']]=[count,now]
            if failed:
                current.pop(TRIES_KEY,None)
                if pending: current[TRIES_KEY]=pending
                config['error']='Windows notification delivery failed'
                put(c,baseline_key,current)
                put(c,config_key,config)
                return config
        if first or old!=current: put(c,baseline_key,current)
        if settings is not None or config.pop('error',None): put(c,config_key,config)
        return config

def background(db,snapshot):
    """Run the alert check for every enabled profile after a feed sync."""
    with db() as c:
        profiles=[(name[7:],json.loads(payload)) for name,payload in c.execute("SELECT name,payload FROM preferences WHERE name LIKE 'alerts:%'")]
    for profile,config in profiles:
        if not config.get('enabled'): continue
        try: alert_cycle(db,snapshot,{'profile':profile,'check':True})
        except (ValueError,TypeError,KeyError,OSError) as e:
            logging.getLogger('pulse').warning('alerts %s %r',profile[:8],e)

def configure(body,db,snapshot,deliver=notify.deliver):
    if body.get('test'):
        return deliver(db,dict(kind='TEST  ·  EXAMPLE',title='CVE-XXXX-0001 · FortiOS',message='Example only · Authentication bypass · CVSS 9.8 · CISA KEV',urgent=True),banner)
    return alert_cycle(db,snapshot,body,deliver)

