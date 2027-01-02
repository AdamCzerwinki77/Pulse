import datetime as dt, json, sqlite3, threading, time, webbrowser, sys, re, html
import csv, gzip, hashlib, io, os, signal
import workflow, subprocess, outlook_draft, teams_preview, vendors, lead, exploits, cvenow, state, notify, logging
import accounts
import defender
import inventory
import jira
import update_service
from logging.handlers import RotatingFileHandler
from pathlib import Path
from urllib.request import urlopen, Request
from urllib.parse import urlencode, urlsplit, parse_qs
from email.utils import parsedate_to_datetime
from xml.etree import ElementTree as ET
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from concurrent.futures import ThreadPoolExecutor

ROOT = Path(__file__).resolve().parent
PORT = 8765
VERSION = '2.23'
REV_FORMAT = '2'  # bump when the rev fingerprint changes; browsers carry read marks over
URL = f'http://127.0.0.1:{PORT}'
HOSTS = {f'127.0.0.1:{PORT}',f'localhost:{PORT}'}
# PULSE_DATA moves the database and logs out of the program folder (the container uses /data).
DATA = inventory.DATA
DATA.mkdir(parents=True,exist_ok=True)
DB = DATA/'pulse.sqlite'
STATE_DB = DATA/'ui_state.sqlite'  # separate file: saving a read mark must not look like new feed data
# PULSE_BIND=0.0.0.0 only inside a container, where Docker publishes the port to 127.0.0.1 alone.
BIND = os.environ.get('PULSE_BIND','127.0.0.1')
log = logging.getLogger('pulse')
def setup_logging():
    log.setLevel(logging.INFO)
    form = logging.Formatter('%(asctime)s %(levelname)s %(message)s','%Y-%m-%d %H:%M:%S')
    (DATA/'logs').mkdir(exist_ok=True)
    handlers = [RotatingFileHandler(DATA/'logs'/'pulse.log',maxBytes=5_000_000,backupCount=5,encoding='utf-8')]
    if sys.stdout: handlers.append(logging.StreamHandler(sys.stdout))
    for h in handlers:
        h.setFormatter(form)
        log.addHandler(h)
feeds = {'The Hacker News':'https://feeds.feedburner.com/TheHackersNews',
         'BleepingComputer':'https://www.bleepingcomputer.com/feed/',
         'Sekurak':'https://sekurak.pl/feed/', 'CERT Polska':'https://cert.pl/en/atom.xml'}
feeds.update({
    'CERT Polska PL':'https://cert.pl/atom.xml',
    'SecurityWeek':'https://www.securityweek.com/feed/',
    'Dark Reading':'https://www.darkreading.com/rss.xml',
    'Security Affairs':'https://securityaffairs.com/feed',
    'Niebezpiecznik':'https://niebezpiecznik.pl/feed/',
    'Zaufana Trzecia Strona':'https://zaufanatrzeciastrona.pl/feed/',
    'Microsoft Security':'https://www.microsoft.com/en-us/security/blog/feed/',
    'Google Threat Intelligence':'https://cloudblog.withgoogle.com/topics/threat-intelligence/rss/',
    'Unit 42':'https://unit42.paloaltonetworks.com/feed/',
    'Cisco Talos':'https://blog.talosintelligence.com/rss/',
})
EPSS = 'FIRST EPSS'
CVE_LIST = 'CVE List'
CVE_LIST_RAW = 'https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/'
NVD_KEY = os.environ.get('PULSE_NVD_API_KEY','').strip()
VULNCHECK_TOKEN = os.environ.get('PULSE_VULNCHECK_TOKEN','').strip()
CVENOW_KEY = os.environ.get('PULSE_CVENOW_KEY','').strip()
SIGNALS = (cvenow.CVE_NOW,exploits.EXPLOIT_CODE,*([exploits.VULNCHECK] if VULNCHECK_TOKEN else []))
ADVISORY_FEEDS = {k:v for k,v in inventory.advisories().items()
                  if isinstance(v,dict) and str(v.get('url','')).startswith('https://')}
VENDORS = ('Zimbra Security Advisories','MSRC','Palo Alto PSIRT','Fortinet PSIRT','Broadcom VMware',*ADVISORY_FEEDS)
sources = [CVE_LIST,*VENDORS,'NVD','CISA KEV',*SIGNALS,*feeds,EPSS]
RETIRED = "src LIKE 'X · @%'"  # sources dropped in 2.11
busy = threading.Lock()
wake = threading.Event()
def db():
    return sqlite3.connect(DB,timeout=25)
def state_db():
    return sqlite3.connect(STATE_DB,timeout=25)
def init():
    with state_db() as c: state.install(c)
    with db() as c:
        c.executescript('''CREATE TABLE IF NOT EXISTS items(src TEXT,id TEXT,data TEXT,PRIMARY KEY(src,id));
        CREATE TABLE IF NOT EXISTS epss(id TEXT PRIMARY KEY, probability REAL, percentile REAL);
        CREATE TABLE IF NOT EXISTS status(src TEXT PRIMARY KEY,stamp TEXT,ok REAL,error TEXT);''')
        workflow.install(c)
        lead.install(c)
        exploits.install(c)
        notify.install(c)
        # Retired sources: keep only the entries someone opened a case for.
        c.execute(f'DELETE FROM items WHERE ({RETIRED}) AND id NOT IN (SELECT id FROM cases)')
        for table in ('status','seen'):
            c.execute(f'DELETE FROM {table} WHERE {RETIRED}')
class Server(ThreadingHTTPServer):
    # On Windows SO_REUSEADDR lets a second server share the port, so an older PULSE
    # left running kept answering the browser. Without it Windows refuses the second bind.
    # (Elsewhere SO_REUSEADDR only allows a quick restart, never two listeners.)
    allow_reuse_address=os.name!='nt'
def iso(t):
    return dt.datetime.fromtimestamp(t,dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
def post_json(url,body):
    data=json.dumps(body).encode()
    with urlopen(Request(url,data=data,headers={'User-Agent':'PulseDesk/1.0 (local RSS reader)','Content-Type':'application/json'}),timeout=45) as f:
        return json.loads(f.read(20000000))
def get(url,raw=False,headers=None):
    with urlopen(Request(url,headers={'User-Agent':'PulseDesk/1.0 (local RSS reader)',**(headers or {})}),timeout=45) as f:
        b=f.read(64000000)
        return b if raw else json.loads(b)
def clean(s,limit=1600):
    return ' '.join(html.unescape(re.sub('<[^>]*>',' ',s or '')).split())[:limit]
def news(src):
    return parse_news(get(feeds[src],True))

def parse_news(raw,require_date=True):
    root=ET.fromstring(raw)
    for el in root.findall('.//item')+root.findall('{*}entry'):
        def val(key):
            return el.findtext('{*}'+key) or ''
        link=val('link').strip() or next((node.get('href') for node in el.findall('{*}link') if node.get('rel','alternate')=='alternate'),'')
        if not link or urlsplit(link).scheme not in ('http','https'): continue
        date=val('published') or val('updated')
        if require_date and val('pubDate'):
            date=iso(parsedate_to_datetime(val('pubDate')).timestamp())
        if (date or not require_date) and val('title'):
            yield dict(id=link,url=link,title=clean(val('title')),desc=clean(val('description') or val('summary')),date=date,news=True)
def nvd(start,end,field='pub'):
    # field='pub' returns new CVEs; field='lastMod' also returns older CVEs that NVD
    # enriched later (CVSS, CPE), which a publication window alone never revisits.
    pause=0.8 if NVD_KEY else 6.5
    headers={'apiKey':NVD_KEY} if NVD_KEY else None
    while start<end:
        stop=min(end,start+7*86400)
        offset=0
        while True:
            q=urlencode({field+'StartDate':iso(start),field+'EndDate':iso(stop),'startIndex':offset,'resultsPerPage':2000})
            data=get('https://services.nvd.nist.gov/rest/json/cves/2.0?'+q,headers=headers)
            for x in data['vulnerabilities']:
                v=x['cve']
                if v['vulnStatus']=='Rejected': continue
                key=v['id']
                desc=next((d['value'] for d in v['descriptions'] if d['lang']=='en'),key)
                metric=next((m['cvssData'] for k in ['cvssMetricV40','cvssMetricV31','cvssMetricV30','cvssMetricV2'] for m in v.get('metrics',{}).get(k,[])),{})
                score=metric.get('baseScore')
                cpes=[{k:m[k] for k in ('criteria','versionStartIncluding','versionStartExcluding','versionEndIncluding','versionEndExcluding') if k in m}
                      for config in v.get('configurations',[]) for node in config.get('nodes',[]) if not node.get('negate')
                      for m in node.get('cpeMatch',[]) if m.get('vulnerable')]
                cwe=sorted({d['value'] for w in v.get('weaknesses',[]) for d in w.get('description',[]) if d.get('value','').startswith('CWE-')})
                yield dict(id=key,cpe=cpes,cwe=cwe,date=v['published']+'Z',title=desc,desc=desc,score=score,nvdVector=metric.get('vectorString'),nvdScore=score,url='https://nvd.nist.gov/vuln/detail/'+key)
            offset+=len(data['vulnerabilities'])
            if offset>=data['totalResults']: break
            if not data['vulnerabilities']: raise ValueError('Incomplete NVD page')
            time.sleep(pause)
        start=stop
        if start<end: time.sleep(pause)
def cve5(record):
    """Map a CVE JSON 5 record (CVE List) to a PULSE item."""
    meta=record['cveMetadata']
    key=meta['cveId']
    if meta.get('state')=='REJECTED': return dict(id=key,removed=True)
    containers=record.get('containers',{})
    cna=containers.get('cna',{})
    desc=next((d['value'] for d in cna.get('descriptions',[]) if str(d.get('lang','')).startswith('en')),key)
    score=vector=None
    for container in [cna,*containers.get('adp',[])]:
        for m in container.get('metrics',[]):
            for k in ('cvssV4_0','cvssV3_1','cvssV3_0'):
                if k in m and score is None:
                    score,vector=m[k].get('baseScore'),m[k].get('vectorString')
    products=[]
    for a in cna.get('affected',[]):
        vendor,product=str(a.get('vendor') or '').strip(),str(a.get('product') or '').strip()
        if product and product.lower() not in ('n/a','unknown'):
            name=product if vendor.lower() in ('','n/a','unknown') or product.lower().startswith(vendor.lower()) else vendor+' '+product
            if name not in products: products.append(name)
    cpes=[{k:m[k] for k in ('criteria','versionStartIncluding','versionStartExcluding','versionEndIncluding','versionEndExcluding') if k in m}
          for config in cna.get('cpeApplicability',[]) for node in config.get('nodes',[]) if not node.get('negate')
          for m in node.get('cpeMatch',[]) if m.get('vulnerable') and m.get('criteria')]
    for a in cna.get('affected',[]):
        for criteria in a.get('cpes') or []:
            if isinstance(criteria,str) and criteria.startswith('cpe:2.3:') and not any(c['criteria']==criteria for c in cpes):
                cpes.append({'criteria':criteria})
    cwe=sorted({d['cweId'] for p in cna.get('problemTypes',[]) for d in p.get('descriptions',[]) if str(d.get('cweId','')).startswith('CWE-')})
    published=meta.get('datePublished') or meta.get('dateUpdated')
    row=dict(id=key,title=clean(cna.get('title') or desc),desc=clean(desc),date=published[:19]+'Z',changed=meta.get('dateUpdated'),
             score=score,product=', '.join(products)[:300] or None,cpe=cpes,cwe=cwe,url='https://www.cve.org/CVERecord?id='+key)
    if vector: row['cnaVector']=vector
    mapped=outlook_draft.cve_record(record)
    fix=[v for p in mapped['fixedInByProduct'] for v in p['versions']]+[r['fixed'] for a in mapped['affected'] for r in a['ranges'] if r.get('fixed')]
    fix=[v for v in dict.fromkeys(map(outlook_draft.version,fix)) if v][:6]
    if fix: row['fix']=fix
    return row

def cve_list(stamp,now):
    """New and updated CVE records from the CVE Program (CVEProject/cvelistV5).

    delta.json is replaced roughly every 8 minutes. After a gap, at start-up and
    every 6 hours, deltaLog.json (30 days, ~30 MB) fills in what was missed."""
    state=dict(zip(('last','poll','catchup'),(stamp.split('|')+['','',''])[:3]))
    last=state['last'] or iso(now-2*86400).replace('Z','.000Z')
    gap=now-float(state['poll'] or 0)>1200 or now-float(state['catchup'] or 0)>21600
    deltas=get(CVE_LIST_RAW+('deltaLog.json' if gap else 'delta.json'))
    if isinstance(deltas,dict): deltas=[deltas]
    deltas=[d for d in deltas if d.get('fetchTime','')>last]
    with db() as c:
        known={r[0] for r in c.execute("SELECT DISTINCT id FROM items WHERE id LIKE 'CVE-%'")}
    links={}
    for d in sorted(deltas,key=lambda d:d['fetchTime']):
        for change in d.get('new',[]):
            links[change['cveId']]=change['githubLink']
        for change in d.get('updated',[]):
            if change['cveId'] in known or change['cveId'] in links: links[change['cveId']]=change['githubLink']
    links={k:v for k,v in links.items() if re.fullmatch(r'CVE-\d{4}-\d{4,}',k) and v.startswith(CVE_LIST_RAW)}
    wanted=list(links.items())[-2500:]
    def fetch(pair):
        try: return cve5(get(pair[1]))
        except (OSError,ValueError,KeyError,TypeError,AttributeError): return None
    with ThreadPoolExecutor(8) as pool:
        rows=[r for r in pool.map(fetch,wanted) if r]
    newest=max([d['fetchTime'] for d in deltas],default=last)
    return rows,'|'.join([newest,str(now),str(now) if gap else state['catchup']])

def import_epss(blob,now,archive=None):
    with db() as c:
        wanted={r[0] for r in c.execute("SELECT DISTINCT id FROM items WHERE id LIKE 'CVE-%'")}
        with gzip.open(io.BytesIO(blob),'rt',encoding='utf-8-sig') as f:
            stamp=re.search(r'score_date:(\d{4}-\d{2}-\d{2})',next(f))[1]
            old=c.execute('SELECT stamp FROM status WHERE src=?',(EPSS,)).fetchone()
            if not archive and old and stamp<old[0]: raise ValueError('Older EPSS file')
            scores=[]
            for row in csv.DictReader(f):
                if row['cve'] in wanted:
                    p,q=float(row['epss']),float(row['percentile'])
                    if not (0<=p<=1 and 0<=q<=1): raise ValueError('Invalid EPSS value')
                    scores.append((row['cve'],p,q))
        if not scores: raise ValueError('No matching EPSS records')
        if archive and archive!=stamp: raise ValueError('Unexpected archive date')
        c.executemany('INSERT OR REPLACE INTO trend VALUES(?,?,?)',((k,stamp,p) for k,p,q in scores))
        if archive: return stamp,len(scores)
        c.execute('DELETE FROM epss')
        c.executemany('INSERT INTO epss VALUES(?,?,?)',scores)
        c.execute('INSERT OR REPLACE INTO status VALUES(?,?,?,?)',(EPSS,stamp,now,''))
        return stamp,len(scores)
def sync(src):
    now=time.time()
    with db() as c:
        stamp,ok=c.execute('SELECT stamp,ok FROM status WHERE src=?',(src,)).fetchone() or ('',0)
    rows=[]
    until=iso(now)
    try:
        if src==EPSS:
            if now-ok<21600: return
            import_epss(get('https://epss.empiricalsecurity.com/epss_scores-current.csv.gz',True),now)
            return
        if src in feeds:
            rows=list(news(src))
            if not rows: raise ValueError('Empty feed')
        elif src=='NVD':
            if now-ok<(1800 if NVD_KEY else 7200): return
            start=ok-3600 if ok else now-3*86400
            rows=list(nvd(ok-86400 if ok else now-3*86400,now))
            # Updates to CVEs we already hold or that were published in the last 30 days.
            with db() as c:
                known={r[0] for r in c.execute("SELECT DISTINCT id FROM items WHERE id LIKE 'CVE-%'")}
            fresh={r['id']:r for r in rows}
            recent=iso(now-30*86400)
            # The modification window holds the newest version of a record, so it wins.
            fresh.update({r['id']:r for r in nvd(start,now,'lastMod') if r['id'] in fresh or r['id'] in known or r['date']>=recent})
            rows=list(fresh.values())
        elif src==exploits.EXPLOIT_CODE:
            if now-ok<3600: return
            rows,until=exploits.exploit_code(db,stamp,now)
        elif src==cvenow.CVE_NOW:
            rows,until=cvenow.sync(get,db,stamp,now,CVENOW_KEY)
        elif src==exploits.VULNCHECK:
            if now-ok<1800: return
            rows=exploits.vulncheck_kev(VULNCHECK_TOKEN,get,db,now)
        elif src==CVE_LIST:
            rows,until=cve_list(stamp,now)
        elif src=='Zimbra Security Advisories':
            if now-ok<3600:return
            rows=vendors.zimbra(get,clean)
        elif src=='MSRC':
            rows,until=vendors.msrc(get,clean,stamp,now)
        elif src=='Palo Alto PSIRT':
            rows,until=vendors.palo_alto(get,clean,cve5,db,stamp,now)
        elif src=='Fortinet PSIRT':
            rows,until=vendors.fortinet(get,clean,db,stamp,now)
        elif src=='Broadcom VMware':
            rows,until=vendors.broadcom(post_json,get,clean,db,stamp,now)
        elif src in ADVISORY_FEEDS:
            rows,until=vendors.advisory_feed(src,ADVISORY_FEEDS[src],get,clean,db,now)
        elif src=='CISA KEV':
            for v in get('https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json')['vulnerabilities']:
                rows.append(dict(id=v['cveID'],title=v['vulnerabilityName'],product=v['vendorProject']+' '+v['product'],desc=v['shortDescription'],date=v['dateAdded'],kev=v['dateAdded'],action=v['requiredAction'],url='https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext='+v['cveID']))
            if not rows: raise ValueError('Empty KEV catalog')
        else:
            return
        if src in VENDORS and src!="Zimbra Security Advisories":
            # Vendors revise old advisories all the time; keep recent, already tracked or exploited CVEs
            # so that a revision of a years-old CVE does not look like a new match.
            with db() as c:
                known={r[0] for r in c.execute("SELECT DISTINCT id FROM items WHERE id LIKE 'CVE-%'")}
            recent=iso(now-30*86400)
            rows=[r for r in rows if r['date']>=recent or r['id'] in known or r.get('exploited')]
        with db() as c:
            if src=='CISA KEV': c.execute('DELETE FROM items WHERE src=?',(src,))
            c.executemany('INSERT OR REPLACE INTO items VALUES(?,?,?)',[(src,r['id'],json.dumps(r)) for r in rows])
            lead.record(c,src,rows,now,baseline=not ok)  # a source's first sync is history, not news
            c.execute('INSERT OR REPLACE INTO status VALUES(?,?,?,?)',(src,until,now,''))
        log.info('%s %d',src,len(rows))
    except Exception as e:
        log.warning('%s %r',src,e)
        with db() as c:
            if src==EPSS and not ok: stamp=''
            c.execute('INSERT OR REPLACE INTO status VALUES(?,?,?,?)',(src,stamp,ok,str(e)[:160]))
def refresh():
    if not busy.acquire(False): return
    try:
        with ThreadPoolExecutor(7) as pool: list(pool.map(sync,sources[:-1]))
        sync(EPSS)
    finally: busy.release()
def loop():
    while True:
        t=time.monotonic()
        refresh()
        try:
            if not accounts.enabled(): workflow.background(db,snapshot)
        except Exception as e:
            log.warning('alerts %r',e)
        wake.wait(max(5,300-time.monotonic()+t))
        wake.clear()
def lookup_cve(key):
    from urllib.error import HTTPError
    if not isinstance(key,str) or not re.fullmatch(r'CVE-[0-9]{4}-[0-9]{4,19}',key):
        raise ValueError('Invalid CVE')
    with db() as c:
        if c.execute('SELECT 1 FROM items WHERE id=? AND src IN (?,?)',(key,CVE_LIST,'NVD')).fetchone():
            return {'status':'local'}
    try:
        record=get('https://cveawg.mitre.org/api/cve/'+key)
    except HTTPError as error:
        if error.code==404:return {'status':'missing'}
        raise
    if record.get('cveMetadata',{}).get('cveId')!=key:raise ValueError('Unexpected record')
    if record['cveMetadata'].get('state')!='PUBLISHED':return {'status':'unpublished'}
    row=cve5(record)
    with db() as c:
        c.execute('INSERT OR IGNORE INTO items VALUES(?,?,?)',(CVE_LIST,key,json.dumps(row)))
    return {'status':'saved'}

def snapshot(user=None):
    items={}
    with db() as c:
        status={s:[t,e] for s,t,e in c.execute('SELECT src,ok,error FROM status')}
        for src,raw in c.execute('SELECT src,data FROM items ORDER BY CASE src WHEN "Zimbra Security Advisories" THEN 4 WHEN "CVE List" THEN 0 WHEN "NVD" THEN 1 WHEN "Exploit code" THEN 3 WHEN "VulnCheck KEV" THEN 3 WHEN "CVE.now" THEN 3 ELSE 2 END'):
            x=json.loads(raw)
            k=x['id']
            if x.get('removed'):
                items.pop(k,None)
                continue
            r=items.setdefault(k,dict(links={}))
            r['links'][src]=x.pop('url')
            if src=='Zimbra Security Advisories':
                for field in ('id','date','title','desc'):
                    if not r.get(field):r[field]=x[field]
                products=(r.get('product') or '').split(', ')
                r['product']=', '.join(filter(None,dict.fromkeys([*products,'Zimbra Collaboration'])))
                r['zimbraFix']=x['zimbraFix']
                continue
            if src in VENDORS and len(r)>1:
                # Vendor data adds to NVD / CVE List instead of replacing it: keep their
                # wording and dates, merge products and CPEs, keep any exploitation flag.
                for a in ('title','desc','date','cwe'):
                    if r.get(a): x.pop(a,None)
                if r.get('product') and x.get('product'):
                    parts=r['product'].split(', ')
                    vendor=x['product'].split(' ')[0]
                    for part in x['product'].split(', '):
                        if part not in parts and vendor+' '+part not in parts: parts.append(part)
                    x['product']=', '.join(parts)[:400]
                if r.get('cpe') and x.get('cpe') is not None:
                    x['cpe']=r['cpe']+[c for c in x['cpe'] if c not in r['cpe']]
                if r.get('exploited'): x['exploited']=True
            elif src not in VENDORS and r.get('exploited'):
                x.pop('exploited',None)
            if src=='NVD' and len(r)>1:
                # The CVE record (CNA) has a short title and the vendor's own score;
                # NVD adds CPEs, CWEs and its own vector, and fills in what the CNA left out.
                for a in ('title','desc','date','score','product'):
                    if r.get(a) is not None: x.pop(a,None)
                for a in ('cpe','cwe'):
                    if r.get(a) and not x.get(a): x.pop(a,None)
            if src in ('CISA KEV',exploits.EXPLOIT_CODE,exploits.VULNCHECK,cvenow.CVE_NOW) and 'date' in r:
                for a in ('date','desc','title','product'):
                    if r.get(a): x.pop(a,None)
            if src==cvenow.CVE_NOW and r.get('score') is not None: x.pop('score',None)
            if r.get('exploitCode') and x.get('exploitCode'): x['exploitCode']={**r['exploitCode'],**x['exploitCode']}
            r.update({a:b for a,b in x.items() if b is not None})
        for r in items.values():
            # rev marks a change worth reading again: a new score, fix or exploitation signal.
            # Reworded titles or descriptions (NVD edits them often) do not make a CVE unread.
            if r.get('news'): fields=[r.get('title'),sorted(r['links'])]
            else: fields=[r.get(k) for k in ('score','fix','kev','exploited','vcKev','action')]+[sorted(r.get('exploitCode') or [])]
            if not r.get('news'):
                # the newest exploitation signal: brings an older CVE back into the time window
                when=[str(r.get('kev') or ''),str(r.get('vcKev') or '')]+[str(t.get('added') or '') for t in (r.get('exploitCode') or {}).values()]
                when=[w[:10]+'T00:00:00Z' if len(w)==10 else w for w in when if w]
                if when: r['signalAt']=max(when)
            r['rev']=hashlib.blake2s(json.dumps(fields,sort_keys=True).encode(),digest_size=8).hexdigest()
        for key,p,q in c.execute('SELECT * FROM epss'):
            if key in items: items[key].update(epss=p,percentile=q)
        for key,(ts,first_src,trusted) in lead.first_seen(c).items():
            if key in items: items[key].update(firstSeen=int(ts*1000),firstSource=first_src,firstTrusted=trusted)
        date=c.execute('SELECT stamp FROM status WHERE src=?',(EPSS,)).fetchone()
        if accounts.private(user):
            with accounts.user_db(user) as private:
                alerts=workflow.enrich(c,items,private)
        else:
            alerts=workflow.enrich(c,items)
        alerts['delivery']={'mode':'private'} if user else notify.status()
    return dict(revFormat=REV_FORMAT,alerts=alerts,epssDate=date[0] if date else '',items=list(items.values()),sources={s:status.get(s,[0,'']) for s in sources},busy=busy.locked())
def hand_over():
    # The updater already waits for this process. Send the reply, let a running refresh
    # finish its writes, then exit. Every write is a SQLite transaction.
    time.sleep(1)
    log.info('Stopping for an update')
    busy.acquire(timeout=30)
    logging.shutdown()
    os._exit(0)
class Handler(BaseHTTPRequestHandler):
    def private_db(self):
        return accounts.user_db(self.user) if accounts.private(self.user) else db()
    def ui_db(self):
        return accounts.user_db(self.user) if accounts.private(self.user) else state_db()
    def records(self):
        return snapshot(self.user)
    def log_message(self,*args): pass
    def do_GET(self):
        if self.headers.get('Host') not in HOSTS: return self.send_error(403)
        if self.path!='/health' and not accounts.authorize(self):return
        if self.path=='/':
            content=(ROOT/'index.html').read_bytes()
            mime='text/html'
        elif self.path=='/state.js':
            with self.ui_db() as c: content=state.script(c)
            if self.user:
                info={k:self.user[k] for k in ('name','tab','owner')}
                content+=b'window.PULSE_ACCOUNT='+json.dumps(info).encode()+b';'
            mime='text/javascript'
        elif re.fullmatch(r'/alert-group/[a-f0-9]{32}',self.path):
            with self.private_db() as c:
                content=json.dumps(workflow.read(c,'preferences','alert-group:'+self.path.rsplit('/',1)[1],[])).encode()
            mime='application/json'
        elif self.path.startswith('/notifications?'):
            # polled by open PULSE tabs (browser notifications) when PULSE runs in a container
            q=parse_qs(urlsplit(self.path).query)
            try: after=int(q.get('after',['-1'])[0])
            except ValueError: return self.send_error(400)
            with self.private_db() as c: content=json.dumps(notify.pending(c,after)).encode()
            mime='application/json'
        elif self.path=='/catalog.js':
            content=b'window.PULSE_CATALOG='+json.dumps(workflow.matcher.CATALOG).encode()+b';'
            mime='text/javascript'
        elif self.path=='/version':
            content=(str(DB.stat().st_mtime_ns)+'-'+str(busy.locked())).encode()
            mime='text/plain'
        elif self.path=='/data':
            content=json.dumps(self.records()).encode()
            mime='application/json'
        elif self.path.startswith('/lead?'):
            q=parse_qs(urlsplit(self.path).query)
            try:
                since=float(q.get('since',['0'])[0]);until=float(q.get('until',[str(time.time())])[0])
            except ValueError: return self.send_error(400)
            items={x['id']:x for x in self.records()['items'] if not x.get('news')}
            with db() as c: content=json.dumps(lead.report(c,items,(*VENDORS,exploits.VULNCHECK),since,until)).encode()
            mime='application/json'
        elif self.path=='/health':
            content=('PulseDesk '+VERSION).encode()
            mime='text/plain'
        else: return self.send_error(404)
        self.send_response(200)
        self.send_header('Content-Type',mime+'; charset=utf-8')
        self.send_header('Cache-Control','no-store')
        self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('Cross-Origin-Resource-Policy','same-origin')
        self.send_header('X-Frame-Options','DENY')
        self.send_header('Content-Length',str(len(content)))
        self.end_headers()
        self.wfile.write(content)
    def do_POST(self):
        host=self.headers.get('Host')
        if host not in HOSTS or self.headers.get('Origin')!='http://'+host: return self.send_error(403)
        if not accounts.authorize(self):return
        if self.path in ('/updates','/defender-preview','/lookup','/case','/alerts','/draft','/teams-preview','/teams-send','/versions','/state','/jira','/open'):
            if self.headers.get_content_type()!='application/json': return self.send_error(415)
            try:
                length=int(self.headers.get('Content-Length',0))
                limit={'/defender-preview':12000000,'/alerts':2000000,'/state':9000000,'/jira':256000}.get(self.path,64000)
                if not 0<length<=limit: return self.send_error(413)
                body=json.loads(self.rfile.read(length))
                if not isinstance(body,dict): raise ValueError()
                if self.path=='/defender-preview':
                    result=defender.preview(body.get('files'))
                elif self.path=='/updates':
                    result=update_service.handle(body,self.user,VERSION,lambda: threading.Thread(target=hand_over,daemon=True).start())
                elif self.path=='/lookup':
                    result=lookup_cve(body['id'])
                elif self.path=='/open':
                    result={'hash':None if self.user else workflow.take_open_tab()}
                elif self.path=='/state':
                    with self.ui_db() as c: result=state.save(c,body)
                elif self.path=='/teams-preview':
                    result=teams_preview.preview(body['id'],self.records)
                    if self.user: result={'text':result['text']}
                elif self.path=='/teams-send':
                    if self.user:return self.send_error(403)
                    result=teams_preview.send(body['token'])
                elif self.path=='/versions':
                    result=teams_preview.versions(body['id'],self.records)
                elif self.path=='/draft':
                    result=outlook_draft.draft(body['id'],self.records)
                elif self.path=='/jira':
                    result=jira.handle(body,self.user,self.records,self.private_db,db)
                elif self.path=='/case':
                    with self.private_db() as c, db() as feed: result=workflow.edit(c,body,feed)
                else:
                    if self.user:body['profile']=self.user['uid']
                    if body.get('newsOptions'):
                        with self.private_db() as c:
                            config=workflow.read(c,'preferences','alerts:'+body['profile'],{})
                        result=dict(sources=list(feeds),topics=[*workflow.matcher.NEWS_TOPICS,'Urgent watchlist news'],
                                    preferences=config.get('newsPreferences'),news=config.get('news',True),
                                    enabled=config.get('enabled',False))
                    else:
                        result=workflow.configure(body,self.private_db,self.records,notify.enqueue if self.user else notify.deliver)
                content=json.dumps(result).encode()
            except (ValueError,TypeError,KeyError,AttributeError): return self.send_error(400)
            except (subprocess.SubprocessError,OSError): return self.send_error(503)
            self.send_response(200)
            self.send_header('Content-Type','application/json')
            self.send_header('Content-Length',str(len(content)))
            self.end_headers()
            self.wfile.write(content)
            return
        if self.path!='/refresh': return self.send_error(403)
        if not busy.locked(): wake.set()
        self.send_response(204)
        self.end_headers()
if __name__=='__main__':
    setup_logging()
    # docker stop sends SIGTERM; as PID 1 Python would ignore it and get killed 10 s later
    signal.signal(signal.SIGTERM,lambda *_: (log.info('Stopping'),sys.exit(0)))
    init()
    log.info('PULSE %s · data in %s · listening on %s:%d',VERSION,DATA,BIND,PORT)
    if '--once' in sys.argv:
        refresh()
        sys.exit()
    try: server=Server((BIND,PORT),Handler)
    except OSError:
        try: running=urlopen(URL+'/health',timeout=3).read().decode('ascii','replace')
        except OSError: running=''
        if running=='PulseDesk '+VERSION:
            webbrowser.open(URL)  # this version is already running: just show it
            sys.exit()
        print(f'Port {PORT} is already used by '+(f'another PULSE ({running.replace("PulseDesk","").strip() or "older version"})' if running.startswith('PulseDesk') else 'another program')+'.')
        print('Close the other PULSE window (or end python.exe / py.exe in Task Manager) and run START.cmd again.')
        sys.exit(2)
    threading.Thread(target=loop,daemon=True).start()
    if '--silent' not in sys.argv: webbrowser.open(URL)
    server.serve_forever()
