"""Compose a Polish message in the Windows MAILTO handler. No delivery API."""
import json
import os
import re
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import Request, urlopen


def clean(value, limit=120):
    text = ' '.join(re.sub(r'[\x00-\x1f\u202a-\u202e\u2066-\u2069]', ' ', str(value or '')).split())
    return text if len(text) <= limit else text[:limit-1].rstrip() + '…'


CVE_LIST_RAW = 'https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/'


def record_url(key):
    year, number = key.split('-')[1:]
    return f'{CVE_LIST_RAW}{year}/{int(number)//1000}xxx/{key}.json'


def product_name(a):
    vendor, product = str(a.get('vendor') or '').strip(), str(a.get('product') or '').strip()
    if not product or product.lower() in ('n/a', 'unknown'): return ''
    if vendor.lower() in ('', 'n/a', 'unknown') or product.lower().startswith(vendor.lower()): return product
    return vendor + ' ' + product


def cve_record(data):
    """Map an official CVE JSON 5 record (CVE Program) to the fields the drafts and the version check read."""
    containers = data.get('containers') or {}
    cna = containers.get('cna') or {}
    affected, fixed_by_product, names = [], [], []
    for a in cna.get('affected') or []:
        name = product_name(a)
        if name and name not in names: names.append(name)
        ranges, fixed = [], []
        for v in a.get('versions') or []:
            if not isinstance(v, dict) or v.get('versionType') == 'git': continue
            start = str(v.get('version') or '').strip()
            below, through = str(v.get('lessThan') or '').strip(), str(v.get('lessThanOrEqual') or '').strip()
            if v.get('status') == 'affected':
                start = '' if start in ('0', '*') else start
                if below and '*' not in below: ranges.append({'introduced': start, 'fixed': below})
                elif through and '*' not in through: ranges.append({'introduced': start, 'lastAffected': through})
                elif start and not below and not through: ranges.append({'introduced': start, 'lastAffected': start})
            elif v.get('status') == 'unaffected' and start not in ('', '0', '*') and '*' in (below or through or '*'):
                fixed.append(start)
        affected.append({'product': name, 'ranges': ranges})
        if fixed: fixed_by_product.append({'product': name, 'versions': fixed})
    scores = []
    for container in [cna, *(containers.get('adp') or [])]:
        for m in container.get('metrics') or []:
            for k in ('cvssV4_0', 'cvssV3_1', 'cvssV3_0'):
                if isinstance(m.get(k), dict) and m[k].get('vectorString'):
                    scores.append({'vector': m[k]['vectorString'], 'cvss': m[k].get('baseScore')})
    references = [{'url': r.get('url'), 'role': 'vendor' if 'vendor-advisory' in (r.get('tags') or []) else ''}
                  for r in cna.get('references') or [] if isinstance(r, dict)]
    return {
        'id': (data.get('cveMetadata') or {}).get('cveId'),
        'originalDescription': next((d.get('value') for d in cna.get('descriptions') or []
                                     if str(d.get('lang', '')).startswith('en')), ''),
        'product': {'full': ', '.join(names)} if names else {},
        'affected': affected,
        'fixedInByProduct': fixed_by_product,
        'scores': scores,
        'severity': {'cvss': scores[0]['cvss']} if scores else {},
        'references': references,
    }


def detail(key):
    req = Request(record_url(key), headers={'User-Agent':'PulseDesk/2.11'})
    with urlopen(req, timeout=8) as response:
        record = cve_record(json.loads(response.read(8000000)))
    return record if record.get('id') == key else {}


def impact(text):
    lower = text.lower()
    if 'privilege' in lower and re.search(r'escalat|elevat|gain higher', lower):
        return 'Wykorzystanie luki może prowadzić do podniesienia uprawnień.'
    kinds = [
        (r'remote code execution|execute arbitrary code remotely|\brce\b','zdalnego wykonania kodu'),
        (r'arbitrary code execution|execute arbitrary code','wykonania dowolnego kodu'),
        (r'authentication bypass|bypass authentication','obejścia uwierzytelniania'),
        (r'sql injection','wykonania nieautoryzowanych zapytań SQL'),
        (r'cross.site scripting|\bxss\b','wykonania skryptu w przeglądarce użytkownika (XSS)'),
        (r'denial.of.service|\bdos\b','niedostępności usługi'),
        (r'information disclosure|sensitive data exposure|disclose sensitive','ujawnienia poufnych informacji'),
        (r'arbitrary file read|read arbitrary files','odczytu plików bez wymaganych uprawnień'),
        (r'arbitrary file write|write arbitrary files','nieautoryzowanego zapisu plików'),
        (r'path traversal|directory traversal','uzyskania dostępu poza dozwolonym katalogiem'),
        (r'open redirect','przekierowania użytkownika do niezaufanej witryny'),
        (r'memory corruption','uszkodzenia zawartości pamięci'),
    ]
    for pattern, result in kinds:
        if re.search(pattern,lower):
            return 'Wykorzystanie luki może prowadzić do ' + result + '.'
    return ''


def version(value):
    text=str(value if value is not None else '').strip()
    if text.lower() in ('unknown','unspecified','n/a','none','all','*','-'): return ''
    if re.fullmatch(r'[0-9a-f]{12,64}',text,re.I): return ''  # a commit hash, not a release
    return text if re.fullmatch(r'[\w.+~-]{1,48}',text) and re.search(r'\d',text) else ''


def range_text(r):
    start=version(r.get('introduced'))
    fixed=version(r.get('fixed'))
    last=version(r.get('lastAffected'))
    if start=='0': start=''
    if fixed and last: return ''
    end=fixed or last
    if start and end and re.fullmatch(r'\d+(?:\.\d+)*',start) and re.fullmatch(r'\d+(?:\.\d+)*',end):
        a,b=(tuple(map(int,v.split('.'))) for v in (start,end))
        if a>b or (fixed and a==b): return ''
    if last:
        if start==last: return last
        return ('od '+start+' ' if start else '')+'do '+last+' włącznie'
    if fixed:
        return 'od '+start+' do '+fixed+' (bez '+fixed+')' if start else 'starsze niż '+fixed
    return ''


def version_text(record,x,desc):
    affected=record.get('affected') or []
    names={a.get('product') for a in affected}
    multi=len(names)>1
    ranges=[]
    fixes=[]
    for a in affected:
        name=clean(a.get('product'),60)
        prefix=name+': ' if multi and name else ''
        for r in a.get('ranges') or []:
            label=range_text(r)
            if label: ranges.append(prefix+label)
            fixed=version(r.get('fixed'))
            if fixed and label: fixes.append(prefix+fixed)
    if not ranges and not multi:
        before=re.search(r'\b(?:versions? before|prior to|before version|earlier than|versions? older than)\s+v?(\d+(?:\.\d+)+)(?![\w-])',desc,re.I)
        if before: ranges.append('starsze niż '+before[1])
    grouped=record.get('fixedInByProduct') or []
    for group in grouped:
        prefix=clean(group.get('product'),60)+': ' if multi or len(grouped)>1 else ''
        fixes.extend(prefix+version(v) for v in group.get('versions') or [] if version(v))
    if not multi and not fixes:
        versions=record.get('fixedIn') or x.get('fix') or []
        if isinstance(versions,str): versions=[versions]
        fixes.extend(version(v) for v in versions if version(v))
    if not multi and not fixes:
        for note in record.get('recordNotes') or []:
            if note.get('kind')!='solution': continue
            for v in re.findall(r'(?im)^\s*Please upgrade to [\w. -]+? version ([0-9.]+) or (?:above|later)\s*$',note.get('text') or ''):
                if version(v): fixes.append(v)
    ranges=list(dict.fromkeys(ranges))
    fixes=list(dict.fromkeys(fixes))
    if ranges:
        text='Podatne wersje: '+', '.join(ranges)+'.'
    else:
        text='Podatne wersje: brak jednoznacznego zakresu w dostępnych danych.'
    if fixes:
        text+='\r\n'+('Wersja z poprawką: ' if len(fixes)==1 else 'Wersje z poprawką: ')+', '.join(fixes)+'.'
    return text


def compose(x, record):
    key=x['id']
    product=(record.get('product') or {}).get('full') or x.get('product')
    if not product and record.get('products'): product=record['products'][0].get('name')
    product=clean(product,85).replace('FortiClientWindows','FortiClient Windows')
    product=product.replace('Eclipse Foundation Eclipse GlassFish','Eclipse GlassFish')
    score=x.get('score')
    if score is None: score=(record.get('severity') or {}).get('cvss')
    rating='CVSS: brak oceny'
    level='Podatność'
    if isinstance(score,(int,float)) and 0<=score<=10:
        grade,level=next((g,s) for threshold,g,s in [
            (9,'Critical','Krytyczna podatność'),(7,'High','Podatność wysokiego ryzyka'),
            (4,'Medium','Podatność średniego ryzyka'),(0.1,'Low','Podatność niskiego ryzyka'),(0,'None','Podatność')] if score>=threshold)
        rating=f'CVSS {score:.1f} {grade}'
    subject=(product or key)+' - '+level
    desc=clean(record.get('originalDescription') or x.get('desc') or x.get('title'),3000)
    effect=impact(desc) or impact(x.get('title') or '') or 'Opis źródłowy: '+clean(x.get('title') or desc or 'Szczegóły w podanym odnośniku.',225)
    link='https://nvd.nist.gov/vuln/detail/'+key if 'NVD' in x.get('links',{}) else 'https://www.cve.org/CVERecord?id='+key
    for ref in record.get('references') or []:
        url=ref.get('url') or ''
        if ref.get('role')=='vendor' and re.fullmatch(r'https://[^\s<>"]{1,340}',url) and urlsplit(url).hostname and '@' not in urlsplit(url).netloc:
            link=url
            break
    intro='Przekazujemy informację o podatności'+(' w oprogramowaniu '+product if product else '')+'.'
    body='\r\n\r\n'.join(['Cześć,\r\n'+intro,key+' | '+rating+' – '+effect,version_text(record,x,desc),'Link: '+link])
    return {'subject':subject,'body':body}


def draft(key,snapshot,launch=getattr(os,'startfile',None)):
    if not re.fullmatch(r'CVE-\d{4}-\d{4,}',key): raise ValueError('Invalid CVE')
    x=next((v for v in snapshot()['items'] if v['id']==key and not v.get('news')),None)
    if not x: raise ValueError('Unknown CVE')
    try:
        record=detail(key)
        result=compose(x,record)
    except (OSError,ValueError,TypeError,AttributeError,KeyError,IndexError):
        result=compose(x,{})
    uri='mailto:?'+urlencode(result,quote_via=quote)
    result['opened']=False
    if len(uri)<=2000 and launch is None:
        result['uri']=uri  # no Windows shell here (container): the browser opens the mail client
    elif len(uri)<=2000:
        try:
            launch(uri)
            result['opened']=True
        except OSError:
            pass
    return result
