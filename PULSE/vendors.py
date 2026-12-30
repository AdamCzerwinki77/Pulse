"""Vendor security advisories: Microsoft MSRC, Palo Alto Networks, Fortinet, Broadcom (VMware)
and any RSS feed listed in advisories.json.

Vendors publish their own advisories (and say when a flaw is already exploited)
hours or days before NVD, CISA KEV or commercial feeds repeat them. Each function
returns (rows, stamp); rows are CVE records keyed by the CVE identifier."""
import datetime as dt
import json
import re
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlencode, urlsplit
from xml.etree import ElementTree as ET

CVE = re.compile(r'CVE-\d{4}-\d{4,}')
MSRC_API = 'https://api.msrc.microsoft.com/sug/v2.0/en-US/'
PAN_RSS = 'https://security.paloaltonetworks.com/rss.xml'
FORTI_RSS = 'https://filestore.fortinet.com/fortiguard/rss/ir.xml'
CSAF_NS = '{https://fortiguard.fortinet.com/rss/ns/csaf}link'
REFRESH = 3600  # re-read every listed advisory hourly: vendors add exploitation notes later
EXPLOITED = re.compile(r'under active exploitation|actively exploited|exploited in the wild|being exploited|observed .{0,60}exploit'
                       r'|aware of (?:an? )?(?:instances?|reports?|increasing number|limited|attacks?)[^.]{0,120}exploit'
                       r'|exploitation[^.]{0,80}(?:has occurred|in the wild|has been observed|was observed)'
                       r'|aware of (?:attempted |successful |active )?exploitation', re.I)
DENIAL = re.compile(r'\bnot aware\b|\bnot known\b|\bno (?:known|evidence|reports?|indications?|signs?)\b|\bnot (?:been |being )?(?:actively )?exploited\b'
                    r'|\bto (?:confirm|detect|identify|check)\b', re.I)


def exploited_ids(text, ids):
    """CVEs a page reports as exploited. A statement that names CVEs applies to those CVEs;
    an unnamed statement applies to the whole advisory."""
    hits = set()
    for sentence in re.split(r'(?<=[.!?])\s+|\n+', str(text or '')):
        if DENIAL.search(sentence) or not EXPLOITED.search(sentence): continue
        named = [k for k in ids if k in sentence.upper()]
        hits.update(named or ids)
    return hits


def exploited(text):
    """True when the vendor states exploitation; sentences that deny it are ignored."""
    sentences = re.split(r'(?<=[.!?])\s+|\n+', str(text or ''))
    return any(EXPLOITED.search(s) for s in sentences if not DENIAL.search(s))


def utc(value):
    """ISO or RFC 822 date to '%Y-%m-%dT%H:%M:%SZ' (UTC)."""
    text = str(value or '').strip()
    try:
        stamp = dt.datetime.fromisoformat(text.replace('Z', '+00:00'))
    except ValueError:
        from email.utils import parsedate_to_datetime
        try:
            stamp = parsedate_to_datetime(text)
        except (TypeError, ValueError):
            stamp = dt.datetime.strptime(text, '%d %B %Y')  # Broadcom: '17 December 2026'
    if stamp.tzinfo is None: stamp = stamp.replace(tzinfo=dt.timezone.utc)
    return stamp.astimezone(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def number(value):
    try:
        score = float(value)
        return score if 0 <= score <= 10 else None
    except (TypeError, ValueError):
        return None


def tolerant(fn):
    """Skip one broken advisory instead of failing the whole source."""
    def run(entry):
        try:
            return fn(entry)
        except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError):
            return None
    return run


def page_text(clean, raw, limit=300000):
    """Visible text of an advisory page (scripts and styles removed)."""
    body = raw.decode('utf-8', 'replace') if isinstance(raw, bytes) else raw
    return clean(re.sub(r'<(script|style|noscript)\b.*?</\1>', ' ', body, flags=re.S | re.I), limit)


def known(db, src):
    """Advisory id -> change marker already stored for this source."""
    with db() as c:
        rows = [json.loads(r[0]) for r in c.execute('SELECT data FROM items WHERE src=?', (src,))]
    return {r['advisory']: r.get('advDate') for r in rows if r.get('advisory')}


# ---------------------------------------------------------------- Microsoft
def condense(products):
    """'Windows Server 2022 (Server Core installation)' -> 'Windows Server 2022' and so on."""
    names = []
    for p in products:
        p = re.sub(r'\s*\(Server Core installation\)|\s+for\s+(?:32-bit|x64-based|ARM64-based|Itanium-based)\s+Systems.*$', '', p)
        p = re.sub(r'\s+[Vv]ersion\s+\S+$', '', p).strip()
        if p and p not in names: names.append(p)
    return names


def msrc(get, clean, stamp, now):
    """Security Update Guide: CVEs changed since the last check, with exploitation flags."""
    since = stamp or utc(dt.datetime.fromtimestamp(now - 7 * 86400, dt.timezone.utc).isoformat())
    url = MSRC_API + 'vulnerability?' + urlencode({'$filter': f'latestRevisionDate gt {since} and isMariner eq false',
                                                    '$orderby': 'latestRevisionDate asc'})
    records = []
    for _ in range(40):
        data = get(url)
        records += data.get('value', [])
        url = data.get('@odata.nextLink')
        if not url: break
        if urlsplit(url).hostname != 'api.msrc.microsoft.com': raise ValueError('Unexpected MSRC link')
    records = [r for r in records if CVE.fullmatch(str(r.get('cveNumber', '')))]
    products = {}
    ids = list(dict.fromkeys(r['cveNumber'] for r in records))
    for i in range(0, len(ids), 15):
        query = ' or '.join(f"cveNumber eq '{k}'" for k in ids[i:i+15])
        url = MSRC_API + 'affectedProduct?' + urlencode({'$filter': query})
        for _ in range(40):
            data = get(url)
            for p in data.get('value', []):
                products.setdefault(p['cveNumber'], []).append(p)
            url = data.get('@odata.nextLink')
            if not url: break
            if urlsplit(url).hostname != 'api.msrc.microsoft.com': raise ValueError('Unexpected MSRC link')
    rows = {}
    for r in records:
        key = r['cveNumber']
        affected = products.get(key, [])
        names = condense([p.get('product', '') for p in affected])
        tag = str(r.get('tag') or '').strip()
        product = ', '.join(dict.fromkeys([n for n in [tag, *names] if n]))
        cpes = list(dict.fromkeys(p['cpe'] for p in affected if str(p.get('cpe', '')).startswith('cpe:2.3:')))
        desc = clean(r.get('unformattedDescription') or r.get('description') or '') or clean(r.get('cveTitle'))
        rows[key] = dict(id=key, title=clean(r.get('cveTitle')) or key, desc=desc, product=product[:300] or None,
                         score=number(r.get('baseScore')), vendorVector=r.get('vectorString') or None,
                         date=utc(r['releaseDate']), changed=utc(r['latestRevisionDate']),
                         exploited=r.get('exploited') == 'Yes', disclosed=r.get('publiclyDisclosed') == 'Yes',
                         vendorSeverity=r.get('severity') or None, impact=r.get('impact') or None,
                         cpe=[{'criteria': c} for c in cpes], url='https://msrc.microsoft.com/update-guide/vulnerability/' + key)
    newest = max([utc(r['latestRevisionDate']) for r in records], default=since)
    return list(rows.values()), newest


# ---------------------------------------------------------------- Palo Alto Networks
def palo_alto(get, clean, cve5, db, stamp, now):
    raw = get(PAN_RSS, True)
    entries = []
    for item in ET.fromstring(raw).iter('item'):
        link = (item.findtext('link') or '').strip()
        key = link.rsplit('/', 1)[-1]
        if CVE.fullmatch(key) and link == 'https://security.paloaltonetworks.com/' + key:
            entries.append((key, item.findtext('pubDate') or ''))
    full = now - float(stamp or 0) > REFRESH
    seen = known(db, 'Palo Alto PSIRT')
    wanted = [(k, d) for k, d in entries if full or seen.get(k) != d]

    def fetch(entry):
        key, changed = entry
        record = get('https://security.paloaltonetworks.com/json/' + key)
        cna = record.get('containers', {}).get('cna', {})
        meta = record.setdefault('cveMetadata', {})
        meta.setdefault('datePublished', cna.get('datePublic') or utc(changed))
        row = cve5(record)
        text = ' '.join(e.get('value', '') for e in cna.get('exploits', []))
        vectors = ' '.join(str(m.get(k, {}).get('vectorString', '')) for m in cna.get('metrics', []) for k in ('cvssV4_0', 'cvssV3_1'))
        row.update(url='https://security.paloaltonetworks.com/' + key, advisory=key, advDate=changed, changed=utc(changed),
                   exploited='/E:A' in vectors or exploited(text),
                   exploitNote=clean(text)[:400] or None)
        return row

    with ThreadPoolExecutor(4) as pool:
        rows = [r for r in pool.map(tolerant(fetch), wanted) if r]
    if wanted and not rows: raise ValueError('No Palo Alto advisory could be read')
    return rows, str(now) if full else (stamp or str(now))


# ---------------------------------------------------------------- Fortinet
def fortinet(get, clean, db, stamp, now):
    raw = get(FORTI_RSS, True)
    entries = []
    for item in ET.fromstring(raw).iter('item'):
        link = (item.findtext('link') or '').strip()
        csaf = (item.findtext(CSAF_NS) or '').strip()
        advisory = link.rsplit('/', 1)[-1]
        if re.fullmatch(r'FG-IR-\d{2}-\d{3,}', advisory) and csaf.startswith('https://filestore.fortinet.com/fortiguard/psirt/'):
            entries.append((advisory, link, csaf, item.findtext('pubDate') or ''))
    full = now - float(stamp or 0) > REFRESH
    seen = known(db, 'Fortinet PSIRT')
    wanted = [e for e in entries if full or seen.get(e[0]) != e[3]]

    def fetch(entry):
        advisory, link, csaf, changed = entry
        doc = get(csaf)
        tracking = doc.get('document', {}).get('tracking', {})
        title = clean(doc.get('document', {}).get('title'))
        tree = doc.get('product_tree', {})
        names = []

        def walk(branches):
            for b in branches or []:
                if b.get('category') in ('product', 'product_name', 'product_family') and b.get('name') not in names: names.append(b['name'])
                walk(b.get('branches'))
        walk(tree.get('branches'))
        out = []
        for v in doc.get('vulnerabilities', []):
            key = v.get('cve', '')
            if not CVE.fullmatch(key): continue
            texts = [n.get('text', '') for n in v.get('notes', [])] + [r.get('summary', '') for r in v.get('references', [])] \
                + [t.get('details', '') for t in v.get('threats', [])]
            summary = next((r.get('summary') for r in v.get('references', []) if r.get('summary')), '') or ' '.join(texts)
            # CSAF 2.1 puts scores in metrics[].content, CSAF 2.0 in scores[].
            scored = [dict(m.get('content') or {}, products=m.get('products', [])) for m in v.get('metrics') or []] + list(v.get('scores') or [])
            metric = next((m.get('cvss_v4') or m.get('cvss_v3') for m in scored if m.get('cvss_v4') or m.get('cvss_v3')), {})
            affected = list(dict.fromkeys(p for m in scored for p in m.get('products', []))) or names
            fix = next((r.get('details') for r in v.get('remediations', []) if r.get('category') == 'vendor_fix'), '')
            out.append(dict(id=key, title=title or clean(v.get('title')) or key, desc=clean(summary)[:1600] or title,
                            product=('Fortinet ' + ', '.join(affected))[:300] if affected else 'Fortinet',
                            score=number(metric.get('baseScore')), vendorVector=metric.get('vectorString'),
                            date=utc(tracking.get('initial_release_date') or changed), changed=utc(tracking.get('current_release_date') or changed),
                            exploited=exploited('\n'.join(texts)), remediation=clean(fix)[:600] or None,
                            cwe=[w['id'] for w in v.get('cwes') or [v.get('cwe') or {}] if str(w.get('id', '')).startswith('CWE-')],
                            url=link, advisory=advisory, advDate=changed))
        return out

    with ThreadPoolExecutor(4) as pool:
        groups = list(pool.map(tolerant(fetch), wanted))
    if wanted and not any(g is not None for g in groups): raise ValueError('No Fortinet advisory could be read')
    # Fortinet repeats a CVE once per affected product (and across advisories): merge them.
    merged = {}
    for r in (r for group in groups if group for r in group):
        m = merged.get(r['id'])
        if not m:
            merged[r['id']] = r
            continue
        names = m['product'].removeprefix('Fortinet').strip(' ,').split(', ') + r['product'].removeprefix('Fortinet').strip(' ,').split(', ')
        m['product'] = ('Fortinet ' + ', '.join(dict.fromkeys(n for n in names if n)))[:300]
        if (r.get('score') or 0) > (m.get('score') or 0): m.update(score=r['score'], vendorVector=r.get('vendorVector'))
        m['exploited'] = m['exploited'] or r['exploited']
        m['changed'] = max(m['changed'], r['changed'])
    return list(merged.values()), str(now) if full else (stamp or str(now))


# ---------------------------------------------------------------- Broadcom (VMware)
BROADCOM = 'https://support.broadcom.com/web/ecx/'


def broadcom(get_json, get, clean, db, stamp, now, segments=('VC',)):
    """VMSA advisories (ESX, vCenter, Workstation, Cloud Foundation...). Pages are read only
    when an advisory is new or updated, to find Broadcom's exploitation statement."""
    rows, seen = [], known(db, 'Broadcom VMware')

    def vmsa(a):
        m = re.match(r'(VMSA-\d{4}-\d+)', clean(a.get('title')))
        return m[1] if m else str(a.get('documentId'))
    for segment in segments:
        data = get_json(BROADCOM + 'security-advisory/-/securityadvisory/getSecurityAdvisoryList',
                        {'pageNumber': 0, 'pageSize': 30, 'searchVal': '', 'segment': segment, 'sortInfo': {'column': '', 'order': ''}})
        entries = [a for a in (data.get('data') or {}).get('list') or [] if a.get('notificationUrl', '').startswith(BROADCOM)]

        def fetch(a):
            ids = list(dict.fromkeys(CVE.findall(str(a.get('affectedCve')) + ' ' + str(a.get('title')))))
            if not ids: return []
            page = page_text(clean, get(a['notificationUrl'], True))
            title = clean(a.get('title'))
            name = vmsa(a)
            products = re.sub(r'^VMSA-\d{4}-\d+\s*:?\s*|\s+(?:updates? )?address(?:es)?\b.*$|\s*\(CVE.*$', '', title)
            flagged = exploited_ids(page, ids)
            out = []
            for key in ids:
                context = page[page.find(key):][:1500] if key in page else page[:1500]
                out.append(dict(id=key, title=title[:300], desc=context[:900], product=('VMware ' + products if 'VMware' not in products else products)[:300],
                                date=utc(a['published']), changed=utc(a.get('updated') or a['published']), vendorSeverity=a.get('severity'),
                                exploited=key in flagged, url=a['notificationUrl'], advisory=name,
                                advDate=a.get('updated')))
            return out
        oldest = dt.datetime.fromtimestamp(now - 45 * 86400).isoformat()
        wanted = [a for a in entries if str(a.get('updated')) >= oldest and seen.get(vmsa(a)) != a.get('updated')]
        with ThreadPoolExecutor(4) as pool:
            groups = list(pool.map(tolerant(fetch), wanted))
        if wanted and not any(g is not None for g in groups): raise ValueError('No Broadcom advisory could be read')
        rows += [r for g in groups if g for r in g]
    return rows, str(now)


# ---------------------------------------------------------------- Any vendor RSS (advisories.json)
def advisory_feed(name, cfg, get, clean, db, now):
    """Read one RSS/Atom advisory feed described in advisories.json.

    CVE identifiers come from the entry (title, description, link) or, with "page": true,
    from the advisory page, which is fetched only for new or changed entries."""
    root = ET.fromstring(get(cfg['url'], True))
    seen = known(db, name)
    product_rx = re.compile(cfg['productPattern'], re.I) if cfg.get('productPattern') else None
    title_rx = re.compile(cfg['titleProduct'], re.I) if cfg.get('titleProduct') else None
    vendor = cfg.get('vendor', name)
    entries = []
    for el in root.findall('.//item') + root.findall('{*}entry'):
        def val(tag): return (el.findtext('{*}' + tag) or el.findtext(tag) or '').strip()
        link = val('link') or next((n.get('href') for n in el.findall('{*}link')), '')
        if urlsplit(link).scheme != 'https': continue
        marker = (val('pubDate') or val('updated') or val('published')) + '|' + val('pubVersion')
        entries.append(dict(title=clean(val('title')), raw=val('description') or val('summary') or val('content'),
                            link=link.split('?')[0] if cfg.get('stripQuery') else link, date=val('pubDate') or val('published') or val('updated'),
                            marker=marker, guid=val('guid') or link))

    def build(e):
        text = clean(e['raw'], 20000)
        source = e['title'] + ' ' + text + ' ' + e['link'] + ' ' + e['raw']  # raw HTML: some feeds name CVEs only in links
        if cfg.get('page'):
            source = page_text(clean, get(e['link'], True))
        ids = list(dict.fromkeys(CVE.findall(source.upper() if cfg.get('upperLink') else source)))
        if not ids: return []
        product = e['title']
        m = title_rx.search(e['title']) if title_rx else None
        if m: product = m[1]
        product = re.sub(r'\s*\((?:ESA|CVE)-[^)]*\)|\s+(?:security )?(?:vulnerabilit(?:y|ies)|advisory|update)\b.*$', '', product, flags=re.I).strip() or vendor
        flagged = exploited_ids(source, ids)
        out = []
        for i, key in enumerate(ids):
            context = source
            if cfg.get('page') and key in source:
                start = source.find(key)
                following = [source.find(k, start + 1) for k in ids if k != key and source.find(k, start + 1) > 0]
                context = source[start:min(following + [start + 1500])]
            item_product = product
            if product_rx:
                p = product_rx.search(context)
                if p: item_product = p[1]
            if not item_product.lower().startswith(vendor.lower()): item_product = vendor + ' ' + item_product
            out.append(dict(id=key, title=e['title'][:300], desc=(context if cfg.get('page') else text)[:900] or e['title'],
                            product=item_product[:300], date=utc(e['date']), exploited=key in flagged,
                            url=e['link'], advisory=e['guid'][:300], advDate=e['marker']))
        return out

    oldest = utc(dt.datetime.fromtimestamp(now - 86400 * float(cfg.get('maxAgeDays', 45)), dt.timezone.utc).isoformat())
    entries = [e for e in entries if e['date'] and utc(e['date']) >= oldest]
    wanted = [e for e in entries if seen.get(e['guid'][:300]) != e['marker']] if cfg.get('page') else entries
    with ThreadPoolExecutor(4) as pool:
        groups = list(pool.map(tolerant(build), wanted))
    if wanted and not any(g is not None for g in groups): raise ValueError('No advisory could be read')
    merged = {}
    for r in (r for g in groups if g for r in g):
        if r['id'] in merged:
            m = merged[r['id']]
            m['exploited'] = m['exploited'] or r['exploited']
            if r['date'] > m['date']: m.update(title=r['title'], url=r['url'])
        else:
            merged[r['id']] = r
    return list(merged.values()), str(now)

ZIMBRA_URL='https://wiki.zimbra.com/wiki/Zimbra_Security_Advisories'

def zimbra(get,clean):
    page=get(ZIMBRA_URL,True).decode('utf8')
    rows={}
    for tr in re.findall(r'<tr\b[^>]*>(.*?)</tr>',page,re.I|re.S):
        cells=[clean(cell) for cell in re.findall(r'<td\b[^>]*>(.*?)</td>',tr,re.I|re.S)]
        if len(cells)<6 or not re.match(r'^\d+\.\d+',cells[5]):continue
        for key in CVE.findall(cells[2]):
            row=rows.setdefault(key,dict(id=key,date='',title=cells[1],desc=cells[1],url=ZIMBRA_URL,zimbraFix=[]))
            if cells[5] not in row['zimbraFix']:row['zimbraFix'].append(cells[5])
    if not rows:raise ValueError('Zimbra advisory table unavailable')
    return list(rows.values())
