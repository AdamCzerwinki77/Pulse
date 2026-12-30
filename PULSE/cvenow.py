"""cve.now (https://cve.now): a public CVE aggregator, free for internal security team use with credit.

PULSE reads its change feed for what the official sources do not carry:
* attention signals, e.g. "First public exploit on GitHub Dec 17", with the GitHub exploit
  repositories behind them (shown as unverified exploit code);
* new CVEs, a few minutes before other sources list them.
Official records (CVE List, NVD, vendors) keep priority for titles, scores and products.

Without a key the feed reaches back 3 days; PULSE_CVENOW_KEY (free account) extends it to 30.
"""
import datetime as dt
import json
import re
import time
from urllib.error import HTTPError
from urllib.parse import urlencode

CVE_NOW = 'CVE.now'
API = 'https://cve.now/api/v1/'
CVE = re.compile(r'CVE-\d{4}-\d{4,}')
REPO = re.compile(r'[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}')
FRESH = 30 * 86400
PAGES = 150          # 200 entries a page; three busy days are about 40 pages
DETAILS = 40         # exploit lookups per sync (the anonymous limit is 120 single reads a minute)


def iso(t):
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(t))


def entries(get, headers, since):
    """Every entry changed after `since`, and the bound to poll from next time."""
    items, query = [], dict(since=since, limit=200)
    for page in range(PAGES):
        try:
            data = get(API + 'entries?' + urlencode(query), headers=headers)
        except HTTPError as e:
            if e.code != 400 or page: raise
            body = json.loads(e.read() or b'{}')
            if body.get('code') != 'since_too_old' or not body.get('max_since'): raise
            # PULSE was off longer than the feed reaches back: read what is still available
            # The server's rolling cutoff advances while the retry is in transit.
            cutoff = dt.datetime.fromisoformat(body['max_since'].replace('Z', '+00:00'))
            query['since'] = since = iso(cutoff.timestamp() + 60)
            data = get(API + 'entries?' + urlencode(query), headers=headers)
        items += data.get('items') or []
        if not data.get('has_more'): return items, data.get('next_since') or since
        query['cursor'] = data['next_cursor']
        time.sleep(.6)
    return items, data.get('next_since') or since


def github_exploits(get, headers, key):
    record = get(API + 'cves/' + key, headers=headers)
    poc = ((record.get('exploitation') or {}).get('githubPoc')) or {}
    repos = [r for r in poc.get('exploits') or [] if isinstance(r, str) and REPO.fullmatch(r)][:3]
    if not repos: return None
    seen = [s for s in ((poc.get('exploitsSeen') or {}).get(r) for r in repos) if isinstance(s, str)]
    return dict(name=', '.join(repos), url='https://github.com/' + repos[0], kind='unverified',
                added=min(seen)[:19] + 'Z' if seen else None)


def sync(get, db, stamp, now, key=''):
    headers = {'Authorization': 'Bearer ' + key} if key else {}
    since = stamp or iso(now - (30 if key else 3) * 86400 + 600)
    items, until = entries(get, headers, since)
    latest = {}
    for v in items:
        if v.get('type') == 'cve' and CVE.fullmatch(str(v.get('id', ''))) and v.get('status') != 'withdrawn':
            latest[v['id']] = v
    with db() as c:
        known = {r[0] for r in c.execute("SELECT DISTINCT id FROM items WHERE id LIKE 'CVE-%' AND src!=?", (CVE_NOW,))}
        ids = list(latest)
        old = {}
        for i in range(0, len(ids), 500):
            part = ids[i:i + 500]
            old.update((k, json.loads(d)) for k, d in c.execute(
                f'SELECT id,data FROM items WHERE src=? AND id IN ({",".join("?" * len(part))})', (CVE_NOW, *part)))
    recent = iso(now - FRESH)
    rows, lookups = [], 0
    for k, v in latest.items():
        attention = v.get('attention') or {}
        reason = str(attention.get('reason') or '')[:160]
        published = str(v.get('publishedAt') or v.get('firstSeenAt') or '')
        # Old CVEs rescored by EPSS fill most of the feed: keep new, tracked or flagged ones.
        if not (published >= recent or k in known or k in old or reason): continue
        url = str(v.get('url') or '')
        row = dict(id=k, title=v.get('title') or k, product=v.get('product') or None, score=v.get('cvss'),
                   date=published[:19] + 'Z' if published else None, changed=v.get('modifiedAt'),
                   url=url if url.startswith('https://cve.now/') else 'https://cve.now/' + k)
        previous = old.get(k) or {}
        if reason: row['attention'] = dict(reason=reason, at=attention.get('lastChecked') or v.get('updatedAt'))
        elif previous.get('attention'): row['attention'] = previous['attention']
        code = previous.get('exploitCode')
        if 'exploit' in reason.lower() and lookups < DETAILS and not code:
            lookups += 1
            try:
                found = github_exploits(get, headers, k)
                if found: code = {'GitHub PoC': found}
            except (OSError, ValueError, KeyError, TypeError):
                pass
        if code: row['exploitCode'] = code
        rows.append(row)
    # exploit signals left over from a busy sync: look them up now
    if lookups < DETAILS:
        done = {r['id'] for r in rows}
        with db() as c:
            waiting = [json.loads(d) for (d,) in c.execute(
                "SELECT data FROM items WHERE src=? AND lower(json_extract(data,'$.attention.reason')) LIKE '%exploit%'"
                " AND json_extract(data,'$.exploitCode') IS NULL AND json_extract(data,'$.noCode') IS NULL", (CVE_NOW,))]
        for row in waiting:
            if lookups >= DETAILS: break
            if row['id'] in done: continue
            lookups += 1
            try: found = github_exploits(get, headers, row['id'])
            except (OSError, ValueError, KeyError, TypeError): continue
            if found: row['exploitCode'] = {'GitHub PoC': found}
            else: row['noCode'] = True  # cve.now lists no repository: do not ask again
            rows.append(row)
    return rows, until
