"""Lead time: how much earlier PULSE knew about a CVE than other channels.

Every sync records the first moment PULSE saw each CVE from each source, and the
first moment a source reported it as exploited. Records from a source's very first
sync (and everything already stored when this table is created) are marked as
baseline: PULSE cannot know when those entries really appeared, so they never
count in the statistics."""
import datetime as dt
import re
import statistics

CVE = re.compile(r'CVE-\d{4}-\d{4,}')
EXTERNAL = ('Microsoft Defender', 'SOCRadar', 'CERT Polska', 'Other')
MAX_AGE = 30 * 86400  # CVEs published long before PULSE saw them are revisions, not news


def install(c):
    fresh = not c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='seen'").fetchone()
    c.execute('CREATE TABLE IF NOT EXISTS seen(id TEXT, kind TEXT, src TEXT, ts REAL, baseline INTEGER, PRIMARY KEY(id,kind,src))')
    if fresh:
        # Upgrade: what is already stored has no trustworthy first-seen time.
        c.execute("INSERT OR IGNORE INTO seen SELECT id,'record',src,0,1 FROM items WHERE id LIKE 'CVE-%'")
        c.execute("""INSERT OR IGNORE INTO seen SELECT id,'exploited',src,0,1 FROM items
                     WHERE id LIKE 'CVE-%' AND (src='CISA KEV' OR json_extract(data,'$.exploited')=1)""")


def record(c, src, rows, now, baseline):
    """Remember the first time this source delivered each CVE (and each exploitation flag)."""
    flag = 1 if baseline else 0
    cves = [r for r in rows if CVE.fullmatch(str(r.get('id', ''))) and not r.get('removed')]
    c.executemany('INSERT OR IGNORE INTO seen VALUES(?,?,?,?,?)', [(r['id'], 'record', src, now, flag) for r in cves])
    c.executemany('INSERT OR IGNORE INTO seen VALUES(?,?,?,?,?)',
                  [(r['id'], 'exploited', src, now, flag) for r in cves if src in ('CISA KEV', 'VulnCheck KEV') or r.get('exploited')])


def published(value):
    try:
        stamp = dt.datetime.fromisoformat(str(value).replace('Z', '+00:00'))
    except ValueError:
        return None
    return (stamp if stamp.tzinfo else stamp.replace(tzinfo=dt.timezone.utc)).timestamp()


def first_seen(c):
    """CVE -> (first timestamp, first source, trustworthy) over all sources."""
    out = {}
    if not c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='seen'").fetchone():
        return out
    for key, src, ts, baseline in c.execute("SELECT id,src,ts,baseline FROM seen WHERE kind='record' ORDER BY ts"):
        if key not in out:
            out[key] = [ts, src, not baseline]
        elif baseline:
            out[key][2] = False
    return out


def summary(values):
    """Median and quartiles in hours; values are seconds."""
    if not values: return None
    hours = sorted(v / 3600 for v in values)
    q = statistics.quantiles(hours, n=4, method='inclusive') if len(hours) > 1 else [hours[0]] * 3
    return dict(n=len(hours), median=round(statistics.median(hours), 1), p25=round(q[0], 1), p75=round(q[2], 1),
                earlier=sum(1 for h in hours if h > 1 / 60))


def report(c, items, vendors, since, until):
    """Lead-time statistics for CVEs PULSE first saw between since and until (epoch seconds)."""
    first = first_seen(c)
    exploited = {}
    for key, src, ts, baseline in c.execute("SELECT id,src,ts,baseline FROM seen WHERE kind='exploited'"):
        exploited.setdefault(key, {})[src] = (ts, baseline)
    nvd = {k: (ts, b) for k, ts, b in c.execute("SELECT id,ts,baseline FROM seen WHERE kind='record' AND src='NVD'")}
    tracked = [ts for ts, _, ok in first.values() if ok]
    start = min(tracked, default=None)
    result = dict(trackingSince=start, nvd=[], nvdPending=[], kev=[], pending=[], delay=[], external={}, firstSource={})
    for key, (ts, src, ok) in first.items():
        x = items.get(key)
        if not x or not ok or not since <= ts <= until: continue
        pub = published(x.get('date'))
        # Only CVEs published after tracking began: older ones can surface late through
        # enrichment of records PULSE never had a chance to see when they were new.
        if pub is None or ts - pub > MAX_AGE or pub < start - 3600: continue
        result['firstSource'].setdefault(src, []).append(key)
        if ts >= pub: result['delay'].append((key, ts - pub))
        if key in nvd and not nvd[key][1]:
            result['nvd'].append((key, max(0, nvd[key][0] - ts)))
        elif key not in nvd:
            result['nvdPending'].append((key, until - ts))  # lower bound: NVD has not caught up yet
        for source, at in ((x.get('work') or {}).get('external') or {}).items():
            result['external'].setdefault(source, []).append((key, at / 1000 - ts))
    for key, flags in exploited.items():
        vendor = [ts for src, (ts, b) in flags.items() if src in vendors and not b]
        if not vendor or key not in items: continue
        start = min(vendor)
        if not since <= start <= until: continue
        kev = flags.get('CISA KEV')
        if kev and not kev[1]:
            result['kev'].append((key, kev[0] - start))
        elif not kev:
            result['pending'].append((key, until - start))

    def block(pairs):
        pairs = sorted(pairs, key=lambda p: -p[1])
        return dict(stats=summary([v for _, v in pairs]), ids=[k for k, _ in pairs],
                    examples=[[k, round(v / 3600, 1)] for k, v in pairs[:8]])
    return dict(trackingSince=result['trackingSince'], nvd=block(result['nvd']), nvdPending=block(result['nvdPending']), kev=block(result['kev']),
                pending=block(result['pending']), delay=block(result['delay']),
                external={s: block(v) for s, v in result['external'].items()},
                firstSource=sorted(([s, ids] for s, ids in result['firstSource'].items()), key=lambda p: -len(p[1])))
