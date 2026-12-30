"""Where alert banners go.

* windows (default on Windows): banner.py shows the desktop banner directly.
* queue (default elsewhere, e.g. in the Docker container): the alert waits in
  pulse.sqlite until an open PULSE tab picks it up (GET /notifications) and shows
  it as a browser notification. Nothing has to be installed on Windows.
* PULSE_NTFY_URL (optional, both modes): also push the alert to an ntfy topic,
  e.g. https://ntfy.sh/<secret-topic> or a company ntfy server, for the phone.
"""
import json
import os
import time
from urllib.parse import urlencode
from urllib.request import Request, urlopen

MODE = os.environ.get('PULSE_NOTIFY') or ('windows' if os.name == 'nt' else 'queue')
NTFY = os.environ.get('PULSE_NTFY_URL', '').strip()
NTFY_TOKEN = os.environ.get('PULSE_NTFY_TOKEN', '').strip()
KEEP = 86400
last_poll = 0.0


def install(c):
    c.execute('CREATE TABLE IF NOT EXISTS notifications(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, payload TEXT)')


def deliver(db, payload, desktop):
    """Show one alert. desktop is workflow's banner function (used in windows mode)."""
    pushed = push(payload)
    if MODE == 'windows':
        return desktop(payload)
    return enqueue(db,payload,desktop,pushed)

def enqueue(db,payload,desktop,pushed=False):
    with db() as c:
        c.execute('INSERT INTO notifications(ts,payload) VALUES(?,?)', (time.time(), json.dumps(payload)))
        c.execute('DELETE FROM notifications WHERE ts<?', (time.time() - KEEP,))
    return {'visible': True, 'queued': True, 'pushed': pushed}


def pending(c, after):
    """Alerts newer than id `after`. after<0 asks only for the newest id (a tab that has just opened)."""
    global last_poll
    last_poll = time.time()
    newest = c.execute('SELECT COALESCE(MAX(id),0) FROM notifications').fetchone()[0]
    if after < 0: return {'last': newest, 'items': []}
    rows = c.execute('SELECT id,payload FROM notifications WHERE id>? AND ts>? ORDER BY id LIMIT 20',
                     (after, time.time() - 900)).fetchall()  # older than 15 min: stale, skip
    return {'last': newest, 'items': [dict(json.loads(p), id=i) for i, p in rows]}


def status():
    return {'mode': MODE, 'notifierSeen': int(last_poll * 1000) if last_poll else None, 'ntfy': bool(NTFY)}


def push(payload):
    if not NTFY.startswith('https://'): return False
    link = payload.get('url') or ('https://www.cve.org/CVERecord?id=' + payload['cve'] if payload.get('cve') else '')
    # title and options go in the query string: HTTP headers cannot carry Polish characters
    query = {'title': payload.get('title', 'PULSE')[:120], 'priority': 'high' if payload.get('urgent') else 'default',
             'tags': 'rotating_light' if payload.get('urgent') else 'shield'}
    if link: query['click'] = link
    headers = {'Authorization': 'Bearer ' + NTFY_TOKEN} if NTFY_TOKEN else {}
    body = (payload.get('kind', '') + '\n' + payload.get('message', '')).strip().encode()
    try:
        with urlopen(Request(NTFY + ('&' if '?' in NTFY else '?') + urlencode(query), data=body, headers=headers, method='POST'), timeout=10):
            return True
    except OSError:
        return False
