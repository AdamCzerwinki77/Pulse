"""What the browser used to keep in localStorage and IndexedDB, kept in pulse.sqlite.

* prefs: small settings (watchlist, rules, muted products, versions, view choices,
  Morning Brief state, alert profile). Values are strings, as in localStorage.
* history: read marks and the snapshots behind "Since last visit". Values are JSON.

The page loads everything once through /state.js and writes changes back through
POST /state, so the state survives a cleared browser, another browser or a
container restart.
"""
import json
import re

KINDS = ('prefs', 'history')
KEY = re.compile(r'[\w.-]{1,64}')
LIMIT = {'prefs': 2_000_000, 'history': 8_000_000}


def install(c):
    c.execute('CREATE TABLE IF NOT EXISTS ui_state(kind TEXT, key TEXT, value TEXT, PRIMARY KEY(kind, key))')


def script(c):
    state = {kind: {} for kind in KINDS}
    for kind, key, value in c.execute('SELECT kind, key, value FROM ui_state'):
        if kind in state: state[kind][key] = json.loads(value)
    state['empty'] = not any(state[k] for k in KINDS)
    return b'window.PULSE_STATE=' + json.dumps(state, separators=(',', ':')).encode() + b';'


def save(c, body):
    """Store one change ({kind, key, value}) or several ({changes: [...]}); value None deletes."""
    changes = body.get('changes') if 'changes' in body else [body]
    if not isinstance(changes, list) or not changes: raise ValueError('No changes')
    for change in changes:
        kind, key, value = change.get('kind'), change.get('key'), change.get('value')
        if kind not in KINDS or not isinstance(key, str) or not KEY.fullmatch(key): raise ValueError('Invalid key')
        if value is None:
            c.execute('DELETE FROM ui_state WHERE kind=? AND key=?', (kind, key))
            continue
        if kind == 'prefs' and not isinstance(value, str): raise ValueError('Preference must be text')
        text = json.dumps(value, separators=(',', ':'))
        if len(text) > LIMIT[kind]: raise ValueError('Value too large')
        c.execute('INSERT OR REPLACE INTO ui_state VALUES(?,?,?)', (kind, key, text))
    return {'saved': len(changes)}
