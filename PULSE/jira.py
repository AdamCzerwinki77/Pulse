"""Search and create Jira Cloud issues with each person's own API token.

The token stays on this computer, in data/jira.env (with accounts: in the profile folder).
On Windows it is encrypted for the current Windows user. The page never receives it.
Jira gets only the CVE ID of a search and the form that the person confirmed.
"""
import base64
from http.client import HTTPException
import json
import os
from pathlib import Path
import re
import sqlite3
import threading
import time
from urllib.error import HTTPError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

import inventory
import outlook_draft
import teams_preview
import workflow

FILE = 'jira.env'
DEFAULTS = inventory.CONFIG / 'jira.local.json'  # optional company file: {"url": "...", "projects": ["ABC"]}
CVE = re.compile(r'CVE-\d{4}-\d{4,}')
PROJECT = re.compile(r'[A-Z][A-Z0-9_]{1,30}')
ISSUE = re.compile(r'[A-Z][A-Z0-9_]*-\d+')
TIMEOUT = 20
# Fields with their own place in the form, or ones that Jira fills in itself.
OWN = {'project', 'issuetype', 'summary', 'description', 'labels', 'reporter'}
SKIP = OWN | {'attachment', 'issuelinks', 'assignee', 'parent'}
_sending = set()
_removed = {}  # settings path: how many times it was disconnected
_lock = threading.Lock()


class JiraError(Exception):
    """A message for the person. definite: Jira certainly did not save anything."""
    def __init__(self, text, definite=True, code=0, before=None):
        super().__init__(text)
        self.definite, self.code, self.before = definite, code, before


# ---- Settings ----

def _dpapi(data, protect):
    import ctypes
    from ctypes import wintypes

    class Blob(ctypes.Structure):
        _fields_ = [('size', wintypes.DWORD), ('data', ctypes.POINTER(ctypes.c_char))]
    source = ctypes.create_string_buffer(data, len(data))
    given, result = Blob(len(data), ctypes.cast(source, ctypes.POINTER(ctypes.c_char))), Blob()
    crypt = ctypes.WinDLL('crypt32', use_last_error=True)
    call = crypt.CryptProtectData if protect else crypt.CryptUnprotectData
    call.argtypes = [ctypes.POINTER(Blob), ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                     wintypes.DWORD, ctypes.POINTER(Blob)]
    call.restype = wintypes.BOOL
    if not call(ctypes.byref(given), None, None, None, None, 1, ctypes.byref(result)):  # 1: no Windows prompts
        raise OSError('Windows could not protect the token')
    try:
        return ctypes.string_at(result.data, result.size)
    finally:
        free = ctypes.WinDLL('kernel32').LocalFree
        free.argtypes, free.restype = [ctypes.c_void_p], ctypes.c_void_p
        free(ctypes.cast(result.data, ctypes.c_void_p))


def seal(token):
    return 'dpapi:' + base64.b64encode(_dpapi(token.encode(), True)).decode() if os.name == 'nt' else token


def unseal(value):
    """A token typed into the file by hand also works, without the prefix."""
    if not value.startswith('dpapi:'):
        return value
    try:
        return _dpapi(base64.b64decode(value[6:]), False).decode()
    except (OSError, ValueError, AttributeError, ImportError):
        return ''  # the file came from another computer or Windows user


def settings_path(user):
    return inventory.DATA / 'profiles' / user['uid'] / FILE if user and not user['owner'] else inventory.DATA / FILE


def defaults():
    try:
        value = json.loads(DEFAULTS.read_text(encoding='utf-8-sig'))
        return dict(url=origin(value.get('url') or ''), projects=[p for p in value.get('projects') or [] if PROJECT.fullmatch(p)])
    except (OSError, ValueError, TypeError, AttributeError, JiraError):
        return dict(url='', projects=[])


def load(user):
    values = {}
    try:
        for line in settings_path(user).read_text(encoding='utf-8-sig').splitlines():
            key, found, value = line.partition('=')
            if found and not key.lstrip().startswith('#'):
                values[key.strip()] = value.strip()
    except (OSError, ValueError):
        pass
    base = defaults()
    try:
        url = origin(values.get('JIRA_URL', ''))
    except JiraError:
        url = ''
    projects = [p for p in values.get('JIRA_PROJECTS', '').upper().replace(' ', '').split(',') if PROJECT.fullmatch(p)]
    return dict(url=url or base['url'], email=values.get('JIRA_EMAIL', ''), token=unseal(values.get('JIRA_TOKEN', '')),
                projects=projects or base['projects'])


def store(user, conf):
    path = settings_path(user)
    path.parent.mkdir(parents=True, exist_ok=True)
    text = (f"# Jira connection of PULSE. Do not share this file.\nJIRA_URL={conf['url']}\nJIRA_EMAIL={conf['email']}\n"
            f"JIRA_PROJECTS={','.join(conf['projects'])}\nJIRA_TOKEN={seal(conf['token'])}\n")
    temporary = path.with_name(FILE + '.new')
    with os.fdopen(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w', encoding='utf8') as f:
        f.write(text)
    os.replace(temporary, path)


def origin(text):
    """Jira Cloud only: the token must never go to another host."""
    text = text.strip()
    if not text:
        return ''
    try:
        parts = urlsplit(text if '//' in text else 'https://' + text)
        host, port = (parts.hostname or '').lower(), parts.port
    except ValueError:
        host, port, parts = '', None, None
    if (not parts or parts.scheme != 'https' or port not in (None, 443) or '@' in parts.netloc
            or not re.fullmatch(r'[a-z0-9][a-z0-9-]*\.atlassian\.net', host)):
        raise JiraError('Use the address of Jira Cloud: https://your-company.atlassian.net')
    return 'https://' + host


def read_projects(text):
    """Project keys or links to boards, in any mix. Returns the address found in the links and the keys."""
    urls, keys = [], []
    for part in re.split(r'[\s,;]+', text.strip()):
        if not part:
            continue
        if '/' in part:
            found = re.search(r'/(?:projects|browse)/([A-Za-z][A-Za-z0-9_]*)', part)
            if not found:
                raise JiraError('No project key in this link: ' + part[:100])
            urls.append(origin(part))
            part = found[1]
        if not PROJECT.fullmatch(part.upper()):
            raise JiraError('This is not a project key: ' + part[:40])
        keys.append(part.upper())
    if len(set(urls)) > 1:
        raise JiraError('All projects must be in the same Jira.')
    keys = list(dict.fromkeys(keys))
    if not 0 < len(keys) <= 20:
        raise JiraError('Enter 1 to 20 projects.')
    return urls[0] if urls else '', keys


# ---- Jira API ----

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def send(request):
    with build_opener(NoRedirect()).open(request, timeout=TIMEOUT) as response:
        return response.read(8_000_000)


def call(conf, path, body=None):
    if not conf['url'] or not conf['email'] or not conf['token']:
        raise JiraError('Connect Jira first: Settings → Jira connection.')
    login = base64.b64encode(f"{conf['email']}:{conf['token']}".encode()).decode()
    request = Request(conf['url'] + '/rest/api/3' + path, data=None if body is None else json.dumps(body).encode(),
                      headers={'Accept': 'application/json', 'Content-Type': 'application/json'})
    request.add_unredirected_header('Authorization', 'Basic ' + login)
    try:
        return json.loads(send(request))
    except HTTPError as exc:
        with exc:
            try:
                data = json.loads(exc.read(200_000))
                details = [*map(str, data.get('errorMessages') or []), *(f'{k}: {v}' for k, v in (data.get('errors') or {}).items())]
            except (OSError, ValueError, AttributeError):
                details = []
        text = {401: 'Jira rejected the sign-in. Check the e-mail and the API token.',
                403: 'Your Jira account has no permission for this.',
                404: 'Jira did not find this, or your account cannot see it.',
                429: 'Jira limits the number of requests. Try again in a minute.'}.get(exc.code, f'Jira returned error {exc.code}.')
        for secret in (conf['token'], login, conf['email']):
            details = [d.replace(secret, '…') for d in details]
        raise JiraError(' '.join([text, *details])[:900], 300 <= exc.code < 500 and exc.code != 408, exc.code) from None
    except (OSError, ValueError, HTTPException):
        # The request may have arrived: a created issue could be waiting in Jira.
        raise JiraError('No answer from Jira. Check the network, VPN or proxy.', False) from None


def pages(conf, path):
    values = []
    for _ in range(20):
        page = call(conf, f'{path}?startAt={len(values)}&maxResults=100')
        rows = page.get('values') or page.get('fields') or page.get('issueTypes') or []
        values += rows
        if not rows or page.get('isLast') is True or len(values) >= page.get('total', 0):
            break
    return values


def check(conf):
    name = str(call(conf, '/myself').get('displayName') or conf['email'])
    projects = []
    for key in conf['projects']:
        try:
            projects.append(dict(key=key, name=str(call(conf, '/project/' + key).get('name') or key), ok=True))
        except JiraError as exc:
            if exc.code not in (403, 404):
                raise  # a passing problem must not remove the project
            projects.append(dict(key=key, name=str(exc), ok=False))
    return dict(name=name, projects=projects)


def save(user, body):
    old, path = load(user), str(settings_path(user))
    with _lock:
        removed = _removed.get(path, 0)
    found, projects = read_projects(str(body.get('projects', '')))
    conf = dict(url=origin(str(body.get('url', ''))) or found or old['url'], email=str(body.get('email', '')).strip(),
                token=str(body.get('token', '')).strip(), projects=projects)
    if found and found != conf['url']:
        raise JiraError('The project links and the Jira address point to different places.')
    if not conf['url']:
        raise JiraError('Enter the Jira address or paste a link to a project.')
    if not re.fullmatch(r'[^\s:@=]+@[^\s:@=]+', conf['email']):
        raise JiraError('Enter the e-mail of your Atlassian account.')
    if not conf['token'] and (conf['url'], conf['email']) == (old['url'], old['email']):
        conf['token'] = old['token']
    if not re.fullmatch(r'[!-~]{8,1000}', conf['token']):
        raise JiraError('Paste your API token.')
    result = check(conf)
    if not any(p['ok'] for p in result['projects']):
        raise JiraError('Signed in as ' + result['name'] + ', but none of these projects is available: ' + ', '.join(projects))
    conf['projects'] = [p['key'] for p in result['projects'] if p['ok']]
    with _lock:
        if _removed.get(path, 0) != removed:
            raise JiraError('Disconnected in the meantime. Nothing was saved.')
        store(user, conf)
    return dict(status(user), **{'checked': result})


def status(user):
    conf = load(user)
    return dict(configured=all(conf.values()), url=conf['url'], email=conf['email'],
                projects=conf['projects'])


def search(conf, key):
    jql = 'project in (' + ','.join(f'"{p}"' for p in conf['projects']) + f') AND text ~ "\\"{key}\\"" ORDER BY updated DESC'
    call(conf, '/myself')  # an expired token may search as a guest and find nothing
    page = call(conf, '/search/jql', dict(jql=jql, fields=['summary', 'status', 'updated'], maxResults=20))
    issues = []
    for issue in page.get('issues') or []:
        fields = issue.get('fields') or {}
        state = fields.get('status') or {}
        if ISSUE.fullmatch(str(issue.get('key'))):
            issues.append(dict(key=issue['key'], url=conf['url'] + '/browse/' + issue['key'], summary=str(fields.get('summary') or ''),
                               status=str(state.get('name') or ''), done=(state.get('statusCategory') or {}).get('key') == 'done',
                               updated=str(fields.get('updated') or '')))
    return dict(issues=issues, more=page.get('isLast') is False or bool(page.get('nextPageToken')), projects=conf['projects'],
                url=conf['url'] + '/issues/?jql=' + quote(jql))


# ---- New issue ----

def project_key(conf, value):
    if value not in conf['projects']:
        raise JiraError('Choose one of your projects.')
    return value


def issue_types(conf, project):
    rows = pages(conf, f'/issue/createmeta/{project_key(conf, project)}/issuetypes')
    return [dict(id=str(t['id']), name=str(t['name'])) for t in rows if not t.get('subtask')]


def kind(field):
    schema = field.get('schema') or {}
    custom, sort = str(schema.get('custom') or ''), schema.get('type')
    if custom.endswith(':cascadingselect'):
        return ''
    if field.get('allowedValues'):
        return 'multi' if sort == 'array' else 'select' if sort in ('option', 'priority', 'string', 'version') else ''
    if custom.endswith(':textarea') or field.get('key') == 'environment':
        return 'long'
    return {'string': 'text', 'number': 'number', 'date': 'date'}.get(sort, '')


def form_fields(conf, project, issue_type):
    if not re.fullmatch(r'\d{1,20}', str(issue_type)):
        raise JiraError('Choose the issue type.')
    return {str(f.get('fieldId') or f.get('key')): f
            for f in pages(conf, f'/issue/createmeta/{project_key(conf, project)}/issuetypes/{issue_type}')}


def required(field):
    return bool(field.get('required')) and not field.get('hasDefaultValue')


def describe(fields):
    """What the page needs to draw the form. Required fields it cannot draw are named."""
    shown = [dict(key=k, name=str(f.get('name') or k), kind=kind(f), required=required(f),
                  options=[dict(id=str(o.get('id') or o.get('value')), name=str(o.get('name') or o.get('value') or o.get('id')))
                           for o in f.get('allowedValues') or []])
             for k, f in fields.items() if k not in SKIP and kind(f)]
    missing = [str(f.get('name') or k) for k, f in fields.items()
               if required(f) and k not in OWN and (k in SKIP or not kind(f))]
    return dict(fields=shown, unsupported=missing, labels='labels' in fields, labelsRequired=required(fields.get('labels') or {}),
                description='description' in fields)


def document(text):
    """Plain text as an Atlassian document, with clickable links."""
    content = []
    for line in text.replace('\r', '').split('\n'):
        nodes = []
        for part in re.split(r'(https://[^\s<>"]+)', line):
            if part:
                href = part.rstrip('.,;:!?)')
                link = {'marks': [{'type': 'link', 'attrs': {'href': href}}]} if part.startswith('https://') else {}
                nodes.append({'type': 'text', 'text': part, **link})
        content.append({'type': 'paragraph', 'content': nodes})
    return {'type': 'doc', 'version': 1, 'content': content}


def encode(field, value):
    sort, values = kind(field), value if isinstance(value, list) else [value]
    values = [str(v) for v in values if str(v).strip()]
    if not values:
        return None
    if sort in ('select', 'multi'):
        allowed = {str(o.get('id') or o.get('value')): o for o in field['allowedValues']}
        if not set(values) <= allowed.keys():
            raise JiraError(f"Choose a value from the list: {field.get('name')}.")
        chosen = [{'id': v} if allowed[v].get('id') else {'value': v} for v in values]
        return chosen if sort == 'multi' else chosen[0]
    if sort == 'long':
        return document(values[0])
    if sort == 'number':
        try:
            return float(values[0])
        except ValueError:
            raise JiraError(f"Enter a number: {field.get('name')}.") from None
    return values[0]


def suggestions(conf, text):
    text = str(text).strip()[:100]
    if not text:
        return []
    rows = call(conf, '/jql/autocompletedata/suggestions?fieldName=labels&fieldValue=' + quote(text, safe='')).get('results') or []
    return [v for v in (str(r.get('value') or '').strip('"') for r in rows) if re.fullmatch(r'\S{1,255}', v)][:20]


def known_label(conf, label):
    """Jira would silently create a new label from a typo."""
    if label in suggestions(conf, label):
        return True
    quoted = label.replace('\\', '\\\\').replace('"', '\\"')
    page = call(conf, '/search/jql', dict(jql=f'labels = "{quoted}"', fields=['labels'], maxResults=1))
    return any(label in ((i.get('fields') or {}).get('labels') or []) for i in page.get('issues') or [])


def draft(key, snapshot):
    x, record = teams_preview.public_record(key, snapshot)
    try:
        text = outlook_draft.compose(x, record)
    except (ValueError, TypeError, AttributeError, KeyError, IndexError):
        text = outlook_draft.compose(x, {})
    body = text['body'].replace('\r\n', '\n').split('\n\n', 1)[-1]
    product = text['subject'].rpartition(' - ')[0]
    lead = 'Produkt: ' + product + '\n\n' if product and product != key else ''
    return dict(summary=(key + ' - ' + text['subject'].removeprefix(key + ' - '))[:255], description=lead + body)


def previous(private_db, key):
    with private_db() as c:
        return workflow.read(c, 'preferences', 'jira:' + key, None)


def remember(private_db, key, value):
    with private_db() as c:
        if value is None:
            c.execute('DELETE FROM preferences WHERE name=?', ('jira:' + key,))
        else:
            workflow.put(c, 'jira:' + key, {'at': time.time_ns() // 1000, **value})


def create(conf, user, body, private_db, feed_db):
    key, project = body['id'], project_key(conf, body.get('project'))
    seen = workflow.report_state(body['seen'])
    with feed_db() as c:
        if not CVE.fullmatch(key) or not c.execute('SELECT 1 FROM items WHERE id=?', (key,)).fetchone():
            raise ValueError('Unknown CVE')
    slot = (user['uid'] if user else '', key)
    with _lock:
        if slot in _sending:
            raise JiraError('This issue is already being created.')
        _sending.add(slot)
    try:
        before = previous(private_db, key)
        # The consent covers only the attempt that the form showed.
        if before and body.get('again') != before['at']:
            raise JiraError(before['key'] + ' was already created from PULSE for this CVE.' if before.get('key') else
                            'An earlier attempt got no answer. Check Jira before you create another issue.', before=before)
        summary = ' '.join(str(body.get('summary', '')).split())
        description = str(body.get('description', '')).strip()
        if not 0 < len(summary) <= 255 or len(description) > 30000:
            raise JiraError('The title needs 1 to 255 characters, the description at most 30,000.')
        available = form_fields(conf, project, body.get('type'))
        fields = dict(project={'key': project}, issuetype={'id': str(body['type'])}, summary=summary)
        if description and 'description' in available:
            fields['description'] = document(description)
        for name, value in (body.get('fields') or {}).items():
            if name not in available or name in SKIP or not kind(available[name]):
                raise JiraError('The form in Jira has changed. Open it again.')
            value = encode(available[name], value)
            if value is not None:
                fields[name] = value
        labels = list(dict.fromkeys(str(v) for v in body.get('labels') or []))
        if labels:
            if 'labels' not in available or len(labels) > 20:
                raise JiraError('Labels are not available for this issue type.' if 'labels' not in available else 'Use at most 20 labels.')
            unknown = [v for v in labels if not re.fullmatch(r'\S{1,255}', v) or not known_label(conf, v)]
            if unknown:
                raise JiraError('These labels do not exist in Jira: ' + ', '.join(unknown)[:300])
            fields['labels'] = labels
        empty = [str(f.get('name') or k) for k, f in available.items() if required(f) and k not in fields and k != 'reporter']
        if empty:
            raise JiraError('Fill in the required fields: ' + ', '.join(empty) + '.')
        # Saved before sending, so that a crash or a lost answer never leads to a silent duplicate.
        remember(private_db, key, {'state': 'sending'})
        try:
            made = str(call(conf, '/issue', {'fields': fields}).get('key'))
            if not ISSUE.fullmatch(made):
                raise JiraError('Jira did not return the issue key.', False)
        except JiraError as exc:
            if exc.definite:
                remember(private_db, key, before)
                raise
            raise JiraError('No confirmation from Jira. The issue may exist: use Find in Jira before you try again.', False,
                            before=previous(private_db, key)) from None
        url = conf['url'] + '/browse/' + made
        result = dict(key=made, url=url, work=None)
        try:
            remember(private_db, key, {'state': 'created', 'key': made, 'url': url})
            with private_db() as c, feed_db() as feed:
                stage = workflow.read(c, 'cases', key, {'stage': 'New'})['stage']
                result['work'] = workflow.edit(c, dict(id=key, stage=stage, jira=url, reported=seen), feed)
        except (sqlite3.Error, ValueError):
            pass  # the issue exists: the page shows its link and says that the mark was not saved
        return result
    finally:
        with _lock:
            _sending.discard(slot)


def handle(body, user, snapshot, private_db, feed_db):
    action, conf = body.get('action'), load(user)
    try:
        if action == 'status':
            return status(user)
        if action == 'save':
            return save(user, body)
        if action == 'remove':
            path = settings_path(user)
            with _lock:
                _removed[str(path)] = _removed.get(str(path), 0) + 1
                path.unlink(missing_ok=True)
            return status(user)
        if action == 'types':
            return dict(types=issue_types(conf, body.get('project')))
        if action == 'fields':
            return describe(form_fields(conf, body.get('project'), body.get('type')))
        if action == 'labels':
            return dict(labels=suggestions(conf, body.get('query', '')))
        if not CVE.fullmatch(str(body.get('id'))):
            raise ValueError('Invalid CVE')
        if action == 'search':
            return search(conf, body['id'])
        if action == 'draft':
            return dict(draft(body['id'], snapshot), projects=conf['projects'], before=previous(private_db, body['id']))
        if action == 'create':
            return create(conf, user, body, private_db, feed_db)
    except JiraError as exc:
        return dict(error=str(exc), before=exc.before)
    raise ValueError('Unknown action')
