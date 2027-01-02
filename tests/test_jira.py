"""Synthetic Jira. No network, real address, account or token."""
import base64
import io
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'PULSE'))
import jira  # noqa: E402
import pulse  # noqa: E402

KEY = 'CVE-2027-90001'
SITE = 'https://demo.atlassian.net'
FORM = [dict(fieldId='summary', name='Summary', required=True, schema={'type': 'string'}),
        dict(fieldId='description', name='Description', schema={'type': 'string'}),
        dict(fieldId='labels', name='Labels', schema={'type': 'array'}),
        dict(fieldId='reporter', name='Reporter', required=True, schema={'type': 'user'}),
        dict(fieldId='customfield_1', name='Place', required=True, schema={'type': 'option'}, allowedValues=[dict(id='8', value='Here')])]
SEEN = dict(kev=False, exploited=False, vcKev=False, code=[], fix='', score=None)


class JiraTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.data = Path(folder.name)
        self.db = self.data / 'test.sqlite'
        with self.connect() as c:
            c.executescript('CREATE TABLE items(src TEXT,id TEXT,data TEXT,PRIMARY KEY(src,id)); CREATE TABLE epss(id,probability,percentile); CREATE TABLE status(src,stamp,ok,error)')
            c.execute("INSERT INTO items VALUES('nvd',?,'{}')", (KEY,))
            jira.workflow.install(c)
        self.requests, self.answers = [], {}
        for patcher in (patch.object(jira.inventory, 'DATA', self.data), patch.object(jira, 'DEFAULTS', self.data / 'none.json'),
                        patch.object(jira, 'send', self.send)):
            patcher.start()
            self.addCleanup(patcher.stop)

    def connect(self):
        connection = sqlite3.connect(self.db)
        self.addCleanup(connection.close)
        return connection

    def send(self, request):
        path = request.full_url.removeprefix(SITE + '/rest/api/3')
        self.requests.append((path, json.loads(request.data) if request.data else None, dict(request.unredirected_hdrs)))
        answer = self.answers.get(path.split('?')[0], {})
        if isinstance(answer, int):
            raise HTTPError(request.full_url, answer, 'no', {}, io.BytesIO(b'{"errorMessages":["token secret-token of a@example.test"]}'))
        if isinstance(answer, Exception):
            raise answer
        return json.dumps(answer).encode()

    def ask(self, action, user=None, **more):
        return jira.handle(dict(action=action, **more), user, {}, self.connect, self.connect)

    def connected(self, user=None):
        return self.ask('save', user, projects=SITE + '/jira/software/projects/ABC/boards/1?x=1, xyz',
                        email='a@example.test', token='secret-token')

    def prepare(self):
        self.connected()
        self.answers = {'/issue/createmeta/ABC/issuetypes/2': {'fields': FORM, 'total': 5}, '/issue': {'key': 'ABC-5'}}
        self.form = dict(id=KEY, project='ABC', type='2', summary='Title', description='See https://example.test/a.\nEnd',
                         fields={'customfield_1': '8'}, labels=[], seen=SEEN)

    def posts(self):
        return [r for r in self.requests if r[0] == '/issue']

    def test_settings(self):
        result = self.connected()
        self.assertEqual((result['url'], result['projects'], result['configured']), (SITE, ['ABC', 'XYZ'], True))
        self.assertNotIn('secret-token', json.dumps([result, self.ask('status')]))
        stored = self.data / 'jira.env'
        self.assertEqual(jira.load(None)['token'], 'secret-token')
        if os.name == 'nt':
            self.assertNotIn('secret-token', stored.read_text())
        else:
            self.assertEqual(stored.stat().st_mode & 0o777, 0o600)
        self.assertEqual(base64.b64decode(self.requests[0][2]['Authorization'][6:]), b'a@example.test:secret-token')
        # An empty token keeps the saved one, but only for the same account.
        self.assertNotIn('error', self.ask('save', projects='ABC', email='a@example.test', token=''))
        self.assertIn('error', self.ask('save', projects='ABC', email='b@example.test', token=''))
        self.assertFalse(self.ask('remove')['configured'])
        self.assertFalse(stored.exists())

    def test_rejected_settings_are_not_saved(self):
        for more in (dict(url='http://demo.atlassian.net'), dict(url='https://demo.atlassian.net.example.test'),
                     dict(url='https://a@demo.atlassian.net'), dict(url='https://demo.atlassian.net:8443'),
                     dict(email='a@b\nJIRA_URL=x'), dict(projects='ABC"'), dict(projects=''), dict(token='a b')):
            values = dict(projects='ABC', url=SITE, email='a@example.test', token='secret-token') | more
            self.assertIn('error', self.ask('save', **values), more)
        self.assertEqual(self.requests, [])
        self.answers['/myself'] = 401
        error = self.connected()['error']
        self.assertNotIn('secret-token', error)
        self.assertNotIn('a@example.test', error)
        self.assertFalse((self.data / 'jira.env').exists())

    def test_passing_error_keeps_projects_and_lost_access_drops_them(self):
        self.connected()
        self.answers['/project/XYZ'] = 503
        self.assertIn('error', self.connected())
        self.assertEqual(self.ask('status')['projects'], ['ABC', 'XYZ'])
        self.answers['/project/XYZ'] = 404
        self.assertEqual(self.connected()['projects'], ['ABC'])

    def test_disconnect_wins_over_a_save_in_progress(self):
        with patch.object(jira, 'check', side_effect=lambda conf: (self.ask('remove'), dict(name='', projects=[dict(key='ABC', ok=True)]))[1]):
            self.assertIn('error', self.connected())
        self.assertFalse((self.data / 'jira.env').exists())

    def test_expired_token_is_not_an_empty_result(self):
        self.connected()
        self.answers |= {'/myself': 401, '/search/jql': {'issues': []}}
        self.assertIn('error', self.ask('search', id=KEY))

    def test_each_account_has_its_own_connection(self):
        self.connected(dict(uid='one', owner=False))
        self.assertTrue((self.data / 'profiles/one/jira.env').is_file())
        for user in (None, dict(uid='boss', owner=True), dict(uid='two', owner=False)):
            self.assertFalse(self.ask('status', user)['configured'])

    def test_handwritten_file_and_company_defaults(self):
        (self.data / 'none.json').write_text(json.dumps(dict(url=SITE, projects=['ABC'])))
        (self.data / 'jira.env').write_text('# mine\nJIRA_EMAIL = a@example.test\nJIRA_TOKEN=secret=token\n')
        self.assertEqual(jira.load(None), dict(url=SITE, email='a@example.test', token='secret=token', projects=['ABC']))
        (self.data / 'jira.env').write_bytes(b'\xff\xfeJ\0')
        self.assertFalse(self.ask('status')['configured'])
        (self.data / 'jira.env').write_text('JIRA_URL=https://example.test\nJIRA_EMAIL=a@example.test\nJIRA_TOKEN=dpapi:AAAA\n')
        self.assertEqual((jira.load(None)['url'], jira.load(None)['token']), (SITE, ''))

    def test_search(self):
        self.connected()
        self.answers['/search/jql'] = {'issues': [{'key': 'ABC-1', 'fields': {'summary': 'S', 'status': {'name': 'Open'}}}, {'key': 'x"'}]}
        result = self.ask('search', id=KEY)
        self.assertEqual([i['url'] for i in result['issues']], [SITE + '/browse/ABC-1'])
        self.assertEqual(self.requests[-1][1]['jql'], f'project in ("ABC","XYZ") AND text ~ "\\"{KEY}\\"" ORDER BY updated DESC')
        with self.assertRaises(ValueError):
            self.ask('search', id='CVE-1" OR project = "SECRET')

    def test_create_marks_the_cve_and_blocks_a_repeat(self):
        self.prepare()
        result = self.ask('create', **self.form)
        self.assertEqual((result['key'], result['work']['jira']), ('ABC-5', SITE + '/browse/ABC-5'))
        self.assertTrue(result['work']['reported'])
        fields = self.posts()[0][1]['fields']
        self.assertEqual((fields['project'], fields['issuetype'], fields['customfield_1']), ({'key': 'ABC'}, {'id': '2'}, {'id': '8'}))
        self.assertEqual(fields['description']['content'][0]['content'][1]['marks'][0]['attrs']['href'], 'https://example.test/a')
        self.assertIn('ABC-5', self.ask('create', **self.form)['error'])
        self.assertEqual(len(self.posts()), 1)
        before = jira.previous(self.connect, KEY)
        self.assertIn('error', self.ask('create', **self.form, again=True))
        # A lost answer needs a new consent, also when the earlier one is still ticked.
        self.answers['/issue'] = TimeoutError()
        lost = self.ask('create', **self.form, again=before['at'])
        self.assertEqual(lost['before']['state'], 'sending')
        self.assertIn('error', self.ask('create', **self.form, again=before['at']))
        self.assertEqual(len(self.posts()), 2)
        self.answers['/issue'] = {'key': 'ABC-6'}
        self.assertEqual(self.ask('create', **self.form, again=lost['before']['at'])['key'], 'ABC-6')

    def test_lost_answer_blocks_a_repeat_but_a_refusal_does_not(self):
        self.prepare()
        for answer, blocked in ((400, False), (TimeoutError(), True)):
            self.answers['/issue'] = answer
            self.assertIn('error', self.ask('create', **self.form))
            self.assertEqual(bool(jira.previous(self.connect, KEY)), blocked)
        self.assertIn('earlier attempt', self.ask('create', **self.form)['error'])
        self.assertEqual(len(self.posts()), 2)

    def test_incomplete_or_foreign_form_is_not_sent(self):
        self.prepare()
        for more in (dict(project='SECRET'), dict(type='2/../x'), dict(summary=' '), dict(fields={}), dict(fields={'customfield_1': '9'}),
                     dict(fields={'customfield_1': '8', 'reporter': 'x'}), dict(labels=['unknown'])):
            self.assertIn('error', self.ask('create', **(self.form | more)), more)
        self.assertEqual(self.posts(), [])
        self.assertIsNone(jira.previous(self.connect, KEY))

    def test_unsupported_required_field_is_named(self):
        fields = {f['fieldId']: f for f in FORM + [dict(fieldId='customfield_2', name='Approver', required=True, schema={'type': 'user'})]}
        result = jira.describe(fields)
        self.assertEqual((result['unsupported'], [f['key'] for f in result['fields']]), (['Approver'], ['customfield_1']))

    def test_no_redirect_with_the_token(self):
        self.assertIsNone(jira.NoRedirect().redirect_request(None, None, 302, '', {}, 'https://example.test'))
        self.assertIs(pulse.jira, jira)


if __name__ == '__main__':
    unittest.main()
