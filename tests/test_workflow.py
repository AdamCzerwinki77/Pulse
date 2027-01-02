from contextlib import closing
import datetime as dt
import io
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import threading
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'PULSE'))
import workflow

KEY = 'CVE-2026-90001'
SEEN = dict(kev=False, exploited=False, vcKev=False, code=[], fix='', score=7.5)


class ReportedCases(unittest.TestCase):
    def setUp(self):
        self.c = sqlite3.connect(':memory:')
        self.addCleanup(self.c.close)
        self.c.execute('CREATE TABLE items(src,id,payload)')
        self.c.execute('CREATE TABLE epss(id,probability)')
        self.c.execute('CREATE TABLE status(src,stamp)')
        workflow.install(self.c)
        self.c.execute('INSERT INTO items VALUES(?,?,?)', ('NVD', KEY, '{}'))
        self.c.commit()

    def edit(self, **body):
        result = workflow.edit(self.c, dict(id=KEY, **body))
        self.c.commit()
        return result

    def test_report_keeps_what_was_known(self):
        case = self.edit(stage='New', jira='https://jira.example/browse/DEMO-1', reported=SEEN)
        self.assertEqual(case['reported']['seen'], SEEN)
        self.assertEqual(case['jira'], 'https://jira.example/browse/DEMO-1')
        self.assertIn('Marked as reported', case['log'][-1][1])
        stored = json.loads(self.c.execute('SELECT payload FROM cases').fetchone()[0])
        self.assertEqual(stored, case)

    def test_other_edits_and_repeats_keep_the_report(self):
        at = self.edit(reported=SEEN)['reported']['at']
        case = self.edit(stage='Investigating', jira='', note='Checked', reported=SEEN)
        self.assertEqual(case['reported'], dict(at=at, seen=SEEN))
        self.assertNotIn('Report', case['log'][-1][1])
        self.assertIn('reported', self.edit(pinned=True))

    def test_update_and_removal(self):
        self.edit(reported=SEEN)
        case = self.edit(reported=dict(SEEN, kev=True, code=['nuclei']))
        self.assertTrue(case['reported']['seen']['kev'])
        self.assertIn('Report updated', case['log'][-1][1])
        case = self.edit(reported=None)
        self.assertNotIn('reported', case)
        self.assertIn('Report mark removed', case['log'][-1][1])

    def test_invalid_reports_change_nothing(self):
        for bad in ({}, dict(SEEN, code='nuclei'), dict(SEEN, code=['x' * 101]), dict(SEEN, score='9'),
                    dict(SEEN, score=11), dict(SEEN, score=True), dict(SEEN, fix=['1.2'])):
            with self.assertRaises((ValueError, KeyError)):
                workflow.edit(self.c, dict(id=KEY, reported=bad))
            self.c.rollback()
        self.assertFalse(self.c.execute('SELECT 1 FROM cases').fetchone())


class AlertPreferences(unittest.TestCase):
    PROFILE = 'a' * 36

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / 'test.sqlite'
        with closing(self.db()) as c:
            c.executescript('CREATE TABLE items(src,id,payload); CREATE TABLE epss(id,probability); CREATE TABLE status(src,stamp)')
            workflow.install(c)
            c.commit()
        self.items, self.sent = [], []

    def db(self):
        connection = sqlite3.connect(self.path)
        self.addCleanup(connection.close)  # Windows cannot delete an open file
        return connection

    def cycle(self, **body):
        def deliver(db, payload, desktop):
            self.sent.append(payload)
        snapshot = lambda: {'items': [dict(x) for x in self.items]}  # noqa: E731
        return workflow.alert_cycle(self.db, snapshot, dict(profile=self.PROFILE, **body), deliver)

    def add(self, number, product, score):
        self.items.append(dict(id=f'CVE-2027-{number}', product=product, title=product + ' flaw', desc='A flaw.', score=score, rev='1',
                               date='2027-01-01T00:00:00Z', links={}, src=[]))

    def test_new_thresholds_keep_pending_alerts_and_stay_quiet_about_old_entries(self):
        self.cycle(enabled=True, watchlist={})
        self.add(10001, 'Redis', 5)
        self.cycle(check=True)
        self.assertEqual(self.sent, [])
        self.add(10002, 'Grafana', 9.9)  # waits for the next check
        rules = {'$default': {'banner': 'all'}}
        self.cycle(enabled=True, saveNews=True, watchlist={'rules': rules})
        self.cycle(check=True)
        self.assertEqual(len(self.sent), 1)
        self.assertIn('10002', json.dumps(self.sent))
        self.assertNotIn('10001', json.dumps(self.sent))
        self.add(10003, 'Redis', 5)
        self.cycle(check=True)
        self.assertEqual(len(self.sent), 2)

    def test_a_tab_with_old_rules_does_not_repeat_alerts(self):
        old, new = {'rules': {}}, {'rules': {'$default': {'banner': 'off'}}}
        self.cycle(enabled=True, watchlist=old, watchlistAt=0)
        self.add(10004, 'Grafana', 9.8)
        self.cycle(check=True, watchlist=old, watchlistAt=0)
        self.assertEqual(len(self.sent), 1)
        self.cycle(enabled=True, saveNews=True, watchlist=new, watchlistAt=5)
        self.add(10005, 'Grafana', 9.9)
        for stale in (dict(watchlistAt=0), {}):  # {}: a tab still running an older release
            self.cycle(check=True, watchlist=new, watchlistAt=5)
            self.cycle(check=True, watchlist=old, **stale)
        self.assertEqual(len(self.sent), 1)
        # Back to the earlier rules: only the entry that was never announced is new.
        self.cycle(check=True, watchlist=old, watchlistAt=6)
        self.assertEqual(len(self.sent), 2)
        self.assertIn('10005', json.dumps(self.sent[-1]))
        self.assertNotIn('10004', json.dumps(self.sent[-1]))

    def test_an_entry_that_returns_is_announced_only_when_changed(self):
        self.cycle(enabled=True, watchlist={})
        self.add(10006, 'Grafana', 9.8)
        self.cycle(check=True)
        x = self.items.pop()
        for score, rev, alerts in ((9.8, '1', 1), (5, '2', 1), (9.8, '1', 1), (9.9, '3', 2)):
            self.items = [dict(x, score=score, rev=rev)]
            self.cycle(check=True)
            self.assertEqual(len(self.sent), alerts, rev)

    def test_failed_delivery_is_retried_a_few_times(self):
        calls = []
        self.addCleanup(setattr, workflow, 'RETRY', workflow.RETRY)

        def broken(db, payload, desktop):
            calls.append(payload)
            raise OSError('no desktop')
        snapshot = lambda: {'items': [dict(x) for x in self.items]}  # noqa: E731
        self.cycle(enabled=True, watchlist={})
        self.add(10007, 'Grafana', 9.8)

        def check():
            workflow.alert_cycle(self.db, snapshot, dict(profile=self.PROFILE, check=True), broken)
        for _ in range(4):
            check()
        self.assertEqual(len(calls), 1)  # many checks in a row are one try
        workflow.RETRY = 0
        check()
        self.add(10009, 'Grafana', 9.7)
        check()  # the last try of 10007, the first one of 10009
        check()
        check()
        self.assertEqual(len(calls), 5)
        self.assertNotIn('10007', json.dumps(calls[3:]))
        check()
        self.assertEqual(len(calls), 5)
        self.add(10008, 'Grafana', 9.8)
        self.cycle(check=True)
        self.assertEqual(len(self.sent), 1)

    def test_news_failure_does_not_lose_a_cve(self):
        self.cycle(enabled=True, watchlist={})
        self.add(10010, 'Grafana', 9.8)
        now = dt.datetime.now(dt.timezone.utc).isoformat()
        self.items.append(dict(id='news:1', news=True, title='Grafana zero-day actively exploited', date=now, rev='1',
                               links={'Example': 'https://news.example/1'}, src=[]))
        shown = []

        def deliver(db, payload, desktop):
            if 'NEWS' in payload['kind']:
                raise sqlite3.OperationalError('database is locked')
            shown.append(payload)
        workflow.alert_cycle(self.db, lambda: {'items': [dict(x) for x in self.items]}, dict(profile=self.PROFILE, check=True), deliver)
        self.assertEqual(len(shown), 1)
        self.cycle(check=True)
        self.assertEqual(self.sent, [])
        self.addCleanup(setattr, workflow, 'RETRY', workflow.RETRY)
        workflow.RETRY = 0
        self.cycle(check=True)
        self.assertEqual(len(self.sent), 1)
        self.assertIn('NEWS', self.sent[0]['kind'])

    def test_bookmark_is_not_announced_again_and_old_save_is_ignored(self):
        wide, narrow = {'rules': {'$default': {'banner': 'all'}}}, {'rules': {'$default': {'banner': 'p0'}}}
        self.cycle(enabled=True, watchlist=wide, watchlistAt=1)
        self.add(10011, 'Grafana', 5)
        self.items[0]['work'] = {'pinned': True}
        self.cycle(check=True)
        for at, rules in ((2, narrow), (3, wide)):
            self.cycle(enabled=True, saveNews=True, watchlist=rules, watchlistAt=at)
            self.cycle(check=True)
        self.assertEqual(len(self.sent), 1)
        # Saving only news in a tab with old rules keeps the newer ones.
        self.cycle(enabled=True, saveNews=True, watchlist=narrow, watchlistAt=2)
        self.add(10012, 'Grafana', 5)
        self.cycle(check=True)
        self.assertEqual(len(self.sent), 2)


class BannerLinks(unittest.TestCase):
    def test_links_ask_for_the_open_tab(self):
        try:
            import banner
        except ImportError:
            self.skipTest('no tkinter')
        home = 'http://127.0.0.1:8765/'
        self.assertEqual(banner.dashboard_url({'group': 'a' * 32}), home + '#open:alert-group=' + 'a' * 32)
        self.assertEqual(banner.dashboard_url({'cve': 'CVE-2027-12345'}), home + '#open:cve=CVE-2027-12345')
        self.assertEqual(banner.dashboard_url({'url': 'https://news.example/1'}), 'https://news.example/1')

    def test_click_uses_the_open_window(self):
        try:
            import banner
        except ImportError:
            self.skipTest('no tkinter')
        cve, opened = {'cve': 'CVE-2027-12345'}, []
        for focus, answer, expected in ((True, b'1', 0), (True, b'0', 1), (True, b'', 1), (False, b'1', 1)):
            opened.clear()
            out = io.StringIO()
            with mock.patch('sys.stdin', mock.Mock(buffer=io.BytesIO(answer + b'\n'))), mock.patch('sys.stdout', out):
                banner.open_link(cve, lambda: focus, opened.append)
            self.assertEqual(len(opened), expected)
            self.assertEqual('#cve=CVE-2027-12345' in out.getvalue(), focus)
        opened.clear()
        banner.open_link({'url': 'https://news.example/1'}, self.fail, opened.append)
        self.assertEqual(opened, ['https://news.example/1'])

    def test_server_passes_the_alert_to_one_tab(self):
        self.assertFalse(workflow.ask_open_tab('#cve=<script>', 0))
        self.assertFalse(workflow.ask_open_tab('#cve=CVE-2027-12345', .05))
        self.assertIsNone(workflow.take_open_tab())  # too late: a new tab has opened
        timer = threading.Timer(.05, lambda: taken.append(workflow.take_open_tab()))
        taken = []
        timer.start()
        self.assertTrue(workflow.ask_open_tab('#cve=CVE-2027-12345', 2))
        timer.join()
        self.assertEqual(taken, ['#cve=CVE-2027-12345'])
        self.assertIsNone(workflow.take_open_tab())


if __name__ == '__main__':
    unittest.main()
