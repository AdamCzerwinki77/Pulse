from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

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


if __name__ == '__main__':
    unittest.main()
