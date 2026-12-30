"""Update API without network, processes or a real installation."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'PULSE'))
import update_service as s

REPO = 'example/Pulse'
RELEASE = dict(repo=REPO, available=True, version='2.20', notes='Fixes', asset_id=32, size=9, digest='sha256:abc')
APPROVED = dict(action='install', version='2.20', digest='sha256:abc')


class Service(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / 'app'
        (self.root / 'config').mkdir(parents=True)
        self.enterContext(patch.object(s, 'ROOT', self.root))
        self.enterContext(patch.object(s.inventory, 'CONFIG', self.root / 'config'))
        self.enterContext(patch.dict(os.environ, {'PULSE_GITHUB_REPO': REPO}))
        self.enterContext(patch.object(s, 'cache', dict(at=None, release=None, error='')))
        self.enterContext(patch.object(s, 'installing', False))
        self.blocked = self.enterContext(patch.object(s, 'blocked', return_value=''))
        self.check = self.enterContext(patch.object(s.github_updates, 'check', return_value=RELEASE))
        self.stop = Mock()

    def call(self, user=None, **body):
        return s.handle(body, user, '2.19', self.stop)

    def test_only_owner(self):
        for action in ('status', 'check', 'install'):
            self.assertEqual(self.call({'owner': False}, action=action), {'allowed': False})
        self.check.assert_not_called()
        self.assertTrue(self.call({'owner': True}, action='status')['available'])
        with self.assertRaises(ValueError):
            self.call(action='other')

    def test_status_is_cached_and_check_is_not(self):
        for action in ('status', 'status', 'check'):
            result = self.call(action=action)
        self.assertEqual(self.check.call_count, 2)
        self.assertNotIn('asset_id', result)

    def test_errors_and_missing_repository(self):
        self.check.side_effect = s.github_updates.UpdateError('offline')
        result = self.call(action='check')
        self.assertEqual((result['error'], result['available']), ('offline', False))
        with patch.dict(os.environ, {'PULSE_GITHUB_REPO': ''}):
            self.assertFalse(self.call(action='check')['configured'])
        del os.environ['PULSE_GITHUB_REPO']
        self.assertEqual(s.repository(), s.DEFAULT_REPO)
        path = self.root / 'config/github.json'
        path.write_text('{"repo":"other/name"}')
        self.assertEqual(s.repository(), 'other/name')
        path.write_text('[]')
        self.assertIn('github.json', self.call(action='check')['error'])

    def test_install_needs_the_reviewed_release(self):
        with patch.object(s, 'start') as start:
            self.assertFalse(self.call(**APPROVED)['installing'])  # never checked
            self.call(action='check')
            self.assertFalse(self.call(**{**APPROVED, 'digest': 'sha256:x'})['installing'])
            self.blocked.return_value = 'manual'
            self.assertEqual(self.call(action='status')['manual'], 'manual')
            self.assertFalse(self.call(**APPROVED)['installing'])
            self.blocked.return_value = ''
            start.assert_not_called()
            start.side_effect = s.github_updates.UpdateError('disk')
            self.assertEqual(self.call(**APPROVED)['error'], 'disk')
            self.stop.assert_not_called()
            start.side_effect = None
            self.assertEqual(self.call(**APPROVED), {'installing': True})
            self.stop.assert_called_once_with()
            self.assertFalse(self.call(**APPROVED)['installing'])
            self.assertEqual(start.call_count, 2)

    def test_start_requires_a_waiting_updater(self):
        package = self.root.parent / '.upgrade-test/PULSE'
        package.mkdir(parents=True)
        with patch.object(s.github_updates, 'stage', return_value=package), patch.object(s.subprocess, 'Popen') as run:
            wait = run.return_value.wait
            wait.side_effect = subprocess.TimeoutExpired('x', 3)
            s.start('2.19', RELEASE)
            self.assertTrue(package.exists())
            self.assertIn(str(os.getpid()), run.call_args.args[0])
            wait.side_effect = None
            with self.assertRaises(s.github_updates.UpdateError):
                s.start('2.19', RELEASE)
            self.assertFalse(package.exists())


if __name__ == '__main__':
    unittest.main()
