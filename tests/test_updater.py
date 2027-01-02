"""Synthetic migration and rollback checks. Never open a live server or launch START.cmd."""
from contextlib import closing, nullcontext
import json
import os
from pathlib import Path
import socket
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'PULSE'))
import updater as u


def catalog(group):
    data = dict(inventories={group: 'Firefox'}, aliases={}, cpeNames={}, cpeAliases={},
                productExtras={}, ambiguous=[], vendorNames=[])
    return (json.dumps(data) + '\r\n').encode()


class Migration(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name).resolve()
        self.source = base / 'release'
        self.target = base / 'existing'
        self.target.mkdir()
        self.source.mkdir()
        self.enterContext(patch.dict(os.environ, {'PULSE_DATA': ''}))
        self.enterContext(patch.object(u, 'SOURCE', self.source))
        self.enterContext(patch.object(u, 'offline', nullcontext))
        self.enterContext(patch.object(u, 'handed_over', False))
        self.launch = self.enterContext(patch.object(u, 'launch'))
        for name in ('pulse.py', 'START.cmd', 'index.html'):
            (self.target / name).write_bytes(b'old')
        self.enterContext(patch.object(u, 'OLD_SERVER', [u.digest(self.target / 'pulse.py')]))
        self.enterContext(patch.object(u, 'OLD_START', [u.digest(self.target / 'START.cmd')]))
        self.catalog = self.target / 'catalog.json'
        self.local = self.target / 'config/catalog.local.json'
        self.catalog.write_bytes(catalog('Example'))
        (self.target / 'defender.py').write_text(
            "VENDOR_PRODUCTS = {('example', 'browser'): 'Firefox'}\n", encoding='utf8')
        self.profile = self.target / 'profiles' / 'abc' / 'private.sqlite'
        self.profile.parent.mkdir(parents=True)
        for db in ('pulse.sqlite', 'ui_state.sqlite', 'accounts.sqlite', self.profile):
            with closing(sqlite3.connect(self.target / db)) as conn:
                conn.execute('CREATE TABLE items (id TEXT)')
                conn.execute('CREATE TABLE ui_state (kind TEXT, key TEXT, value TEXT)')
                conn.executemany('INSERT INTO ui_state VALUES (?,?,?)', [
                    ('history', 'read', '{"$map":[["CVE-2026-12345","rev1"]]}'),
                    ('prefs', 'pulse.rules', json.dumps({'owner': str(db)})),
                    ('prefs', 'pulse.defender', '{"at":123}'),
                ])
                conn.commit()
        self.release('2.19')

    def release(self, version):
        for name in u.REQUIRED_FILES:
            (self.source / name).write_text(version + name, encoding='utf8')
        (self.source / 'advisories.json').write_text('{"Shipped": {"url": "https://%s.example"}}' % version)
        (self.source / 'inventory.py').write_bytes(Path(u.__file__).with_name('inventory.py').read_bytes())
        files = {f: u.digest(self.source / f) for f in u.REQUIRED_FILES}
        (self.source / 'release.json').write_text(json.dumps(dict(files=files, version=version)), encoding='utf8')

    def databases(self):
        folder = u.data_folder(self.target)
        found = [folder / n for n in u.DATABASES] + list(folder.glob('profiles/*/private.sqlite'))
        self.assertEqual(set(self.target.rglob('*.sqlite')), set(found))  # exactly one live copy
        return {p.relative_to(folder).as_posix(): u.state(p) for p in found}

    def test_migration_then_rollback_after_new_reads(self):
        before = self.databases()
        self.assertTrue(u.install(self.target))
        self.assertEqual(self.local.read_bytes(), self.catalog.read_bytes())
        aliases = json.loads(self.local.with_name('defender.local.json').read_bytes())
        self.assertEqual(aliases['vendors'], {'example:browser': 'Firefox'})
        self.assertEqual(self.databases(), before)
        backup, = self.target.parent.glob('PULSE-backup-*')
        self.assertEqual(u.data_folder(self.target), self.target / 'data')
        for name in before:
            self.assertEqual(before[name], u.state(backup / name))
        with closing(sqlite3.connect(self.target / 'data/profiles/abc/private.sqlite')) as db:
            db.execute("UPDATE ui_state SET value=? WHERE key='read'", ('{"$map":[["CVE-2026-12345","rev2"]]}',))
            db.commit()
        after = self.databases()
        self.assertNotEqual(after, before)
        u.rollback(self.target, backup)
        self.assertEqual(u.data_folder(self.target), self.target)
        self.assertFalse((self.target / 'data').exists())
        self.assertEqual(self.databases(), after)
        self.assertEqual((self.target / 'pulse.py').read_bytes(), b'old')
        self.assertEqual(self.local.read_bytes(), self.catalog.read_bytes())
        self.assertFalse((self.target / 'release.json').exists())

    def test_local_override_custom_launcher_and_next_release(self):
        self.local.parent.mkdir()
        self.local.write_bytes(catalog('Custom'))
        self.local.with_name('defender.local.json').write_bytes(b'{"products":{},"vendors":{}}')
        (self.target / 'START.cmd').write_bytes(b'custom')
        before = self.databases()
        for version in ('2.19', '2.20'):
            self.release(version)
            self.assertFalse(u.install(self.target))
            self.assertIn(b'Custom', self.local.read_bytes())
            self.assertEqual(self.local.with_name('defender.local.json').read_bytes(), b'{"products":{},"vendors":{}}')
            self.assertEqual((self.target / 'START.cmd').read_bytes(), b'custom')
            self.assertEqual(before, self.databases())

    def test_newer_release_may_add_files(self):
        u.install(self.target)
        with patch.object(u, 'REQUIRED_FILES', u.REQUIRED_FILES | {'added.py'}):
            self.release('2.20')
            self.assertTrue(u.install(self.target))
            self.assertTrue((self.target / 'added.py').is_file())
            u.rollback(self.target, u.latest_backup(self.target))
        self.assertFalse((self.target / 'added.py').exists())
        self.assertEqual((self.target / 'pulse.py').read_bytes(), b'2.19pulse.py')

    def test_rollback_from_the_installation_folder(self):
        u.install(self.target)
        with patch.object(u, 'SOURCE', self.target):
            u.main(['--rollback'])
        self.assertEqual((self.target / 'pulse.py').read_bytes(), b'old')

    def test_interrupted_update_is_undone_and_finished(self):
        replace = Path.replace

        class PowerLoss(BaseException):
            pass

        def stop(path, dest):
            if path.name == 'release.json':
                raise PowerLoss
            return replace(path, dest)
        with patch.object(Path, 'replace', stop), patch.object(u, 'restore_files', side_effect=PowerLoss):
            with self.assertRaises(PowerLoss):
                u.install(self.target)
        self.assertEqual((self.target / 'pulse.py').read_bytes(), b'2.19pulse.py')
        with self.assertRaises(RuntimeError):
            u.installed_version(self.target)
        self.release('2.20')
        u.install(self.target)
        self.assertEqual(u.installed_version(self.target), ((2, 20), False))
        u.rollback(self.target, u.latest_backup(self.target))
        self.assertEqual((self.target / 'pulse.py').read_bytes(), b'old')
        self.assertFalse((self.target / 'advisories.json').exists())

    def test_failed_update_keeps_the_earlier_rollback(self):
        u.install(self.target)
        self.release('2.20')
        with patch.object(u, 'compare_state', side_effect=RuntimeError('test')):
            with self.assertRaisesRegex(RuntimeError, 'test'):
                u.install(self.target)
        # Files users edit do not block a rollback, and an own launcher stays.
        (self.target / 'START.cmd').write_bytes(b'with key')
        (self.target / 'README.md').write_bytes(b'edited')
        u.rollback(self.target, u.latest_backup(self.target))
        self.assertEqual((self.target / 'pulse.py').read_bytes(), b'old')
        self.assertEqual((self.target / 'START.cmd').read_bytes(), b'with key')
        with self.assertRaises(RuntimeError):
            u.latest_backup(self.target)

    def test_locked_file_does_not_stop_the_rest_of_the_restore(self):
        original = {n: u.digest(self.target / n) for n in ('pulse.py', 'START.cmd', 'index.html')}
        backup = self.target.parent / 'copy'
        backup.mkdir()
        for name in original:
            (backup / name).write_bytes(b'old')
            (self.target / name).write_bytes(b'new')
        copy = u.shutil.copy2

        def locked(source, dest):
            if dest.name == 'pulse.py':
                raise PermissionError
            return copy(source, dest)
        with patch.object(u.shutil, 'copy2', locked), patch.object(u.time, 'sleep') as sleep:
            with self.assertRaisesRegex(RuntimeError, 'pulse.py.*copy'):
                u.restore_files(self.target, backup, original, original)
        self.assertEqual(sleep.call_count, 19)
        self.assertEqual((self.target / 'index.html').read_bytes(), b'old')

    def test_own_feeds_survive_every_update(self):
        feeds, local = self.target / 'advisories.json', self.target / 'config/advisories.local.json'
        for version, own in (('2.19', 'First'), ('2.20', 'Second')):
            self.release(version)
            current = json.loads(feeds.read_bytes()) if feeds.exists() else {}
            feeds.write_text(json.dumps({**current, own: {'url': 'https://own.example'}}))
            u.install(self.target)
        self.assertLessEqual({'First', 'Second'}, set(json.loads(local.read_bytes())))
        before = local.read_bytes()
        self.release('2.21')  # a changed shipped feed is not a user edit
        u.install(self.target)
        self.assertEqual(local.read_bytes(), before)

    def test_drive_without_hard_links(self):
        with patch.object(os, 'link', side_effect=OSError('unsupported')):
            u.install(self.target)
        self.assertEqual(self.local.read_bytes(), self.catalog.read_bytes())

    def test_update_after_rollback_uses_the_newest_data(self):
        u.install(self.target)
        u.rollback(self.target, u.latest_backup(self.target))
        with closing(sqlite3.connect(self.target / 'ui_state.sqlite')) as db:
            db.execute("INSERT INTO ui_state VALUES ('prefs','later','1')")
            db.commit()
        u.install(self.target)
        self.assertIn(('prefs', 'later'), self.databases()['ui_state.sqlite'])

    def test_jira_connections_follow_the_databases(self):
        u.install(self.target)
        names = ('jira.env', 'profiles/abc/jira.env')
        for name in names:
            (self.target / 'data' / name).write_text(name)
        u.rollback(self.target, u.latest_backup(self.target))
        self.assertEqual([(self.target / n).read_text() for n in names], list(names))
        u.install(self.target)
        self.assertEqual([(self.target / 'data' / n).read_text() for n in names], list(names))
        self.assertEqual([p for p in self.target.parent.rglob('jira.env') if self.target / 'data' not in p.parents], [])

    def test_interrupted_update_of_a_release_without_jira(self):
        class PowerLoss(BaseException):
            pass
        replace = Path.replace

        def stop(path, dest):
            if path.name == 'release.json':
                raise PowerLoss
            return replace(path, dest)
        with patch.object(u, 'REQUIRED_FILES', u.REQUIRED_FILES - {'jira.py'}):
            self.release('2.20')
            with patch.object(Path, 'replace', stop), patch.object(u, 'restore_files', side_effect=PowerLoss):
                with self.assertRaises(PowerLoss):
                    u.install(self.target)
        self.release('2.21')
        u.install(self.target)
        self.assertEqual(u.installed_version(self.target)[0], (2, 21))

    def test_old_copy_in_data_never_wins(self):
        import shutil
        shutil.copytree(self.target / 'profiles', self.target / 'data/profiles')
        for name in u.DATABASES:
            shutil.copy2(self.target / name, self.target / 'data')
        with closing(sqlite3.connect(self.target / 'ui_state.sqlite')) as db:
            db.execute("INSERT INTO ui_state VALUES ('prefs','later','1')")
            db.commit()
        self.release('2.20')
        u.install(self.target)
        self.assertIn(('prefs', 'later'), self.databases()['ui_state.sqlite'])
        self.assertEqual(len(list(self.target.parent.glob('PULSE-backup-*/data/pulse.sqlite'))), 1)

    def test_split_databases_stop_the_update(self):
        self.release('2.20')
        u.install(self.target)
        for name in ('accounts.sqlite', 'profiles'):
            os.replace(self.target / 'data' / name, self.target / name)
            for action in (lambda: u.install(self.target),
                           lambda: u.rollback(self.target, u.latest_backup(self.target))):
                with self.assertRaisesRegex(RuntimeError, 'podzielone'):
                    action()
            os.replace(self.target / name, self.target / 'data' / name)
        u.install(self.target)

    def test_messages_never_stop_an_update(self):
        import subprocess
        code = "import sys; sys.path.insert(0, sys.argv[1]); import updater; print('Odłożono')"
        subprocess.run([sys.executable, '-B', '-c', code, str(Path(u.__file__).parent)], check=True,
                       stdout=subprocess.DEVNULL, env={**os.environ, 'PYTHONIOENCODING': 'cp1252'})

    def test_failed_move_keeps_the_old_place(self):
        before = self.databases()
        (self.target / 'data').mkdir()
        (self.target / 'data/own.txt').write_text('x')
        self.assertTrue(u.install(self.target))
        self.assertEqual(u.data_folder(self.target), self.target)
        self.assertEqual(self.databases(), before)
        self.assertFalse(list(self.target.glob('.data-*')))
        (self.target / 'data/own.txt').unlink()  # the next update tries again
        u.install(self.target)
        self.assertEqual(u.data_folder(self.target), self.target / 'data')
        self.assertEqual(self.databases(), before)

    def test_interrupted_moves_never_mix_databases(self):
        self.release('2.20')
        before = self.databases()

        class PowerLoss(BaseException):
            pass
        with patch.object(u, 'retire_root', side_effect=PowerLoss), self.assertRaises(PowerLoss):
            u.install(self.target)
        self.assertEqual(u.data_folder(self.target), self.target / 'data')
        u.install(self.target)  # finishes the clean-up
        self.assertEqual(self.databases(), before)
        backup = u.latest_backup(self.target)
        replace, moved = os.replace, []

        def stop(source, dest):
            if Path(dest).suffix == '.sqlite' and len(moved) == 2:
                raise PowerLoss
            moved.append(dest)
            return replace(source, dest)
        with patch.object(u.os, 'replace', stop), self.assertRaises(PowerLoss):
            u.move_from_data(self.target, backup)
        self.assertEqual(u.data_folder(self.target), self.target / 'data')  # still complete and in use
        u.install(self.target)
        self.assertEqual(self.databases(), before)

    def test_newer_program_keeps_data_on_rollback(self):
        for version in ('2.20', '2.21'):
            self.release(version)
            u.install(self.target)
        u.rollback(self.target, u.latest_backup(self.target))
        self.assertEqual((self.target / 'pulse.py').read_bytes(), b'2.20pulse.py')
        self.assertEqual(u.data_folder(self.target), self.target / 'data')

    def test_bad_release_or_busy(self):
        with patch.object(u, 'offline', side_effect=RuntimeError('busy')):
            with self.assertRaisesRegex(RuntimeError, 'busy'):
                u.install(self.target)
        for name in ('README.md', 'pulse.py'):
            (self.source / name).unlink()
            with self.assertRaises(RuntimeError):
                u.install(self.target)
            self.release('2.19')
        (self.source / 'release.json').write_text('{"version":"2.19","files":{"../bad": "x"}}')
        with self.assertRaises(RuntimeError):
            u.install(self.target)
        self.assertFalse(self.local.exists())
        self.assertEqual((self.target / 'pulse.py').read_bytes(), b'old')

    def test_failure_after_file_swap_restores_program_and_reopens(self):
        original = self.databases()
        with patch.object(u, 'wait_server') as wait, patch.object(u, 'compare_state', side_effect=RuntimeError('test')):
            with self.assertRaisesRegex(RuntimeError, 'test'):
                u.main(['--target', str(self.target), '--wait-pid', '123'])
        wait.assert_called_once_with(123)
        self.launch.assert_called_once_with(self.target)
        self.assertEqual(self.databases(), original)
        self.assertEqual((self.target / 'pulse.py').read_bytes(), b'old')
        self.assertFalse((self.target / 'release.json').exists())


class Port(unittest.TestCase):
    def test_listener_blocks_but_closed_connections_do_not(self):
        with socket.create_server(('127.0.0.1', 0)) as server:
            port = server.getsockname()[1]
            client = socket.create_connection(('127.0.0.1', port))
            connection = server.accept()[0]
            with self.assertRaisesRegex(RuntimeError, str(port)), u.offline(port):
                pass
            connection.close()  # the server side closes first and keeps the expiring connection
            client.close()
        with u.offline(port):
            pass


if __name__ == '__main__':
    unittest.main()
