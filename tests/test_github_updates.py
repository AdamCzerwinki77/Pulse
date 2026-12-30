"""Offline tests. No network, local installation, tokens or user profiles needed."""
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.request import Request
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'PULSE'))
import github_updates as gh


REPO = 'example/Pulse'
VERSION = '2.20'


def archive(extra=None, *, corrupt=False, omitted=False, link=False):
    dest = io.BytesIO()
    files = {name: b'example' for name in sorted(gh.REQUIRED_FILES)}
    if omitted:
        del files['pulse.py']
    manifest = {n: hashlib.sha256(b).hexdigest() for n, b in files.items()}
    if corrupt:
        manifest['updater.py'] = '0' * 64
    with zipfile.ZipFile(dest, 'w') as z:
        for name, body in files.items():
            info = zipfile.ZipInfo('PULSE/' + name)
            if link and name == 'START.cmd':
                info.external_attr = (stat.S_IFLNK | 0o777) << 16
            z.writestr(info, body)
        if extra:
            z.writestr(extra, b'x')
        z.writestr('PULSE/release.json', json.dumps(dict(version=VERSION, files=manifest)))
    return dest.getvalue()


def metadata(raw):
    return dict(tag_name='v'+VERSION, draft=False, prerelease=False, body='Fixes',
                assets=[dict(name='PULSE-2.20.zip', id=32, size=len(raw), state='uploaded',
                             digest='sha256:' + hashlib.sha256(raw).hexdigest())])


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.parent = Path(root.name)
        self.raw = archive()
        self.meta = metadata(self.raw)
        api = patch.object(gh, '_request', side_effect=lambda repo, asset_id=None:
                           self.raw if asset_id else json.dumps(self.meta).encode())
        self.api = api.start()
        self.addCleanup(api.stop)

    def check(self, current='2.19'):
        return gh.check(REPO, current)

    def stage(self, release):
        return gh.stage(REPO, '2.19', release, self.parent)

    def test_numeric_version_order_and_successful_stage(self):
        self.assertFalse(self.check('2.20.0')['available'])
        self.assertFalse(self.check('2.21')['available'])
        self.assertTrue(self.check('2.9')['available'])
        directory = self.stage(self.check())
        self.assertEqual(directory.parent.parent, self.parent)
        self.assertEqual((directory / 'updater.py').read_bytes(), b'example')
        self.api.assert_called_with(REPO, 32)

    def test_bad_release(self):
        for name, value in [('digest', None), ('digest', 'md5:invalid'), ('size', gh.MAX_ARCHIVE+1),
                            ('name', 'another.zip'), ('id', -1), ('state', 'open')]:
            with self.subTest(field=name), self.assertRaises(gh.UpdateError):
                self.meta = metadata(self.raw)
                self.meta['assets'][0][name] = value
                self.check()
        for name, value in [('draft', True), ('prerelease', True), ('tag_name', 'v2.21-beta')]:
            with self.subTest(field=name), self.assertRaises(gh.UpdateError):
                self.meta = metadata(self.raw)
                self.meta[name] = value
                self.check()

    def test_no_download_if_approval_stale(self):
        approved = self.check()
        self.meta['assets'][0]['id'] += 1
        with self.assertRaises(gh.UpdateError):
            self.stage(approved)
        self.assertEqual(self.api.call_count, 2)

    def test_reject_modified_download_before_staging(self):
        self.raw = b'X' + self.raw[1:]
        with self.assertRaises(gh.UpdateError):
            self.stage(self.check())
        self.assertFalse(list(self.parent.iterdir()))

    def test_reject_bad_zip_and_cleanup(self):
        for blob in [archive(e) for e in ('PULSE/../README.md', 'PULSE/NUL.txt', 'PULSE/START.CMD',
                                          'PULSE/evil:data', 'PULSE/a\\b', 'PULSE/extra.py')] + [
                archive(link=True), archive(corrupt=True), archive(omitted=True), b'not a ZIP']:
            self.raw = blob
            self.meta = metadata(blob)
            with self.assertRaises(gh.UpdateError):
                self.stage(self.check())
            self.assertFalse(list(self.parent.iterdir()))
        with patch.object(gh, 'MAX_EXPANDED', 16):
            self.raw = archive()
            self.meta = metadata(self.raw)
            with self.assertRaises(gh.UpdateError):
                self.stage(self.check())


class TransportTests(unittest.TestCase):
    def test_repository_path(self):
        self.assertEqual(gh.validate_repo(REPO), REPO)
        for value in ('../test', 'owner/foo.git', 'https://github.com/x/y', 'x/y#z', 'x/y/..'):
            with self.assertRaises(gh.UpdateError):
                gh.validate_repo(value)

    def test_no_token_on_redirect(self):
        req = Request('https://api.github.com/repos/example/Pulse/releases/assets/32',
                      headers={'Accept': 'application/octet-stream'})
        req.add_unredirected_header('Authorization', 'Bearer mock')
        redirect = gh._ReleaseRedirect().redirect_request
        signed = 'https://release-assets.githubusercontent.com/temp?sig=example'
        redirected = redirect(req, None, 302, '', {}, signed)
        self.assertFalse(redirected.has_header('Authorization'))
        for location in ('http://release-assets.githubusercontent.com/temp', 'https://example.com/',
                         'https://user@release-assets.githubusercontent.com/'):
            with self.assertRaises(gh.UpdateError):
                redirect(req, None, 302, '', {}, location)

    @patch.dict(os.environ, {'PULSE_GITHUB_TOKEN': 'example-only'})
    @patch.object(gh, 'build_opener')
    def test_authenticated_request_errors_redacted(self, opener):
        send = opener.return_value.open
        send.side_effect = OSError('example-only')
        with self.assertRaises(gh.UpdateError) as error:
            gh.check(REPO, '2.19')
        req = send.call_args.args[0]
        self.assertEqual(req.full_url, 'https://api.github.com/repos/example/Pulse/releases/latest')
        self.assertEqual(req.get_header('Authorization'), 'Bearer example-only')
        self.assertNotIn('example-only', str(error.exception))


if __name__ == '__main__':
    unittest.main()
