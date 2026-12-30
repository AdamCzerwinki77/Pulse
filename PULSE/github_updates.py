"""Read a configured GitHub release. Only the server calls this module.

The GitHub repository and its release publishers are trusted to distribute
code. SHA-256 checks bind a download to the asset reviewed by the operator.
No browser-supplied URLs, credentials or filenames are used.
"""
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import build_opener, HTTPRedirectHandler, Request
import zipfile

from updater import REQUIRED_FILES


MAX_ARCHIVE = 16 * 1024 * 1024
MAX_EXPANDED = 48 * 1024 * 1024
ASSET_HOSTS = {'release-assets.githubusercontent.com', 'objects.githubusercontent.com',
               'github-releases.githubusercontent.com'}


class UpdateError(Exception):
    """Messages are suitable for display. Never include a URL, token or response."""


def validate_repo(repo):
    if (not isinstance(repo, str) or
            not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_-][A-Za-z0-9_.-]{0,99}', repo)
            or repo.lower().endswith('.git')):
        raise UpdateError('Configure the GitHub repository as owner/repository.')
    return repo


def _token():
    token = os.environ.get('PULSE_GITHUB_TOKEN', '').strip()
    if not token:
        # Never search the app directory or PATH for a program that handles credentials.
        programs = os.environ.get('ProgramW6432') or os.environ.get('ProgramFiles', '')
        gh = Path(programs) / 'GitHub CLI' / 'gh.exe'
        if os.name == 'nt' and gh.is_absolute() and gh.is_file():
            try:
                proc = subprocess.run(
                    [str(gh), 'auth', 'token', '--hostname', 'github.com'],
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                    timeout=8, creationflags=subprocess.CREATE_NO_WINDOW, cwd=gh.parent)
                if proc.returncode == 0:
                    token = proc.stdout.decode('ascii').strip()
            except (OSError, UnicodeError, subprocess.SubprocessError):
                raise UpdateError('GitHub CLI authentication failed.') from None
    if token and not re.fullmatch(r'[A-Za-z0-9_.-]+', token):
        raise UpdateError('Invalid GitHub credential.')
    return token


class _ReleaseRedirect(HTTPRedirectHandler):
    """Only asset downloads may redirect, with a new credential-free request."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urlsplit(newurl)
        if (req.get_header('Accept') != 'application/octet-stream' or
                target.scheme != 'https' or target.netloc.lower() not in ASSET_HOSTS):
            raise UpdateError('GitHub returned an unexpected redirect.')
        return Request(newurl, headers={'Accept': 'application/octet-stream'})


def _request(repo, asset_id=None):
    path = 'latest' if asset_id is None else f'assets/{asset_id}'
    accept = 'application/vnd.github+json' if asset_id is None else 'application/octet-stream'
    limit = 2 * 1024 * 1024 if asset_id is None else MAX_ARCHIVE
    req = Request(f'https://api.github.com/repos/{validate_repo(repo)}/releases/{path}',
                  headers={'Accept': accept, 'User-Agent': 'PULSE-Release-Checker',
                           'X-GitHub-Api-Version': '2026-03-10'})
    token = _token()
    if token:
        req.add_unredirected_header('Authorization', 'Bearer ' + token)
    try:
        with build_opener(_ReleaseRedirect()).open(req, timeout=20) as response:
            data = response.read(limit + 1)
            if response.status != 200 or len(data) > limit:
                raise UpdateError('Invalid or oversized GitHub response.')
            return data
    except HTTPError as exc:
        exc.close()
        if exc.code in (401, 403, 404):
            raise UpdateError('Check the repository, published releases, Contents read permission and API limits.') from None
        raise UpdateError('GitHub could not provide the requested release.') from None
    except UpdateError:
        raise
    except Exception:
        # Signed asset URLs may occur in urllib exceptions.
        raise UpdateError('Cannot reach GitHub. Check the network and retry.') from None


def _version(label):
    if not isinstance(label, str) or not re.fullmatch(r'[0-9]{1,6}\.[0-9]{1,6}(?:\.[0-9]{1,6})?', label):
        raise UpdateError('Unsupported release version.')
    parts = label.split('.')
    return tuple(map(int, parts)) + (0,) * (3 - len(parts))


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise UpdateError('Duplicate metadata fields.')
    return obj


def check(repo, current):
    """Return displayable metadata. Keep the approved record on the server."""
    try:
        data = json.loads(_request(repo), object_pairs_hook=_unique)
        if data['draft'] is not False or data['prerelease'] is not False:
            raise UpdateError('Expected a stable GitHub release.')
        version = data['tag_name'].removeprefix('v')
        available = _version(version) > _version(current)
        notes = data.get('body') or ''
        if not isinstance(notes, str):
            raise ValueError
        result = dict(repo=repo, available=available, version=version, notes=notes[:12000],
                      asset_id=0, size=0, digest='')
        if available:
            matches = [a for a in data['assets'] if a['name'] == f'PULSE-{version}.zip']
            if len(matches) != 1 or matches[0]['state'] != 'uploaded':
                raise UpdateError('Expected one published PULSE ZIP for this version.')
            asset = matches[0]
            if not re.fullmatch(r'sha256:[a-f0-9]{64}', asset.get('digest') or ''):
                raise UpdateError('GitHub did not supply a valid SHA-256 digest.')
            if (type(asset['id']) is not int or asset['id'] <= 0 or
                    type(asset['size']) is not int or not 0 < asset['size'] <= MAX_ARCHIVE):
                raise UpdateError('Invalid release asset size or identifier.')
            result.update(asset_id=asset['id'], size=asset['size'], digest=asset['digest'])
        return result
    except (ValueError, KeyError, TypeError, RecursionError, AttributeError):
        raise UpdateError('Invalid release metadata.') from None


def _extract(raw, version, directory):
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        records = archive.infolist()
        if len(records) > 128 or sum(f.file_size for f in records) > MAX_EXPANDED:
            raise UpdateError('Release archive exceeds safety limits.')
        files = {}
        seen = set()
        for item in records:
            name = item.orig_filename.removeprefix('PULSE/')
            if (item.orig_filename != 'PULSE/' + name or item.filename != item.orig_filename or
                    not re.fullmatch(r'[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,99}', name) or name.endswith('.') or
                    re.fullmatch(r'CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9]', name.partition('.')[0], re.I) or
                    name.lower() in seen or
                    stat.S_IFMT(item.external_attr >> 16) not in (0, stat.S_IFREG) or
                    item.flag_bits & 1 or item.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)):
                raise UpdateError('Unsafe or duplicate file in release archive.')
            seen.add(name.lower())
            files[name] = item
        manifest = archive.read(files.pop('release.json'))
        release = json.loads(manifest, object_pairs_hook=_unique)
        hashes = release['files']
        if (release['version'] != version or not isinstance(hashes, dict) or
                hashes.keys() != files.keys() or not REQUIRED_FILES <= files.keys()):
            raise UpdateError('Release manifest does not describe this update.')
        directory.mkdir()
        for name, info in files.items():
            content = archive.read(info)
            if hashlib.sha256(content).hexdigest() != hashes[name]:
                raise UpdateError('A release file failed SHA-256 verification.')
            (directory / name).write_bytes(content)
        (directory / 'release.json').write_bytes(manifest)


def stage(repo, current, release, parent):
    """Re-check approved metadata, verify the entire ZIP, return a new local PULSE folder."""
    latest = check(repo, current)
    if not latest['available'] or latest != release:
        raise UpdateError('Release changed. Check for updates again.')
    raw = _request(repo, latest['asset_id'])
    if len(raw) != latest['size'] or 'sha256:' + hashlib.sha256(raw).hexdigest() != latest['digest']:
        raise UpdateError('The ZIP does not match the published GitHub digest.')
    work = None
    try:
        work = Path(tempfile.mkdtemp(dir=parent, prefix='.upgrade-'))
        _extract(raw, latest['version'], work / 'PULSE')
        return work / 'PULSE'
    except Exception as exc:
        if work:
            shutil.rmtree(work, ignore_errors=True)
        if isinstance(exc, UpdateError):
            raise
        raise UpdateError('Cannot prepare the update. Check package format and disk space.') from None
