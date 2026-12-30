"""Update actions behind POST /updates: status, check and install.

The page only receives displayable data. The release record used for an install
stays here, and the page must name the exact version and digest it was shown.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import threading
import time

import github_updates
import inventory
import updater

ROOT = Path(__file__).resolve().parent
# Trusted publisher. Override with PULSE_GITHUB_REPO or config/github.json; an empty name turns checks off.
DEFAULT_REPO = 'AdamCzerwinki77/Pulse'
FRESH, RETRY = 6 * 3600, 900
SHOWN = ('repo', 'available', 'version', 'notes', 'digest')

lock = threading.Lock()
cache = {'at': None, 'release': None, 'error': ''}
installing = False


def repository():
    if 'PULSE_GITHUB_REPO' in os.environ:
        return os.environ['PULSE_GITHUB_REPO'].strip()
    path = inventory.CONFIG / 'github.json'
    if not path.is_file():
        return DEFAULT_REPO
    try:
        value = json.loads(path.read_text(encoding='utf-8-sig'))['repo']
        return value.strip()
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        raise github_updates.UpdateError('Cannot read config/github.json. Expected {"repo":"owner/name"}.') from None


def blocked():
    """Return why this installation cannot be updated from the page, or an empty string."""
    if sys.platform != 'win32' or os.environ.get('PULSE_DATA'):
        return 'This installation is updated manually. See the update section in README.'
    try:
        updater.check_target(ROOT)
        updater.installed_version(ROOT)
    except (RuntimeError, OSError, ValueError, KeyError, TypeError):
        return 'Program files differ from the release. Use UPDATE.cmd from a separately extracted ZIP.'
    return ''


def refresh(repo, current, force):
    limit = RETRY if cache['error'] else FRESH
    stale = cache['at'] is None or time.monotonic() - cache['at'] > limit
    if not (force or stale or (cache['release'] or {'repo': repo})['repo'] != repo):
        return
    try:
        cache.update(release=github_updates.check(repo, current), error='')
    except github_updates.UpdateError as exc:
        cache.update(release=None, error=str(exc))
    cache['at'] = time.monotonic()


def start(current, release):
    """Stage a verified release next to this folder and hand over to its updater."""
    package = github_updates.stage(release['repo'], current, release, ROOT.parent)
    try:
        process = subprocess.Popen(
            [sys.executable, '-I', '-B', str(package / 'updater.py'), '--target', str(ROOT),
             '--wait-pid', str(os.getpid())],
            cwd=ROOT.parent, creationflags=getattr(subprocess, 'CREATE_NEW_CONSOLE', 0))
        # It must still be waiting for this process. An early exit means it refused to run.
        try:
            process.wait(3)
        except subprocess.TimeoutExpired:
            return
    except OSError:
        pass
    shutil.rmtree(package.parent, ignore_errors=True)
    raise github_updates.UpdateError('The updater could not start. Nothing was changed.')


def handle(body, user, current, stop):
    """Answer one request. `stop` ends the server once the updater is waiting."""
    global installing
    action = body['action']
    if action not in ('status', 'check', 'install'):
        raise ValueError('Unknown action')
    if user and not user['owner']:
        return {'allowed': False}
    result = dict(allowed=True, current=current, configured=False, repo='', available=False, manual='')
    with lock:
        try:
            repo = result['repo'] = repository()
            if not repo:
                return result
            result['configured'] = True
            if action == 'install':
                release = cache['release']
                if installing:
                    raise github_updates.UpdateError('An update is already in progress.')
                if (not release or not release['available'] or release['repo'] != repo
                        or (body['version'], body['digest']) != (release['version'], release['digest'])):
                    raise github_updates.UpdateError('Release changed. Check for updates again.')
                reason = blocked()
                if reason:
                    raise github_updates.UpdateError(reason)
                start(current, release)
                installing = True
                stop()
                return {'installing': True}
            refresh(repo, current, action == 'check')
            if cache['error']:
                raise github_updates.UpdateError(cache['error'])
            result.update({k: cache['release'][k] for k in SHOWN})
            if result['available']:
                result['manual'] = blocked()
        except github_updates.UpdateError as exc:
            result['error'] = str(exc)
            if action == 'install':
                result['installing'] = False
    return result
