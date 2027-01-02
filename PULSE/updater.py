"""Local in-place Windows update. Only package files listed at build time are replaced."""
import argparse
import hashlib
import importlib.util
import re
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from contextlib import closing, contextmanager

# A message must never stop an update: redirected output on Windows may lack Polish letters.
for stream in (sys.stdout, sys.stderr):
    if hasattr(stream, 'reconfigure'):
        stream.reconfigure(errors='backslashreplace')

SOURCE = Path(__file__).resolve().parent
REQUIRED_FILES = frozenset({
    'START.cmd', 'Accounts.cmd', 'UPDATE.cmd', 'README.md', 'README.html',
    'pulse.py', 'workflow.py', 'teams_preview.py', 'lead.py', 'matcher.py',
    'state.py', 'notify.py', 'outlook_draft.py', 'vendors.py', 'cvenow.py',
    'banner.py', 'exploits.py', 'catalog.example.json', 'advisories.json',
    'index.html', 'accounts.py', 'login.html', 'pulse-chime.wav', 'defender.py',
    'updater.py', 'github_updates.py', 'inventory.py', 'update_service.py', 'jira.py',
})
OLD_START = ['3d7e80067c4c4f38844b4f7dd42e00ee3d2718fc960812e561cddc4cdeacaae6', '5c2a1df72b6bcdaa20ca3282e37c763d5de136377fd2393aa106f58595407103', 'b9800fb582ff26c484778da0811423a7b3e4b5e12f1be9daeb2c05eab5ba09c1', 'e1c52decff2391497c60187c05ecd26ea1f99235c66e96207f71a6f97956e4f9']
OLD_SERVER = ['31ee190b85de50ca24f5ddfbaaded21cca0dfd8d234f383fb6944208ce2a9463', '6bdc34fc2ad124b7b860a39d17e8956f9370ce0f5033556cba645497564248df', '98230795112db6145e901733521226907601408f32bc8d9e9a111635c249285a', 'fc42b7260ed50fd9c9ee39c97b1e63500c3ad6dcc2453dc7a06b14a2107a64b6']

DATABASES = ('pulse.sqlite', 'ui_state.sqlite', 'accounts.sqlite')
handed_over = False  # True once the running PULSE has exited in favour of this process


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def data_folder(target):
    """Same choice as inventory.data_folder(): data/ since 2.20, before that the program folder."""
    return target / 'data' if (target / 'data/pulse.sqlite').is_file() else target


def installed(folder):
    return (all((folder / f).is_file() for f in ('START.cmd', 'pulse.py'))
            and any(all((place / f).is_file() for f in DATABASES[:2]) for place in (folder, folder / 'data')))


def check_split(target):
    """Refuse databases that were moved by hand in part: some history or the sign-in would be lost."""
    used = data_folder(target)
    spare = target if used != target else target / 'data'
    found = [n for n in DATABASES if (spare / n).is_file()]
    found += [p.relative_to(spare).as_posix() for p in spare.glob('profiles/*/private.sqlite')]
    missing = [n for n in found if not (used / n).is_file()]
    if missing:
        raise RuntimeError(f'Bazy są podzielone między folder programu i data. Przenieś razem wszystkie pliki '
                           f'.sqlite i folder profiles. Brakuje w {used}: {", ".join(missing)}')


def choose():
    locations = set()
    for parent in {SOURCE.parent, SOURCE.parent.parent, Path.home() / 'Downloads', Path.home() / 'Documents', Path.home() / 'Desktop', Path.home()}:
        for folder in (parent, parent / 'PULSE'):
            if installed(folder) and folder.resolve() != SOURCE:
                locations.add(folder.resolve())
    if len(locations) == 1:
        return locations.pop()
    print('Wybierz dotychczasowy folder PULSE zawierający START.cmd i bazy SQLite.')
    try:
        from tkinter import Tk, filedialog
        root = Tk()
        root.withdraw()
        name = filedialog.askdirectory(parent=root, title='Wskaż dotychczasową instalację PULSE', mustexist=True)
        root.destroy()
    except Exception:
        name = input('Ścieżka do starej instalacji: ').strip().strip('"')
    if not name:
        raise RuntimeError('Anulowano wybór folderu.')
    return Path(name).resolve()


def reserve(port):
    """Bind the port, or return None when a server holds it. Closed connections do not count."""
    # Windows: exclusive use can fail while old connections expire, a plain bind does not.
    # Elsewhere SO_REUSEADDR skips those connections and still refuses a second listener.
    options = ([socket.SO_EXCLUSIVEADDRUSE, None] if hasattr(socket, 'SO_EXCLUSIVEADDRUSE') else [socket.SO_REUSEADDR])
    for option in options:
        sock = socket.socket()
        try:
            if option is not None:
                sock.setsockopt(socket.SOL_SOCKET, option, 1)
            sock.bind(('127.0.0.1', port))
            return sock
        except OSError:
            sock.close()
    return None


@contextmanager
def offline(port=8765):
    # After a handover the closing server may need a moment.
    deadline = time.monotonic() + (15 if handed_over else 0)
    while not (sock := reserve(port)):
        if time.monotonic() >= deadline:
            raise RuntimeError(f'Port {port} jest zajęty. Zamknij konsolę PULSE i ponownie uruchom UPDATE.cmd.')
        time.sleep(.25)
    with sock:
        yield


def connect(path):
    return closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True, timeout=5))


def state(path):
    with connect(path) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='ui_state'").fetchone():
            if path.name == 'ui_state.sqlite':
                raise RuntimeError('Brak tabeli ui_state w bazie ustawień.')
            return {}
        return {(k, key): value for k, key, value in db.execute('SELECT kind,key,value FROM ui_state')}


def snapshot(target, backup):
    """Copy all databases to `backup`. Return names of the ones with user settings."""
    target = data_folder(target)
    files = [target / 'pulse.sqlite', target / 'ui_state.sqlite']
    profiles = list(target.glob('profiles/*/private.sqlite'))
    auth = target / 'accounts.sqlite'
    if auth.is_file():
        files.append(auth)
    elif profiles:
        raise RuntimeError('Brakuje accounts.sqlite dla istniejących profili.')
    with connect(files[0]) as db:
        db.execute('SELECT id FROM items LIMIT 1')
    for path in files + profiles:
        if not path.stat().st_size:
            raise RuntimeError('Pusta baza: ' + str(path))
        dest = backup / path.relative_to(target)
        dest.parent.mkdir(parents=True, exist_ok=True)
        with connect(path) as db, closing(sqlite3.connect(dest)) as copy:
            db.backup(copy)
            if copy.execute('PRAGMA quick_check').fetchall() != [('ok',)]:
                raise RuntimeError('Nie udało się potwierdzić spójności kopii ' + path.name)
    return [p.relative_to(target) for p in [files[1], *profiles]]


def validate_path(root, name):
    path = root / name
    if path.resolve() != path or path.is_symlink() or (path.exists() and not path.is_file()):
        raise RuntimeError('Nieprawidłowa ścieżka: ' + str(name))
    return path


def manifest(root, exact=True):
    # An installed release may list fewer files than the one that replaces it.
    path = validate_path(root, 'release.json')
    content = json.loads(path.read_bytes())
    version, files = content['version'], content['files']
    if not re.fullmatch(r'\d+\.\d+(?:\.\d+)?', version) or not (
            set(files) == REQUIRED_FILES if exact else {'pulse.py', 'START.cmd'} <= set(files)):
        raise RuntimeError('Nieprawidłowy manifest wydania.')
    if not all(isinstance(h, str) and re.fullmatch('[a-f0-9]{64}', h) for h in files.values()):
        raise RuntimeError('Nieprawidłowy skrót w manifeście.')
    return version, {**files, 'release.json': digest(path)}


def verify(root, files):
    for name, checksum in files.items():
        path = validate_path(root, name)
        if not path.is_file() or digest(path) != checksum:
            raise RuntimeError('Niepełna lub zmieniona paczka: ' + name)


def check_target(target):
    if not installed(target) or str(target).startswith('\\\\') or os.environ.get('PULSE_DATA'):
        raise RuntimeError('Wskaż lokalną instalację Windows z bazami w folderze programu.')
    for name in ('pulse.py', 'START.cmd', 'catalog.json'):
        validate_path(target, name)
    for folder in (target, target / 'data'):
        for path in (*(folder / n for n in DATABASES), *folder.glob('profiles/*/private.sqlite')):
            validate_path(target, path.relative_to(target))
    for path in target.glob('config/*.json'):
        validate_path(target, path.relative_to(target))


def installed_version(target):
    server = digest(target / 'pulse.py')
    if server in OLD_SERVER:
        if not (target / 'catalog.json').is_file():
            raise RuntimeError('Brakuje katalogu w poprzedniej instalacji.')
        return (2, 18), digest(target / 'START.cmd') not in OLD_START
    if (target / 'release.json').is_file():
        version, files = manifest(target, exact=False)
        if server == files['pulse.py']:
            return tuple(map(int, version.split('.'))), digest(target / 'START.cmd') != files['START.cmd']
    raise RuntimeError('Nieznana lub zmodyfikowana wersja PULSE.')


def backup_files(target, files):
    backup = Path(tempfile.mkdtemp(prefix='PULSE-backup-', dir=target.parent))
    print('Kopia lokalna:', backup, flush=True)
    profiles = snapshot(target, backup)
    for path in (target / 'catalog.json', *target.glob('config/*.json')):
        if path.is_file():
            dest = backup / path.relative_to(target)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, dest)
    original = {}
    for name in files:
        path = validate_path(target, name)
        original[name] = None
        if path.exists():
            shutil.copy2(path, backup / name)
            original[name] = digest(backup / name)
    metadata = dict(target=str(target), original=original, installed=files)
    (backup / 'restore.json').write_text(json.dumps(metadata), encoding='utf8')
    return backup, profiles, original


def compare_state(folder, backup, profiles):
    for rel in profiles:
        previous = state(backup / rel)
        if previous != state(folder / rel):
            raise RuntimeError('Stan użytkownika zmienił się w czasie aktualizacji.')
        count = len(json.loads(previous.get(('history', 'read'), '{}')).get('$map', []))
        print('Zachowano ustawienia i oznaczenia Read:', count)


def persist(action, *args):
    """Retry a file operation for a while: antivirus scanners briefly lock new files on Windows."""
    for attempt in range(20):
        try:
            return action(*args)
        except PermissionError:
            if attempt == 19:
                raise
            time.sleep(.25)


def close_backup(backup):
    """Stop offering this copy as the default rollback. All its files stay."""
    persist(os.replace, backup / 'restore.json', backup / 'restore.done.json')


def restore_files(target, backup, names, original):
    """Put back as many files as possible, then report the ones that failed."""
    failed = []
    for name in names:
        try:
            if original[name] is None:
                persist((target / name).unlink, True)
            else:
                persist(shutil.copy2, backup / name, target / name)
        except OSError:
            failed.append(name)
    if failed:
        raise RuntimeError(f'Nie przywrócono: {", ".join(failed)}. Zamknij programy używające folderu PULSE '
                           f'i uruchom ponownie UPDATE.cmd z rozpakowanej paczki. Kopia: {backup}')


def replace_program(target, source, files, migrate=False):
    """Stage before replacing. Roll back program files only, never user data."""
    backup, profiles, original = backup_files(target, files)
    # Not tempfile: its private permissions would follow the files into the installation.
    stage = target / ('.upgrade-' + secrets.token_hex(6))
    changed = []
    try:
        stage.mkdir()
        for name, checksum in files.items():
            if checksum is not None:
                shutil.copyfile(validate_path(source, name), stage / name)
                verify(stage, {name: checksum})
        if migrate:
            # Always use the verified, staged helper. Legacy installations lack it.
            spec = importlib.util.spec_from_file_location('pulse_inventory', stage / 'inventory.py')
            helper = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(helper)
            helper.migrate(target)
        for name, checksum in files.items():
            dest = validate_path(target, name)
            changed.append(name)
            if checksum is None:
                persist(dest.unlink, True)
            else:
                persist((stage / name).replace, dest)
        verify(target, {n: h for n, h in files.items() if h is not None})
        compare_state(data_folder(target), backup, profiles)
    except BaseException:
        restore_files(target, backup, changed, original)
        close_backup(backup)
        raise
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    return backup


def jira_files(folder):
    return [p for p in (folder / 'jira.env', *folder.glob('profiles/*/jira.env')) if p.is_file()]


def copy_jira(source, dest):
    """Jira connections belong to the databases next to them."""
    for path in jira_files(source):
        new = dest / path.relative_to(source)
        new.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, new)


def drop_jira(folder):
    """No API tokens in backups: Disconnect would not reach them."""
    for path in jira_files(folder):
        try:
            persist(path.unlink)
        except OSError:
            print('Usuń ręcznie nieużywany plik z tokenem Jira:', path)


def retire_root(target, backup):
    """Move databases left next to pulse.py to the backup, once data/ is in use."""
    drop_jira(target)
    old = backup / ('root-' + secrets.token_hex(3))
    names = [n + suffix for n in DATABASES for suffix in ('', '-wal', '-shm', '-journal')] + ['profiles']
    for name in names:
        if (target / name).exists():
            try:
                old.mkdir(exist_ok=True)
                persist(os.replace, target / name, old / name)
            except OSError:
                print('Nieużywana już kopia została w folderze programu:', name)
    try:
        if (target / 'logs').is_dir() and not (target / 'data/logs').exists():
            os.replace(target / 'logs', target / 'data/logs')
    except OSError:
        pass  # old logs are not worth stopping for


def set_aside_data(target):
    """A program older than 2.20 never reads data/, so its databases there are only a copy."""
    data = target / 'data'
    if data_folder(target) == data and (target / 'pulse.sqlite').is_file():
        place = Path(tempfile.mkdtemp(prefix='PULSE-backup-', dir=target.parent)) / 'data'
        persist(os.replace, data, place)
        print('W folderze data była kopia baz, z której PULSE nie korzystał. Odłożono ją do', place)


def move_to_data(target, backup):
    """Give the installation its data/ folder. The program works with both places at any moment."""
    if data_folder(target) == target:
        partial = target / ('.data-' + secrets.token_hex(6))
        try:
            partial.mkdir()
            compare_state(target, partial, snapshot(target, partial))
            copy_jira(target, partial)
            if (target / 'data').exists():
                (target / 'data').rmdir()  # only an empty folder may be replaced
            persist(os.replace, partial, target / 'data')  # the switch: all databases at once
        except (OSError, RuntimeError, sqlite3.Error) as exc:
            shutil.rmtree(partial, ignore_errors=True)
            print('Bazy pozostają w folderze programu, PULSE będzie z nich korzystać. Powód:', exc)
            return
        print('Przeniesiono bazy do folderu data.')
    retire_root(target, backup)


def move_from_data(target, backup):
    """Undo move_to_data() for a program older than 2.20."""
    data = data_folder(target)
    if data == target:
        return
    retire_root(target, backup)  # never overwrite another copy
    partial = target / ('.data-' + secrets.token_hex(6))
    try:
        partial.mkdir()
        compare_state(data, partial, snapshot(target, partial))
        copy_jira(data, partial)
        for path in [*partial.rglob('*.sqlite'), *jira_files(partial)]:
            dest = target / path.relative_to(partial)
            dest.parent.mkdir(parents=True, exist_ok=True)
            for suffix in ('-wal', '-shm', '-journal'):
                dest.with_name(dest.name + suffix).unlink(missing_ok=True)
            persist(os.replace, path, dest)
        # Until this rename data/ stays in use, so a failure above changes nothing.
        old = backup / ('data-' + secrets.token_hex(3))
        persist(os.replace, data, old)
        drop_jira(old)
    finally:
        shutil.rmtree(partial, ignore_errors=True)
    print('Przeniesiono bazy z folderu data do folderu programu.')


def install(target):
    target = Path(target).resolve()
    check_target(target)
    if target.is_relative_to(SOURCE) or SOURCE.is_relative_to(target):
        raise RuntimeError('Rozpakuj ZIP obok starej instalacji, do osobnego folderu.')
    version, files = manifest(SOURCE)
    verify(SOURCE, files)
    with offline():
        try:
            old, custom = installed_version(target)
        except RuntimeError:
            # The power or the window went off in the middle of an update: finish undoing it first.
            try:
                backup = latest_backup(target)
            except RuntimeError:
                backup = None
            if not backup:
                raise
            print('Wykryto przerwaną aktualizację. Przywracam poprzedni program z', backup)
            restore(target, backup)
            old, custom = installed_version(target)
        if tuple(map(int, version.split('.'))) < old:
            raise RuntimeError('Do cofnięcia wersji użyj --rollback.')
        if old < (2, 20):
            set_aside_data(target)
        check_split(target)
        if custom:
            del files['START.cmd']
        move_to_data(target, replace_program(target, SOURCE, files, migrate=True))
    print('Zaktualizowano PULSE do', version)
    return not custom


def restore(target, backup):
    """Return to the program in `backup`, also from a half-finished update. The port must be reserved."""
    meta = json.loads(validate_path(backup, 'restore.json').read_bytes())
    original, current = meta['original'], meta['installed']
    allowed = REQUIRED_FILES | {'release.json'}
    known = [names - extra for names in (allowed, allowed - {'jira.py'}) for extra in (set(), {'START.cmd'})]  # 2.20 had no jira.py
    if (meta['target'] != str(target) or set(original) != set(current)
            or set(original) not in known):
        raise RuntimeError('Kopia nie pasuje do tej instalacji.')
    # An interrupted update leaves a mix of both versions. Other edited files go to the new backup.
    if digest(target / 'pulse.py') not in (current['pulse.py'], original['pulse.py']):
        raise RuntimeError('Kopia nie pasuje do zainstalowanej wersji PULSE.')
    verify(backup, {n: h for n, h in original.items() if h is not None})
    if original.get('pulse.py') in OLD_SERVER and not (target / 'catalog.json').is_file():
        raise RuntimeError('Brakuje pliku catalog.json, którego używa poprzednia wersja. Znajdziesz go w ' + str(backup))
    if 'START.cmd' in original and digest(target / 'START.cmd') not in (current['START.cmd'], original['START.cmd']):
        del original['START.cmd']
        print('Zachowano własny START.cmd.')
    check_split(target)
    if original['release.json'] is None or tuple(map(int, manifest(backup, exact=False)[0].split('.'))) < (2, 20):
        move_from_data(target, backup)
    saved = replace_program(target, backup, original)
    close_backup(saved)
    close_backup(backup)
    return saved


def rollback(target, backup):
    """Restore a matching program snapshot, keeping current DBs and config intact."""
    target, backup = Path(target).resolve(), Path(backup).resolve()
    check_target(target)
    if backup.parent != target.parent or not backup.name.startswith('PULSE-backup-'):
        raise RuntimeError('Wskaż kopię obok instalacji.')
    with offline():
        return restore(target, backup)


def latest_backup(target):
    # Take the newest backup and let rollback() verify it. Skipping to an older one could mix versions.
    found = [p.parent for p in target.parent.glob('PULSE-backup-*/restore.json')
             if json.loads(p.read_bytes()).get('target') == str(target)]
    if not found:
        raise RuntimeError('Brak kopii tej instalacji.')
    return max(found, key=lambda p: (p / 'restore.json').stat().st_mtime_ns)


def wait_server(pid):
    """Wait only. Never terminate a process or trust the PID to guarantee a free port."""
    if pid <= 0 or sys.platform != 'win32':
        raise RuntimeError('Oczekiwanie wymaga identyfikatora procesu PULSE na Windows.')
    import ctypes
    from ctypes import wintypes
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel.WaitForSingleObject.restype = wintypes.DWORD
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    handle = kernel.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE
    if not handle:
        error = ctypes.get_last_error()
        if error == 87:  # Parent exited before we opened a handle.
            return
        raise ctypes.WinError(error)
    try:
        if kernel.WaitForSingleObject(handle, 60000) != 0:
            raise RuntimeError('PULSE nadal działa. Nie zmieniono plików.')
    finally:
        kernel.CloseHandle(handle)


def launch(target):
    subprocess.Popen([os.environ['COMSPEC'], '/d', '/c', 'START.cmd'], cwd=target,
                     creationflags=subprocess.CREATE_NEW_CONSOLE)


def main(argv=None):
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--target', type=Path)
    group.add_argument('--rollback', type=Path, nargs='*', metavar='PATH',
                       help='[TARGET BACKUP]; without paths restores the newest backup of this folder')
    parser.add_argument('--wait-pid', type=int)
    args = parser.parse_args(argv)
    if args.rollback is not None:
        if args.wait_pid is not None:
            parser.error('--wait-pid wymaga --target')
        paths = args.rollback
        if not paths and installed(SOURCE):
            paths = [SOURCE, latest_backup(SOURCE)]
        if len(paths) != 2:
            parser.error('--rollback wymaga ścieżki instalacji i kopii')
        rollback(*paths)
        print('Przywrócono program. Uruchom START.cmd w folderze instalacji.')
        return
    if installed(SOURCE):
        raise RuntimeError('Uruchom UPDATE.cmd z osobno rozpakowanej paczki.')
    if args.wait_pid is not None and not args.target:
        parser.error('--wait-pid wymaga --target')
    target = (args.target or choose()).resolve()
    if args.wait_pid is not None:
        check_target(target)
        installed_version(target)
        wait_server(args.wait_pid)
        global handed_over
        handed_over = True
    try:
        standard = install(target)
    except Exception:
        if args.wait_pid is not None:
            # PULSE closed itself for this update, so bring the known version back.
            # If something else took the port, START.cmd reports it.
            launch(target)
        raise
    if standard or args.wait_pid is not None:
        launch(target)
    else:
        print('Zachowano własny START.cmd. Uruchom go ręcznie w dotychczasowym folderze.')
        input('Enter, aby zakończyć...')


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        print('Aktualizacja zatrzymana:', exc)
        if handed_over:
            # PULSE opened this console and it would vanish. Before the handover exit at once: PULSE watches for that.
            input('Enter, aby zamknąć...')
        sys.exit(1)
    finally:
        # A download staged by PULSE. Python has already read this file, and the cwd is elsewhere.
        if '--wait-pid' in sys.argv and SOURCE.parent.name.startswith('.upgrade-'):
            shutil.rmtree(SOURCE.parent, ignore_errors=True)
