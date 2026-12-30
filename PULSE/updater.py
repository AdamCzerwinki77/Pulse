"""Local in-place Windows update. Only package files listed at build time are replaced."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
from contextlib import closing, contextmanager

SOURCE = Path(__file__).resolve().parent
FILES = {'START.cmd': '9ad66286c0df40f1dabf994fbea9385a558d1360fc1c8eb9739d574097d90724', 'README.md': 'cf643319270f9bb03701444a15658cb8d2a238b922c8ac9286b67de7074bd736', 'README.html': '826e89c2a93ba66dcecfdc5b73bcf0fc2078e65dc21fe70976bbcc3da051c7e2', 'pulse.py': '43f3163ba23080123a61b61e49b37544b2e40ae5760df24a6d4baaf38c459d2b', 'workflow.py': '7a369af0cea8b66b11c5094ef017d344a4d963cd51e7c1bd603aa19b51dad17d', 'teams_preview.py': 'c1af41ce893a86a49ab065ca949cec07e392a8c6b8ed6c6e4f08d7be445d4900', 'lead.py': '21dec3355aa7ccb07cbcbe057e1679cb48b2ca77f6c76119bba2e2e65cd43a15', 'matcher.py': '4b9d626bed413b30d1a8cc8ae9b9123fc68c354a4c8e20f89c02cd8efd1c6bea', 'state.py': '97391d4a99fb0d94ca6522723b2badb74fa1d2ef11fa9e710180f4ef10b6cfdb', 'notify.py': 'df90b4cd11497bb08ba16d4221afa2976743d5abb6aa4f293d5862a256d62fb0', 'outlook_draft.py': '3b5f709f335ca35ca941a4d843d054520c619768695e033931a8b02c6102489d', 'vendors.py': '1a3ae9f04097d3931965e1b3400cf38754c98c13c401c95c32aa083d93801998', 'cvenow.py': '086dd0fdf381f1ab26f52cd5cdd3003b0a7c6b91e55bdb991e005ecaf32b3396', 'banner.py': '82791c93095c4e3b4ed0c1f63dddd256eba48b1fc50048bbe96c571b01229c25', 'exploits.py': 'c4db97664f3c3ead32ab6329c7843bae8e3a887ae793167cc112deb069a6d279', 'catalog.json': 'db1cae565ed34212590a6f65d71e8f952177720a03c5ce0328cc50811fb12af8', 'advisories.json': '7a3f2468e43ced73f2d40facf74edf8a33ebcb69e38f207a2c3b1728683e851f', 'index.html': '4c292ab2841e69ffebb09aafc74bc3dec08000a788f295f46b01a6d10b18460c', 'accounts.py': 'b304d5cb34d75b2b2f6203a009a7cae42452d5f56caf16d291a820c4ba35e08c', 'Accounts.cmd': '0c5d449db15ddc07dff95293e50fb4963a2d4d175826b150e3fa77e5c8783e96', 'login.html': '9d2226b3ff04f074b88409d439b0ad7fea85468cb5222d240c6f3fc8984ecc61', 'pulse-chime.wav': 'e1612d582343ad75fcddfa4455508326b45b7b602320280930dde7f99c47d0a7', 'defender.py': '1347ef2d84071d4d5d7142ab529c05a3ce468b13319d9bb3ffe28d461a1d332e'}
OLD_START = ['9ad66286c0df40f1dabf994fbea9385a558d1360fc1c8eb9739d574097d90724']
OLD_SERVER = ['43f3163ba23080123a61b61e49b37544b2e40ae5760df24a6d4baaf38c459d2b']


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def installed(folder):
    return all((folder / f).is_file() for f in ('START.cmd', 'pulse.py', 'pulse.sqlite', 'ui_state.sqlite'))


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


@contextmanager
def offline():
    with socket.socket() as sock:
        if hasattr(socket, 'SO_EXCLUSIVEADDRUSE'):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        try:
            sock.bind(('127.0.0.1', 8765))
        except OSError:
            raise RuntimeError('Port 8765 jest zajęty. Zamknij konsolę PULSE i ponownie uruchom UPDATE.cmd.') from None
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


def install(target):
    target = target.resolve()
    if not installed(target) or target == SOURCE or target.is_relative_to(SOURCE) or SOURCE.is_relative_to(target):
        raise RuntimeError('Wymagany osobny folder starej instalacji z bazami. Rozpakuj ZIP obok starej instalacji.')
    if os.environ.get('PULSE_DATA') or str(target).startswith('\\\\'):
        raise RuntimeError('Aktualizator obsługuje lokalne instalacje Windows z bazami w folderze programu.')
    if digest(target / 'pulse.py') not in OLD_SERVER or digest(target / 'catalog.json') != FILES['catalog.json']:
        raise RuntimeError('Wymagana zgodna instalacja PULSE Sample z niezmienionym katalogiem.')
    custom = digest(target / 'START.cmd') not in OLD_START
    files = [name for name in FILES if not (custom and name == 'START.cmd')]
    for name in files:
        dest = target / name
        if not (SOURCE / name).is_file() or digest(SOURCE / name) != FILES[name]:
            raise RuntimeError('Niepełna lub zmieniona paczka: ' + name)
        if dest.resolve() != dest or (dest.exists() and not dest.is_file()):
            raise RuntimeError('Nieprawidłowa ścieżka: ' + name)
    print('Aktualizuję:', target)
    with offline():
        backup = Path(tempfile.mkdtemp(prefix='PULSE-backup-2.18-', dir=target.parent))
        print('Kopia lokalna:', backup)
        profiles = snapshot(target, backup)
        with tempfile.TemporaryDirectory(dir=target, prefix='.upgrade-') as tmp:
            stage = Path(tmp)
            for name in files:
                old = target / name
                if old.exists():
                    (backup / name).parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(old, backup / name)
                (stage / name).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(SOURCE / name, stage / name)
            changed = []
            try:
                for name in files:
                    dest = target / name
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    (stage / name).replace(dest)
                    changed.append(name)
                    if digest(dest) != FILES[name]:
                        raise RuntimeError('Błąd weryfikacji ' + name)
                for rel in profiles:
                    previous = state(backup / rel)
                    if previous != state(target / rel):
                        raise RuntimeError('Stan użytkownika zmienił się w czasie aktualizacji.')
                    count = len(json.loads(previous.get(('history', 'read'), '{}')).get('$map', []))
                    print('Zachowano ustawienia i oznaczenia Read:', count)
            except BaseException:
                for name in reversed(changed):
                    if (backup / name).exists():
                        shutil.copy2(backup / name, target / name)
                    else:
                        (target / name).unlink()
                raise
    print('Zaktualizowano PULSE do 2.18.')
    return not custom


def main():
    if installed(SOURCE):
        raise RuntimeError('Uruchom UPDATE.cmd z osobno rozpakowanej paczki, nie z folderu z danymi.')
    target = choose()
    if install(target):
        subprocess.Popen([os.environ['COMSPEC'], '/d', '/c', 'START.cmd'], cwd=target,
                         creationflags=subprocess.CREATE_NEW_CONSOLE)
    else:
        print('Zachowano własny START.cmd. Uruchom go ręcznie w dotychczasowym folderze.')
        input('Enter, aby zakończyć...')


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        print('Aktualizacja zatrzymana:', exc)
        sys.exit(1)
