"""Build dist/PULSE-<version>.zip with release.json. Publishes nothing.

python tools/build_release.py
"""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / 'PULSE'
sys.path.insert(0, str(APP))
sys.dont_write_bytecode = True
from updater import REQUIRED_FILES  # noqa: E402

PRIVATE = re.compile(r'(^|/)(config|data|profiles|logs)/|(^|/)(catalog\.json|release\.json|\.env)$|\.local\.json$'
                     r'|\.(sqlite|db|csv|tsv|xlsx|log|bak|zip|pem|key|pfx)(-\w+)?$', re.I)


def version():
    found = re.search(r"^VERSION = '([\d.]+)'", (APP / 'pulse.py').read_text(encoding='utf8'), re.M)[1]
    for name, text in {'index.html': f'SECURITY DESK · {found}<', 'START.cmd': f'title PULSE {found} ',
                       'UPDATE.cmd': f'title PULSE {found} ', 'compose.yaml': f'image: pulse:{found}\n',
                       'README.md': f'# PULSE {found} ', 'README.html': f'<title>PULSE {found} '}.items():
        if text not in (APP / name).read_bytes().decode('utf8').replace('\r\n', '\n'):
            sys.exit(f'{name} does not mention version {found}.')
    if f'## {found} ' not in (ROOT / 'CHANGELOG.md').read_text(encoding='utf8'):
        sys.exit('Add this version to CHANGELOG.md.')
    return found


def build(dest):
    tracked = subprocess.run(['git', 'ls-files', '-z'], cwd=ROOT, capture_output=True, check=True).stdout.decode().split('\0')
    private = [name for name in tracked if PRIVATE.search(name)]
    if private:
        sys.exit('Private files are tracked by git: ' + ', '.join(private))
    release = version()
    files = {name: (APP / name).read_bytes() for name in sorted(REQUIRED_FILES)}
    manifest = dict(version=release, files={n: hashlib.sha256(b).hexdigest() for n, b in files.items()})
    dest.mkdir(exist_ok=True)
    path = dest / f'PULSE-{release}.zip'
    with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as archive:
        for name, body in {**files, 'release.json': json.dumps(manifest, indent=1).encode()}.items():
            archive.writestr(zipfile.ZipInfo('PULSE/' + name, (2026, 1, 1, 0, 0, 0)), body, zipfile.ZIP_DEFLATED)
    return path


if __name__ == '__main__':
    archive = build(ROOT / 'dist')
    print(archive, hashlib.sha256(archive.read_bytes()).hexdigest())
