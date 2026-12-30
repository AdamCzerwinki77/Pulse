"""Read the same catalog for the UI, the matcher and Defender. No import-time writes."""
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
BASE = Path(os.environ.get('PULSE_DATA') or ROOT)
CONFIG = BASE / 'config'


def data_folder():
    """Databases, profiles and logs: data/ in the program folder, or PULSE_DATA itself.

    Before 2.20 they were next to pulse.py. UPDATE.cmd moves them. Until then the old place
    stays in use, so that history never seems to disappear."""
    if os.environ.get('PULSE_DATA'):
        return BASE
    data = ROOT / 'data'

    def files(folder):
        names = [n for n in ('pulse.sqlite', 'ui_state.sqlite', 'accounts.sqlite') if (folder / n).is_file()]
        return names + [p.relative_to(folder).as_posix() for p in folder.glob('profiles/*/private.sqlite')]

    old, new = files(ROOT), files(data)
    used, spare = (data, old) if 'pulse.sqlite' in new or not old else (ROOT, new)
    missing = [n for n in spare if not (used / n).is_file()]
    if missing and old and new:  # moved by hand. Without accounts.sqlite sign-in would silently be off.
        raise RuntimeError(f'Databases are split between {ROOT} and {data}. Keep all *.sqlite files and '
                           f'the profiles folder in one of them. Not in {used}: {", ".join(missing)}')
    if spare:
        print(f'Using the databases in {str(used)!a}. Ignoring other copies in the PULSE folder.')
    return used


DATA = data_folder()


def load_catalog(path):
    value = json.loads(path.read_text(encoding='utf-8-sig'))
    if not isinstance(value, dict) or not value.get('inventories'):
        raise ValueError('Missing inventory groups')
    result = {}
    for key in ('inventories', 'aliases', 'cpeNames', 'cpeAliases', 'productExtras'):
        entries = value.get(key)
        if not isinstance(entries, dict):
            raise ValueError('Invalid catalog field: ' + key)
        for name, item in entries.items():
            if not name or name in ('__proto__', 'constructor', 'prototype'):
                raise ValueError('Invalid catalog key')
            if key == 'aliases':
                if not isinstance(item, list) or not all(isinstance(a, str) for a in item):
                    raise ValueError('Invalid aliases')
            elif not isinstance(item, str) or not item:
                raise ValueError('Invalid mapping')
        result[key] = entries
    for key in ('vendorNames', 'ambiguous'):
        if not isinstance(value.get(key), list) or not all(isinstance(v, str) for v in value[key]):
            raise ValueError('Invalid catalog field: ' + key)
        result[key] = value[key]
    return result


def current():
    for path in (CONFIG / 'catalog.local.json', BASE / 'catalog.json', ROOT / 'catalog.json',
                 ROOT / 'catalog.example.json'):
        if path.is_file():
            try:
                return load_catalog(path)
            except ValueError as exc:
                # Never fall back to the example: that would silently hide company products.
                raise ValueError(f'Check {path}: {exc}') from None
    raise FileNotFoundError('Missing PULSE catalog')


def _legacy_mappings(path):
    # Read the static 2.15–2.18 tables and name rules without importing old Python code.
    tree = ast.parse(path.read_text(encoding='utf-8-sig'))
    products, vendors, versioned, prefixes = {}, {}, [], []
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == 'product_name':
            for part in ast.walk(node):
                if isinstance(part, ast.Constant) and isinstance(part.value, str):
                    rule = re.fullmatch(r'\^\(([\w|]+)\)_\\d\.\*', part.value)
                    if rule:
                        versioned += rule[1].split('|')
                if (isinstance(part, ast.Call) and isinstance(part.func, ast.Attribute)
                        and part.func.attr == 'startswith' and part.args and isinstance(part.args[0], ast.Tuple)):
                    prefixes += [p.removesuffix('_') for p in ast.literal_eval(part.args[0])]
        if not isinstance(node, ast.Assign) or not isinstance(node.targets[0], ast.Name):
            continue
        key = node.targets[0].id
        if key == 'mapping':
            for literal in ast.walk(node.value):
                if isinstance(literal, ast.Constant) and isinstance(literal.value, str) and '\n' in literal.value:
                    products.update(line.split('|', 1) for line in literal.value.splitlines() if '|' in line)
        if key == 'VENDOR_PRODUCTS' and isinstance(node.value, ast.Dict):
            vendors = {v + ':' + k: name for (v, k), name in ast.literal_eval(node.value).items()}
    return dict(products=products, vendors=vendors, versioned=versioned, prefixes=prefixes)


def _create(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        temp = Path(f.name)
        f.write(content)
    try:
        temp.chmod(0o644)  # a container runs as another user
        # Never replace a config that was created by another process.
        try:
            os.link(temp, path)
        except FileExistsError:
            raise
        except OSError:  # exFAT and some network drives have no hard links
            with path.open('xb') as f:
                f.write(content)
    finally:
        temp.unlink(missing_ok=True)


def migrate(target):
    config = target / 'config'
    if config.resolve() != config:
        raise ValueError('Unexpected configuration path')
    local, legacy = config / 'catalog.local.json', target / 'catalog.json'
    if local.exists():
        load_catalog(local)
    elif legacy.is_file():
        load_catalog(legacy)
        _create(local, legacy.read_bytes())
    _migrate_advisories(target)
    mapping = config / 'defender.local.json'
    old = target / 'defender.py'
    if not mapping.exists() and old.is_file() and legacy.is_file():
        data = _legacy_mappings(old)
        if any(data.values()):
            _create(mapping, json.dumps(data, ensure_ascii=False, indent=2).encode('utf-8'))


def _read(path):
    try:
        data = json.loads(path.read_text(encoding='utf-8-sig'))
        if not isinstance(data, dict):
            raise ValueError('expected an object')
        return data
    except ValueError as exc:
        raise ValueError(f'Check {path}: {exc}') from None


def advisories():
    """Vendor feeds of the release plus config/advisories.local.json, which wins."""
    path = CONFIG / 'advisories.local.json'
    return {**_read(ROOT / 'advisories.json'), **(_read(path) if path.is_file() else {})}


def _migrate_advisories(target):
    # Releases before 2.19 told users to edit advisories.json, which an update replaces.
    old, local = target / 'advisories.json', target / 'config/advisories.local.json'
    release = target / 'release.json'
    if not old.is_file() or (release.is_file() and
                             _read(release)['files'].get(old.name) == hashlib.sha256(old.read_bytes()).hexdigest()):
        return
    shipped = _read(Path(__file__).with_name('advisories.json'))
    own = {k: v for k, v in _read(old).items() if isinstance(v, dict) and shipped.get(k) != v}
    saved = _read(local) if local.is_file() else {}
    merged = {**own, **saved}
    if merged != saved:
        local.unlink(missing_ok=True)
        _create(local, json.dumps(merged, ensure_ascii=False, indent=2).encode('utf-8'))


def defender_maps():
    """Company additions to the Defender name tables. Empty without a local file."""
    path = CONFIG / 'defender.local.json'
    data = {}
    if path.is_file():
        try:
            data = json.loads(path.read_text(encoding='utf-8-sig'))
            tables = [data.get('products', {}), data.get('vendors', {})]
            if (not all(isinstance(v, str) for t in tables for pair in t.items() for v in pair)
                    or not all(':' in k for k in tables[1])
                    or not all(isinstance(v, str) for k in ('versioned', 'prefixes') for v in data.get(k, []))):
                raise ValueError('unexpected structure')
        except (ValueError, AttributeError, TypeError) as exc:
            raise ValueError(f'Check {path}: {exc}') from None
    return dict(products=data.get('products', {}),
                vendors={tuple(k.split(':', 1)): v for k, v in data.get('vendors', {}).items()},
                versioned=data.get('versioned', []), prefixes=data.get('prefixes', []))


if __name__ == '__main__':
    # Create config/ in an older installation without updating it, e.g. for a container volume.
    if len(sys.argv) != 2 or not (Path(sys.argv[1]) / 'catalog.json').is_file():
        sys.exit('Usage: python inventory.py <folder of PULSE 2.15-2.18>')
    migrate(Path(sys.argv[1]).resolve())
    print('Saved in', Path(sys.argv[1]).resolve() / 'config')
