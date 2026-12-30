"""Local catalog selection and migration of the Defender name rules. Synthetic data only."""
import importlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

APP = Path(__file__).resolve().parents[1] / 'PULSE'
sys.path.insert(0, str(APP))
import defender
import inventory

LEGACY = r'''
import re
raise RuntimeError('must not run')
mapping=dict(line.split('|',1) for line in """alpha|Alpha App
beta|Beta""".splitlines())
VENDOR_PRODUCTS = {('acme', 'agent'): 'Acme Agent'}
def product_name(vendor, name):
    label = re.sub(r'^(alpha|gamma)_\d.*',r'\1',name)
    if name.startswith(('beta_', 'delta_')):
        label = name.split('_')[0]
    return mapping.get(label)
'''


def catalog(group):
    return json.dumps(dict(inventories={group: 'Firefox'}, aliases={}, cpeNames={}, cpeAliases={},
                           productExtras={}, ambiguous=[], vendorNames=[]))


class Inventory(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        for name, value in dict(ROOT=self.root, BASE=self.root, CONFIG=self.root / 'config').items():
            self.enterContext(patch.object(inventory, name, value))
        (self.root / 'config').mkdir()
        self.addCleanup(importlib.reload, defender)

    def groups(self):
        return list(inventory.current()['inventories'])

    def test_order_local_legacy_example(self):
        (self.root / 'catalog.example.json').write_text(catalog('Example'))
        self.assertEqual(self.groups(), ['Example'])
        (self.root / 'catalog.json').write_text(catalog('Legacy'))
        self.assertEqual(self.groups(), ['Legacy'])
        local = self.root / 'config/catalog.local.json'
        local.write_text('\ufeff' + catalog('Company'), encoding='utf8')
        self.assertEqual(self.groups(), ['Company'])
        local.write_text('{broken')  # never hide company products behind the example
        with self.assertRaisesRegex(ValueError, 'catalog.local.json'):
            inventory.current()

    @patch.dict(os.environ, {'PULSE_DATA': ''})
    def test_data_folder(self):
        data = self.root / 'data'
        self.assertEqual(inventory.data_folder(), data)  # new installation
        for name in ('pulse.sqlite', 'accounts.sqlite'):
            (self.root / name).touch()
        self.assertEqual(inventory.data_folder(), self.root)  # files of 2.19 without UPDATE.cmd
        data.mkdir()
        (data / 'pulse.sqlite').touch()
        with self.assertRaisesRegex(RuntimeError, 'accounts.sqlite'):  # never run with sign-in lost
            inventory.data_folder()
        (data / 'accounts.sqlite').touch()
        self.assertEqual(inventory.data_folder(), data)
        (self.root / 'profiles/abc').mkdir(parents=True)
        (self.root / 'profiles/abc/private.sqlite').touch()
        with self.assertRaisesRegex(RuntimeError, 'profiles/abc'):
            inventory.data_folder()
        (data / 'pulse.sqlite').unlink()  # accounts moved first, on its own
        (self.root / 'accounts.sqlite').unlink()
        with self.assertRaisesRegex(RuntimeError, 'accounts.sqlite'):
            inventory.data_folder()
        with patch.dict(os.environ, {'PULSE_DATA': '/elsewhere'}):
            self.assertEqual(inventory.data_folder(), inventory.BASE)

    def test_legacy_defender_rules(self):
        (self.root / 'defender.py').write_text(LEGACY)
        (self.root / 'catalog.json').write_text(catalog('Legacy'))
        importlib.reload(defender)
        self.assertIsNone(defender.product_name('x', 'alpha'))
        inventory.migrate(self.root)
        importlib.reload(defender)
        for pair, expected in {('x', 'alpha'): 'Alpha App', ('x', 'alpha_1.2'): 'Alpha App', ('x', 'alpha_pro'): None,
                               ('x', 'beta_(x64)_3'): 'Beta', ('acme', 'agent'): 'Acme Agent',
                               ('acme', 'agent_-_site_1'): 'Acme Agent', ('other', 'agent'): None,
                               ('mozilla', 'firefox'): 'Firefox', ('google\\chrome', 'chrome'): None}.items():
            self.assertEqual(defender.product_name(*pair), expected, pair)

    def test_example_catalog_is_valid(self):
        data = inventory.load_catalog(APP / 'catalog.example.json')
        names = {n for g in data['inventories'].values() for n in g.split('|')}
        importlib.reload(defender)
        self.assertLessEqual({*defender.mapping.values(), *defender.VENDOR_PRODUCTS.values()}, names)


if __name__ == '__main__':
    unittest.main()
