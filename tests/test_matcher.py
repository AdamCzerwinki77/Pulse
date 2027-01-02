"""Matching and alert thresholds, with the example catalog."""
import datetime as dt
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'PULSE'))
import matcher as m  # noqa: E402

GRAFANA = dict(product='Grafana', title='Grafana flaw', desc='A flaw.', score=5)
# product, title, description, direct names
CASES = [
    ('RelyExample Simple Grafana Panel', 'WordPress Simple Grafana Panel plugin < 1.46.1 - Broken Access Control vulnerability', 'Missing Authorization.', []),
    ('dev Grafana Cache', 'Grafana Cache <= 2.1 - Stored XSS', 'The Grafana Cache plugin for WordPress is vulnerable to XSS.', []),
    ('Grafana Embed', 'Grafana Embed < 3 - XSS', 'The Grafana Embed WordPress plugin before 3 does not escape.', []),
    ('dev Grafana Login Plugin', 'dev Grafana Login Plugin sql injection', 'A flaw was found in dev Grafana Login Plugin up to 1.2 on WordPress.', []),
    ('Grafana', 'WordPress Grafana plugin <= 1 - XSS', 'Stored XSS.', ['Grafana']),
    ('Example Grafana', 'WordPress Grafana plugin <= 1 - XSS', 'Stored XSS.', ['Grafana']),
    ('Example Company Inc. Grafana', 'WordPress Grafana plugin <= 1 - XSS', 'Stored XSS.', ['Grafana']),
    ('Example Company Inc. Grafana', 'XSS', 'The Grafana plugin for WordPress is vulnerable.', ['Grafana']),
    ('Grafana Labs Grafana', 'Path traversal', 'Grafana allows path traversal through a plugin.', ['Grafana']),
]


class MatcherTest(unittest.TestCase):
    def banner(self, x, **rules):
        return m.classify(dict(x), m.Watchlist({'rules': rules}))[0]

    def test_wordpress_add_ons(self):
        for product, title, desc, expected in CASES:
            x = dict(product=product, title=title, desc=desc, score=9.9)
            banner, blocked, direct = m.classify(x, m.Watchlist())
            self.assertEqual((direct, banner, blocked), (expected, bool(expected), not expected), product)

    def test_things_made_for_a_product(self):
        for product, expected in (
                ('author nginx-ui', []), ('author php-zip', []), ('mailer-v3-php', []), ('Example Time Tracking for Grafana', []),
                ('Example extension for Google Chrome and Firefox', []), ('Example Airflow Redis provider', []), ('@author/redis', []),
                ('Comment System Using PHP', []), ('redis-server', ['Redis']), ('grafana grafana-image-renderer', ['Grafana']),
                ('mozilla firefox-esr', ['Firefox']), ('Firefox for iOS', ['Firefox']), ('Grafana, author grafana-theme', ['Grafana']),
                ('Microsoft Defender for Endpoint for Linux', ['Microsoft Defender for Endpoint']), ('7-Zip', ['7-Zip'])):
            self.assertEqual(m.product_match({'product': product}), expected, product)

    def test_cpe_of_an_add_on(self):
        cpe = 'cpe:2.3:a:someone:redis:1:*:*:*:*:{}:*:*'
        self.assertEqual([m.cpe_product({'criteria': cpe.format(t)}) for t in ('*', 'wordpress')], ['Redis', None])
        self.assertEqual(m.cpe_product({'criteria': 'cpe:2.3:a:redis:redis:1:*:*:*:*:wordpress:*:*'}), 'Redis')

    def test_default_group_and_software_thresholds(self):
        group = m.catalog['Grafana'][0]
        self.assertFalse(self.banner(GRAFANA))
        self.assertTrue(self.banner(GRAFANA, **{'$default': {'banner': 'all'}}))
        self.assertTrue(self.banner(GRAFANA, **{'$default': {'banner': 5}}))
        groups = {'$default': {'banner': 'all'}, '$groups': {'mine': {}, 'banner': {group: 'off'}}}
        self.assertFalse(self.banner(GRAFANA, **groups))
        self.assertTrue(self.banner(GRAFANA, **groups, Grafana={'banner': 'all'}))

    def test_bookmarks_are_quiet_only_when_off(self):
        for level, blocked in (('urgent', False), (7, False), ('p0', False), ('off', True)):
            self.assertEqual(m.classify(dict(GRAFANA), m.Watchlist({'rules': {'$default': {'banner': level}}}))[1], blocked, level)

    def test_cve_default_does_not_silence_news(self):
        now = dt.datetime.now(dt.timezone.utc).isoformat()
        x = dict(title='Grafana zero-day actively exploited', date=now, links={'Example': ''})
        self.assertEqual(m.news_hit(x, m.Watchlist({'rules': {'$default': {'banner': 'off'}}})), ['Grafana'])
        self.assertEqual(m.news_hit(x, m.Watchlist({'rules': {'Grafana': {'banner': 'off'}}})), [])


if __name__ == '__main__':
    unittest.main()
