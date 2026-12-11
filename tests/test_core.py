# Разбор ввода и вывода cscli без CrowdSec: python -m unittest discover -s tests
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'crowdsec_waf'))
os.environ.setdefault('CSW_LANG', 'ru')

import cs_core as core  # noqa: E402

DECISIONS_JSON = [{
    'created_at': '2026-12-11T15:53:20Z', 'id': 1, 'scenario': 'format sample',
    'source': {'ip': '192.0.2.10', 'scope': 'Ip', 'value': '192.0.2.10', 'cn': 'LV', 'as_name': 'Tet'},
    'decisions': [{'duration': '4m59s', 'id': 7, 'origin': 'cscli', 'scenario': 'format sample',
                   'scope': 'Ip', 'simulated': False, 'type': 'ban', 'value': '192.0.2.10'}],
}, {
    'created_at': '2026-12-11T16:00:00Z', 'id': 2, 'scenario': 'crowdsecurity/http-probing',
    'source': {'ip': '198.51.100.1'}, 'decisions': None,
}]


class Targets(unittest.TestCase):

    def test_ip(self):
        self.assertEqual(core.check_target(' 203.0.113.5 '), ('ip', '203.0.113.5'))
        self.assertEqual(core.check_target('2001:db8::1'), ('ip', '2001:db8::1'))
        self.assertEqual(core.check_target('203.0.113.5/32'), ('ip', '203.0.113.5'))

    def test_range(self):
        self.assertEqual(core.check_target('203.0.113.77/24'), ('range', '203.0.113.0/24'))
        self.assertEqual(core.check_target('2001:db8::/48'), ('range', '2001:db8::/48'))

    def test_rejects(self):
        for bad in ('', 'abc', '1.2.3', '10.0.0.0/7', '::/16', '1.2.3.4; id', 'x' * 80):
            with self.assertRaises(core.CsError, msg=bad):
                core.check_target(bad)


class Durations(unittest.TestCase):

    def test_ok(self):
        self.assertEqual(core.check_duration('30m'), '30m')
        self.assertEqual(core.check_duration('4h'), '4h')
        self.assertEqual(core.check_duration('7d'), '168h')
        self.assertEqual(core.check_duration('365d'), '8760h')

    def test_bad(self):
        for bad in ('', '0h', '4', 'h', '1y', '366d', '9000h', '-1h', '4h;id'):
            with self.assertRaises(core.CsError, msg=bad):
                core.check_duration(bad)

    def test_text(self):
        self.assertEqual(core.check_text('  спам  '), 'спам')
        with self.assertRaises(core.CsError):
            core.check_text('a\nb')
        with self.assertRaises(core.CsError):
            core.check_text('x' * 201)


class Parsing(unittest.TestCase):

    def test_flatten_decisions(self):
        rows = core.flatten_decisions(DECISIONS_JSON)
        self.assertEqual(len(rows), 1)
        r = rows[0]
        self.assertEqual((r['id'], r['value'], r['type'], r['origin'], r['country']), (7, '192.0.2.10', 'ban', 'cscli', 'LV'))
        self.assertEqual(core.flatten_decisions(None), [])

    def test_simplify_alert(self):
        a = core.simplify_alert(DECISIONS_JSON[0])
        self.assertEqual((a['ip'], a['decisions'], a['decision_type'], a['country']), ('192.0.2.10', 1, 'ban', 'LV'))
        b = core.simplify_alert(DECISIONS_JSON[1])
        self.assertEqual((b['decisions'], b['decision_type']), (0, ''))

    def test_alert_events(self):
        a = {'events': [{'timestamp': '2026-12-11T16:03:41Z', 'meta': [
            {'key': 'http_path', 'value': '/x.php'}, {'key': 'secret', 'value': 'no'}, {'key': 'http_verb', 'value': 'GET'}]}]}
        self.assertEqual(core.alert_events(a), [{'time': '2026-12-11T16:03:41Z', 'http_path': '/x.php', 'http_verb': 'GET'}])

    def test_iso_time(self):
        self.assertEqual(core.iso_time('2026-12-11 18:55:48 +0200 +0200'), '2026-12-11T18:55:48+02:00')
        self.assertEqual(core.iso_time('2026-12-11T16:03:41Z'), '2026-12-11T16:03:41Z')
        self.assertEqual(core.iso_time('2026-12-11T16:03:41.123456789Z'), '2026-12-11T16:03:41Z')
        self.assertEqual(core.iso_time(''), '')

    def test_decision_counts(self):
        m = {'decisions': {'http-probing': {'crowdsec': {'ban': 2}}, 'ssh-bf': {'CAPI': {'ban': 1500}, 'crowdsec': {'ban': 1}}}}
        self.assertEqual(core.decision_counts(m), {'crowdsec': 3, 'CAPI': 1500})
        self.assertEqual(core.decision_counts({'decisions': {}}), {})
        self.assertEqual(core.decision_counts(None), {})

    def test_parse_version(self):
        self.assertEqual(core.parse_version('version: v1.8.3-debian-pragmatic-amd64-8a7a1774'), (1, 8, 3))
        self.assertEqual(core.parse_version('1.4.6-6ubuntu0.24.04.2+esm2'), (1, 4, 6))
        self.assertIsNone(core.parse_version('nothing'))
        self.assertTrue((1, 8, 3) >= core.MIN_VERSION > (1, 4, 6))

    def test_hub_item(self):
        self.assertEqual(core.check_hub_item('collections', 'crowdsecurity/nginx'), ('collections', 'crowdsecurity/nginx'))
        for kind, name in (('bouncers', 'a/b'), ('collections', 'nginx'), ('collections', 'a/b c'), ('collections', '../x/y')):
            with self.assertRaises(core.CsError, msg=name):
                core.check_hub_item(kind, name)


class OwnAddresses(unittest.TestCase):

    def test_public_only(self):
        out = """2: eth0    inet 93.184.216.34/22 brd 93.184.216.255 scope global eth0\       valid_lft forever
2: eth0    inet6 2606:2800:220:1:248:1893:25c8:1946/64 scope global dynamic mngtmpaddr
3: wg0    inet 10.100.10.1/24 scope global wg0
4: docker0    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0
5: amn0    inet 172.29.172.1/24 scope global amn0
"""
        self.assertEqual(core.public_addresses(out), ['93.184.216.34', '2606:2800:220:1:248:1893:25c8:1946'])
        self.assertEqual(core.public_addresses(''), [])


if __name__ == '__main__':
    unittest.main()
