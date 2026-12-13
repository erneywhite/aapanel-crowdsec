# Разбор ввода и вывода cscli без CrowdSec: python -m unittest discover -s tests
import os
import shutil
import tempfile
import sys
import time
import unittest
from unittest import mock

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


class Dashboard(unittest.TestCase):

    def test_summarize(self):
        import cs_dash as dash
        now = 1797004800  # 16:00 UTC
        alerts = [
            {'created_at': '2026-12-11T15:10:00Z', 'kind': 'waf', 'scenario': 'aapanel/custom-x', 'source': {'ip': '198.51.100.1', 'cn': 'US'},
             'decisions': [], 'events': [{'meta': [{'key': 'target_fqdn', 'value': 'a.site'}]}]},
            {'created_at': '2026-12-11T15:40:00Z', 'kind': 'crowdsec', 'scenario': 'crowdsecurity/ssh-bf', 'source': {'ip': '198.51.100.2', 'cn': 'CN'},
             'decisions': [{'type': 'ban'}], 'events': [{'meta': [{'key': 'datasource_path', 'value': '/var/log/auth.log'}]}]},
            {'created_at': '2026-12-11T15:50:00Z', 'kind': 'crowdsec', 'scenario': 'crowdsecurity/http-probing', 'source': {'ip': '198.51.100.1', 'cn': 'US'},
             'decisions': [{'type': 'ban'}], 'events': [{'meta': [{'key': 'datasource_path', 'value': '/www/wwwlogs/b.log'}]}]},
            {'created_at': '2026-12-09T10:00:00Z', 'kind': 'cscli', 'scenario': 'old', 'source': {}},
        ]
        s = dash.summarize(alerts, now, {'/www/wwwlogs/b.log': 'b'}, {'a.site': 'a'})
        self.assertEqual(len(s['series']), 24)
        self.assertEqual(s['series'][-2], {'t': now - 3600, 'waf': 1, 'logs': 2, 'manual': 0})
        self.assertEqual(s['totals'], {'alerts': 3, 'waf': 1, 'logs': 2, 'manual': 0, 'with_ban': 2, 'ips': 2})
        self.assertEqual(s['countries'][0], {'key': 'US', 'n': 2})
        self.assertEqual(s['sites'], {'a': 1, 'b': 1})

    def test_orphans(self):
        import shutil, tempfile, cs_dash as dash
        tmp = tempfile.mkdtemp()
        saved = (dash.EXT_DIR, dash.LOG_DIR, dash.VHOST_ROOT, dash.NGINX_CONF_DIR)
        try:
            dash.VHOST_ROOT = os.path.join(tmp, 'vhost')
            dash.EXT_DIR = os.path.join(tmp, 'vhost', 'nginx', 'extension')
            dash.LOG_DIR = os.path.join(tmp, 'logs')
            dash.NGINX_CONF_DIR = os.path.join(tmp, 'nginxconf')
            os.makedirs(dash.NGINX_CONF_DIR)
            with open(os.path.join(dash.NGINX_CONF_DIR, 'nginx.conf'), 'w') as f:
                f.write('error_log  /www/wwwlogs/nginx_error.log  crit;\n')
            for d in ('live', 'gone'):
                os.makedirs(os.path.join(dash.EXT_DIR, d))
            os.makedirs(dash.LOG_DIR)
            with open(os.path.join(tmp, 'vhost', 'nginx', 'live.conf'), 'w') as f:
                f.write('include /www/server/panel/vhost/nginx/extension/live/*.conf;\naccess_log %s/live.log;\n' % '/www/wwwlogs')
            old = time.time() - 30 * 86400
            for n in ('live.log', 'live.log.1', 'gone.log', 'gone.log.2.gz', 'fresh-unknown.log', 'nginx_error.log'):
                p = os.path.join(dash.LOG_DIR, n)
                open(p, 'w').write('x')
                if n != 'fresh-unknown.log':
                    os.utime(p, (old, old))
            o = dash.find_orphans()
            self.assertEqual([e['name'] for e in o['extensions']], ['gone'])
            self.assertEqual([l['name'] for l in o['logs']], ['gone.log', 'gone.log.2.gz'])
            with self.assertRaises(core.CsError):
                dash.remove_orphans(['live'], [])
            with self.assertRaises(core.CsError):
                dash.remove_orphans(['gone'], ['live.log'])
            self.assertTrue(os.path.isdir(os.path.join(dash.EXT_DIR, 'gone')))  # проверка до удаления
            self.assertEqual(dash.remove_orphans(['gone'], ['gone.log']), (2, 1))
        finally:
            dash.EXT_DIR, dash.LOG_DIR, dash.VHOST_ROOT, dash.NGINX_CONF_DIR = saved
            shutil.rmtree(tmp)


class Watchdog(unittest.TestCase):
    """Сторож пишет только при смене состояния и сам перезапускает упавший CrowdSec."""

    def setUp(self):
        import tempfile, cs_watch, cs_firewall, cs_nginx
        self.w, self.fw, self.ng = cs_watch, cs_firewall, cs_nginx
        self.tmp = tempfile.mkdtemp()
        self.saved = (cs_watch.STATE_FILE, cs_watch.settings, core.installed, core.service_state, core.run,
                      cs_firewall.installed, cs_nginx.HTTP_CONF, cs_watch._restart, core.cscli_json)
        cs_watch.STATE_FILE = os.path.join(self.tmp, 'state.json')
        cs_watch.settings = lambda: dict(cs_watch.DEFAULTS, on_surge=False)
        core.installed = lambda: True
        self.state = 'failed'
        core.service_state = lambda unit: self.state
        cs_firewall.installed = lambda: None
        cs_nginx.HTTP_CONF = os.path.join(self.tmp, 'nope.conf')
        self.restarts = 0

        def fake_restart(unit):
            self.restarts += 1
            return self.restart_ok
        cs_watch._restart = fake_restart

    def tearDown(self):
        import shutil
        (self.w.STATE_FILE, self.w.settings, core.installed, core.service_state, core.run,
         self.fw.installed, self.ng.HTTP_CONF, self.w._restart, core.cscli_json) = self.saved
        shutil.rmtree(self.tmp)

    def test_restart_success(self):
        self.restart_ok = True
        msgs = self.w.check(now=1000)
        self.assertEqual(self.restarts, 1)
        self.assertEqual(len(msgs), 1)
        self.assertIn('перезапущен', msgs[0])

    def test_down_once_then_up(self):
        self.restart_ok = False
        self.assertEqual(len(self.w.check(now=1000)), 1)
        self.assertEqual(self.w.check(now=1300), [])  # то же состояние: молчим
        self.state = 'active'
        self.assertEqual(self.w.check(now=1600), ['<b>🟢 CrowdSec снова работает</b>'])

    def test_validators(self):
        self.assertTrue(self.w.check_token('123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw1'))
        self.assertFalse(self.w.check_token('nope'))
        self.assertTrue(self.w.check_chat('-1001234567890'))
        self.assertTrue(self.w.check_chat('@my_channel'))
        self.assertFalse(self.w.check_chat('hello world'))


class UninstallFallback(unittest.TestCase):

    def test_keeps_site_configs(self):
        import cs_setup
        d = tempfile.mkdtemp()
        try:
            ours, site = os.path.join(d, 'crowdsec_waf.conf'), os.path.join(d, 'site.conf')
            for p in (ours, site):
                open(p, 'w').write('old')
            cs_setup.uninstall_fallback({ours: None, site: 'restored', os.path.join(d, 'gone.conf'): 'x'})
            self.assertFalse(os.path.exists(ours))
            self.assertEqual(open(site).read(), 'restored')
            self.assertFalse(os.path.exists(os.path.join(d, 'gone.conf')))
        finally:
            shutil.rmtree(d)


class Secrets(unittest.TestCase):

    def test_public_settings(self):
        s = core.public_settings({'notify': {'tg_token': '1:AA', 'tg_chat': '5'}, 'captcha': {'secret_key': 'x', 'site_key': 'y'},
                                  'bans': {'duration': '4h'}})
        self.assertEqual(s['notify'], {'tg_chat': '5'})
        self.assertEqual(s['captcha'], {'site_key': 'y'})
        self.assertEqual(s['bans'], {'duration': '4h'})


class Endpoints(unittest.TestCase):

    def test_lapi_listen(self):
        cfg = 'api:\n  client:\n    credentials_path: x\n  server:\n    listen_uri: 127.0.0.1:8080\n'
        self.assertEqual(core.lapi_listen(['', cfg]), '127.0.0.1:8080')
        self.assertEqual(core.lapi_listen(['api:\n  server:\n    listen_uri: 127.0.0.1:8083\n', cfg]), '127.0.0.1:8083')
        self.assertEqual(core.lapi_listen(['', '']), core.LAPI_DEFAULT)

    def test_service_state_absent(self):
        with mock.patch.object(core, 'run', side_effect=[(3, 'inactive\n', ''), (0, 'not-found\n', '')]):
            self.assertEqual(core.service_state('postfix'), 'absent')
        with mock.patch.object(core, 'run', side_effect=[(3, 'inactive\n', ''), (0, 'loaded\n', '')]):
            self.assertEqual(core.service_state('postfix'), 'inactive')


class AptPolicy(unittest.TestCase):

    def test_parse(self):
        import cs_updates
        text = ('crowdsec:\n  Installed: 1.8.3\n  Candidate: 1.8.4\n  Version table:\n'
                'crowdsec-firewall-bouncer-iptables:\n  Installed: (none)\n  Candidate: 0.0.38\n')
        self.assertEqual(cs_updates.parse_policy(text), {'crowdsec': {'installed': '1.8.3', 'candidate': '1.8.4'},
                                                         'crowdsec-firewall-bouncer-iptables': {'installed': '', 'candidate': '0.0.38'}})
        self.assertFalse(cs_updates.newer('1.8.3', '1.8.3'))
        self.assertFalse(cs_updates.newer('', '1.8.3'))


class ShadowedCaptchas(unittest.TestCase):

    def test_pick(self):
        import cs_core
        d = lambda i, v, t, until, origin='crowdsec': {'id': i, 'value': v, 'scope': 'Ip', 'type': t, 'until': until, 'origin': origin}
        decisions = [d(1, '198.51.100.1', 'ban', 1000), d(2, '198.51.100.1', 'captcha', 900),   # перекрыта
                     d(3, '198.51.100.2', 'ban', 500), d(4, '198.51.100.2', 'captcha', 900),    # переживёт бан
                     d(5, '198.51.100.3', 'captcha', 900),                                     # бана нет
                     d(6, '198.51.100.1', 'captcha', 800, 'CAPI')]                             # чужой список
        self.assertEqual(cs_core.shadowed_captchas(decisions), [2])
        self.assertEqual(cs_core.shadowed_captchas(decisions, '198.51.100.2'), [])
