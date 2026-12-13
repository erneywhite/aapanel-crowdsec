# Шаблоны nginx, разбор конфигов сайтов aaPanel и откат apply() без настоящего nginx
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'crowdsec_waf'))
os.environ.setdefault('CSW_LANG', 'ru')

import cs_core as core  # noqa: E402
import cs_nginx as nginx  # noqa: E402
import cs_rules as setup  # noqa: E402

VHOST = '''server
{
    listen 80;
    listen 443 ssl ;
    server_name game.example.com www.game.example.com;
    include /www/server/panel/vhost/nginx/extension/game.example.com/*.conf;
    server_name _;
}
'''


class Templates(unittest.TestCase):

    def test_parse_vhost(self):
        info = nginx.parse_vhost(VHOST)
        self.assertEqual(info['site'], 'game.example.com')
        self.assertEqual(info['domains'], ['game.example.com', 'www.game.example.com'])
        self.assertTrue(info['ssl'])
        self.assertIsNone(nginx.parse_vhost('server { listen 80; }'))

    def test_site_conf(self):
        on = nginx.render_site_conf(True)
        self.assertIn('access_by_lua_block', on)
        self.assertIn('if crowdsec_waf_ready then', on)
        self.assertNotIn('crowdsec_disable_appsec', on)
        self.assertIn('set $crowdsec_disable_appsec 1;', nginx.render_site_conf(False))

    def test_http_conf(self):
        text = nginx.render_http_conf()
        self.assertIn(nginx.LUA_HOME + '/lua/?.lua;', text)
        self.assertIn(nginx.BOUNCER_CONF, text)
        self.assertIn('pcall(require, "crowdsec")', text)
        # ни одного error(): сбой баунсера не должен останавливать nginx
        self.assertNotIn('error(', text)
        self.assertEqual(text.count('{'), text.count('}'))

    def test_bouncer_conf_roundtrip(self):
        conf = nginx.parse_bouncer_conf(nginx.render_bouncer_conf('KEY123', 'http://127.0.0.1:7422'))
        self.assertEqual(conf['API_KEY'], 'KEY123')
        self.assertEqual(conf['APPSEC_URL'], 'http://127.0.0.1:7422')
        self.assertEqual(conf['MODE'], 'stream')
        self.assertEqual(conf['APPSEC_FAILURE_ACTION'], 'passthrough')
        self.assertEqual(nginx.parse_bouncer_conf(nginx.render_bouncer_conf('K'))['APPSEC_URL'], '')

    def test_site_name_checks(self):
        for bad in ('', '..', 'a/b', 'a b', '../../etc'):
            with self.assertRaises(core.CsError, msg=bad):
                nginx.site_conf_path(bad)

    def test_appsec_acquis(self):
        self.assertIn('crowdsecurity/appsec-default', setup.appsec_acquis_text(False))
        self.assertNotIn('crowdsecurity/crs', setup.appsec_acquis_text(False))
        self.assertIn('  - crowdsecurity/crs\n', setup.appsec_acquis_text(True))
        self.assertIn('listen_addr: 127.0.0.1:7422', setup.appsec_acquis_text(True))


class Apply(unittest.TestCase):
    """apply() пишет файлы, гоняет nginx -t и откатывает всё при ошибке."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.saved = (nginx.test_config, nginx.reload_nginx, nginx.BACKUP_DIR)
        nginx.BACKUP_DIR = os.path.join(self.tmp, 'backup')
        self.reloads = 0
        self.results = []

        def fake_test():
            return self.results.pop(0)

        def fake_reload():
            self.reloads += 1
        nginx.test_config = fake_test
        nginx.reload_nginx = fake_reload
        self.a = os.path.join(self.tmp, 'a.conf')
        self.b = os.path.join(self.tmp, 'sub', 'b.conf')
        with open(self.a, 'w') as f:
            f.write('old a')

    def tearDown(self):
        nginx.test_config, nginx.reload_nginx, nginx.BACKUP_DIR = self.saved
        shutil.rmtree(self.tmp)

    def read(self, p):
        with open(p) as f:
            return f.read()

    def test_success(self):
        self.results = [(True, ''), (True, '')]
        nginx.apply({self.a: 'new a', self.b: 'new b'})
        self.assertEqual(self.read(self.a), 'new a')
        self.assertEqual(self.read(self.b), 'new b')
        self.assertEqual(self.reloads, 1)
        self.assertEqual(len(os.listdir(nginx.BACKUP_DIR)), 1)

    def test_rollback(self):
        self.results = [(True, ''), (False, 'unknown directive')]
        with self.assertRaises(core.CsError):
            nginx.apply({self.a: 'new a', self.b: 'new b'})
        self.assertEqual(self.read(self.a), 'old a')
        self.assertFalse(os.path.exists(self.b))
        self.assertEqual(self.reloads, 0)

    def test_delete_and_rollback(self):
        self.results = [(True, ''), (False, 'boom')]
        with self.assertRaises(core.CsError):
            nginx.apply({self.a: None})
        self.assertEqual(self.read(self.a), 'old a')

    def test_broken_before(self):
        self.results = [(False, 'already broken')]
        with self.assertRaises(core.CsError):
            nginx.apply({self.a: 'new a'})
        self.assertEqual(self.read(self.a), 'old a')


if __name__ == '__main__':
    unittest.main()


class Firewall(unittest.TestCase):

    CONF = '''mode: nftables
nftables:
  ipv4:
    enabled: true
nftables_hooks:
  - input
  - forward
pf:
  anchor_name: ""
'''

    def test_hooks(self):
        import cs_firewall as fw
        self.assertEqual(fw.read_hooks(self.CONF), ['input', 'forward'])
        only = fw.set_hooks(self.CONF, ['input'])
        self.assertEqual(fw.read_hooks(only), ['input'])
        self.assertIn('pf:\n  anchor_name: ""', only)  # соседние блоки не задеты
        self.assertEqual(fw.read_hooks(fw.set_hooks(only, ['input', 'forward'])), ['input', 'forward'])
        self.assertEqual(fw.read_hooks('mode: nftables\n'), ['input'])
        self.assertEqual(fw.read_hooks(fw.set_hooks('mode: nftables\n', ['input'])), ['input'])


class Cjson(unittest.TestCase):

    def test_cpath(self):
        text = nginx.render_http_conf(False, cpath=['/usr/lib/x86_64-linux-gnu/lua/5.1'])
        self.assertIn('package.cpath = "/usr/lib/x86_64-linux-gnu/lua/5.1/?.so;" .. package.cpath', text)
        self.assertIn('package.cpath = "" .. package.cpath', nginx.render_http_conf(False, cpath=[]))


class Restrict(unittest.TestCase):

    def test_render(self):
        import cs_restrict as r
        v4, v6 = r.allow_entries(['198.51.100.7', '203.0.113.0/24', '2001:db8::1', 'junk'], ['93.184.216.34'])
        self.assertIn('198.51.100.7/32', v4)
        self.assertIn('203.0.113.0/24', v4)
        self.assertIn('93.184.216.34/32', v4)
        self.assertIn('2001:db8::1/128', v6)
        self.assertIn('127.0.0.0/8', v4)
        i4, i6 = r.allow_entries([], ['93.184.216.34'])
        self.assertNotIn('198.51.100.7/32', i4)
        text = r.render([887, '39000-40000'], v4, v6, [21], i4, i6)
        self.assertTrue(text.startswith('add table inet csw_restrict\ndelete table inet csw_restrict\n'))
        self.assertIn('set ports { type inet_service; flags interval; auto-merge; elements = { 887, 39000-40000 } }', text)
        self.assertIn('set closed { type inet_service; flags interval; auto-merge; elements = { 21 } }', text)
        self.assertIn('tcp dport @ports ip saddr != @allow4 counter drop', text)
        self.assertIn('udp dport @closed ip6 saddr != @int6 counter drop', text)
        self.assertIn('type filter hook forward priority -5; policy accept;', text)
        self.assertIn('ct status dnat ct original proto-dst @ports ip saddr != @allow4 counter drop', text)
        self.assertEqual(text.count('{'), text.count('}'))
        empty = r.render([887], v4, v6)
        self.assertIn('set closed { type inet_service; flags interval; auto-merge; }', empty)

    def test_checks(self):
        import cs_restrict as r
        self.assertEqual(r.check_ports(['888', 887, 887, '39000-40000', '20:21', '21-21']), ['20-21', 21, 887, 888, '39000-40000'])
        for bad in ([80], [443], [0], [70000], ['x'], ['40-30'], ['1-100']):
            with self.assertRaises(core.CsError, msg=bad):
                r.check_ports(bad)
        self.assertTrue(r.covered('198.51.100.7', ['198.51.100.0/24']))
        self.assertTrue(r.covered('198.51.100.7', ['198.51.100.7']))
        self.assertFalse(r.covered('198.51.100.7', ['203.0.113.0/24', 'junk']))
        self.assertFalse(r.covered('', ['0.0.0.0/0']))

    def test_state(self):
        import cs_restrict as r
        st = {'ports': [887], 'closed': [21]}
        self.assertEqual(r.set_state(st, 21, 'allow'), ([21, 887], []))
        self.assertEqual(r.set_state(st, 887, 'closed'), ([], [21, 887]))
        self.assertEqual(r.set_state(st, 887, 'open'), ([], [21]))
        with mock.patch.object(r, 'critical_ports', return_value={22, 41645}):
            self.assertEqual(r.critical_in([21, '20-30', 41645]), [22, 41645])
            self.assertEqual(r.critical_in([887]), [])

    def test_parse(self):
        import cs_restrict as r
        ufw = """Status: active

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW       Anywhere
887                        ALLOW       Anywhere
39000:40000/tcp            ALLOW       Anywhere
3306                       ALLOW       172.20.0.0/24
25                         ALLOW OUT   Anywhere
22/tcp (v6)                ALLOW       Anywhere (v6)
"""
        rules = r.parse_ufw(ufw)
        self.assertEqual(rules['22'], [{'action': 'ALLOW', 'from': 'Anywhere', 'proto': 'tcp'}])
        self.assertEqual(rules['39000-40000'][0]['proto'], 'tcp')
        self.assertEqual(rules['3306'][0]['from'], '172.20.0.0/24')
        self.assertNotIn('25', rules)
        dk = "kuma|0.0.0.0:3001->3001/tcp, [::]:3001->3001/tcp\nvpn|0.0.0.0:500->500/udp, 0.0.0.0:4500->4500/udp\nlocal|127.0.0.1:3340->3340/tcp"
        d = r.parse_docker(dk)
        self.assertEqual(d[3001], [{'name': 'kuma', 'proto': 'tcp', 'bind': '0.0.0.0'}])
        self.assertEqual(d[4500][0]['proto'], 'udp')
        self.assertEqual(d[3340][0]['bind'], '127.0.0.1')


class FirewallWebPage(unittest.TestCase):

    def test_tables(self):
        import cs_firewall as fw
        text = fw.render_tables(False)
        self.assertIn('add set ip crowdsec crowdsec-blacklists { type ipv4_addr; flags timeout; }', text)
        self.assertIn('add rule ip crowdsec crowdsec-chain tcp dport { 80, 443 } return', text)
        self.assertIn('add rule ip6 crowdsec6 crowdsec6-chain ip6 saddr @crowdsec6-blacklists counter drop', text)
        self.assertNotIn('hook forward', text)
        self.assertLess(text.index('dport { 80, 443 } return'), text.index('ip saddr @crowdsec-blacklists counter drop'))
        fwd = fw.render_tables(True)
        self.assertIn('add chain ip crowdsec crowdsec-chain-forward { type filter hook forward priority -10; policy accept; }', fwd)
        self.assertNotIn('delete chain', fwd)

    def test_set_only(self):
        import cs_firewall as fw
        cfg = 'nftables:\n  ipv4:\n    enabled: true\n    set-only: false\n  ipv6:\n    set-only: false\n'
        self.assertEqual(fw.set_only(cfg, True).count('set-only: true'), 2)
        self.assertEqual(fw.set_only(fw.set_only(cfg, True), False), cfg)

    def test_dropin(self):
        import cs_firewall as fw
        d = fw.render_dropin('/py')
        self.assertTrue(d.startswith('[Service]\nExecStartPre=\nExecStartPre=/py '))
        self.assertLess(d.index('cs_firewall.py tables'), d.index(' -t'))


class CaptchaCsp(unittest.TestCase):

    CONF = ('server {\n    include /www/server/panel/vhost/nginx/extension/x/*.conf;\n'
            '    add_header Content-Security-Policy "default-src \'self\'; script-src \'self\'; style-src \'self\'; '
            'img-src \'self\' data:; frame-ancestors \'none\'; form-action \'none\'" always;\n}\n')

    def test_patch(self):
        on = nginx.csp_patch(self.CONF, True)
        self.assertIn("script-src 'self' $csw_captcha_src;", on)
        self.assertIn("frame-src 'self' $csw_captcha_src\" always;", on)
        self.assertIn("frame-ancestors 'none'", on)
        self.assertEqual(nginx.csp_patch(on, True), on)
        off = nginx.csp_patch(on, False)
        self.assertNotIn('$csw_captcha_src', off)
        self.assertIn("script-src 'self'; style-src", off)
        self.assertEqual(nginx.csp_patch('server { listen 80; }\n', True), 'server { listen 80; }\n')

    def test_site_conf_declares_var(self):
        self.assertIn('set $csw_captcha_src "";', nginx.render_site_conf(True))

    def test_no_default_src(self):
        conf = 'server {\n    add_header Content-Security-Policy "upgrade-insecure-requests; frame-ancestors \'self\'" always;\n}\n'
        self.assertEqual(nginx.csp_patch(conf, True), conf)
        conf2 = 'server {\n    add_header Content-Security-Policy "script-src \'self\' https://cdn.example.com" always;\n}\n'
        on = nginx.csp_patch(conf2, True)
        self.assertIn("script-src 'self' https://cdn.example.com $csw_captcha_src", on)
        self.assertNotIn('frame-src', on)


class RestrictSafety(unittest.TestCase):

    def test_ct_state_new(self):
        import cs_restrict as r
        text = r.render([887], ['127.0.0.0/8'], ['::1/128'], [21], ['127.0.0.0/8'], ['::1/128'])
        drops = [l for l in text.splitlines() if 'drop' in l]
        self.assertTrue(drops)
        self.assertTrue(all('ct state new' in l for l in drops))

    def test_own_networks(self):
        import cs_restrict as r
        out = ('1: lo    inet 127.0.0.1/8 scope host lo\n'
               '2: eth0    inet 93.184.216.34/22 brd 93.184.219.255 scope global eth0\n'
               '3: docker0    inet 172.17.0.1/16 scope global docker0\n'
               '4: wg0    inet 10.100.10.1/24 scope global wg0\n'
               '2: eth0    inet6 2001:db8::5/64 scope global\n')
        nets = r.own_networks(out)
        self.assertIn('93.184.216.34/32', nets)
        self.assertNotIn('93.184.216.0/22', nets)
        self.assertIn('172.17.0.0/16', nets)
        self.assertIn('10.100.10.0/24', nets)
        self.assertIn('127.0.0.0/8', nets)
        self.assertNotIn('10.0.0.0/8', r.ALWAYS4)

    def test_allowlist_fallback(self):
        import cs_restrict as r
        d = tempfile.mkdtemp()
        try:
            with mock.patch.object(r, 'ALLOW_CACHE', os.path.join(d, 'a.json')), mock.patch.object(r.core, 'installed', return_value=True):
                with mock.patch.object(r.core, 'allowlist_items', return_value=[{'value': '198.51.100.7'}]):
                    self.assertEqual(r.current_allowlist(), ['198.51.100.7'])
                with mock.patch.object(r.core, 'allowlist_items', return_value=None):
                    self.assertEqual(r.current_allowlist(), ['198.51.100.7'])
            with mock.patch.object(r, 'ALLOW_CACHE', os.path.join(d, 'none.json')), mock.patch.object(r.core, 'installed', return_value=True), \
                    mock.patch.object(r.core, 'allowlist_items', return_value=None):
                self.assertIsNone(r.current_allowlist())
        finally:
            shutil.rmtree(d)

    def test_critical_ssh_port(self):
        import cs_restrict as r
        import cs_services
        with mock.patch.object(cs_services, 'ssh_ports', return_value=[2222]), mock.patch.object(r, 'panel_port', return_value=41645):
            self.assertEqual(r.critical_ports(), {22, 2222, 41645})

    def test_child_src(self):
        conf = 'server {\n    add_header Content-Security-Policy "default-src \'self\'; child-src \'self\' https://www.youtube.com" always;\n}\n'
        on = nginx.csp_patch(conf, True)
        self.assertIn("frame-src 'self' https://www.youtube.com $csw_captcha_src", on)


class RestrictRebuild(unittest.TestCase):

    def test_needs_rebuild(self):
        import json as _json
        import cs_restrict as r
        d = tempfile.mkdtemp()
        try:
            sf = os.path.join(d, 's.json')
            ip_out = '1: lo    inet 127.0.0.1/8 scope host lo\n3: docker0    inet 172.17.0.1/16 scope global docker0\n'
            with mock.patch.object(r, 'STATE_FILE', sf), mock.patch.object(r.core, 'run', return_value=(0, ip_out, '')), \
                    mock.patch.object(r, 'current_allowlist', return_value=['198.51.100.7']):
                self.assertTrue(r.needs_rebuild())
                open(sf, 'w').write(_json.dumps({'nets': sorted(r.own_networks(ip_out)), 'degraded': False}))
                self.assertFalse(r.needs_rebuild())
                open(sf, 'w').write(_json.dumps({'nets': ['127.0.0.0/8'], 'degraded': False}))
                self.assertTrue(r.needs_rebuild())
                open(sf, 'w').write(_json.dumps({'nets': sorted(r.own_networks(ip_out)), 'degraded': True}))
                self.assertTrue(r.needs_rebuild())
        finally:
            shutil.rmtree(d)


class LapiCredentials(unittest.TestCase):

    def test_only_local_urls(self):
        import cs_setup as st
        d = tempfile.mkdtemp()
        try:
            local, remote = os.path.join(d, 'l.yaml'), os.path.join(d, 'r.yaml')
            open(local, 'w').write('url: http://127.0.0.1:8080/\nlogin: x\n')
            open(remote, 'w').write('api_url: https://lapi.example.com:8080/\n')
            with mock.patch.object(st, 'LAPI_CREDENTIALS', local), mock.patch.object(st.firewall, 'CONFIG', remote), \
                    mock.patch.object(st.core, 'lapi_url', return_value='http://127.0.0.1:8083'), \
                    mock.patch.object(st.core, 'write_atomic', side_effect=lambda p, t, m=0o644: open(p, 'w').write(t)):
                st.sync_lapi_credentials()
            self.assertIn('url: http://127.0.0.1:8083/', open(local).read())
            self.assertIn('https://lapi.example.com:8080/', open(remote).read())
        finally:
            shutil.rmtree(d)


class RealIp(unittest.TestCase):

    def test_lines(self):
        self.assertEqual(nginx.realip_lines({'cloudflare': False, 'proxies': []}), '')
        cf = nginx.realip_lines({'cloudflare': True, 'proxies': [], 'header': 'CF-Connecting-IP'})
        self.assertIn('set_real_ip_from 173.245.48.0/20;', cf)
        self.assertIn('real_ip_header CF-Connecting-IP;', cf)
        own = nginx.realip_lines({'cloudflare': False, 'proxies': ['10.0.0.5/32'], 'header': 'CF-Connecting-IP'})
        self.assertIn('real_ip_header X-Forwarded-For;', own)
        self.assertIn('set_real_ip_from 10.0.0.5/32;', own)
        self.assertIn('real_ip_header X-Forwarded-For;', nginx.render_http_conf(False, cpath=[], real_ip={'proxies': ['10.0.0.5/32'], 'header': 'X-Forwarded-For'}))

    def test_check(self):
        self.assertEqual(nginx.check_real_ip({'proxies': ['10.0.0.5', ' '], 'header': 'X-Real-IP'})['proxies'], ['10.0.0.5/32'])
        for bad in ({'proxies': ['0.0.0.0/0']}, {'proxies': ['junk']}, {'header': 'Host'}):
            with self.assertRaises(core.CsError, msg=bad):
                nginx.check_real_ip(bad)


class Geo(unittest.TestCase):

    def test_check(self):
        import cs_geo
        self.assertEqual(cs_geo.check({'countries': ['cn', ' KP', 'CN', ''], 'asns': ['AS14061', '16276', 'as14061']}),
                         {'countries': ['CN', 'KP'], 'asns': [14061, 16276]})
        for bad in ({'countries': ['CHN']}, {'countries': ['1A']}, {'asns': ['ASX']}, {'asns': ['0']}):
            with self.assertRaises(core.CsError, msg=bad):
                cs_geo.check(bad)

    def test_render(self):
        import cs_restrict as r
        text = r.render_geo(['203.0.113.0/24'], ['2001:db8::/32'], ['127.0.0.0/8', '173.245.48.0/20'], ['::1/128'])
        self.assertIn('elements = { 203.0.113.0/24 }', text)
        self.assertIn('ct state new ip saddr @geo4 ip saddr != @skip4 counter drop', text)
        self.assertIn('ct state new ct status dnat ip6 saddr @geo6 ip6 saddr != @skip6 counter drop', text)
        self.assertNotIn('geo', r.render([22], [], []))

    def test_merge(self):
        import ipaddress
        import cs_geo
        spans = []
        for n in ('10.0.0.0/25', '10.0.0.128/25', '10.0.1.0/24', '10.0.0.64/26', '192.0.2.0/24'):
            cs_geo._add(spans, ipaddress.ip_network(n))
        self.assertEqual(len(spans), 2)
        spans.append([int(ipaddress.ip_address('9.255.255.255')), int(ipaddress.ip_address('9.255.255.255'))])
        self.assertEqual(cs_geo._merge(spans, 4), ['9.255.255.255/32', '10.0.0.0/23', '192.0.2.0/24'])

    def test_cf_with_proxies(self):
        with self.assertRaises(core.CsError):
            nginx.check_real_ip({'cloudflare': True, 'proxies': ['10.0.0.5'], 'header': 'CF-Connecting-IP'})
        for h in ('X-Real-IP', 'True-Client-IP'):
            with self.assertRaises(core.CsError):
                nginx.check_real_ip({'cloudflare': True, 'header': h})
        self.assertEqual(nginx.check_real_ip({'proxies': ['10.0.0.5'], 'header': 'X-Real-IP'})['header'], 'X-Real-IP')
        self.assertEqual(nginx.check_real_ip({'cloudflare': True, 'proxies': ['10.0.0.5'], 'header': 'X-Forwarded-For'})['header'], 'X-Forwarded-For')


class Webhook(unittest.TestCase):

    def test_formats(self):
        import json as _json
        import cs_watch as w
        sent = []

        class Resp:
            status = 204
            def __enter__(self): return self
            def __exit__(self, *a): return False

        def fake(req, timeout=0):
            sent.append(req)
            return Resp()
        text = w.block('✅', 'Проверка <связи>', ['строка'])
        with mock.patch.object(w.urllib.request, 'urlopen', side_effect=fake):
            for fmt in ('slack', 'discord', 'json', 'ntfy'):
                self.assertEqual(w.send(text, {'webhook': 'https://example.com/hook', 'webhook_format': fmt}), (True, ''))
        self.assertIn('Проверка <связи>', _json.loads(sent[0].data)['text'])
        self.assertNotIn('<b>', _json.loads(sent[1].data)['content'])
        self.assertEqual(_json.loads(sent[2].data)['title'], 'CrowdSec WAF')
        self.assertEqual(sent[3].get_header('Content-type'), 'text/plain; charset=utf-8')
        self.assertFalse(w.check_webhook('ftp://x'))
        self.assertTrue(w.check_webhook('https://ntfy.sh/topic'))
        self.assertEqual(w.channels({'tg_token': 'x', 'tg_chat': '1', 'webhook': 'https://a/b'}), ['telegram', 'webhook'])
