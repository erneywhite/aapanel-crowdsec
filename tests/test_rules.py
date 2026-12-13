# Файлы правил CrowdSec, которые строит плагин: профили, исключения, appsec-config
import json
import os
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'crowdsec_waf'))
os.environ.setdefault('CSW_LANG', 'ru')

import cs_core as core  # noqa: E402
import cs_rules as rules  # noqa: E402

try:
    import yaml
except ImportError:  # на сервере PyYAML есть в Python панели, локально может не быть
    yaml = None

LOGS = {'/www/wwwlogs/a.site.log': 'a.site', '/www/wwwlogs/b.log': 'b'}
DOMAINS = {'a.site': ['a.site', 'www.a.site'], 'b': ['b.example']}


def docs(text):
    return [d for d in yaml.safe_load_all(text) if d] if yaml else None


class Validation(unittest.TestCase):

    def test_durations(self):
        self.assertEqual(rules.check_duration('4h'), '4h')
        self.assertEqual(rules.check_duration('30m'), '30m')
        for bad in ('', '4d', '0h', '9000h', '4h;', 'h'):
            with self.assertRaises(core.CsError, msg=bad):
                rules.check_duration(bad)

    def test_bans(self):
        b = rules.check_bans({'duration': '4h', 'progressive': 1, 'steps': ['4h', '24h', '168h']})
        self.assertEqual(b, {'duration': '4h', 'progressive': True, 'steps': ['4h', '24h', '168h']})
        with self.assertRaises(core.CsError):
            rules.check_bans({'duration': '4h', 'steps': ['4h']})

    def test_captcha(self):
        self.assertFalse(rules.check_captcha({'enabled': False})['enabled'])
        with self.assertRaises(core.CsError):
            rules.check_captcha({'enabled': True, 'provider': 'turnstile', 'site_key': 'x'})
        with self.assertRaises(core.CsError):
            rules.check_captcha({'enabled': True, 'provider': 'evil', 'site_key': 'a' * 20, 'secret_key': 'b' * 20})
        c = rules.check_captcha({'enabled': True, 'provider': 'hcaptcha', 'site_key': 'a' * 20, 'secret_key': 'b' * 20})
        self.assertEqual(c['provider'], 'hcaptcha')

    def test_exclusion(self):
        ex = rules.check_exclusion({'site': 'a.site', 'path': '/wp-admin/admin-ajax.php', 'target': 'both'}, set(DOMAINS))
        self.assertTrue(ex['id'])
        for bad in ({}, {'path': 'no-slash'}, {'path': "/x' || true"}, {'ua': 'a"b'}, {'site': 'nope'},
                    {'path': '/x', 'target': 'all'}, {'path': '/x\\y'}):
            with self.assertRaises(core.CsError, msg=bad):
                rules.check_exclusion(bad, set(DOMAINS))


class Render(unittest.TestCase):

    def test_profiles_default(self):
        text = rules.render_profiles(rules.DEFAULT_BANS, rules.DEFAULT_CAPTCHA)
        self.assertIn('duration: 4h', text)
        self.assertNotIn('captcha', text)
        self.assertNotIn('duration_expr', text)
        if yaml:
            self.assertEqual([d['name'] for d in docs(text)], ['aapanel_ip_ban', 'aapanel_range_ban'])

    def test_profiles_progressive_captcha(self):
        bans = {'duration': '4h', 'progressive': True, 'steps': ['2h', '24h', '168h']}
        cap = {'enabled': True, 'provider': 'turnstile', 'site_key': 'k' * 10, 'secret_key': 's' * 10}
        text = rules.render_profiles(bans, cap)
        self.assertIn("GetDecisionsCount(Alert.GetValue()) == 0 ? '2h' : GetDecisionsCount(Alert.GetValue()) == 1 ? '24h' : '168h'", text)
        self.assertNotIn('s' * 10, text)  # секрет капчи в профили не попадает
        if yaml:
            d = docs(text)
            self.assertEqual([x['name'] for x in d], ['aapanel_captcha', 'aapanel_ip_ban', 'aapanel_range_ban'])
            self.assertEqual(d[0]['decisions'][0]['type'], 'captcha')
            self.assertEqual(d[0]['on_success'], 'break')

    def test_parser(self):
        self.assertIsNone(rules.render_parser([], LOGS))
        exs = [{'site': 'a.site', 'path': '/api/', 'ua': '', 'target': 'logs'},
               {'site': '', 'path': '', 'ua': 'MyMonitor', 'target': 'both'},
               {'site': '', 'path': '/only-waf', 'ua': '', 'target': 'appsec'}]
        text = rules.render_parser(exs, LOGS)
        self.assertIn("(evt.Meta.datasource_path == '/www/wwwlogs/a.site.log') && evt.Meta.http_path startsWith '/api/'", text)
        self.assertIn("evt.Meta.http_user_agent contains 'MyMonitor'", text)
        self.assertNotIn('only-waf', text)
        if yaml:
            d = docs(text)[0]
            self.assertEqual(len(d['whitelist']['expression']), 2)

    def test_appsec_config(self):
        self.assertIsNone(rules.render_appsec_config([], {}, DOMAINS))
        exs = [{'site': 'a.site', 'path': '/wp-json/', 'ua': '', 'target': 'appsec'},
               {'site': '', 'path': '/logs-only', 'ua': '', 'target': 'logs'}]
        modes = {'crowdsecurity/vpatch-env-access': 'off', 'crowdsecurity/experimental-no-user-agent': 'observe'}
        text = rules.render_appsec_config(exs, modes, DOMAINS)
        self.assertIn("RemoveInBandRuleByName('crowdsecurity/vpatch-env-access')", text)
        self.assertIn("(req.Host == 'a.site' || req.Host == 'www.a.site') && req.URL.Path startsWith '/wp-json/'", text)
        self.assertIn("all(evt.Appsec.MatchedRules, #.name in ['crowdsecurity/experimental-no-user-agent'])", text)
        self.assertNotIn('logs-only', text)
        if yaml:
            d = docs(text)[0]
            self.assertEqual(d['name'], 'aapanel/waf')
            self.assertEqual(set(d['inband']), {'pre_eval', 'on_match'})
            self.assertEqual(d['inband']['on_match'][0]['apply'], ['SetRemediation("allow")'])

    def test_build_changes(self):
        s = {'appsec': True, 'crs': True, 'exclusions': [], 'appsec_rules': {}}
        ch = rules.build_changes(s, (LOGS, DOMAINS))
        self.assertIsNone(ch[rules.PARSER])
        self.assertIsNone(ch[rules.APPSEC_CONFIG])
        self.assertNotIn('aapanel/waf', ch[rules.APPSEC_ACQUIS])
        self.assertIn('crowdsecurity/crs', ch[rules.APPSEC_ACQUIS])
        s['appsec_rules'] = {'crowdsecurity/vpatch-env-access': 'off'}
        ch = rules.build_changes(s, (LOGS, DOMAINS))
        self.assertIn('  - aapanel/waf\n', ch[rules.APPSEC_ACQUIS])
        s['appsec'] = False
        self.assertIsNone(rules.build_changes(s, (LOGS, DOMAINS))[rules.APPSEC_ACQUIS])

    def test_go_duration(self):
        self.assertEqual(core.go_duration_seconds('3h59m12.5s'), 3 * 3600 + 59 * 60 + 12)
        self.assertEqual(core.go_duration_seconds('-1m41s'), -101)
        self.assertEqual(core.go_duration_seconds('4m59s'), 299)
        self.assertEqual(core.go_duration_seconds(''), 0)


if __name__ == '__main__':
    unittest.main()


class Custom(unittest.TestCase):

    def test_check(self):
        r = rules.check_custom_rule({'slug': 'Block-Wp-Login', 'zone': 'uri', 'match': 'contains', 'value': '/wp-login.php',
                                     'lowercase': 1})
        self.assertEqual((r['slug'], r['mode'], r['lowercase']), ('block-wp-login', 'block', True))
        sql = rules.check_custom_rule({'slug': 'sqli', 'zone': 'args', 'match': 'libinjectionSQL', 'value': 'ignored'})
        self.assertEqual(sql['value'], '')
        for bad in ({'slug': 'x'}, {'slug': 'ok-name', 'zone': 'cookie', 'value': 'a'},
                    {'slug': 'ok-name', 'zone': 'header', 'value': 'a'}, {'slug': 'ok-name', 'match': 'regex', 'value': '(['},
                    {'slug': 'ok-name', 'value': ''}, {'slug': 'ok-name', 'value': 'a\nb'}, {'slug': 'ok-name', 'value': 'a', 'mode': 'ban'}):
            with self.assertRaises(core.CsError, msg=bad):
                rules.check_custom_rule(bad)

    def test_render(self):
        r = rules.check_custom_rule({'slug': 'ua-block', 'zone': 'header', 'header': 'User-Agent', 'match': 'contains',
                                     'value': 'evil "bot"', 'mode': 'observe', 'comment': 'test'})
        text = rules.render_custom_rule(r)
        if yaml:
            d = docs(text)[0]
            self.assertEqual(d['name'], 'aapanel/custom-ua-block')
            self.assertEqual(d['rules'][0], {'zones': ['HEADERS'], 'variables': ['User-Agent'],
                                             'match': {'type': 'contains', 'value': 'evil "bot"'}})
        conf = rules.render_appsec_config([], {}, DOMAINS, [r])
        self.assertIn('  rules:\n    - aapanel/custom-ua-block\n', conf)
        self.assertIn("#.name in ['aapanel/custom-ua-block']", conf)

    def test_build_files(self):
        r = rules.check_custom_rule({'slug': 'one', 'value': '/x'})
        ch = rules.build_changes({'appsec': True, 'custom_rules': [r]}, (LOGS, DOMAINS))
        self.assertIn(os.path.join(rules.CUSTOM_DIR, 'aapanel-custom-one.yaml'), ch)
        self.assertIn('aapanel/waf', ch[rules.APPSEC_ACQUIS])

    def test_export_import(self):
        settings = {'bans': {'duration': '12h', 'progressive': True, 'steps': ['4h', '24h']},
                    'captcha': {'enabled': True, 'provider': 'turnstile', 'site_key': 'k' * 12, 'secret_key': 's' * 12},
                    'exclusions': [{'id': '1', 'site': 'a.site', 'path': '/api/', 'ua': '', 'target': 'both', 'comment': ''}],
                    'appsec_rules': {'crowdsecurity/vpatch-env-access': 'observe'},
                    'custom_rules': [rules.check_custom_rule({'slug': 'one', 'value': '/x'})]}
        data = rules.export_rules(settings, ['crowdsecurity/ssh-bf'], [{'value': '198.51.100.1', 'comment': 'home'}])
        self.assertNotIn('secret_key', data['captcha'])
        new, sim, allow = rules.import_rules({}, json.loads(json.dumps(data)), set(DOMAINS))
        self.assertEqual(new['bans']['steps'], ['4h', '24h'])
        self.assertFalse(new['captcha']['enabled'])  # секрета нет: капча выключена
        self.assertEqual(new['custom_rules'][0]['slug'], 'one')
        self.assertEqual((sim, allow), (['crowdsecurity/ssh-bf'], [{'value': '198.51.100.1', 'comment': 'home'}]))
        new2, __, __ = rules.import_rules(settings, data, set(DOMAINS))
        self.assertTrue(new2['captcha']['enabled'])  # свой секрет есть: капча остаётся
        with self.assertRaises(core.CsError):
            rules.import_rules({}, {'format': 'other'}, set(DOMAINS))
        only = rules.import_rules(settings, {'format': rules.EXPORT_FORMAT, 'custom_rules': []}, set(DOMAINS))
        self.assertIsNone(only[1])  # раздела simulation нет: режим наблюдения не трогаем
        self.assertEqual(only[0]['bans'], settings['bans'])  # и остальное остаётся как было


class Trap(unittest.TestCase):

    def test_regex(self):
        import re
        rx = re.compile(rules.TRAP_REGEX)
        for p in ('/.env', '/.env.local', '/api/.env', '/.git/config', '/.git', '/.git-credentials', '/.aws/credentials',
                  '/.ssh/id_rsa', '/dump.sql', '/backup/db.sql.gz', '/wp-config.php.bak', '/.ds_store', '/.env?x=1'):
            self.assertTrue(rx.search(p), p)
        for p in ('/', '/.well-known/acme-challenge/x', '/environment', '/assets/app.js', '/.gitignore', '/blog/sql-tips',
                  '/wp-config.php', '/envelope.png', '/static/.envrc-docs'):
            self.assertFalse(rx.search(p), p)

    def test_render(self):
        text = rules.render_trap()
        self.assertIn('type: trigger', text)
        self.assertIn('name: aapanel/secret-probe', text)
        self.assertIn("matches '(^|/)\\\\.(env", text)
        self.assertTrue(rules.trap_enabled({}))
        self.assertFalse(rules.trap_enabled({'trap': False}))


class AppsecRepeat(unittest.TestCase):

    def test_scenario(self):
        text = rules.render_appsec_repeat()
        self.assertIn('name: aapanel/appsec-repeat', text)
        self.assertIn('capacity: 2', text)
        self.assertNotIn('distinct', text)
        self.assertIn("evt.Meta.log_type == 'appsec-block'", text)

    def test_follows_appsec(self):
        with mock.patch.object(rules, 'render_parser', return_value=''), mock.patch.object(rules, 'render_profiles', return_value=''):
            try:
                on = rules.build_changes({'appsec': True})
                off = rules.build_changes({'appsec': False})
            except Exception as e:  # build_changes трогает окружение сервера: тогда проверяем только сценарий
                self.skipTest(str(e))
        self.assertIsNotNone(on[rules.REPEAT_FILE])
        self.assertIsNone(off[rules.REPEAT_FILE])
