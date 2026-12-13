# coding: utf-8
import os
import sys
import calendar
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'crowdsec_waf'))

import cs_services as sv  # noqa: E402
import cs_rules as rules  # noqa: E402


class Logins(unittest.TestCase):

    def p(self, svc, line):
        return sv.parse_login(svc, line)

    def test_ssh(self):
        x = self.p('ssh', '2026-12-11T22:45:48.210504+02:00 h sshd[363767]: Accepted publickey for root from 198.51.100.7 port 62751 ssh2: ED25519 SHA256:x')
        self.assertEqual((x['ok'], x['user'], x['ip'], x['method']), (True, 'root', '198.51.100.7', 'publickey'))
        self.assertEqual(x['ts'], calendar.timegm((2026, 12, 11, 20, 45, 48)))
        x = self.p('ssh', 'Dec 11 22:45:48 h sshd[1]: Failed password for admin from 203.0.113.5 port 4 ssh2')
        self.assertEqual((x['ok'], x['user'], x['method']), (False, 'admin', 'password'))
        self.assertIsNone(self.p('ssh', 'Dec 11 22:45:48 h sshd[1]: Failed password for invalid user bob from 203.0.113.5 port 4 ssh2'))
        x = self.p('ssh', 'Dec 11 22:45:48 h sshd[1]: Invalid user bob from 203.0.113.5 port 4')
        self.assertEqual((x['ok'], x['user'], x['ip']), (False, 'bob', '203.0.113.5'))
        x = self.p('ssh', '2026-12-11T22:45:48+02:00 h sshd[1]: Connection closed by authenticating user root 2001:db8::5 port 4 [preauth]')
        self.assertEqual((x['ok'], x['user'], x['ip']), (False, 'root', '2001:db8::5'))
        self.assertIsNone(self.p('ssh', 'Dec 11 22:45:48 h sshd[1]: Received disconnect from 203.0.113.5'))
        x = self.p('ssh', '2026-12-11T22:45:48+02:00 h sshd-session[77]: Failed password for admin from 203.0.113.5 port 4 ssh2')
        self.assertEqual((x['ok'], x['user']), (False, 'admin'))

    def test_ftp_mail_mysql(self):
        x = self.p('ftp', '2026-12-06T15:25:40.526330+02:00 h pure-ftpd: (?@203.0.113.9) [WARNING] Authentication failed for user [anonymous]')
        self.assertEqual((x['ok'], x['user'], x['ip']), (False, 'anonymous', '203.0.113.9'))
        x = self.p('ftp', 'Dec 6 15:25:40 h pure-ftpd[5]: (?@203.0.113.9) [INFO] web1 is now logged in')
        self.assertEqual((x['ok'], x['user']), (True, 'web1'))
        x = self.p('mail', '2026-12-05T23:59:34.4+02:00 h postfix/smtpd[251405]: warning: unknown[203.0.113.212]: SASL LOGIN authentication failed: (reason unavailable), sasl_username=hardy')
        self.assertEqual((x['ok'], x['user'], x['ip'], x['method']), (False, 'hardy', '203.0.113.212', 'LOGIN'))
        x = self.p('mail', 'Dec 5 23:59:34 h postfix/smtpd[2]: warning: unknown[203.0.113.212]: SASL LOGIN authentication failed: UGFzc3dvcmQ6')
        self.assertEqual((x['ok'], x['user']), (False, ''))
        x = self.p('mail', 'Dec 5 23:59:34 h dovecot: imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<info@example.com>, method=PLAIN, rip=203.0.113.4, lip=93.184.216.34')
        self.assertEqual((x['ok'], x['user'], x['ip'], x['method']), (False, 'info@example.com', '203.0.113.4', 'imap'))
        x = self.p('mail', 'Dec 5 23:59:34 h dovecot: imap-login: Login: user=<info@example.com>, method=PLAIN, rip=203.0.113.4, lip=93.184.216.34, mpid=1')
        self.assertEqual((x['ok'], x['user']), (True, 'info@example.com'))
        x = self.p('mail', 'Dec 5 23:59:34 h postfix/smtpd[2]: 4F2: client=unknown[203.0.113.4], sasl_method=PLAIN, sasl_username=info@example.com')
        self.assertEqual((x['ok'], x['user']), (True, 'info@example.com'))
        x = self.p('mysql', "2026-12-11T19:00:00.123456Z 15 [Note] [MY-010926] [Server] Access denied for user 'root'@'203.0.113.9' (using password: YES)")
        self.assertEqual((x['ok'], x['user'], x['ip'], x['ts']), (False, 'root', '203.0.113.9', calendar.timegm((2026, 12, 11, 19, 0, 0))))

    def test_summary(self):
        now = 1765485948
        items = [{'ok': False, 'ip': '203.0.113.5', 'user': 'root', 'ts': now - 10},
                 {'ok': False, 'ip': '203.0.113.5', 'user': 'admin', 'ts': now - 3700},
                 {'ok': True, 'ip': '198.51.100.7', 'user': 'root', 'ts': now - 20}]
        s = sv.login_summary(items, now)
        self.assertEqual((s['ok'], s['fail'], s['ips']), (1, 2, 1))
        self.assertEqual(s['hourly'][-1], 1)
        self.assertEqual(s['hourly'][-2], 1)
        self.assertEqual(s['top_ips'], [{'name': '203.0.113.5', 'count': 2}])


class Attacks(unittest.TestCase):

    def test_match(self):
        ssh, pma = sv.BY_ID['ssh'], sv.BY_ID['pma']
        a = {'scenario': 'crowdsecurity/ssh-bf', 'source': {'ip': '203.0.113.5'}, 'created_at': '2026-12-11T20:00:00Z', 'events': []}
        b = {'scenario': 'crowdsecurity/http-probing', 'source': {'ip': '203.0.113.6'}, 'created_at': '2026-12-11T20:00:00Z',
             'events': [{'meta': [{'key': 'datasource_path', 'value': '/www/wwwlogs/access.log'}]}]}
        self.assertTrue(sv.matches(ssh, a))
        self.assertFalse(sv.matches(ssh, b))
        self.assertTrue(sv.matches(pma, b))
        self.assertFalse(sv.matches(pma, a))
        d = [{'scenario': 'crowdsecurity/ssh-bf', 'type': 'ban'}, {'scenario': 'crowdsecurity/http-probing', 'type': 'ban'}]
        r = sv.attacks(ssh, [a, b], d, now=calendar.timegm((2026, 12, 11, 20, 30, 0)))
        self.assertEqual((r['alerts'], r['ips'], r['bans_total']), (1, 1, 1))
        self.assertEqual(r['hourly'][-1], 1)


class Profiles(unittest.TestCase):

    def test_service_profile(self):
        bans = dict(rules.DEFAULT_BANS)
        rs = {'ssh': {'attempts': 5, 'minutes': 10, 'duration': '168h'}, 'pma': {'duration': '4h'}, 'bogus': {'duration': '1h'}}
        text = rules.render_profiles(bans, dict(rules.DEFAULT_CAPTCHA), sv.ban_scenarios(rs))
        self.assertIn('name: aapanel_service_ssh', text)
        self.assertIn('Alert.GetScenario() in ["crowdsecurity/ssh-bf", ', text)
        self.assertIn('"aapanel/svc-ssh-bf"]', text)
        self.assertIn('   duration: 168h', text)
        self.assertNotIn('aapanel_service_pma', text)
        self.assertLess(text.index('aapanel_service_ssh'), text.index('aapanel_ip_ban'))

    def test_rule(self):
        self.assertEqual(sv.check_rule('ssh', {'attempts': '5', 'minutes': '10', 'duration': '168h'}),
                         {'attempts': 5, 'minutes': 10, 'duration': '168h'})
        for bad in ({'attempts': 1, 'minutes': 10, 'duration': '1h'}, {'attempts': 5, 'minutes': 0, 'duration': '1h'},
                    {'attempts': 'x', 'minutes': 10, 'duration': '1h'}, {'attempts': 5, 'minutes': 10, 'duration': 'week'}):
            with self.assertRaises(sv.core.CsError, msg=bad):
                sv.check_rule('ssh', bad)
        with self.assertRaises(sv.core.CsError):
            sv.check_rule('pma', {'attempts': 5, 'minutes': 10, 'duration': '1h'})
        self.assertEqual(rules.check_service_rules({'ssh': {'attempts': 3, 'minutes': 5, 'duration': '4h'}, 'bogus': {}}),
                         {'ssh': {'attempts': 3, 'minutes': 5, 'duration': '4h'}})

    def test_scenario(self):
        text = sv.render_scenario('ssh', {'attempts': 5, 'minutes': 10, 'duration': '168h'})
        self.assertIn('name: aapanel/svc-ssh-bf', text)
        self.assertIn("filter: \"evt.Meta.log_type == 'ssh_failed-auth'\"", text)
        self.assertIn('capacity: 4', text)
        self.assertIn('leakspeed: "120s"', text)
        self.assertIn('  remediation: true', text)
        mail = sv.render_scenario('mail', {'attempts': 3, 'minutes': 60, 'duration': '24h'})
        self.assertIn("dovecot_login_result == 'auth_failed'", mail)
        self.assertIn('leakspeed: "1200s"', mail)


class Panel(unittest.TestCase):

    def test_enforce(self):
        from unittest import mock
        now = 1797000000
        rule = {'attempts': 3, 'minutes': 10, 'duration': '24h'}
        f = [{'ok': False, 'ip': '203.0.113.5'}] * 3 + [{'ok': False, 'ip': '203.0.113.6'}] * 2 + \
            [{'ok': False, 'ip': '198.51.100.7'}] * 5 + [{'ok': False, 'ip': '10.0.0.5'}] * 5 + [{'ok': False, 'ip': '203.0.113.9'}] * 4
        with mock.patch.object(sv.core, 'cscli') as c:
            out = sv.enforce_panel_rule(now, rule, allow=['198.51.100.0/24'], banned={'203.0.113.9'}, failures=f)
        self.assertEqual(out, ['203.0.113.5'])
        args = c.call_args[0][0]
        self.assertEqual(args[:3], ['decisions', 'add', '--ip'])
        self.assertIn('aapanel/panel-bf', args)
        self.assertIn('24h', args)
        self.assertEqual(sv.check_rule('panel', {'attempts': 3, 'minutes': 10, 'duration': '24h'})['attempts'], 3)
        self.assertEqual(sv.scenario_names(sv.BY_ID['panel']), ['aapanel/panel-bf'])
        self.assertEqual(sv.ban_scenarios({'panel': rule}), [])


class Dedupe(unittest.TestCase):

    def test_duplicates(self):
        import cs_setup as st
        t = st.rsyslog_targets(['*.info;mail.none;authpriv.none;cron.none                /var/log/messages',
                                '#  Default rules\n*.*;auth,authpriv.none\t\t-/var/log/syslog\nmail.*\t\t\t-/var/log/mail.log'])
        self.assertIn('/var/log/syslog', t)
        allsrc = {'/var/log/messages', '/var/log/syslog', '/var/log/auth.log', '/var/log/mail.log', '/var/log/kern.log'}
        self.assertEqual(st.duplicate_sources(allsrc, t), ['/var/log/messages', '/var/log/mail.log'])
        t2 = st.rsyslog_targets(['*.*;auth,authpriv.none;mail.none -/var/log/syslog'])
        self.assertEqual(st.duplicate_sources(allsrc, t2), ['/var/log/messages'])
        self.assertEqual(st.duplicate_sources({'/var/log/messages', '/var/log/syslog'}, t), [])


class Configured(unittest.TestCase):

    def test_configured(self):
        pats = ['/var/log/syslog', '/www/server/data/*.err', '/var/log/auth.log']
        self.assertTrue(sv.configured(['/var/log/auth.log'], pats))
        self.assertTrue(sv.configured(['/www/server/data/*.err'], pats))
        self.assertTrue(sv.configured(['/var/log/mail.log', '/var/log/syslog'], pats))
        self.assertFalse(sv.configured(['/var/log/mail.log'], pats))


class Pgsql(unittest.TestCase):

    def test_logins(self):
        x = sv.parse_login('pgsql', '2026-12-12 01:00:00.123 EET [1234] 203.0.113.5 postgres@postgres FATAL:  password authentication failed for user "postgres"')
        self.assertEqual((x['ok'], x['ip'], x['user'], x['method']), (False, '203.0.113.5', 'postgres', 'password'))
        x = sv.parse_login('pgsql', '2026-12-12 01:00:00.123 EET [1234] 203.0.113.5(51234) app@shop LOG:  connection authorized: user=app database=shop')
        self.assertEqual((x['ok'], x['ip'], x['user']), (True, '203.0.113.5', 'app'))
        self.assertIsNone(sv.parse_login('pgsql', '2026-12-11 11:41:13.386 EET [100220] LOG:  checkpoint starting: time'))
        ss = ('tcp LISTEN 0 200 127.0.0.1:5432 0.0.0.0:*\ntcp LISTEN 0 200 [::1]:5432 [::]:*\n'
              'tcp LISTEN 0 511 0.0.0.0:22 0.0.0.0:*\ntcp LISTEN 0 511 127.0.0.1:22 0.0.0.0:*')
        self.assertEqual(sv.local_ports(ss), {5432})
        self.assertIn("pgsql_failed_auth", sv.render_scenario('pgsql', {'attempts': 5, 'minutes': 10, 'duration': '4h'}))


if __name__ == '__main__':
    unittest.main()
