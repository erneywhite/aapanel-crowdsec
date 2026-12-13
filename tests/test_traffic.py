# Сборщик статистики трафика: разбор логов, классы запросов, ротация, отчёт
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'crowdsec_waf'))
os.environ.setdefault('CSW_LANG', 'ru')

import cs_traffic as tr  # noqa: E402

NOW = 1797004800  # 2026-12-11 16:00:00 UTC (18:00 по +0200)


def line(ip='203.0.113.5', when='11/Dec/2026:17:30:00 +0200', req='GET /page?x=1 HTTP/1.1', status=200,
         size=512, ref='-', ua='Mozilla/5.0 (Windows NT 10.0; Win64; x64) Firefox/140.0'):
    return '%s - - [%s] "%s" %d %s "%s" "%s"\n' % (ip, when, req, status, size, ref, ua)


class Parse(unittest.TestCase):

    def test_line(self):
        r = tr.parse_line(line().strip())
        self.assertEqual(r['ip'], '203.0.113.5')
        self.assertEqual(r['hour'], NOW - 3600)  # 17:30 +0200 = 15:30 UTC, начало часа 15:00
        self.assertEqual((r['method'], r['path'], r['status'], r['bytes']), ('GET', '/page', 200, 512))

    def test_bad_lines(self):
        self.assertIsNone(tr.parse_line('garbage'))
        self.assertIsNone(tr.parse_line(line(when='11/Foo/2026:17:30:00 +0200').strip()))
        r = tr.parse_line(line(req='-', size='-').replace(' 512 ', ' - ').strip())
        self.assertEqual((r['path'], r['bytes']), ('', 0))

    def test_timezone(self):
        a = tr.parse_line(line(when='11/Dec/2026:15:10:00 +0000').strip())
        b = tr.parse_line(line(when='11/Dec/2026:10:10:00 -0500').strip())
        self.assertEqual(a['hour'], b['hour'])

    def test_classify(self):
        c = tr.Classifier(own=['93.184.216.34'])
        self.assertEqual(c.classify('203.0.113.5', 'Mozilla/5.0 Firefox/140.0'), 'human')
        self.assertEqual(c.classify('203.0.113.5', 'Uptime-Kuma/2.5.8'), 'service')
        self.assertEqual(c.classify('93.184.216.34', 'Mozilla/5.0'), 'service')
        self.assertEqual(c.classify('172.20.0.2', 'Mozilla/5.0'), 'service')
        self.assertEqual(c.classify('203.0.113.5', 'Mozilla/5.0 (compatible; Googlebot/2.1)'), 'bot')
        self.assertEqual(c.classify('203.0.113.5', 'curl/8.5.0'), 'bot')
        self.assertEqual(c.classify('203.0.113.5', '-'), 'bot')
        self.assertEqual(c.classify('203.0.113.5', ''), 'bot')
        t = tr.Classifier(trusted=['198.51.100.0/24', '2001:db8::1', 'bad'])
        self.assertEqual(t.classify('198.51.100.77', 'Mozilla/5.0'), 'service')
        self.assertEqual(t.classify('2001:db8::1', 'curl/8'), 'service')
        self.assertEqual(t.classify('198.51.101.1', 'Mozilla/5.0'), 'human')

    def test_ref_host(self):
        self.assertEqual(tr.ref_host('https://www.Google.com/search?q=x'), 'www.google.com')
        self.assertEqual(tr.ref_host('-'), '')
        self.assertEqual(tr.ref_host('android-app://x'), 'x')


class Collect(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = tr.connect(os.path.join(self.tmp, 't.db'))
        self.log = os.path.join(self.tmp, 'site.log')
        self.cls = tr.Classifier(own=['93.184.216.34'])

    def tearDown(self):
        self.db.close()
        shutil.rmtree(self.tmp)

    def write(self, path, lines, mode='a'):
        with open(path, mode, newline='\n') as f:
            f.write(''.join(lines))

    def count(self):
        return self.db.execute('SELECT cls, SUM(requests) FROM hourly GROUP BY cls').fetchall()

    def test_incremental_and_rotation(self):
        self.write(self.log, [line(), line(ua='Uptime-Kuma/2.5.8'), line(ua='curl/8')])
        self.assertEqual(tr.collect_file(self.db, self.log, 's', self.cls, NOW), 3)
        # недописанная строка без перевода строки не читается до следующего раза
        self.write(self.log, [line(ip='198.51.100.7'), line(status=404, req='GET /nope HTTP/1.1').rstrip('\n')])
        self.assertEqual(tr.collect_file(self.db, self.log, 's', self.cls, NOW), 1)
        self.write(self.log, ['\n'])
        self.assertEqual(tr.collect_file(self.db, self.log, 's', self.cls, NOW), 1)
        # ротация: хвост дописан в старый файл перед переименованием, потом новый файл
        self.write(self.log, [line(ip='198.51.100.8')])
        os.rename(self.log, self.log + '.1')
        self.write(self.log, [line(ip='198.51.100.9'), line(ip='198.51.100.9')], 'w')
        self.assertEqual(tr.collect_file(self.db, self.log, 's', self.cls, NOW), 3)
        self.assertEqual(dict(self.count()), {'human': 6, 'service': 1, 'bot': 1})
        e404 = self.db.execute("SELECT key, hits FROM top WHERE kind='e404'").fetchall()
        self.assertEqual(e404, [('/nope', 1)])

    def test_first_run_reads_rotated(self):
        self.write(self.log + '.1', [line(ip='198.51.100.1'), line(ip='198.51.100.2')], 'w')
        self.write(self.log, [line(ip='198.51.100.3')], 'w')
        self.assertEqual(tr.collect_file(self.db, self.log, 's', self.cls, NOW), 3)
        self.assertEqual(tr.collect_file(self.db, self.log, 's', self.cls, NOW), 0)

    def test_old_lines_skipped(self):
        self.write(self.log, [line(when='01/Oct/2026:10:00:00 +0200'), line()])
        self.assertEqual(tr.collect_file(self.db, self.log, 's', self.cls, NOW), 1)

    def test_summary(self):
        self.write(self.log, [line(), line(), line(ip='198.51.100.7'), line(ua='Uptime-Kuma/2.5.8', ip='93.184.216.34'),
                              line(ip='198.51.100.66', ua='Googlebot/2.1', status=404, req='GET /wp-login.php HTTP/1.1')])
        tr.collect_file(self.db, self.log, 'a.site', self.cls, NOW)
        self.db.close()
        s = tr.summary('', '24h', db_path=os.path.join(self.tmp, 't.db'), now=NOW + 60)
        self.db = tr.connect(os.path.join(self.tmp, 't.db'))
        self.assertEqual(s['totals']['human']['requests'], 3)
        self.assertEqual(s['totals']['human']['ips'], 2)
        self.assertEqual(s['totals']['bot']['s4'], 1)
        self.assertEqual(s['totals']['service']['requests'], 1)
        self.assertEqual(len(s['series']), 24)
        self.assertEqual(sum(p['human'] for p in s['series']), 3)
        self.assertEqual(s['sites'][0]['site'], 'a.site')
        self.assertEqual(s['top']['ips'][0], {'ip': '203.0.113.5', 'cls': 'human', 'hits': 2, 'errors': 0, 'reason': ''})
        self.assertEqual(s['top']['service'], [{'ip': '93.184.216.34', 'hits': 1}])
        self.assertEqual(s['top']['e404'], [{'key': '/wp-login.php', 'hits': 1}])
        week = tr.summary('a.site', '7d', db_path=os.path.join(self.tmp, 't.db'), now=NOW + 60)
        self.assertEqual(len(week['series']), 7)
        self.assertEqual(sum(p['human'] for p in week['series']), 3)

    def test_pages_and_referrers(self):
        self.write(self.log, [line(req='GET /ok HTTP/1.1'), line(req='GET /.env HTTP/1.1', status=404),
                              line(ref='https://a.site/x'), line(ref='https://www.google.com/')])
        tr.collect_file(self.db, self.log, 'a.site', self.cls, NOW, domains=['a.site'])
        top = sorted(self.db.execute('SELECT kind, key, hits FROM top WHERE kind IN (?, ?)', ('path', 'ref')).fetchall())
        self.assertEqual(top, [('path', '/ok', 1), ('path', '/page', 2), ('ref', 'www.google.com', 1)])

    def totals(self):
        return dict(self.db.execute('SELECT cls, SUM(requests) FROM hourly GROUP BY cls').fetchall())

    def test_scanner_becomes_bot(self):
        lines = [line(ip='198.51.100.50', status=404, req='GET /x%d HTTP/1.1' % i) for i in range(25)]
        lines += [line(ip='198.51.100.51'), line(ip='198.51.100.52', status=404)]
        self.write(self.log, lines)
        tr.collect_file(self.db, self.log, 's', self.cls, NOW)
        self.assertEqual(self.totals(), {'human': 27})
        found = tr.flag_suspicious(self.db, NOW)
        self.assertEqual(found, [('198.51.100.50', 'scanner')])
        self.assertEqual(self.totals(), {'human': 2, 'bot': 25})
        self.assertEqual(self.db.execute("SELECT cls, hits FROM ips WHERE ip='198.51.100.50'").fetchall(), [('bot', 25)])
        # дальше этот адрес сразу считается ботом, а повторная проверка ничего не ломает
        cls = tr.Classifier(own=['93.184.216.34'], flagged=tr.flagged_ips(self.db, NOW))
        self.write(self.log, [line(ip='198.51.100.50')])
        tr.collect_file(self.db, self.log, 's', cls, NOW)
        self.assertEqual(tr.flag_suspicious(self.db, NOW), [])
        self.assertEqual(self.totals(), {'human': 2, 'bot': 26})

    def test_crowdsec_known_becomes_bot(self):
        self.write(self.log, [line(ip='198.51.100.60'), line(ip='198.51.100.61')])
        tr.collect_file(self.db, self.log, 's', self.cls, NOW)
        found = tr.flag_suspicious(self.db, NOW, check=lambda ip: ip == '198.51.100.61')
        self.assertEqual(found, [('198.51.100.61', 'crowdsec')])
        self.assertEqual(self.totals(), {'human': 1, 'bot': 1})
        self.db.close()
        act = tr.ip_activity('198.51.100.61', db_path=os.path.join(self.tmp, 't.db'))
        self.db = tr.connect(os.path.join(self.tmp, 't.db'))
        self.assertEqual(act['sites'][0]['cls'], 'bot')
        self.assertEqual(act['flags'][0]['reason'], 'crowdsec')

    def test_ip_classes_separate(self):
        self.write(self.log, [line(ip='198.51.100.7'), line(ip='198.51.100.7', ua='Uptime-Kuma/2'), line(ip='198.51.100.7', ua='-')])
        tr.collect_file(self.db, self.log, 's', self.cls, NOW)
        rows = sorted(self.db.execute('SELECT cls, hits FROM ips').fetchall())
        self.assertEqual(rows, [('bot', 1), ('human', 1), ('service', 1)])

    def test_schema_upgrade(self):
        self.db.execute("UPDATE meta SET v='1' WHERE k='schema'")
        self.db.execute("INSERT INTO files VALUES ('x', 1, 2, 3)")
        self.db.commit()
        self.db.close()
        self.db = tr.connect(os.path.join(self.tmp, 't.db'))
        self.assertEqual(self.db.execute('SELECT COUNT(*) FROM files').fetchone(), (0,))

    def test_prune_keeps_top(self):
        rows = [('s', NOW - 2 * 86400 - (NOW % 86400), 'path', '/p%d' % i, i) for i in range(150)]
        self.db.executemany('INSERT INTO top VALUES (?,?,?,?,?)', rows)
        self.db.commit()
        tr.prune(self.db, NOW)
        self.assertEqual(self.db.execute('SELECT COUNT(*), MIN(hits) FROM top').fetchone(), (tr.TOP_KEEP, 50))


class Templates(unittest.TestCase):

    def test_logrotate(self):
        text = tr.render_logrotate(14, '/py', '/plug')
        self.assertIn('rotate 14', text)
        self.assertIn('delaycompress', text)
        self.assertIn('nginx -s reopen', text)
        self.assertIn('/py /plug/cs_traffic.py collect', text)
        self.assertEqual(text.count('{'), text.count('}'))

    def test_units(self):
        self.assertIn('ExecStart=/py /plug/cs_traffic.py collect', tr.render_service('/py', '/plug'))
        self.assertIn('OnCalendar=*:0/10', tr.render_timer())


if __name__ == '__main__':
    unittest.main()


class DecisionIndex(unittest.TestCase):

    def test_index_has(self):
        import ipaddress
        idx = ({'203.0.113.5'}, [ipaddress.ip_network('198.51.100.0/24')])
        self.assertTrue(tr.index_has(idx, '203.0.113.5'))
        self.assertTrue(tr.index_has(idx, '198.51.100.77'))
        self.assertFalse(tr.index_has(idx, '192.0.2.1'))
        self.assertFalse(tr.index_has(idx, '2001:db8::1'))
