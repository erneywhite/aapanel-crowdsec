# coding: utf-8
"""Статистика трафика сайтов aaPanel по access-логам nginx.

Сборщик (python3 cs_traffic.py collect) дочитывает логи с места, где остановился, и складывает
итоги в SQLite. Запускается таймером systemd раз в 10 минут и перед ротацией логов.

Запросы делятся на классы:
  human    люди: всё, что не попало в остальные классы
  bot      боты и скрипты: поисковики, сканеры, curl, пустой User-Agent
  service  служебные: мониторинг (Uptime Kuma и т. п.), сам сервер, частные сети (Docker),
           адреса из белого списка CrowdSec (свой домашний IP и т. п.)
Именно служебные запросы делают «тысячи посещений» на пустых сайтах в статистике панели.
"""
import ipaddress
import os
import re
import sqlite3
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import cs_core as core  # noqa: E402

DB_PATH = os.path.join(core.DATA_DIR, 'traffic.db')
VHOST_DIR = '/www/server/panel/vhost/nginx'
LOG_DIR = '/www/wwwlogs'
RETENTION_DAYS = 31
INITIAL_BYTES = 32 * 1024 * 1024     # первый проход по логу: только хвост
MAX_BYTES_PER_RUN = 256 * 1024 * 1024  # за один запуск с одного файла, остальное в следующий раз
TOP_KEEP = 100                       # сколько строк топа хранить за прошедшие дни
CLASSES = ('human', 'bot', 'service')

LINE_RE = re.compile(
    r'^(\S+) \S+ \S+ \[(\d{2})/(\w{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-]\d{4})\] '
    r'"([^"]*)" (\d{3}) (\d+|-) "([^"]*)" "([^"]*)"')
MONTHS = {m: i + 1 for i, m in enumerate(('Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun',
                                          'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'))}
MONITOR_UA = re.compile(
    r'uptime-?kuma|uptimerobot|pingdom|statuscake|better ?uptime|betterstack|hetrixtools|site24x7|'
    r'freshping|updown\.io|monitis|zabbix|nagios|checkly|gatus|blackbox[-_ ]exporter|healthcheck|'
    r'cron-job\.org|statping|upptime|nodeping|montastic', re.I)
BOT_UA = re.compile(
    r'bot\b|bot/|crawl|spider|slurp|curl|wget|python|go-http-client|java/|okhttp|libwww|httpclient|'
    r'scrapy|headless|axios|node-fetch|undici|php/|ruby|perl|masscan|zgrab|nmap|nikto|sqlmap|censys|'
    r'expanse|scanner|facebookexternalhit|feedfetcher|preview|lighthouse|^-?$', re.I)


class TrafficError(core.CsError):
    pass


# ---------------------------------------------------------------- разбор строки

_hour_cache = {}


def hour_of(day, mon, year, hh, tz):
    """Начало часа (unix time) для строки лога. Кешируем: в логе подряд идут тысячи строк одного часа."""
    key = (day, mon, year, hh, tz)
    v = _hour_cache.get(key)
    if v is None:
        import calendar
        m = MONTHS.get(mon)
        if not m:
            return None
        sign = 1 if tz[0] == '+' else -1
        offset = sign * (int(tz[1:3]) * 3600 + int(tz[3:5]) * 60)
        v = calendar.timegm((int(year), m, int(day), int(hh), 0, 0)) - offset
        if len(_hour_cache) > 5000:
            _hour_cache.clear()
        _hour_cache[key] = v
    return v


def parse_line(line):
    m = LINE_RE.match(line)
    if not m:
        return None
    hour = hour_of(m.group(2), m.group(3), m.group(4), m.group(5), m.group(8))
    if hour is None:
        return None
    req = m.group(9).split(' ')
    path = req[1] if len(req) >= 2 else ''
    return {
        'ip': m.group(1),
        'hour': hour,
        'method': req[0] if req else '',
        'path': path.split('?', 1)[0][:300],
        'status': int(m.group(10)),
        'bytes': int(m.group(11)) if m.group(11) != '-' else 0,
        'ref': m.group(12),
        'ua': m.group(13)[:300],
    }


# Внутренние сети: Docker, WireGuard, локальная машина. Явным списком: ipaddress.is_private
# считает частными и документационные сети, и зарезервированные блоки.
INTERNAL_NETS = [ipaddress.ip_network(n) for n in (
    '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16',
    '::1/128', 'fc00::/7', 'fe80::/10')]


def is_internal(addr):
    return any(addr.version == n.version and addr in n for n in INTERNAL_NETS)


class Classifier:
    """own: адреса самого сервера; trusted: белый список CrowdSec (IP и подсети) — свои
    адреса считаем служебными, как в обычной аналитике исключают свой IP."""

    def __init__(self, own=(), trusted=()):
        self.own = set(own)
        self.nets = []
        for t in trusted:
            try:
                self.nets.append(ipaddress.ip_network(t, strict=False))
            except ValueError:
                pass
        self.cache = {}

    def ip_is_service(self, ip):
        v = self.cache.get(ip)
        if v is None:
            if ip in self.own:
                v = True
            else:
                try:
                    a = ipaddress.ip_address(ip)
                    v = is_internal(a) or any(a.version == n.version and a in n for n in self.nets)
                except ValueError:
                    v = False
            if len(self.cache) > 50000:
                self.cache.clear()
            self.cache[ip] = v
        return v

    def classify(self, ip, ua):
        if self.ip_is_service(ip) or MONITOR_UA.search(ua):
            return 'service'
        if BOT_UA.search(ua):
            return 'bot'
        return 'human'


def ref_host(ref):
    """Внешний реферер без схемы и пути: 'google.com'. Пустой и '-' не считаем."""
    if not ref or ref == '-':
        return ''
    m = re.match(r'^[a-z][a-z0-9+.-]*://([^/:?#]+)', ref, re.I)
    return m.group(1).lower()[:200] if m else ''


# ---------------------------------------------------------------- сайты и логи

def site_logs():
    """{путь к access-логу: (сайт, домены)} по директивам access_log в конфигах сайтов aaPanel."""
    import glob
    import cs_nginx as nginx
    out = {}
    for path in sorted(glob.glob(os.path.join(VHOST_DIR, '*.conf'))):
        text = core.read(path)
        info = nginx.parse_vhost(text)
        site = info['site'] if info else os.path.basename(path)[:-5]
        domains = info['domains'] if info else re.findall(r'^\s*server_name\s+([^;\s]+)', text, re.M)
        for m in re.finditer(r'^\s*access_log\s+(/www/wwwlogs/[^\s;]+\.log)\b', text, re.M):
            out.setdefault(m.group(1), (site, [d.lower() for d in domains]))
    return out


# ---------------------------------------------------------------- база

SCHEMA = '''
CREATE TABLE IF NOT EXISTS hourly (site TEXT, hour INTEGER, cls TEXT, requests INTEGER, bytes INTEGER,
    s2 INTEGER, s3 INTEGER, s4 INTEGER, s5 INTEGER, PRIMARY KEY (site, hour, cls));
CREATE TABLE IF NOT EXISTS ips (site TEXT, day INTEGER, ip TEXT, cls TEXT, hits INTEGER, errors INTEGER,
    PRIMARY KEY (site, day, ip, cls));
CREATE TABLE IF NOT EXISTS top (site TEXT, day INTEGER, kind TEXT, key TEXT, hits INTEGER,
    PRIMARY KEY (site, day, kind, key));
CREATE TABLE IF NOT EXISTS files (path TEXT PRIMARY KEY, inode INTEGER, offset INTEGER, updated INTEGER);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
'''


SCHEMA_VERSION = '2'


def connect(path=None):
    path = path or DB_PATH
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    db = sqlite3.connect(path, timeout=30)
    db.executescript(SCHEMA)
    row = db.execute("SELECT v FROM meta WHERE k='schema'").fetchone()
    if row is None or row[0] != SCHEMA_VERSION:
        # статистика восстанавливается из логов, поэтому при смене схемы проще собрать её заново
        db.executescript('DROP TABLE hourly; DROP TABLE ips; DROP TABLE top; DROP TABLE files; DELETE FROM meta;')
        db.executescript(SCHEMA)
        db.execute("INSERT INTO meta VALUES ('schema', ?)", (SCHEMA_VERSION,))
        db.commit()
    return db


class Batch:
    """Итоги в памяти до записи в базу: одна транзакция на файл вместо запроса на строку."""

    def __init__(self, site, classifier, min_hour, domains=()):
        self.site = site
        self.domains = set(domains)
        self.cls = classifier
        self.min_hour = min_hour
        self.hourly = {}
        self.ips = {}
        self.top = {}
        self.lines = 0

    def add(self, r):
        if r['hour'] < self.min_hour:
            return
        self.lines += 1
        c = self.cls.classify(r['ip'], r['ua'])
        h = self.hourly.get((r['hour'], c))
        if h is None:
            h = self.hourly[(r['hour'], c)] = [0, 0, 0, 0, 0, 0]
        h[0] += 1
        h[1] += r['bytes']
        k = r['status'] // 100
        if 2 <= k <= 5:
            h[k] += 1
        day = r['hour'] - r['hour'] % 86400
        ip = self.ips.get((day, r['ip'], c))
        if ip is None:
            ip = self.ips[(day, r['ip'], c)] = [0, 0]
        ip[0] += 1
        if r['status'] >= 400:
            ip[1] += 1
        if c == 'human':
            # в топ страниц только успешные ответы: сканеры с браузерным UA иначе забивают его
            # путями вроде /.env, а промахи и так видны в топе 404
            if r['status'] < 400:
                self._top(day, 'path', r['path'])
            host = ref_host(r['ref'])
            if host and host not in self.domains:
                self._top(day, 'ref', host)
        if r['status'] == 404 and c != 'service':
            self._top(day, 'e404', r['path'])
        if c != 'service':
            self._top(day, 'ua', r['ua'] or '-')

    def _top(self, day, kind, key):
        k = (day, kind, key)
        self.top[k] = self.top.get(k, 0) + 1

    def save(self, db):
        db.executemany(
            'INSERT INTO hourly VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(site, hour, cls) DO UPDATE SET '
            'requests=requests+excluded.requests, bytes=bytes+excluded.bytes, s2=s2+excluded.s2, '
            's3=s3+excluded.s3, s4=s4+excluded.s4, s5=s5+excluded.s5',
            [(self.site, hour, c) + tuple(v[:2]) + tuple(v[2:6]) for (hour, c), v in self.hourly.items()])
        db.executemany(
            'INSERT INTO ips VALUES (?,?,?,?,?,?) ON CONFLICT(site, day, ip, cls) DO UPDATE SET '
            'hits=hits+excluded.hits, errors=errors+excluded.errors',
            [(self.site, day, ip, c, v[0], v[1]) for (day, ip, c), v in self.ips.items()])
        db.executemany(
            'INSERT INTO top VALUES (?,?,?,?,?) ON CONFLICT(site, day, kind, key) DO UPDATE SET hits=hits+excluded.hits',
            [(self.site, day, kind, key, n) for (day, kind, key), n in self.top.items()])


def read_lines(path, offset, limit):
    """Читает целые строки с offset, не больше limit байт. Возвращает (строки, новый offset)."""
    with open(path, 'rb') as f:
        f.seek(offset)
        data = f.read(limit)
    end = data.rfind(b'\n')
    if end < 0:
        return [], offset
    data = data[:end + 1]
    return data.decode('utf-8', 'replace').splitlines(), offset + len(data)


def collect_file(db, path, site, classifier, now=None, domains=()):
    now = now or time.time()
    min_hour = int(now) - RETENTION_DAYS * 86400
    try:
        st = os.stat(path)
    except OSError:
        return 0
    row = db.execute('SELECT inode, offset FROM files WHERE path=?', (path,)).fetchone()
    batch = Batch(site, classifier, min_hour, domains)
    if row is None:
        # первый раз: только хвост файла, первую (обрезанную) строку пропускаем
        offset = max(0, st.st_size - INITIAL_BYTES)
        if offset:
            with open(path, 'rb') as f:
                f.seek(offset)
                offset += len(f.readline())
    else:
        inode, offset = row
        if inode != st.st_ino:
            # лог ротировали: дочитываем старый файл (path.1 с тем же inode), новый читаем с начала
            old = path + '.1'
            try:
                if os.stat(old).st_ino == inode:
                    lines, __ = read_lines(old, offset, MAX_BYTES_PER_RUN)
                    for line in lines:
                        r = parse_line(line)
                        if r:
                            batch.add(r)
            except OSError:
                pass
            offset = 0
        elif st.st_size < offset:
            offset = 0  # файл обрезали на месте
    lines, new_offset = read_lines(path, offset, MAX_BYTES_PER_RUN)
    for line in lines:
        r = parse_line(line)
        if r:
            batch.add(r)
    batch.save(db)
    db.execute('INSERT OR REPLACE INTO files VALUES (?,?,?,?)', (path, st.st_ino, new_offset, int(now)))
    db.commit()
    return batch.lines


def prune(db, now=None):
    now = int(now or time.time())
    today = now - now % 86400
    cutoff = today - RETENTION_DAYS * 86400
    db.execute('DELETE FROM hourly WHERE hour < ?', (cutoff,))
    db.execute('DELETE FROM ips WHERE day < ?', (cutoff,))
    db.execute('DELETE FROM top WHERE day < ?', (cutoff,))
    # за прошедшие дни храним только верх топов: длинный хвост из разовых адресов раздувал бы базу
    db.execute('''DELETE FROM top WHERE day < ? AND rowid NOT IN (
        SELECT rowid FROM (SELECT rowid, ROW_NUMBER() OVER (PARTITION BY site, day, kind ORDER BY hits DESC) AS rn
                           FROM top WHERE day < ?) WHERE rn <= ?)''', (today, today, TOP_KEEP))
    db.execute('''DELETE FROM ips WHERE day < ? AND rowid NOT IN (
        SELECT rowid FROM (SELECT rowid, ROW_NUMBER() OVER (PARTITION BY site, day ORDER BY hits DESC) AS rn
                           FROM ips WHERE day < ?) WHERE rn <= 2000)''', (today, today))
    db.commit()


def collect(verbose=False):
    own = []
    __, out, __ = core.run(['ip', '-o', 'addr', 'show', 'scope', 'global'], timeout=10)
    own = core.public_addresses(out)
    trusted = [i['value'] for i in (core.allowlist_items() or []) if i.get('value')] if core.installed() else []
    classifier = Classifier(own, trusted)
    db = connect()
    total = 0
    try:
        for path, (site, domains) in site_logs().items():
            n = collect_file(db, path, site, classifier, domains=domains)
            total += n
            if verbose and n:
                print('%s: %d' % (path, n), flush=True)
        prune(db)
        db.execute('INSERT OR REPLACE INTO meta VALUES (?,?)', ('collected_at', str(int(time.time()))))
        db.commit()
    finally:
        db.close()
    return total


# ---------------------------------------------------------------- отчёт

PERIODS = {'24h': (86400, 3600), '7d': (7 * 86400, 86400), '30d': (30 * 86400, 86400)}


def summary(site='', period='24h', db_path=None, now=None):
    if period not in PERIODS:
        raise TrafficError('bad period')
    span, step = PERIODS[period]
    now = int(now or time.time())
    if step == 3600:
        start = now - now % 3600 - span + 3600
    else:
        start = now - now % 86400 - span + 86400
    day_start = start - start % 86400
    if not os.path.exists(db_path or DB_PATH):
        return {'collected_at': None, 'series': [], 'totals': {}, 'sites': [], 'top': {}, 'start': start, 'step': step}
    db = connect(db_path)
    try:
        where, args = 'hour >= ?', [start]
        if site:
            where += ' AND site = ?'
            args.append(site)
        bucket = 'hour' if step == 3600 else 'hour - hour %% 86400'
        series = {}
        for b, cls, req in db.execute(
                'SELECT %s AS b, cls, SUM(requests) FROM hourly WHERE %s GROUP BY b, cls' % (bucket % (), where), args):
            series.setdefault(b, {c: 0 for c in CLASSES})[cls] = req
        points = []
        t = start
        while t <= now:
            p = series.get(t, {c: 0 for c in CLASSES})
            points.append(dict(p, t=t))
            t += step
        totals = {c: {'requests': 0, 'bytes': 0, 's4': 0, 's5': 0} for c in CLASSES}
        for cls, req, byt, s4, s5 in db.execute(
                'SELECT cls, SUM(requests), SUM(bytes), SUM(s4), SUM(s5) FROM hourly WHERE %s GROUP BY cls' % where, args):
            if cls in totals:
                totals[cls] = {'requests': req or 0, 'bytes': byt or 0, 's4': s4 or 0, 's5': s5 or 0}
        iw, iargs = 'day >= ?', [day_start]
        if site:
            iw += ' AND site = ?'
            iargs.append(site)
        for cls, n in db.execute('SELECT cls, COUNT(DISTINCT ip) FROM ips WHERE %s GROUP BY cls' % iw, iargs):
            if cls in totals:
                totals[cls]['ips'] = n
        sites = []
        if not site:
            per = {}
            for s, cls, req, byt, s4, s5 in db.execute(
                    'SELECT site, cls, SUM(requests), SUM(bytes), SUM(s4), SUM(s5) FROM hourly WHERE hour >= ? GROUP BY site, cls', (start,)):
                d = per.setdefault(s, {'site': s, 'human': 0, 'bot': 0, 'service': 0, 'bytes': 0, 's4': 0, 's5': 0})
                d[cls] = req or 0
                d['bytes'] += byt or 0
                d['s4'] += s4 or 0
                d['s5'] += s5 or 0
            for s, n in db.execute('SELECT site, COUNT(DISTINCT ip) FROM ips WHERE day >= ? AND cls = ? GROUP BY site',
                                   (day_start, 'human')):
                if s in per:
                    per[s]['human_ips'] = n
            sites = sorted(per.values(), key=lambda d: (d['human'], d['bot']), reverse=True)
        top = {}
        for kind in ('path', 'ref', 'e404', 'ua'):
            top[kind] = [{'key': k, 'hits': n} for k, n in db.execute(
                'SELECT key, SUM(hits) AS n FROM top WHERE %s AND kind = ? GROUP BY key ORDER BY n DESC LIMIT 20' % iw,
                iargs + [kind])]
        top['ips'] = [{'ip': ip, 'cls': cls, 'hits': n, 'errors': e} for ip, cls, n, e in db.execute(
            'SELECT ip, cls, SUM(hits) AS n, SUM(errors) FROM ips WHERE %s AND cls != ? GROUP BY ip, cls ORDER BY n DESC LIMIT 30' % iw,
            iargs + ['service'])]
        top['service'] = [{'ip': ip, 'hits': n} for ip, n in db.execute(
            'SELECT ip, SUM(hits) AS n FROM ips WHERE %s AND cls = ? GROUP BY ip ORDER BY n DESC LIMIT 10' % iw,
            iargs + ['service'])]
        row = db.execute("SELECT v FROM meta WHERE k='collected_at'").fetchone()
        return {'collected_at': int(row[0]) if row else None, 'series': points, 'totals': totals,
                'sites': sites, 'top': top, 'start': start, 'step': step}
    finally:
        db.close()


def ip_activity(ip, db_path=None):
    """Что этот IP делал на сайтах за время хранения статистики: по сайтам и классам."""
    if not os.path.exists(db_path or DB_PATH):
        return []
    db = connect(db_path)
    try:
        rows = db.execute('SELECT site, cls, SUM(hits), SUM(errors), MIN(day), MAX(day), COUNT(DISTINCT day) '
                          'FROM ips WHERE ip = ? GROUP BY site, cls ORDER BY SUM(hits) DESC', (ip,)).fetchall()
    finally:
        db.close()
    return [{'site': s, 'cls': c, 'hits': h, 'errors': e, 'first': f, 'last': l, 'days': d}
            for s, c, h, e, f, l, d in rows]


# ---------------------------------------------------------------- таймер и ротация

UNIT = 'crowdsec-waf-traffic'
UNIT_DIR = '/etc/systemd/system'
LOGROTATE_CONF = '/etc/logrotate.d/aapanel-wwwlogs'
KEEP_CHOICES = (7, 14, 30, 60, 90)


def render_service(python, plugin_dir):
    return '''[Unit]
Description=CrowdSec WAF for aaPanel: site traffic statistics from nginx logs

[Service]
Type=oneshot
ExecStart=%s %s/cs_traffic.py collect
Nice=15
IOSchedulingClass=idle
''' % (python, plugin_dir)


def render_timer():
    return '''[Unit]
Description=CrowdSec WAF for aaPanel: collect site traffic every 10 minutes

[Timer]
# по календарю, а не OnUnitActiveSec: тот считает от прошлого запуска службы и без него не срабатывает
OnCalendar=*:0/10
RandomizedDelaySec=60
Persistent=true

[Install]
WantedBy=timers.target
'''


def render_logrotate(keep, python, plugin_dir):
    # Перед ротацией сборщик дочитывает логи. delaycompress: вчерашний файл (.1) остаётся
    # несжатым, сборщик и CrowdSec успеют дочитать его хвост и после ротации.
    return '''# Managed by the aaPanel CrowdSec WAF plugin. Changes here will be overwritten.
/www/wwwlogs/*.log {
    daily
    rotate %(keep)d
    missingok
    notifempty
    compress
    delaycompress
    sharedscripts
    prerotate
        %(py)s %(dir)s/cs_traffic.py collect >/dev/null 2>&1 || true
    endscript
    postrotate
        [ -x /www/server/nginx/sbin/nginx ] && /www/server/nginx/sbin/nginx -s reopen >/dev/null 2>&1 || true
    endscript
}
''' % {'keep': keep, 'py': python, 'dir': plugin_dir}


def python_bin():
    return core.PANEL_PYTHON if os.path.exists(core.PANEL_PYTHON) else '/usr/bin/python3'


def ensure_timer():
    changed = False
    for name, text in ((UNIT + '.service', render_service(python_bin(), core.PLUGIN_DIR)),
                       (UNIT + '.timer', render_timer())):
        path = os.path.join(UNIT_DIR, name)
        if core.read(path) != text:
            core.write_atomic(path, text)
            changed = True
    if changed:
        core.run(['systemctl', 'daemon-reload'], 60)
    core.run(['systemctl', 'enable', UNIT + '.timer'], 60)
    # restart, а не start: уже запущенный таймер иначе остался бы со старым расписанием
    core.run(['systemctl', 'restart' if changed else 'start', UNIT + '.timer'], 60)


def remove_timer():
    core.run(['systemctl', 'disable', '--now', UNIT + '.timer'], 60)
    for name in (UNIT + '.service', UNIT + '.timer'):
        try:
            os.remove(os.path.join(UNIT_DIR, name))
        except OSError:
            pass
    core.run(['systemctl', 'daemon-reload'], 60)


def rotation_keep():
    """Сколько дней хранит наш конфиг logrotate, None если ротация выключена."""
    m = re.search(r'^\s*rotate\s+(\d+)', core.read(LOGROTATE_CONF), re.M)
    return int(m.group(1)) if m else None


def set_rotation(enabled, keep=14):
    if not enabled:
        if os.path.exists(LOGROTATE_CONF):
            os.remove(LOGROTATE_CONF)
        return
    if keep not in KEEP_CHOICES:
        raise TrafficError('keep')
    text = render_logrotate(keep, python_bin(), core.PLUGIN_DIR)
    tmp = LOGROTATE_CONF + '.tmp-csw'
    core.write_atomic(tmp, text)
    # проверяем синтаксис самим logrotate до установки: битый файл в logrotate.d ломает ротацию всего сервера
    code, out, err = core.run(['logrotate', '-d', tmp], 60)
    if code != 0:
        os.remove(tmp)
        raise TrafficError('logrotate: ' + (err or out).strip()[-300:])
    os.replace(tmp, LOGROTATE_CONF)


def logs_overview(limit=12):
    files = []
    total = 0
    try:
        names = os.listdir(LOG_DIR)
    except OSError:
        names = []
    for n in names:
        p = os.path.join(LOG_DIR, n)
        try:
            st = os.stat(p)
        except OSError:
            continue
        if not os.path.isfile(p):
            continue
        total += st.st_size
        files.append({'name': n, 'size': st.st_size, 'mtime': int(st.st_mtime)})
    files.sort(key=lambda f: f['size'], reverse=True)
    __, out, __ = core.run(['systemctl', 'is-active', UNIT + '.timer'], 10)
    return {'total': total, 'count': len(files), 'largest': files[:limit],
            'rotation_keep': rotation_keep(), 'keep_choices': list(KEEP_CHOICES),
            'timer': out.strip()}


def main(argv):
    if len(argv) > 1 and argv[1] == 'collect':
        t = time.time()
        n = collect(verbose='-v' in argv)
        print('collected %d lines in %.1f s' % (n, time.time() - t))
        return 0
    print('usage: cs_traffic.py collect [-v]')
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
