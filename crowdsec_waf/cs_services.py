# coding: utf-8
"""Службы сервера (SSH, FTP, почта, MySQL, phpMyAdmin): цепочка защиты, журнал входов, атаки.

Цепочка защиты для каждой службы: служба работает -> коллекция CrowdSec стоит ->
её лог реально читается -> порт открыт всем или только белому списку -> баны
действуют на весь сервер через firewall-баунсер. Где цепочка рвётся, окно это показывает.
"""
import datetime
import fnmatch
import glob
import os
import re
import time

import cs_core as core
from cs_i18n import _, failures as failures_text

FAIL2BAN_OVERRIDE = '/etc/fail2ban/jail.d/zz-crowdsec-waf.local'
MYSQL_ACQUIS = '/etc/crowdsec/acquis.d/aapanel-mysql.yaml'

SERVICES = [
    # вход в саму панель: журнал берётся из её базы, бан по условию ставит сторож (cs_watch)
    {'id': 'panel', 'title': 'aaPanel', 'units': [], 'collections': [], 'scenarios': ['aapanel/panel-bf'], 'logs': []},
    {'id': 'ssh', 'title': 'SSH', 'units': ['ssh', 'sshd'], 'collections': ['crowdsecurity/sshd'],
     'scenarios': ['crowdsecurity/ssh-bf', 'crowdsecurity/ssh-slow-bf', 'crowdsecurity/ssh-time-based-bf',
                   'crowdsecurity/ssh-cve-2024-6387', 'crowdsecurity/ssh-refused-conn',
                   'crowdsecurity/impossible-travel', 'crowdsecurity/impossible-travel-user'],
     'logs': ['/var/log/auth.log']},
    {'id': 'ftp', 'title': 'FTP', 'units': ['pure-ftpd'], 'collections': ['fulljackz/pureftpd'],
     'scenarios': ['fulljackz/pureftpd-bf'], 'logs': ['/var/log/syslog']},
    {'id': 'mail', 'title': 'Почта', 'units': ['postfix', 'dovecot'], 'collections': ['crowdsecurity/postfix', 'crowdsecurity/dovecot'],
     'scenarios': ['crowdsecurity/postfix-spam', 'crowdsecurity/postfix-relay-denied', 'crowdsecurity/postfix-helo-rejected',
                   'crowdsecurity/postfix-non-smtp-command', 'crowdsecurity/dovecot-spam'],
     'logs': ['/var/log/mail.log', '/var/log/syslog'], 'ports': [25, 465, 587, 110, 143, 993, 995]},
    {'id': 'mysql', 'title': 'MySQL', 'units': ['mysqld', 'mysql'], 'collections': ['crowdsecurity/mysql'],
     'scenarios': ['crowdsecurity/mysql-bf'], 'logs': ['/www/server/data/*.err'], 'ports': [3306, 33060]},
    {'id': 'pgsql', 'title': 'PostgreSQL', 'units': ['postgresql', 'pgsql'], 'collections': ['crowdsecurity/pgsql'],
     'scenarios': ['crowdsecurity/pgsql-bf', 'crowdsecurity/pgsql-user-enum'], 'logs': ['/www/server/pgsql/logs/postgresql-*.log'],
     'ports': [5432]},
    {'id': 'pma', 'title': 'phpMyAdmin', 'units': [], 'collections': ['crowdsecurity/nginx'],
     'scenarios': [], 'logs': ['/www/wwwlogs/access.log'], 'ports': [887, 888]},
]
BY_ID = {s['id']: s for s in SERVICES}


PANEL = '/www/server/panel'
PANEL_LOGIN_DB = PANEL + '/data/db/client_info.db'
PANEL_REQUEST_DIR = PANEL + '/logs/request'
PANEL_SCENARIO = 'aapanel/panel-bf'


def title(svc):
    return _('Почта') if svc['id'] == 'mail' else svc['title']

# ---------------------------------------------------------------- журнал входов

IP = r'([0-9a-fA-F.:]+)'
LOGIN_RULES = {
    'ssh': [
        (re.compile(r'sshd(?:-session)?\[\d+\]: Accepted (\S+) for (\S+) from ' + IP + r' port'), True, ('method', 'user', 'ip')),
        # «Failed ... for invalid user» дублирует строку «Invalid user», её не считаем
        (re.compile(r'sshd(?:-session)?\[\d+\]: Failed (\S+) for (?!invalid user )(\S+) from ' + IP + r' port'), False, ('method', 'user', 'ip')),
        (re.compile(r'sshd(?:-session)?\[\d+\]: Invalid user (\S*) from ' + IP + r' port'), False, ('user', 'ip')),
        (re.compile(r'sshd(?:-session)?\[\d+\]: Connection closed by authenticating user (\S+) ' + IP + r' port \d+ \[preauth\]'), False, ('user', 'ip')),
    ],
    'ftp': [
        (re.compile(r'pure-ftpd(?:\[\d+\])?: \(\S*?@' + IP + r'\) \[INFO\] (\S+) is now logged in'), True, ('ip', 'user')),
        (re.compile(r'pure-ftpd(?:\[\d+\])?: \(\S*?@' + IP + r'\) \[WARNING\] Authentication failed for user \[([^\]]*)\]'), False, ('ip', 'user')),
    ],
    'mail': [
        (re.compile(r'dovecot(?:\[\d+\])?: (\w+)-login: Login: user=<([^>]*)>.*?rip=' + IP), True, ('method', 'user', 'ip')),
        (re.compile(r'dovecot(?:\[\d+\])?: (\w+)-login: (?:Disconnected|Aborted login)[^(]*\(auth failed[^)]*\)'
                    r'(?:: user=<([^>]*)>)?.*?rip=' + IP), False, ('method', 'user', 'ip')),
        (re.compile(r'postfix/\S+\[\d+\]: warning: [^\[\s]*\[' + IP + r'\]: SASL (\S+) authentication failed[^,]*(?:, sasl_username=(\S+))?'),
         False, ('ip', 'method', 'user')),
        (re.compile(r'postfix/smtpd\[\d+\]: \w+: client=[^\[\s]*\[' + IP + r'\], sasl_method=(\S+), sasl_username=(\S+)'),
         True, ('ip', 'method', 'user')),
    ],
    'mysql': [
        (re.compile(r"Access denied for user '([^']*)'@'([^']*)'"), False, ('user', 'ip')),
    ],
    # нужен log_line_prefix с %h (адрес клиента): '%m [%p] %h %u@%d '
    'pgsql': [
        (re.compile(r'\[\d+\] ([0-9a-fA-F.:\[\]]+)(?:\(\d+\))? \S*@\S* FATAL:  (\w+) authentication failed for user "([^"]*)"'), False, ('ip', 'method', 'user')),
        (re.compile(r'\[\d+\] ([0-9a-fA-F.:\[\]]+)(?:\(\d+\))? \S*@\S* LOG:  connection authorized: user=(\S+)'), True, ('ip', 'user')),
    ],
}
LOGIN_FILES = {'ssh': ['/var/log/auth.log'], 'ftp': ['/var/log/syslog'], 'mail': ['/var/log/mail.log'],
               'mysql': ['/www/server/data/*.err'], 'pgsql': ['/www/server/pgsql/logs/postgresql-*.log']}

ISO_RE = re.compile(r'^(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d)(?:\.\d+)?(Z|[+-]\d\d:?\d\d)?')
SYSLOG_RE = re.compile(r'^([A-Z][a-z]{2}) +(\d{1,2}) (\d\d:\d\d:\d\d)')
MONTHS = {m: i for i, m in enumerate(('Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'), 1)}


def line_time(line, now=None):
    """Время строки лога: ISO 8601 (rsyslog в новых Ubuntu, MySQL) или классический syslog без года."""
    m = ISO_RE.match(line)
    if m:
        tz = m.group(2) or ''
        if tz == 'Z':
            tz = '+00:00'
        elif tz and ':' not in tz:
            tz = tz[:3] + ':' + tz[3:]
        try:
            dt = datetime.datetime.strptime(m.group(1).replace(' ', 'T'), '%Y-%m-%dT%H:%M:%S')
        except ValueError:
            return None
        if tz:
            sign = 1 if tz[0] == '+' else -1
            off = sign * (int(tz[1:3]) * 3600 + int(tz[4:6]) * 60)
            return int((dt - datetime.datetime(1970, 1, 1)).total_seconds()) - off
        return int(time.mktime(dt.timetuple()))
    m = SYSLOG_RE.match(line)
    if m:
        now = now or time.time()
        year = time.localtime(now).tm_year
        try:
            ts = time.mktime(time.strptime('%d %s %s %s' % (year, MONTHS.get(m.group(1), 1), m.group(2), m.group(3)), '%Y %m %d %H:%M:%S'))
        except ValueError:
            return None
        if ts > now + 86400:  # декабрьская строка, прочитанная в январе
            ts = time.mktime(time.strptime('%d %s %s %s' % (year - 1, MONTHS.get(m.group(1), 1), m.group(2), m.group(3)), '%Y %m %d %H:%M:%S'))
        return int(ts)
    return None


def parse_login(service, line, now=None):
    for rx, ok, fields in LOGIN_RULES.get(service, ()):
        m = rx.search(line)
        if not m:
            continue
        item = {'ok': ok, 'user': '', 'ip': '', 'method': ''}
        for name, value in zip(fields, m.groups()):
            item[name] = value or ''
        if not item['ip'] or item['ip'] in ('localhost', '127.0.0.1', '::1'):
            if service != 'mysql':
                return None
        item['ts'] = line_time(line, now)
        return item
    return None


def log_files(patterns):
    """Текущие файлы и их первая ротация (.1), старые сначала. Сжатые .gz не читаем."""
    out = []
    for pat in patterns:
        for path in sorted(glob.glob(pat)):
            if os.path.exists(path + '.1'):
                out.append(path + '.1')
            out.append(path)
    return out


def read_tail(path, max_bytes):
    try:
        size = os.path.getsize(path)
        with open(path, 'rb') as f:
            if size > max_bytes:
                f.seek(size - max_bytes)
                f.readline()
            return f.read().decode('utf-8', 'replace').splitlines()
    except OSError:
        return []


def panel_logins(since):
    """Входы в панель из её базы client_info.db (login_type 1 — вход, 0 — отказ). Только чтение."""
    import sqlite3
    try:
        con = sqlite3.connect('file:%s?mode=ro' % PANEL_LOGIN_DB, uri=True, timeout=5)
        try:
            rows = con.execute('SELECT remote_addr, login_time, login_type, user_agent FROM client_info '
                               'WHERE login_time >= ? ORDER BY id DESC LIMIT 5000', (int(since),)).fetchall()
        finally:
            con.close()
    except Exception:
        return []
    out = []
    for ip, ts, typ, ua in rows:
        browser = ''
        m = re.search(r'(Firefox|Edg|OPR|Chrome|Safari)/[\d.]+', ua or '')
        if m:
            browser = {'Edg': 'Edge', 'OPR': 'Opera'}.get(m.group(1), m.group(1))
        out.append({'ok': typ == 1, 'ip': ip or '', 'user': '', 'method': browser, 'ts': int(ts or 0)})
    return out


def panel_probes(hours=24, now=None, own=()):
    """Запросы к порту панели мимо безопасного входа (ответ 403) за сутки: сколько и от кого."""
    import json
    now = int(now or time.time())
    since = now - hours * 3600
    ips = {}
    total = 0
    days = sorted(glob.glob(os.path.join(PANEL_REQUEST_DIR, '*.json')))[-2:]
    for path in days:
        for line in read_tail(path, 8 * 1024 * 1024):
            if ', 403, ' not in line:
                continue
            try:
                row = json.loads(line)
                ts = int(time.mktime(time.strptime(row[0], '%Y-%m-%d %H:%M:%S')))
            except (ValueError, IndexError, TypeError):
                continue
            ip = (row[1] or '').rsplit(':', 1)[0].strip('[]')
            if ts < since or row[7] != 403 or ip in own:
                continue
            total += 1
            ips[ip] = ips.get(ip, 0) + 1
    return {'total': total, 'ips': len(ips),
            'top_ips': sorted(({'name': k, 'count': v} for k, v in ips.items()), key=lambda x: -x['count'])[:10]}


def logins(service, hours=24, now=None, max_bytes=6 * 1024 * 1024):
    """Входы за последние hours часов: список (новые сначала) и сводка."""
    now = int(now or time.time())
    since = now - hours * 3600
    if service == 'panel':
        return panel_logins(since)
    items = []
    for path in log_files(LOGIN_FILES.get(service, [])):
        for line in read_tail(path, max_bytes):
            if service == 'ftp' and 'pure-ftpd' not in line:
                continue
            item = parse_login(service, line, now)
            if item and (item['ts'] or 0) >= since:
                items.append(item)
    items.sort(key=lambda i: i['ts'] or 0, reverse=True)
    return items


def login_summary(items, now=None, hours=24):
    now = int(now or time.time())
    ok = [i for i in items if i['ok']]
    fail = [i for i in items if not i['ok']]
    hourly = [0] * hours
    for i in fail:
        h = (now - (i['ts'] or now)) // 3600
        if 0 <= h < hours:
            hourly[hours - 1 - h] += 1

    def top(key, rows, n=8):
        d = {}
        for r in rows:
            if r[key]:
                d[r[key]] = d.get(r[key], 0) + 1
        return sorted(({'name': k, 'count': v} for k, v in d.items()), key=lambda x: -x['count'])[:n]
    return {'ok': len(ok), 'fail': len(fail), 'ips': len({i['ip'] for i in fail if i['ip']}),
            'top_ips': top('ip', fail), 'top_users': top('user', fail), 'hourly': hourly,
            'last_ok': ok[0] if ok else None}


# ---------------------------------------------------------------- цепочка защиты

def ssh_ports():
    """Порты SSH: sshd -T даёт итоговые значения с учётом Include и регистра; без него читаем конфиги."""
    code, out, __ = core.run(['sshd', '-T'], 10)
    if code == 0:
        ports = sorted({int(m) for m in re.findall(r'^port\s+(\d+)', out, re.M | re.I)})
        if ports:
            return ports
    ports = []
    for line in core.read('/etc/ssh/sshd_config').splitlines():
        m = re.match(r'^\s*Port\s+(\d+)', line, re.I)
        if m:
            ports.append(int(m.group(1)))
    for path in glob.glob('/etc/ssh/sshd_config.d/*.conf'):
        for line in core.read(path).splitlines():
            m = re.match(r'^\s*Port\s+(\d+)', line, re.I)
            if m:
                ports.append(int(m.group(1)))
    return sorted(set(ports)) or [22]


def ftp_ports():
    text = core.read('/www/server/pure-ftpd/etc/pure-ftpd.conf')
    m = re.search(r'^Bind\s+\S*?,?(\d+)\s*$', text, re.M)
    ports = [int(m.group(1))] if m else [21]
    m = re.search(r'^PassivePortRange\s+(\d+)\s+(\d+)', text, re.M)
    if m:
        ports.append('%s-%s' % (m.group(1), m.group(2)))
    return ports


def service_ports(svc):
    if svc['id'] == 'panel':
        import cs_restrict
        p = cs_restrict.panel_port()
        return [p] if p else []
    if svc['id'] == 'ssh':
        return ssh_ports()
    if svc['id'] == 'ftp':
        return ftp_ports()
    return list(svc.get('ports') or [])


def present(svc):
    """Служба установлена на сервере."""
    if svc['id'] == 'panel':
        return True
    if svc['id'] == 'pma':
        return os.path.isdir('/www/server/phpmyadmin')
    if svc['id'] == 'ftp':
        return os.path.exists('/www/server/pure-ftpd') or os.path.exists('/etc/init.d/pure-ftpd')
    if svc['id'] == 'mysql':
        return os.path.exists('/www/server/mysql/bin/mysqld')
    if svc['id'] == 'pgsql':
        return os.path.exists(PGSQL + '/bin/postgres')
    for u in svc['units']:
        if core.service_state(u) != 'absent':
            return True
    return False


def running(svc):
    if svc['id'] == 'panel':
        return True  # этот код и выполняется внутри панели
    if svc['id'] == 'pma':
        return core.service_state('nginx') == 'active' or bool(core.run(['pgrep', '-x', 'nginx'], 5)[0] == 0)
    if svc['id'] == 'pgsql':
        # aaPanel запускает PostgreSQL своим скриптом, юнит pgsql.service при этом может быть inactive
        return core.run(['pgrep', '-x', 'postgres'], 5)[0] == 0
    return any(core.service_state(u) == 'active' for u in svc['units'])


def installed_collections():
    data = core.cscli_json(['collections', 'list'], 30) or {}
    return {c.get('name'): c.get('status', '') for c in (data.get('collections') or [])}


def acquisition():
    """Чтение логов CrowdSec с его запуска: {путь: {'reads', 'parsed'}}."""
    data = core.cscli_json(['metrics', 'show', 'acquisition'], 30) or {}
    out = {}
    for key, v in (data.get('acquisition') or {}).items():
        if key.startswith('file:'):
            out[key[5:]] = {'reads': int(v.get('reads') or 0), 'parsed': int(v.get('parsed') or 0)}
    return out


def acquis_patterns():
    """Файлы и маски из всех конфигов acquisition CrowdSec."""
    out = []
    for path in glob.glob('/etc/crowdsec/acquis.d/*.yaml') + ['/etc/crowdsec/acquis.yaml']:
        text = core.read(path)
        out += re.findall(r'^\s*-\s*(/\S+)\s*$', text, re.M)
        out += re.findall(r'^\s*filename:\s*(/\S+)\s*$', text, re.M)
    return out


def configured(logs, patterns=None):
    """Есть ли лог службы в acquisition: маска CrowdSec или маска службы совпадают с путём."""
    patterns = acquis_patterns() if patterns is None else patterns
    return any(fnmatch.fnmatch(l, p) or fnmatch.fnmatch(p, l) for l in logs for p in patterns)


def log_state(svc, acq):
    reads = parsed = 0
    files = []
    for pat in svc['logs']:
        for path, v in acq.items():
            if fnmatch.fnmatch(path, pat):
                files.append(path)
                reads += v['reads']
                parsed += v['parsed']
    return {'files': files, 'reads': reads, 'parsed': parsed}


def port_states(ports):
    import cs_restrict
    st = cs_restrict.settings()
    out = []
    for p in ports:
        key = cs_restrict.port_range(p)
        state = 'closed' if any(cs_restrict.port_range(x) == key for x in st['closed']) else \
            'allow' if any(cs_restrict.port_range(x) == key for x in st['ports']) else 'open'
        out.append({'port': p, 'state': state})
    return out


def fail2ban_client():
    """fail2ban из пакета Ubuntu или сборка aaPanel в её pyenv."""
    return next((p for p in ('/usr/bin/fail2ban-client', '/usr/local/bin/fail2ban-client', PANEL + '/pyenv/bin/fail2ban-client')
                 if os.path.exists(p)), None)


def fail2ban_status(jail='sshd'):
    client = fail2ban_client()
    if not client or not os.path.isdir('/etc/fail2ban'):
        return None
    disabled = os.path.exists(FAIL2BAN_OVERRIDE)
    code, out, __ = core.run([client, 'status', jail], 15)
    data = {'service': core.service_state('fail2ban'), 'jail': jail, 'enabled': code == 0, 'disabled_by_plugin': disabled,
            'banned': 0, 'total': 0}
    m = re.search(r'Currently banned:\s*(\d+)', out)
    if m:
        data['banned'] = int(m.group(1))
    m = re.search(r'Total banned:\s*(\d+)', out)
    if m:
        data['total'] = int(m.group(1))
    return data


def set_fail2ban(enabled, jail='sshd'):
    """Выключает или возвращает jail fail2ban своим файлом в jail.d (последний по алфавиту, перекрывает остальные)."""
    if enabled:
        if os.path.exists(FAIL2BAN_OVERRIDE):
            os.remove(FAIL2BAN_OVERRIDE)
    else:
        core.write_atomic(FAIL2BAN_OVERRIDE, '# aaPanel CrowdSec WAF: CrowdSec protects SSH instead of fail2ban\n[%s]\nenabled = false\n' % jail)
    code, out, err = core.run([fail2ban_client() or 'fail2ban-client', 'reload'], 60)
    if code != 0:
        raise core.CsError(_('fail2ban не перезагрузился: %s', (err or out).strip()[-300:]))


PGSQL = '/www/server/pgsql'
PGSQL_ACQUIS = '/etc/crowdsec/acquis.d/aapanel-pgsql.yaml'
PGSQL_PREFIX = '%m [%p] %h %u@%d '


def pgsql_query(sql):
    """Запрос от пользователя postgres через peer-вход (как настраивает aaPanel). None, если не вышло."""
    code, out, __ = core.run(['runuser', '-u', 'postgres', '--', PGSQL + '/bin/psql', '-At', '-c', sql], 20)
    return out.strip() if code == 0 else None


def pgsql_prefix():
    return pgsql_query('show log_line_prefix')


def set_pgsql_prefix():
    """Адрес клиента в префикс строки лога: без него парсер CrowdSec не видит отказы. Перечитывается без перезапуска."""
    if pgsql_query("ALTER SYSTEM SET log_line_prefix = '%s'" % PGSQL_PREFIX) is None or pgsql_query('SELECT pg_reload_conf()') is None:
        raise core.CsError(_('PostgreSQL не принял настройку'))
    if (pgsql_prefix() or '').strip() != PGSQL_PREFIX.strip():  # psql обрезает хвостовой пробел
        raise core.CsError(_('PostgreSQL не принял настройку'))


def local_ports(ss_out=None):
    """Порты, которые слушают только loopback: снаружи до них не достучаться."""
    if ss_out is None:
        ss_out = core.run(['ss', '-ltnuH'], 20)[1]
    seen = {}
    for line in ss_out.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        m = re.match(r'^(.*):(\d+)$', parts[4])
        if not m:
            continue
        host, port = m.group(1).strip('[]'), int(m.group(2))
        loop = host.startswith('127.') or host == '::1' or host.startswith('::ffff:127.')
        seen[port] = seen.get(port, True) and loop
    return {p for p, loop in seen.items() if loop}


def mysql_query(sql):
    import sys
    if '/www/server/panel/class' not in sys.path:
        sys.path.insert(0, '/www/server/panel/class')
    import panelMysql
    return panelMysql.panelMysql().query(sql)


def mysql_verbosity():
    try:
        rows = mysql_query('SELECT @@log_error_verbosity')
        return int(rows[0][0])
    except Exception:
        return None


def set_mysql_verbosity(level):
    """Неудачные входы MySQL пишет как Note, их видно только при уровне 3. SET PERSIST не требует перезапуска."""
    if level not in (1, 2, 3):
        raise core.CsError(_('Неверные данные'))
    res = mysql_query('SET PERSIST log_error_verbosity = %d' % level)
    if isinstance(res, str) and 'error' in res.lower():
        raise core.CsError(res[:300])
    if mysql_verbosity() != level:
        raise core.CsError(_('MySQL не принял настройку'))


def firewall_step(active):
    """Звено «баны»: работает ли firewall-баунсер. Не установлен и упал — разные тексты, у первого кнопка установки."""
    if active:
        return {'key': 'firewall', 'ok': True, 'text': _('Баны действуют на весь сервер (firewall-баунсер)')}
    import cs_firewall
    if not cs_firewall.installed():
        return {'key': 'firewall', 'ok': False, 'fix': 'firewall',
                'text': _('Firewall-баунсер не установлен: баны по этой службе ничего не блокируют')}
    return {'key': 'firewall', 'ok': False,
            'text': _('Firewall-баунсер не работает: баны по этой службе ничего не блокируют')}


def panel_chain(firewall_active):
    """Защита входа в панель: безопасный вход, 2FA, порт, своё условие бана, firewall-баунсер.
    Секрет 2FA не читаем: смотрим только, есть ли файл."""
    steps = [{'key': 'running', 'ok': True, 'text': _('Служба работает')}]
    entrance = core.read(PANEL + '/data/admin_path.pl').strip()
    ok = bool(entrance) and entrance != '/'
    steps.append({'key': 'entrance', 'ok': ok, 'text': _('Безопасный вход включён') if ok else _('Безопасный вход не задан: страница входа открыта всем')})
    tfa = os.path.exists(PANEL + '/data/two_step_auth.txt')
    steps.append({'key': 'tfa', 'ok': tfa, 'text': _('Двухфакторная авторизация включена') if tfa else _('Двухфакторная авторизация выключена')})
    ports = port_states(service_ports(BY_ID['panel']))
    exposed = [p for p in ports if p['state'] == 'open']
    steps.append({'key': 'port', 'ok': None if exposed else True, 'ports': ports,
                  'text': _('Порты открыты всем: %s', ', '.join(str(p['port']) for p in exposed)) if exposed else _('Порты только для белого списка')})
    rule = rule_settings().get('panel')
    steps.append({'key': 'rule', 'ok': True if rule else None,
                  'text': _('Бан: %s за %d мин', failures_text(rule['attempts']), rule['minutes']) if rule else _('Своё условие бана не задано')})
    steps.append(firewall_step(firewall_active))
    return steps


def chain(svc, cols=None, acq=None, firewall_active=None):
    """Цепочка защиты одной службы: список шагов {key, ok, text, fix}."""
    if svc['id'] == 'panel':
        if firewall_active is None:
            import cs_firewall
            firewall_active = core.service_state(cs_firewall.SERVICE) == 'active'
        return panel_chain(firewall_active)
    cols = installed_collections() if cols is None else cols
    acq = acquisition() if acq is None else acq
    steps = []
    is_running = running(svc)
    steps.append({'key': 'running', 'ok': is_running, 'text': _('Служба работает') if is_running else _('Служба не запущена')})
    missing = [c for c in svc['collections'] if c not in cols]
    steps.append({'key': 'collection', 'ok': not missing,
                  'text': _('Коллекция %s', ', '.join(svc['collections'])) if not missing else _('Нет коллекции %s', ', '.join(missing)),
                  'fix': 'collection' if missing else None})
    log = log_state(svc, acq)
    if svc['id'] == 'pgsql' and not os.path.exists(PGSQL_ACQUIS):
        steps.append({'key': 'log', 'ok': False, 'text': _('CrowdSec не читает логи PostgreSQL'), 'fix': 'pgsql_log'})
    elif svc['id'] == 'mysql' and not os.path.exists(MYSQL_ACQUIS):
        steps.append({'key': 'log', 'ok': False, 'text': _('CrowdSec не читает логи MySQL aaPanel'), 'fix': 'mysql_log'})
    elif not log['files'] and configured(svc['logs']):
        # источник подключён, но с перезапуска CrowdSec в лог ничего не писали: счётчики начинаются с нуля
        steps.append({'key': 'log', 'ok': True, 'text': _('Лог подключён, новых строк пока не было')})
    elif not log['files']:
        steps.append({'key': 'log', 'ok': False, 'text': _('CrowdSec не читает %s', ', '.join(svc['logs']))})
    else:
        # строки читаются: значит, источник жив. Ноль разобранных строк после перезапуска — не поломка
        steps.append({'key': 'log', 'ok': True, 'reads': log['reads'], 'parsed': log['parsed'],
                      'text': _('Лог читается: строк %d, разобрано %d', log['reads'], log['parsed'])})
    if svc['id'] == 'mysql':
        v = mysql_verbosity()
        steps.append({'key': 'verbosity', 'ok': v is not None and v >= 3, 'value': v,
                      'text': _('MySQL пишет неудачные входы в лог') if v and v >= 3 else
                      _('MySQL не пишет неудачные входы (log_error_verbosity = %s)', v if v is not None else '?'),
                      'fix': 'mysql_verbosity' if v is not None and v < 3 else None})
    if svc['id'] == 'pgsql':
        p = pgsql_prefix()
        good = bool(p) and '%h' in p
        steps.append({'key': 'prefix', 'ok': good if p is not None else None,
                      'text': _('PostgreSQL пишет адрес клиента в лог') if good else
                      _('В логе PostgreSQL нет адреса клиента (log_line_prefix = %s)', p if p is not None else '?'),
                      'fix': 'pgsql_prefix' if p is not None and not good else None})
    ports = port_states(service_ports(svc))
    local = local_ports()
    exposed = [p for p in ports if p['state'] == 'open' and p['port'] not in local]
    steps.append({'key': 'port', 'ok': None if exposed else True, 'ports': ports,
                  'text': _('Порты открыты всем: %s', ', '.join(str(p['port']) for p in exposed)) if exposed else
                  _('Слушает только localhost, снаружи недоступен') if ports and all(p['port'] in local for p in ports) else
                  _('Порты только для белого списка')})
    if firewall_active is None:
        import cs_firewall
        firewall_active = core.service_state(cs_firewall.SERVICE) == 'active'
    steps.append(firewall_step(firewall_active))
    return steps


# ---------------------------------------------------------------- атаки

def alert_paths(a):
    out = set()
    for e in a.get('events') or []:
        for m in e.get('meta') or []:
            if m.get('key') == 'datasource_path':
                out.add(m.get('value'))
    return out


def scenario_names(svc):
    if svc['id'] == 'panel':
        return [PANEL_SCENARIO]
    return svc['scenarios'] + [SCENARIO_NAME % svc['id']] if svc['scenarios'] else []


def matches(svc, a):
    if svc['scenarios']:
        return (a.get('scenario') or '') in scenario_names(svc)
    return any(fnmatch.fnmatch(p or '', pat) for p in alert_paths(a) for pat in svc['logs'])


def attacks(svc, alerts, decisions, now=None, hours=24):
    now = int(now or time.time())
    mine = [a for a in alerts or [] if matches(svc, a)]
    hourly = [0] * hours
    scen, ips = {}, {}
    for a in mine:
        ts = line_time((a.get('created_at') or '').replace(' ', 'T'), now) or now
        h = (now - ts) // 3600
        if 0 <= h < hours:
            hourly[hours - 1 - h] += 1
        s = a.get('scenario') or ''
        scen[s] = scen.get(s, 0) + 1
        ip = (a.get('source') or {}).get('ip') or (a.get('source') or {}).get('value') or ''
        if ip:
            ips[ip] = ips.get(ip, 0) + 1
    names = scenario_names(svc)
    bans = [d for d in decisions or [] if d.get('scenario') in names and d.get('type') == 'ban']
    return {'alerts': len(mine), 'ips': len(ips), 'hourly': hourly,
            'scenarios': sorted(({'name': k, 'count': v} for k, v in scen.items()), key=lambda x: -x['count']),
            'top_ips': sorted(({'name': k, 'count': v} for k, v in ips.items()), key=lambda x: -x['count'])[:10],
            'recent': [core.simplify_alert(a) for a in mine[:30]], 'bans': bans[:100], 'bans_total': len(bans)}


def load_alerts():
    return core.cscli_json(['alerts', 'list', '--since', '24h', '-l', '0'], 60) or []


def load_decisions():
    return core.flatten_decisions(core.cscli_json(['decisions', 'list', '-l', '0'], 60) or [])


# ---------------------------------------------------------------- сводка и карточка

# ---------------------------------------------------------------- своё условие бана

# какие события парсеров считаются неудачным входом у службы (те же метки, что в сценариях хаба)
FAIL_FILTERS = {
    'ssh': "evt.Meta.log_type == 'ssh_failed-auth'",
    'ftp': "evt.Meta.log_type == 'pftpd_failed-auth'",
    'mail': "(evt.Meta.log_type == 'dovecot_logs' && evt.Meta.dovecot_login_result == 'auth_failed')"
            " || evt.Meta.log_type_enh == 'spam-attempt'",
    'mysql': "evt.Meta.log_type == 'mysql_failed_auth'",
    'pgsql': "evt.Meta.log_type == 'pgsql_failed_auth'",
}
SCENARIO_DIR = '/etc/crowdsec/scenarios'
SCENARIO_PREFIX = 'aapanel-svc-'
SCENARIO_NAME = 'aapanel/svc-%s-bf'


# у панели условие исполняет сторож, у остальных — сценарий CrowdSec
RULE_IDS = set(FAIL_FILTERS) | {'panel'}
LOGIN_IDS = set(LOGIN_RULES) | {'panel'}


def rule_settings():
    """{служба: {'attempts', 'minutes', 'duration'}} — условие «N отказов за M минут -> бан на срок»."""
    return dict(core.load_settings().get('service_rules') or {})



def check_rule(service_id, data):
    """Проверяет условие службы. Порог: 2–100 отказов за 1–1440 минут."""
    if service_id not in RULE_IDS:
        raise core.CsError(_('У этой службы нет своих сценариев, её баны идут по общим срокам'))
    try:
        attempts, minutes = int(data.get('attempts')), int(data.get('minutes'))
    except (TypeError, ValueError):
        raise core.CsError(_('Порог: число попыток и число минут'))
    if not 2 <= attempts <= 100 or not 1 <= minutes <= 1440:
        raise core.CsError(_('Попыток от 2 до 100, минут от 1 до 1440'))
    import cs_rules
    try:
        duration = cs_rules.check_duration(data.get('duration'))
    except cs_rules.RulesError as e:
        raise core.CsError(str(e))
    return {'attempts': attempts, 'minutes': minutes, 'duration': duration}


def render_scenario(service_id, rule):
    """Сценарий-ведро: переливается на attempts-м отказе, ведро пустеет за minutes минут."""
    n, m = rule['attempts'], rule['minutes']
    leak = max(1, int(round(m * 60.0 / n)))
    return '\n'.join([
        '# Managed by the aaPanel CrowdSec WAF plugin. Changes here will be overwritten.',
        'type: leaky',
        'name: ' + SCENARIO_NAME % service_id,
        'description: "%d failed logins to %s in %d minutes"' % (n, BY_ID[service_id]['title'], m),
        'filter: "%s"' % FAIL_FILTERS[service_id].replace('"', '\\"'),
        'groupby: evt.Meta.source_ip',
        'capacity: %d' % (n - 1),
        'leakspeed: "%ds"' % leak,
        'blackhole: 1m',
        'labels:',
        '  service: %s' % service_id,
        '  remediation: true',
        '  confidence: 3',
        '  spoofable: 0',
        '  classification:',
        '    - attack.T1110',
        '  label: "%s brute force (aaPanel rule)"' % BY_ID[service_id]['title'],
        '  behavior: "%s:bruteforce"' % service_id,
        '',
    ])


def overview():
    import cs_dash
    return cs_dash._cached('services', 15, _overview)


def _overview():
    import cs_firewall
    cols, acq = installed_collections(), acquisition()
    fw = core.service_state(cs_firewall.SERVICE) == 'active'
    alerts, decisions = load_alerts(), load_decisions()
    bans = rule_settings()
    out = []
    for svc in SERVICES:
        if not present(svc):
            continue
        steps = chain(svc, cols, acq, fw)
        att = attacks(svc, alerts, decisions)
        li = login_summary(logins(svc['id'])) if svc['id'] in LOGIN_IDS else None
        out.append({'id': svc['id'], 'title': title(svc), 'chain': steps, 'alerts': att['alerts'], 'bans': att['bans_total'],
                    'logins': li and {'ok': li['ok'], 'fail': li['fail'], 'ips': li['ips']}, 'rule': bans.get(svc['id']), 'rule_possible': svc['id'] in RULE_IDS})
    return out


def detail(service_id):
    svc = BY_ID.get(service_id)
    if not svc:
        raise core.CsError(_('Неизвестная служба'))
    data = {'id': svc['id'], 'title': title(svc), 'chain': chain(svc), 'scenarios': [] if svc['id'] == 'panel' else svc['scenarios'],
            'attacks': attacks(svc, load_alerts(), load_decisions()),
            'has_logins': svc['id'] in LOGIN_IDS, 'ports': port_states(service_ports(svc)),
            'rule': rule_settings().get(svc['id']), 'rule_possible': svc['id'] in RULE_IDS}
    if svc['id'] == 'panel':
        own = set(core.public_addresses(core.run(['ip', '-o', 'addr', 'show', 'scope', 'global'], 10)[1]))
        data['probes'] = panel_probes(own=own)
    if svc['id'] == 'ssh':
        data['fail2ban'] = fail2ban_status('sshd')
    return data


def install_collections(service_id):
    svc = BY_ID.get(service_id)
    if not svc:
        raise core.CsError(_('Неизвестная служба'))
    for c in svc['collections']:
        core.cscli(['collections', 'install', c], 300)
    code, __, err = core.run(['systemctl', 'reload', 'crowdsec'], 60)
    if code != 0:
        raise core.CsError(_('CrowdSec не перезагрузился: %s', err.strip()[-300:]))


def ban_scenarios(rules):
    """{служба: условие} -> [(служба, сценарии, срок)] для профилей CrowdSec: сценарии хаба и свой."""
    out = []
    for svc in SERVICES:
        r = (rules or {}).get(svc['id'])
        if r and r.get('duration') and svc['id'] in FAIL_FILTERS:
            out.append((svc['id'], svc['scenarios'] + [SCENARIO_NAME % svc['id']], r['duration']))
    return out


INTERNAL = ['127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '::1/128', 'fc00::/7', 'fe80::/10']


def enforce_panel_rule(now=None, rule=None, allow=None, banned=None, failures=None):
    """Сторож: адреса с N отказами входа в панель за M минут получают бан CrowdSec на срок условия.
    Возвращает список забаненных адресов. Свои адреса и белый список не трогает."""
    import ipaddress
    import cs_restrict
    rule = rule or rule_settings().get('panel')
    if not rule:
        return []
    now = int(now or time.time())
    if failures is None:
        failures = [i for i in panel_logins(now - rule['minutes'] * 60) if not i['ok']]
    counts = {}
    for i in failures:
        if i['ip']:
            counts[i['ip']] = counts.get(i['ip'], 0) + 1
    hits = [ip for ip, n in counts.items() if n >= rule['attempts']]
    if not hits:
        return []
    if allow is None:
        allow = [x['value'] for x in core.allowlist_items() or []]
        allow += core.public_addresses(core.run(['ip', '-o', 'addr', 'show', 'scope', 'global'], 10)[1])
    if banned is None:
        banned = {d.get('value') for d in load_decisions() if d.get('type') == 'ban'}
    out = []
    for ip in hits:
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        # внутренние сети не баним (is_private в новых Python включает и адреса для документации)
        if ip in banned or cs_restrict.covered(ip, allow + INTERNAL):
            continue
        out.append(ip)
    for ip in out:
        core.cscli(['decisions', 'add', '--ip', ip, '--duration', rule['duration'], '--type', 'ban',
                    '--reason', PANEL_SCENARIO], 60)
    return out
