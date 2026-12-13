# coding: utf-8
"""Общие функции CrowdSec WAF: запуск команд, cscli, решения, алерты, хаб, белый список, задачи."""
import ipaddress
import json
import os
import re
import secrets
import shlex
import subprocess
import time

from cs_i18n import _

PLUGIN_DIR = '/www/server/panel/plugin/crowdsec_waf'
DATA_DIR = '/www/server/panel/data/crowdsec_waf'
JOBS_DIR = os.path.join(DATA_DIR, 'jobs')
SETTINGS_FILE = os.path.join(DATA_DIR, 'settings.json')
PANEL_PYTHON = '/www/server/panel/pyenv/bin/python3'
CSCLI = '/usr/bin/cscli'
CROWDSEC_LOG = '/var/log/crowdsec.log'
ALLOWLIST = 'aapanel'
UNIT_PREFIX = 'crowdsec-waf-'

# Минимальная версия: allowlists и AppSec с CRS появились к 1.6.x. В ESM Ubuntu 24.04 лежит 1.4.6.
MIN_VERSION = (1, 6, 8)

DEFAULT_SETTINGS = {'appsec': True, 'crs': False}

ENV = {'LC_ALL': 'C.UTF-8', 'DEBIAN_FRONTEND': 'noninteractive', 'NEEDRESTART_MODE': 'l'}

HUB_ITEM_RE = re.compile(r'^[A-Za-z0-9_.-]{1,64}/[A-Za-z0-9_.-]{1,96}$')
HUB_KINDS = ('collections', 'scenarios', 'parsers', 'appsec-rules', 'appsec-configs')
DURATION_RE = re.compile(r'^(\d{1,4})([mhd])$')


class CsError(Exception):
    pass


def run(cmd, timeout=60, env_extra=None):
    """Запускает команду без shell, возвращает (код, stdout, stderr)."""
    env = dict(os.environ)
    env.update(ENV)
    if env_extra:
        env.update(env_extra)
    try:
        p = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=timeout, env=env)
    except FileNotFoundError:
        return 127, '', 'command not found: ' + cmd[0]
    except subprocess.TimeoutExpired:
        return 124, '', 'timeout'
    return (p.returncode, p.stdout.decode('utf-8', 'replace'),
            p.stderr.decode('utf-8', 'replace'))


def read(path, default=''):
    try:
        with open(path, encoding='utf-8', errors='replace') as f:
            return f.read()
    except (OSError, IOError):
        return default


def write_atomic(path, text, mode=0o644):
    tmp = path + '.tmp-csw'
    with open(tmp, 'w', encoding='utf-8') as f:
        f.write(text)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def write_json(path, data):
    write_atomic(path, json.dumps(data, ensure_ascii=False), 0o600)


def tail(path, max_bytes=64 * 1024, lines=300):
    try:
        with open(path, 'rb') as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - max_bytes))
            data = f.read().decode('utf-8', 'replace')
    except (OSError, IOError):
        return ''
    out = data.splitlines()
    if size > max_bytes and out:
        out = out[1:]  # первая строка почти всегда обрезана
    return '\n'.join(out[-lines:])


# ---------------------------------------------------------------- настройки

SECRET_KEYS = {'tg_token', 'webhook', 'secret_key', 'api_key', 'password'}


def public_settings(settings=None):
    """Настройки для окна: без токенов и секретов. Окну они не нужны, а ответ панели видно в браузере."""
    def clean(v):
        if isinstance(v, dict):
            return {k: clean(x) for k, x in v.items() if k not in SECRET_KEYS}
        if isinstance(v, list):
            return [clean(x) for x in v]
        return v
    return clean(load_settings() if settings is None else settings)


def load_settings():
    data = dict(DEFAULT_SETTINGS)
    try:
        data.update(json.loads(read(SETTINGS_FILE, '{}') or '{}'))
    except ValueError:
        pass
    return data


def save_settings(data):
    # shortcut: запись атомарная, но без блокировки «прочитал-изменил-записал»: если окно и фоновая задача
    # сохраняют настройки в одну секунду, одно изменение может потеряться. Переделать на update_settings(fn)
    # с fcntl.flock, если такие гонки начнут встречаться
    os.makedirs(DATA_DIR, mode=0o700, exist_ok=True)
    write_json(SETTINGS_FILE, data)


# ---------------------------------------------------------------- CrowdSec

def installed():
    return os.path.exists(CSCLI)


def parse_version(text):
    """'version: v1.8.3-debian-pragmatic-amd64-...' -> (1, 8, 3)."""
    m = re.search(r'v?(\d+)\.(\d+)\.(\d+)', text or '')
    return tuple(int(x) for x in m.groups()) if m else None


def version():
    if not installed():
        return None
    __, out, __ = run([CSCLI, 'version'], timeout=20)
    for line in out.splitlines():
        if line.lower().startswith('version'):
            return parse_version(line)
    return parse_version(out)


def service_state(unit):
    """active / inactive / failed / ... или absent, если такой службы на сервере нет вовсе
    (systemctl is-active отвечает на неё inactive, и тогда не отличить «выключена» от «нет»)."""
    __, out, __ = run(['systemctl', 'is-active', unit], timeout=10)
    state = out.strip() or 'unknown'
    if state == 'inactive':
        __, load, __ = run(['systemctl', 'show', '-p', 'LoadState', '--value', unit], timeout=10)
        if load.strip() == 'not-found':
            return 'absent'
    return state


# ---------------------------------------------------------------- адреса Local API и AppSec

CROWDSEC_CONFIGS = ('/etc/crowdsec/config.yaml.local', '/etc/crowdsec/config.yaml')
LAPI_DEFAULT = '127.0.0.1:8080'
APPSEC_DEFAULT = '127.0.0.1:7422'


def lapi_listen(texts=None):
    """Адрес Local API из config.yaml(.local): listen_uri. На серверах aaPanel 8080 часто занят,
    тогда плагин при установке переносит LAPI на свободный порт."""
    texts = [read(p) for p in CROWDSEC_CONFIGS] if texts is None else texts
    for text in texts:
        m = re.search(r'^\s+listen_uri:\s*["\']?([0-9A-Za-z.\[\]:-]+:\d+)', text or '', re.M)
        if m:
            return m.group(1)
    return LAPI_DEFAULT


def lapi_url():
    return 'http://' + lapi_listen()


def appsec_listen():
    return load_settings().get('appsec_listen') or APPSEC_DEFAULT


def port_owner(port):
    """Кто слушает TCP-порт на сервере: имя процесса, '' если неизвестно, None если никто."""
    code, out, __ = run(['ss', '-ltnpH', 'sport = :%d' % int(port)], 10)
    if code != 0 or not out.strip():
        return None
    m = re.search(r'\("([^"]+)"', out)
    return m.group(1) if m else ''


def free_port(start, stop):
    for p in range(start, stop):
        if port_owner(p) is None:
            return p
    return None


def cscli(args, timeout=60):
    if not installed():
        raise CsError(_('CrowdSec не установлен'))
    code, out, err = run([CSCLI] + args, timeout=timeout)
    if code != 0:
        raise CsError('cscli %s: %s' % (args[0], (err or out).strip()[-400:]))
    return out


def cscli_json(args, timeout=60):
    out = cscli(args + ['-o', 'json'], timeout)
    out = out.strip()
    if not out or out == 'null':
        return None
    try:
        return json.loads(out)
    except ValueError:
        raise CsError(_('cscli вернул не JSON: %s', out[:200]))


def lapi_ok():
    code, __, __ = run([CSCLI, 'lapi', 'status'], timeout=20)
    return code == 0


def capi_status():
    code, out, err = run([CSCLI, 'capi', 'status'], timeout=30)
    text = out + err
    return {'ok': code == 0 and 'successfully interact' in text,
            'sharing': 'Sharing signals is enabled' in text,
            'blocklist': 'community blocklist is enabled' in text}


# ---------------------------------------------------------------- адреса и сроки

def check_target(value):
    """IP или подсеть. Возвращает ('ip'|'range', нормализованная строка) или бросает CsError."""
    value = (value or '').strip()
    if not value or len(value) > 64:
        raise CsError(_('Укажите IP-адрес или подсеть'))
    try:
        if '/' in value:
            net = ipaddress.ip_network(value, strict=False)
            if net.num_addresses == 1:
                return 'ip', str(net.network_address)
            min_prefix = 8 if net.version == 4 else 32
            if net.prefixlen < min_prefix:
                raise CsError(_('Слишком широкая подсеть: %s', value))
            return 'range', str(net)
        return 'ip', str(ipaddress.ip_address(value))
    except ValueError:
        raise CsError(_('Неверный IP-адрес или подсеть: %s', value))


def check_duration(value):
    """'30m', '4h', '7d' -> строка для cscli (дни переводим в часы: cscli понимает только h/m/s)."""
    m = DURATION_RE.match((value or '').strip())
    if not m:
        raise CsError(_('Срок: число и m, h или d, например 4h или 7d'))
    n, unit = int(m.group(1)), m.group(2)
    if n <= 0:
        raise CsError(_('Срок должен быть больше нуля'))
    hours = n / 60 if unit == 'm' else n if unit == 'h' else n * 24
    if hours > 24 * 365:
        raise CsError(_('Срок не больше года'))
    return '%dh' % (n * 24) if unit == 'd' else '%d%s' % (n, unit)


def check_text(value, limit=200):
    value = (value or '').strip()
    if len(value) > limit:
        raise CsError(_('Слишком длинный текст (до %d символов)', limit))
    if re.search(r'[\x00-\x1f]', value):
        raise CsError(_('В тексте есть управляющие символы'))
    return value


# ---------------------------------------------------------------- решения и алерты

def go_duration_seconds(s):
    """'3h59m12.5s', '-1m41s', '4m59s' -> секунды (отрицательные для истёкших)."""
    if not s:
        return 0
    sign = -1 if s.startswith('-') else 1
    total = 0.0
    for n, unit in re.findall(r'([\d.]+)(h|ms|m|s|us|µs|ns)', s):
        total += float(n) * {'h': 3600, 'm': 60, 's': 1, 'ms': 0.001}.get(unit, 0)
    return int(sign * total)


def shadowed_captchas(decisions, value=None):
    """Капчи, которые перекрыты баном того же адреса: бан действует не меньше их. Капча, что переживёт
    бан, остаётся, иначе после бана адрес вышел бы совсем чистым. Чужие списки (CAPI, lists) не трогаем."""
    ban_until = {}
    for d in decisions:
        if d['type'] == 'ban' and d['scope'] in ('Ip', 'ip') and not d.get('simulated'):
            ban_until[d['value']] = max(ban_until.get(d['value'], 0), d['until'])
    return [d['id'] for d in decisions
            if d['type'] == 'captcha' and d['value'] in ban_until and (value is None or d['value'] == value)
            and d.get('origin') in ('crowdsec', 'cscli') and d['until'] <= ban_until[d['value']] + 60]  # минута допуска: выданы почти одновременно


def drop_shadowed_captchas(value=None):
    """Удаляет капчи, перекрытые баном. Возвращает число удалённых."""
    args = ['decisions', 'list'] + (['--ip', value] if value else [])
    total = 0
    # cscli показывает по одному решению каждого типа на адрес, а капч у сканера бывает несколько
    # (по одной на сценарий): удаляем, пока перекрытые капчи не кончатся
    for __ in range(20):
        ids = shadowed_captchas(flatten_decisions(cscli_json(args, 60)), value)
        if not ids:
            break
        for did in ids[:500]:
            try:
                cscli(['decisions', 'delete', '--id', str(did)])
                total += 1
            except CsError:
                pass
    return total


def flatten_decisions(alerts):
    """cscli decisions list -o json отдаёт алерты с вложенными решениями: разворачиваем в строки."""
    out = []
    for a in alerts or []:
        src = a.get('source') or {}
        for d in a.get('decisions') or []:
            out.append({
                'id': d.get('id'),
                'value': d.get('value'),
                'scope': d.get('scope'),
                'type': d.get('type'),
                'origin': d.get('origin'),
                'scenario': d.get('scenario') or a.get('scenario'),
                'duration': d.get('duration'),
                'until': int(time.time()) + go_duration_seconds(d.get('duration')),
                'created_at': a.get('created_at'),
                'alert_id': a.get('id'),
                'country': src.get('cn', ''),
                'as_name': src.get('as_name', ''),
                'simulated': bool(d.get('simulated')),
            })
    out.sort(key=lambda d: d.get('created_at') or '', reverse=True)
    return out


def simplify_alert(a):
    src = a.get('source') or {}
    decisions = a.get('decisions') or []
    return {
        'id': a.get('id'),
        'created_at': a.get('created_at'),
        'scenario': a.get('scenario'),
        'message': a.get('message'),
        'kind': a.get('kind'),
        'ip': src.get('ip') or src.get('value'),
        'range': src.get('range', ''),
        'scope': src.get('scope'),
        'country': src.get('cn', ''),
        'as_name': src.get('as_name', ''),
        'events': a.get('events_count', 0),
        'decisions': len(decisions),
        'decision_type': decisions[0].get('type') if decisions else '',
        'simulated': bool(a.get('simulated')),
    }


def ip_alerts(scope, value, limit=50):
    """Алерты адреса. `cscli alerts list --ip` не находит алерты AppSec (у них в базе пустой
    диапазон адресов), поэтому добавляем последние 500 алертов, отфильтрованные по source.ip."""
    flag = '-i' if scope == 'ip' else '-r'
    found = {}
    for a in cscli_json(['alerts', 'list', flag, value, '-l', str(limit)], 60) or []:
        found[a.get('id')] = a
    if scope == 'ip':
        for a in cscli_json(['alerts', 'list', '-l', '500'], 60) or []:
            src = a.get('source') or {}
            if value in (src.get('ip'), src.get('value')):
                found[a.get('id')] = a
    return sorted(found.values(), key=lambda a: a.get('created_at') or '', reverse=True)[:limit]


# Поля событий, которые стоит показать в подробностях атаки (из meta событий cscli)
EVENT_FIELDS = ('target_fqdn', 'http_verb', 'http_path', 'http_status', 'http_user_agent',
                'rule_name', 'matched_zones', 'service', 'log_type', 'user', 'source_ip', 'target_user',
                'datasource_path')


def iso_time(s):
    """'2026-12-11 18:55:48 +0200 +0200' или '2026-12-11T16:03:41Z' -> ISO 8601, который разберёт браузер."""
    m = re.match(r'^(\d{4}-\d\d-\d\d)[ T](\d\d:\d\d:\d\d)(?:\.\d+)?\s*(Z|[+-]\d\d:?\d\d)?', s or '')
    if not m:
        return s
    tz = m.group(3) or 'Z'
    if tz != 'Z' and ':' not in tz:
        tz = tz[:3] + ':' + tz[3:]
    return '%sT%s%s' % (m.group(1), m.group(2), tz)


def alert_events(a, limit=50):
    out = []
    for ev in (a.get('events') or [])[:limit]:
        meta = {m.get('key'): m.get('value') for m in ev.get('meta') or [] if m.get('key')}
        row = {'time': iso_time(ev.get('timestamp'))}
        for k in EVENT_FIELDS:
            if meta.get(k):
                row[k] = meta[k]
        out.append(row)
    return out


def decision_counts(metrics):
    """Из cscli metrics show decisions -o json: сколько активных решений по источникам."""
    counts = {}
    for reasons in ((metrics or {}).get('decisions') or {}).values():
        for origin, actions in (reasons or {}).items():
            counts[origin] = counts.get(origin, 0) + sum(v for v in (actions or {}).values() if isinstance(v, int))
    return counts


# ---------------------------------------------------------------- белый список

def allowlist_items():
    try:
        data = cscli_json(['allowlists', 'inspect', ALLOWLIST]) or {}
    except CsError:
        return None
    return [{'value': i.get('value'), 'comment': i.get('description', ''),
             'created_at': i.get('created_at')} for i in data.get('items') or []]


def ensure_allowlist():
    if allowlist_items() is None:
        cscli(['allowlists', 'create', ALLOWLIST, '-d', 'aaPanel CrowdSec WAF'])


def public_addresses(ip_output):
    """Публичные адреса из `ip -o addr show scope global`: сервер ходит на свои сайты с них
    (мониторинг, cron, вебхуки), банить их нельзя. Частные сети CrowdSec и так не трогает."""
    out = []
    for line in ip_output.splitlines():
        parts = line.split()
        if 'inet' not in parts and 'inet6' not in parts:
            continue
        i = parts.index('inet') if 'inet' in parts else parts.index('inet6')
        try:
            addr = ipaddress.ip_interface(parts[i + 1]).ip
        except (IndexError, ValueError):
            continue
        if addr.is_global and str(addr) not in out:
            out.append(str(addr))
    return out


def allow_own_addresses():
    __, out, __ = run(['ip', '-o', 'addr', 'show', 'scope', 'global'], timeout=10)
    have = {i['value'] for i in allowlist_items() or []}
    added = []
    for addr in public_addresses(out):
        if addr not in have:
            cscli(['allowlists', 'add', ALLOWLIST, addr, '-d', 'this server'])
            added.append(addr)
    return added


# ---------------------------------------------------------------- хаб

def check_hub_item(kind, name):
    if kind not in HUB_KINDS:
        raise CsError(_('Неизвестный тип элемента хаба'))
    if not HUB_ITEM_RE.match(name or ''):
        raise CsError(_('Неверное имя элемента хаба: %s', name))
    return kind, name


def hub_items(kind, all_items=False):
    args = [kind, 'list'] + (['-a'] if all_items else [])
    data = cscli_json(args, timeout=60) or {}
    items = data.get(kind) or []
    return [{'name': i.get('name'), 'status': i.get('status', ''),
             'version': i.get('local_version') or i.get('version') or '',
             'description': i.get('description', '')} for i in items]


# ---------------------------------------------------------------- фоновые задачи

def _job_dir(job_id):
    if not re.match(r'^\d{8}-\d{6}-[0-9a-f]{4}$', job_id or ''):
        raise CsError(_('Неверный id задачи'))
    return os.path.join(JOBS_DIR, job_id)


def unit_active(job_id):
    __, out, __ = run(['systemctl', 'is-active', UNIT_PREFIX + job_id], timeout=10)
    return out.strip() in ('active', 'activating', 'deactivating')


def job_state(job_id):
    d = _job_dir(job_id)
    try:
        meta = json.loads(read(os.path.join(d, 'meta.json'), '{}') or '{}')
    except ValueError:
        meta = {}
    if not meta:
        raise CsError(_('Задача не найдена'))
    code = read(os.path.join(d, 'exitcode')).strip()
    if code:
        meta['status'] = 'done' if code == '0' else 'failed'
        meta['exit_code'] = int(code) if code.lstrip('-').isdigit() else code
        meta['finished'] = int(os.path.getmtime(os.path.join(d, 'exitcode')))
    elif unit_active(job_id):
        meta['status'] = 'running'
    else:
        meta['status'] = 'lost'
    return meta


def list_jobs(limit=10):
    if not os.path.isdir(JOBS_DIR):
        return []
    out = []
    for job_id in sorted(os.listdir(JOBS_DIR), reverse=True)[:limit]:
        try:
            out.append(job_state(job_id))
        except (CsError, ValueError):
            continue
    return out


def running_job():
    for j in list_jobs(5):
        if j['status'] == 'running':
            return j['id']
    return None


def start_job(kind, title):
    """Запускает cs_setup.py <kind> через systemd-run: задача переживает перезапуск панели."""
    busy = running_job()
    if busy:
        raise CsError(_('Уже выполняется задача %s', busy))
    job_id = time.strftime('%Y%m%d-%H%M%S') + '-' + secrets.token_hex(2)
    d = _job_dir(job_id)
    os.makedirs(d, mode=0o700)
    log = os.path.join(d, 'log')
    script = os.path.join(d, 'run.sh')
    py = PANEL_PYTHON if os.path.exists(PANEL_PYTHON) else 'python3'
    with open(script, 'w') as f:
        f.write('\n'.join([
            '#!/bin/bash',
            'exec >>%s 2>&1' % shlex.quote(log),
            'cd %s' % shlex.quote(PLUGIN_DIR),
            '%s -u cs_setup.py %s' % (shlex.quote(py), shlex.quote(kind)),
            'rc=$?',
            'echo',
            'echo "== exit code $rc"',
            'echo $rc > %s' % shlex.quote(os.path.join(d, 'exitcode')),
        ]) + '\n')
    write_json(os.path.join(d, 'meta.json'), {'id': job_id, 'kind': kind, 'title': title,
                                               'started': int(time.time())})
    code, out, err = run(['systemd-run', '--unit', UNIT_PREFIX + job_id, '--collect',
                          '--description', 'CrowdSec WAF: ' + kind, '/bin/bash', script], timeout=20)
    if code != 0:
        with open(log, 'a') as f:
            f.write('systemd-run: %s\n' % (err or out))
        with open(os.path.join(d, 'exitcode'), 'w') as f:
            f.write('-1\n')
        raise CsError(_('Не удалось запустить задачу: %s', (err or out).strip()))
    # старые задачи чистим, оставляем последние 20
    for old in sorted(os.listdir(JOBS_DIR), reverse=True)[20:]:
        try:
            od = _job_dir(old)
            for n in os.listdir(od):
                os.remove(os.path.join(od, n))
            os.rmdir(od)
        except (CsError, OSError):
            pass
    return job_id


def job_log(job_id, offset=0, limit=256 * 1024):
    path = os.path.join(_job_dir(job_id), 'log')
    try:
        with open(path, 'rb') as f:
            f.seek(max(0, int(offset)))
            chunk = f.read(limit)
    except (OSError, IOError):
        chunk = b''
    return chunk.decode('utf-8', 'replace'), int(offset) + len(chunk)
