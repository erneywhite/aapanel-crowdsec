# coding: utf-8
"""Сводка для вкладки «Статус», лёгкий опрос раз в несколько секунд и поиск мусора после удалённых сайтов.

Всё, что дергает cscli, кешируется в DATA_DIR: окно опрашивает сервер раз в 3 секунды, и без кеша
несколько открытых вкладок панели гоняли бы cscli десятки раз в минуту.
"""
import glob
import json
import os
import re
import shutil
import time

import cs_core as core
from cs_i18n import _

CACHE_DIR = os.path.join(core.DATA_DIR, 'cache')
DASH_TTL = 10
LIVE_TTL = 3
COMMUNITY_TTL = 30
LOG_DIR = '/www/wwwlogs'
VHOST_ROOT = '/www/server/panel/vhost'
EXT_DIR = '/www/server/panel/vhost/nginx/extension'
STALE_DAYS = 7


def _cached(name, ttl, build):
    """Результат build() из файла кеша, если он свежее ttl секунд."""
    path = os.path.join(CACHE_DIR, name + '.json')
    try:
        if time.time() - os.path.getmtime(path) < ttl:
            with open(path, encoding='utf-8') as f:
                return json.load(f)
    except (OSError, ValueError):
        pass
    data = build()
    try:
        os.makedirs(CACHE_DIR, mode=0o700, exist_ok=True)
        core.write_json(path, data)
    except OSError:
        pass
    return data


def drop_cache():
    """После действий в окне (бан, разбан) счётчики должны обновиться сразу, а не через TTL."""
    for path in glob.glob(os.path.join(CACHE_DIR, '*.json')):
        try:
            os.remove(path)
        except OSError:
            pass


# ---------------------------------------------------------------- сводка дня

def alert_kind(a):
    k = a.get('kind')
    return 'waf' if k == 'waf' else 'manual' if k == 'cscli' else 'logs'


def alert_site(a, site_logs, host_sites):
    """Сайт атаки: по файлу лога (сценарии по логам) или по Host (AppSec)."""
    for ev in a.get('events') or []:
        meta = {m.get('key'): m.get('value') for m in ev.get('meta') or [] if m.get('key')}
        path = meta.get('datasource_path')
        if path and site_logs.get(path):
            return site_logs[path]
        host = (meta.get('target_fqdn') or meta.get('target_host') or '').lower()
        if host and host_sites.get(host):
            return host_sites[host]
    return ''


def summarize(alerts, now, site_logs=None, host_sites=None, hours=24):
    """Атаки по часам, топы сценариев, стран и сайтов из списка алертов cscli."""
    site_logs, host_sites = site_logs or {}, host_sites or {}
    start = now - now % 3600 - (hours - 1) * 3600
    series = {start + i * 3600: {'waf': 0, 'logs': 0, 'manual': 0} for i in range(hours)}
    totals = {'alerts': 0, 'waf': 0, 'logs': 0, 'manual': 0, 'with_ban': 0}
    scenarios, countries, sites, ips = {}, {}, {}, set()
    for a in alerts or []:
        ts = parse_ts(a.get('created_at'))
        if ts < start:
            continue
        k = alert_kind(a)
        hour = ts - ts % 3600
        if hour in series:
            series[hour][k] += 1
        totals['alerts'] += 1
        totals[k] += 1
        if a.get('decisions'):
            totals['with_ban'] += 1
        src = a.get('source') or {}
        if src.get('ip'):
            ips.add(src['ip'])
        sc = a.get('scenario') or ''
        scenarios[sc] = scenarios.get(sc, 0) + 1
        if src.get('cn'):
            countries[src['cn']] = countries.get(src['cn'], 0) + 1
        site = alert_site(a, site_logs, host_sites)
        if site:
            sites[site] = sites.get(site, 0) + 1
    totals['ips'] = len(ips)

    def top(d, n):
        return [{'key': k, 'n': v} for k, v in sorted(d.items(), key=lambda x: (-x[1], x[0]))[:n]]
    return {'start': start, 'step': 3600,
            'series': [dict(v, t=t) for t, v in sorted(series.items())],
            'totals': totals, 'scenarios': top(scenarios, 5), 'countries': top(countries, 6), 'sites': sites}


def parse_ts(s):
    import calendar
    m = re.match(r'^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)', s or '')
    if not m:
        return 0
    return calendar.timegm(tuple(int(x) for x in m.groups()))  # cscli отдаёт время в UTC (…Z)


def site_maps():
    import cs_rules
    logs, domains = cs_rules.site_maps()
    hosts = {}
    for site, doms in domains.items():
        for d in doms:
            hosts.setdefault(d.lower(), site)
    return logs, hosts


def dashboard():
    def build():
        alerts = core.cscli_json(['alerts', 'list', '--since', '24h', '-l', '0'], 60) or []
        logs, hosts = site_maps()
        return summarize(alerts, int(time.time()), logs, hosts)
    return _cached('dashboard', DASH_TTL, build)


# ---------------------------------------------------------------- лёгкий опрос

def community_count():
    def build():
        try:
            counts = core.decision_counts(core.cscli_json(['metrics', 'show', 'decisions'], 30))
        except core.CsError:
            counts = {}
        return {'n': counts.get('CAPI', 0) + counts.get('lists', 0)}
    return _cached('community', COMMUNITY_TTL, build)['n']


def live():
    def build():
        data = {'at': int(time.time()), 'service': core.service_state('crowdsec') if core.installed() else 'absent',
                'local_bans': None, 'alerts_24h': None, 'last_alert': None}
        if data['service'] == 'active':
            try:
                data['local_bans'] = len(core.flatten_decisions(core.cscli_json(['decisions', 'list'], 30)))
                last = core.cscli_json(['alerts', 'list', '-l', '1'], 30) or []
                data['last_alert'] = last[0].get('id') if last else None
                data['alerts_24h'] = dashboard()['totals']['alerts']
                data['community'] = community_count()
            except core.CsError:
                pass
        return data
    data = _cached('live', LIVE_TTL, build)
    jobs = core.list_jobs(1)
    data['job'] = jobs[0] if jobs else None
    return data


# ---------------------------------------------------------------- уборка

NGINX_CONF_DIR = '/www/server/nginx/conf'


def _vhost_texts():
    """Все конфиги, которые могут ссылаться на логи: сайты любых веб-серверов панели и сам nginx
    (nginx_error.log и tcp-*.log прописаны в nginx.conf, а не в конфигах сайтов)."""
    texts = []
    for pattern in (os.path.join(VHOST_ROOT, '**', '*.conf'), os.path.join(NGINX_CONF_DIR, '**', '*.conf')):
        for path in glob.glob(pattern, recursive=True):
            texts.append(core.read(path))
    return '\n'.join(texts)


def find_orphans(now=None):
    """Папки extension/<сайт>, которые не подключает ни один конфиг сайта, и логи в /www/wwwlogs,
    на которые не ссылается ни один конфиг и которые не менялись STALE_DAYS дней."""
    now = now or time.time()
    vhosts = _vhost_texts()
    out = {'extensions': [], 'logs': []}
    try:
        names = sorted(os.listdir(EXT_DIR))
    except OSError:
        names = []
    for n in names:
        path = os.path.join(EXT_DIR, n)
        if os.path.isdir(path) and ('/extension/%s/' % n) not in vhosts:
            out['extensions'].append({'name': n, 'files': len(os.listdir(path))})
    referenced = {os.path.basename(x) for x in re.findall(r'(/www/wwwlogs/[^\s;"\']+)', vhosts)}
    try:
        logs = sorted(os.listdir(LOG_DIR))
    except OSError:
        logs = []
    for n in logs:
        path = os.path.join(LOG_DIR, n)
        if not os.path.isfile(path):
            continue
        base = re.sub(r'(\.\d+)?(\.gz)?$', '', n)  # site.log.1, site.log.2.gz -> site.log
        if n in referenced or base in referenced:
            continue
        try:
            st = os.stat(path)
        except OSError:
            continue
        if now - st.st_mtime < STALE_DAYS * 86400:
            continue
        out['logs'].append({'name': n, 'size': st.st_size, 'mtime': int(st.st_mtime)})
    return out


SAFE_NAME = re.compile(r'^[A-Za-z0-9_.@+-]{1,200}$')


def remove_orphans(extensions, logs):
    """Удаляет только то, что find_orphans прямо сейчас считает мусором: список из окна не доверяем."""
    current = find_orphans()
    ok_ext = {e['name'] for e in current['extensions']}
    ok_logs = {l['name'] for l in current['logs']}
    # сначала проверяем весь список, потом удаляем: ошибка посередине не должна оставить полдела
    for n in extensions:
        if not SAFE_NAME.match(n or '') or n in ('.', '..') or n not in ok_ext:
            raise core.CsError(_('Нельзя удалить: %s', n))
    for n in logs:
        if not SAFE_NAME.match(n or '') or n not in ok_logs:
            raise core.CsError(_('Нельзя удалить: %s', n))
    removed, freed = 0, 0
    for n in extensions:
        shutil.rmtree(os.path.join(EXT_DIR, n))
        removed += 1
    for n in logs:
        path = os.path.join(LOG_DIR, n)
        freed += os.path.getsize(path)
        os.remove(path)
        removed += 1
    return removed, freed
