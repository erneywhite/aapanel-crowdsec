# coding: utf-8
"""Блокировка по странам и автономным системам (ASN).

Подсети берутся из баз GeoLite2, которые CrowdSec уже скачал для своих парсеров (/var/lib/crowdsec/data).
Перебор базы городов занимает около минуты, поэтому список собирается в фоне (cs_geo.py build)
и кешируется; правила nftables строит cs_restrict из этого кеша. Белый список и свои сети сервера
не режутся никогда.
"""
import ipaddress
import json
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import cs_core as core  # noqa: E402
from cs_i18n import _  # noqa: E402

DATA = '/var/lib/crowdsec/data'
CITY_DB = os.path.join(DATA, 'GeoLite2-City.mmdb')
ASN_DB = os.path.join(DATA, 'GeoLite2-ASN.mmdb')
CACHE = os.path.join(core.DATA_DIR, 'geo-ranges.json')
STATUS = os.path.join(core.DATA_DIR, 'geo-status.json')
LIMIT = 60
COUNTRY_RE = re.compile(r'^[A-Z]{2}$')


def settings(s=None):
    d = {'countries': [], 'asns': []}
    d.update((core.load_settings() if s is None else s).get('geo') or {})
    return d


def check(data):
    """Коды стран ISO (две буквы) и номера ASN, без повторов и не больше LIMIT каждого."""
    countries, asns = [], []
    for v in data.get('countries') or []:
        v = str(v).strip().upper()
        if not v:
            continue
        if not COUNTRY_RE.match(v):
            raise core.CsError(_('Неверный код страны: %s', v))
        if v not in countries:
            countries.append(v)
    for v in data.get('asns') or []:
        v = str(v).strip().upper()
        if v.startswith('AS'):
            v = v[2:]
        if not v:
            continue
        if not v.isdigit() or not 0 < int(v) < 2 ** 32:
            raise core.CsError(_('Неверный номер ASN: %s', v))
        if int(v) not in asns:
            asns.append(int(v))
    if len(countries) > LIMIT or len(asns) > LIMIT:
        raise core.CsError(_('Не больше %d стран и %d ASN', LIMIT, LIMIT))
    return {'countries': countries, 'asns': asns}


def available():
    try:
        import maxminddb  # noqa: F401
    except ImportError:
        return False
    return os.path.exists(CITY_DB) and os.path.exists(ASN_DB)


def _mtime(path):
    try:
        return int(os.path.getmtime(path))
    except OSError:
        return 0


def key(cfg):
    """Чем собран кеш: выбор и версии баз. Не совпал — кеш устарел."""
    return {'countries': sorted(cfg['countries']), 'asns': sorted(cfg['asns']),
            'city': _mtime(CITY_DB) if cfg['countries'] else 0, 'asn': _mtime(ASN_DB) if cfg['asns'] else 0}


def _load(path):
    try:
        with open(path, encoding='utf-8') as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def cached(cfg=None):
    cfg = settings() if cfg is None else cfg
    data = _load(CACHE)
    if data and data.get('key') == key(cfg):
        return data
    return None


def ranges(cfg=None):
    """Подсети для nftables из актуального кеша; пока кеша нет, пусто (ничего не блокируется)."""
    cfg = settings() if cfg is None else cfg
    if not (cfg['countries'] or cfg['asns']):
        return [], []
    data = cached(cfg)
    if not data:
        return [], []
    return data['v4'], data['v6']


def stale(cfg=None):
    cfg = settings() if cfg is None else cfg
    return bool(cfg['countries'] or cfg['asns']) and available() and cached(cfg) is None


def lookup(ip):
    """Страна и ASN адреса, для проверки «не закрываю ли я себя»."""
    import maxminddb
    out = {'country': '', 'asn': 0, 'org': ''}
    try:
        with maxminddb.open_database(CITY_DB) as r:
            out['country'] = (((r.get(ip) or {}).get('country') or {}).get('iso_code') or '')
        with maxminddb.open_database(ASN_DB) as r:
            rec = r.get(ip) or {}
            out['asn'] = rec.get('autonomous_system_number') or 0
            out['org'] = rec.get('autonomous_system_organization') or ''
    except (OSError, ValueError):
        pass
    return out


def build(cfg=None):
    """Перебирает базы и сохраняет схлопнутые подсети выбранных стран и ASN."""
    import maxminddb
    cfg = settings() if cfg is None else cfg
    k = key(cfg)
    nets, orgs = [], {}
    countries, asns = set(cfg['countries']), set(cfg['asns'])
    if asns:
        with maxminddb.open_database(ASN_DB) as r:
            for net, rec in r:
                n = (rec or {}).get('autonomous_system_number')
                if n in asns:
                    nets.append(net)
                    orgs.setdefault(str(n), rec.get('autonomous_system_organization') or '')
    if countries:
        with maxminddb.open_database(CITY_DB) as r:
            for net, rec in r:
                c = (((rec or {}).get('country') or {}).get('iso_code'))
                if c in countries:
                    nets.append(net)
    v4 = [str(n) for n in ipaddress.collapse_addresses(n for n in nets if n.version == 4)]
    v6 = [str(n) for n in ipaddress.collapse_addresses(n for n in nets if n.version == 6)]
    data = {'key': k, 'v4': v4, 'v6': v6, 'orgs': orgs, 'built': int(time.time())}
    core.write_json(CACHE, data)
    return data


def status():
    st = _load(STATUS) or {}
    if st.get('running') and time.time() - st.get('started', 0) > 900:
        st['running'] = False  # сборка давно умерла, не держим окно в ожидании
    return st


def spawn_build():
    """Сборка в фоне: окно не ждёт минуту, пока перебирается база городов."""
    st = status()
    if st.get('running'):
        return
    core.write_json(STATUS, {'running': True, 'started': int(time.time())})
    py = core.PANEL_PYTHON if os.path.exists(core.PANEL_PYTHON) else sys.executable
    subprocess.Popen([py, os.path.join(HERE, 'cs_geo.py'), 'build'], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL, start_new_session=True, close_fds=True)


def run_build():
    import cs_restrict
    started = int(time.time())
    try:
        data = build()
        cs_restrict.apply()
        core.write_json(STATUS, {'running': False, 'started': started, 'finished': int(time.time()),
                                 'v4': len(data['v4']), 'v6': len(data['v6'])})
    except Exception as e:  # отчёт для окна: сборка идёт в отдельном процессе, иначе ошибку никто не увидит
        core.write_json(STATUS, {'running': False, 'started': started, 'finished': int(time.time()), 'error': str(e)[:300]})
        return 1
    return 0


def main(argv):
    if len(argv) > 1 and argv[1] == 'build':
        return run_build()
    print('usage: cs_geo.py build')
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
