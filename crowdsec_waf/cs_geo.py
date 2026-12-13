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
MAX_RANGES = 300000  # потолок схлопнутых подсетей: больше nft грузит слишком долго
UNIT = 'crowdsec-waf-geo'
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
        import maxminddb
    except ImportError:
        return False
    # перебор базы (for net, rec in reader) есть не во всех версиях модуля
    return hasattr(maxminddb.Reader, '__iter__') and os.path.exists(CITY_DB) and os.path.exists(ASN_DB)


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


def _same_choice(a, b):
    return a.get('countries') == b.get('countries') and a.get('asns') == b.get('asns')


def cached(cfg=None, fresh=True):
    """Кеш под текущий выбор. fresh=False принимает и кеш от прошлой версии баз: пока идёт пересборка,
    блокировка продолжает действовать по старым подсетям, а не пропадает."""
    cfg = settings() if cfg is None else cfg
    data = _load(CACHE)
    if not data:
        return None
    k = key(cfg)
    if data.get('key') == k or (not fresh and _same_choice(data.get('key') or {}, k)):
        return data
    return None


def ranges(cfg=None):
    """Подсети для nftables из актуального кеша; пока кеша нет, пусто (ничего не блокируется)."""
    cfg = settings() if cfg is None else cfg
    if not (cfg['countries'] or cfg['asns']):
        return [], []
    data = cached(cfg, fresh=False)
    if not data:
        return [], []
    return data['v4'], data['v6']


def stale(cfg=None):
    cfg = settings() if cfg is None else cfg
    if not (cfg['countries'] or cfg['asns']) or not available() or cached(cfg) is not None:
        return False
    # та же ошибка на тех же базах: не перезапускаем сборку каждые 5 минут
    st = status()
    return not (st.get('error') and st.get('key') == key(cfg))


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


def _add(spans, net):
    """Сеть как пара чисел [начало, конец]; соседние и вложенные сразу сливаются с последней.
    База перебирается по порядку адресов, так что список растёт медленно и не держит объекты ip_network."""
    lo, hi = int(net.network_address), int(net.broadcast_address)
    if spans and lo <= spans[-1][1] + 1 and lo >= spans[-1][0]:
        if hi > spans[-1][1]:
            spans[-1][1] = hi
    else:
        spans.append([lo, hi])


def _merge(spans, version):
    """Окончательное слияние (порядок двух баз разный) и перевод в подсети CIDR."""
    spans.sort()
    out, cur = [], None
    for lo, hi in spans:
        if cur and lo <= cur[1] + 1:
            cur[1] = max(cur[1], hi)
        else:
            if cur:
                out.append(cur)
            cur = [lo, hi]
    if cur:
        out.append(cur)
    cls = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
    nets = []
    for lo, hi in out:
        nets.extend(str(n) for n in ipaddress.summarize_address_range(cls(lo), cls(hi)))
    return nets


def build(cfg=None):
    """Перебирает базы и сохраняет схлопнутые подсети выбранных стран и ASN."""
    import maxminddb
    cfg = settings() if cfg is None else cfg
    k = key(cfg)
    spans = {4: [], 6: []}
    orgs = {}
    countries, asns = set(cfg['countries']), set(cfg['asns'])
    if asns:
        with maxminddb.open_database(ASN_DB) as r:
            for net, rec in r:
                n = (rec or {}).get('autonomous_system_number')
                if n in asns:
                    _add(spans[net.version], net)
                    orgs.setdefault(str(n), rec.get('autonomous_system_organization') or '')
    if countries:
        with maxminddb.open_database(CITY_DB) as r:
            for net, rec in r:
                c = (((rec or {}).get('country') or {}).get('iso_code'))
                if c in countries:
                    _add(spans[net.version], net)
    v4, v6 = _merge(spans[4], 4), _merge(spans[6], 6)
    if len(v4) + len(v6) > MAX_RANGES:
        raise core.CsError(_('Слишком много подсетей (%d), выберите меньше стран', len(v4) + len(v6)))
    data = {'key': k, 'v4': v4, 'v6': v6, 'orgs': orgs, 'built': int(time.time())}
    core.write_json(CACHE, data)
    return data


def running():
    code, out, __ = core.run(['systemctl', 'is-active', UNIT], 10)
    return out.strip() in ('active', 'activating')


def status():
    st = _load(STATUS) or {}
    st['running'] = running()
    return st


def spawn_build():
    """Сборка отдельной службой systemd: процесс сторожа живёт секунды, и systemd убил бы её вместе с ним.
    Имя службы одно, поэтому вторая сборка параллельно не запустится."""
    if running():
        return
    py = core.PANEL_PYTHON if os.path.exists(core.PANEL_PYTHON) else sys.executable
    core.run(['systemctl', 'reset-failed', UNIT], 10)
    code, out, err = core.run(['systemd-run', '--unit', UNIT, '--collect', '--description', 'CrowdSec WAF: GeoLite2 subnets',
                               py, os.path.join(HERE, 'cs_geo.py'), 'build'], 20)
    if code != 0:
        raise core.CsError(_('Не удалось запустить сборку подсетей: %s', (err or out).strip()[:200]))


def run_build():
    import cs_restrict
    started = int(time.time())
    # выбор могли поменять, пока шла сборка: собираем, пока кеш не совпадёт с настройками
    for __ in range(3):
        cfg = settings()
        try:
            data = build(cfg)
            cs_restrict.apply()
            core.write_json(STATUS, {'started': started, 'finished': int(time.time()), 'v4': len(data['v4']), 'v6': len(data['v6'])})
        except Exception as e:  # отчёт для окна: сборка идёт в отдельной службе, иначе ошибку никто не увидит
            core.write_json(STATUS, {'started': started, 'finished': int(time.time()), 'error': str(e)[:300], 'key': key(cfg)})
            return 1
        if cached() is not None:
            break
    return 0


def main(argv):
    if len(argv) > 1 and argv[1] == 'build':
        return run_build()
    print('usage: cs_geo.py build')
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
