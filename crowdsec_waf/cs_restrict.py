# coding: utf-8
"""Служебные порты только для белого списка: phpMyAdmin, FTP, панель и т. п.

Своя таблица nftables `inet csw_restrict` (приоритет -5, раньше ufw): на выбранные порты пропускаются
только адреса из белого списка CrowdSec, внутренние сети и сам сервер, остальные получают DROP.
Таблица пересобирается целиком при каждом изменении (nft -f, атомарно, с проверкой nft -c) и
восстанавливается при загрузке службой crowdsec-waf-restrict.

Порты Docker идут через forward, мимо input: их закрывает отдельная цепочка forward по исходному порту из conntrack.
"""
import hashlib
import ipaddress
import json
import os
import re
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import cs_core as core  # noqa: E402
from cs_i18n import _  # noqa: E402

TABLE = 'csw_restrict'
GEO_TABLE = 'csw_geo'  # отдельно: десятки тысяч подсетей не должны тормозить и ронять правила портов
UNIT = 'crowdsec-waf-restrict'
UNIT_DIR = '/etc/systemd/system'
PANEL_PORT_FILE = '/www/server/panel/data/port.pl'
# Всегда пропускаем только loopback и link-local. Частные сети берутся из своих интерфейсов (Docker, VPN,
# локальная сеть сервера), а не все подряд: у части хостеров приватная сеть общая с чужими серверами.
ALWAYS4 = ['127.0.0.0/8']
ALWAYS6 = ['::1/128', 'fe80::/10']
ALLOW_CACHE = os.path.join(core.DATA_DIR, 'restrict-allowlist.json')
STATE_FILE = os.path.join(core.DATA_DIR, 'restrict-state.json')
# порты сайтов закрывать здесь нельзя: так пропадут все сайты; для них есть защита по сайтам
FORBIDDEN = {80, 443}

KNOWN = {20: 'FTP data', 21: 'FTP', 22: 'SSH', 25: 'SMTP', 110: 'POP3', 143: 'IMAP', 465: 'SMTPS', 587: 'SMTP submission',
         887: 'phpMyAdmin', 888: 'phpMyAdmin / aaPanel default site', 993: 'IMAPS', 995: 'POP3S', 2021: 'FTP (pure-ftpd)',
         3306: 'MySQL', 33060: 'MySQL X', 5432: 'PostgreSQL', 6379: 'Redis', 8888: 'aaPanel', 7800: 'aaPanel'}


def settings():
    """ports: только белый список; closed: закрыто для всех, кроме внутренних сетей и самого сервера."""
    d = {'ports': [], 'closed': []}
    d.update(core.load_settings().get('restrict') or {})
    return d


def wanted(st=None):
    """Нужна ли таблица: есть закрытые порты или блокировка по странам и ASN."""
    import cs_geo
    st = settings() if st is None else st
    geo = cs_geo.settings()
    return bool(st['ports'] or st['closed'] or geo['countries'] or geo['asns'])


def port_range(p):
    """22 -> (22, 22); '39000-40000' -> (39000, 40000)."""
    if isinstance(p, int):
        return p, p
    a, __, b = str(p).partition('-')
    return int(a), int(b or a)


def touches(p, ports):
    lo, hi = port_range(p)
    return [x for x in ports if lo <= x <= hi]


def critical_in(ports):
    """Критичные порты (SSH, панель), которые попадают в список номеров и диапазонов."""
    crit = critical_ports()
    return sorted({c for p in ports for c in touches(p, crit)})


def set_state(st, port, state):
    """Новые списки (ports, closed) после смены состояния одного порта или диапазона."""
    key = port_range(port)
    ports = [p for p in st['ports'] if port_range(p) != key]
    closed = [p for p in st['closed'] if port_range(p) != key]
    if state == 'allow':
        ports.append(port)
    elif state == 'closed':
        closed.append(port)
    return check_ports(ports), check_ports(closed)


def panel_port():
    try:
        return int(core.read(PANEL_PORT_FILE).strip())
    except ValueError:
        return None


def critical_ports():
    """Закрыв их не с того адреса, можно потерять доступ к серверу: SSH (его настоящие порты) и панель."""
    try:
        import cs_services
        ports = set(cs_services.ssh_ports())
    except Exception:
        ports = {22}
    ports.add(22)
    p = panel_port()
    if p:
        ports.add(p)
    return ports


def check_ports(ports):
    """Номера и диапазоны «a-b». Возвращает отсортированный список int и строк диапазонов."""
    out = []
    for p in ports:
        m = re.match(r'^\s*(\d{1,5})(?:\s*[-:]\s*(\d{1,5}))?\s*$', str(p))
        if not m:
            raise core.CsError(_('Неверный порт: %s', p))
        lo, hi = int(m.group(1)), int(m.group(2) or m.group(1))
        if not (1 <= lo <= hi <= 65535):
            raise core.CsError(_('Неверный порт: %s', p))
        if any(lo <= f <= hi for f in FORBIDDEN):
            raise core.CsError(_('Порт %d обслуживает сайты, его здесь не закрыть: включайте защиту сайтов', [f for f in FORBIDDEN if lo <= f <= hi][0]))
        v = lo if lo == hi else '%d-%d' % (lo, hi)
        if v not in out:
            out.append(v)
    return sorted(out, key=lambda x: port_range(x))[:64]


def covered(ip, entries):
    """Попадает ли адрес в список IP и подсетей."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for e in entries:
        try:
            if a in ipaddress.ip_network(e, strict=False):
                return True
        except ValueError:
            continue
    return False


def own_networks(ip_output):
    """Свои адреса из `ip -o addr show`: частные сети интерфейсов целиком (Docker, VPN, локалка),
    публичные адреса по одному, без соседей по подсети хостера."""
    out = []
    for line in ip_output.splitlines():
        parts = line.split()
        for fam in ('inet', 'inet6'):
            if fam in parts:
                try:
                    iface = ipaddress.ip_interface(parts[parts.index(fam) + 1])
                except (IndexError, ValueError):
                    continue
                net = str(iface.ip) + ('/32' if iface.version == 4 else '/128') if iface.ip.is_global else str(iface.network)
                if net not in out:
                    out.append(net)
    return out


def current_allowlist():
    """Белый список для правил портов. Если cscli не ответил (CrowdSec ещё не поднялся после перезагрузки),
    берём последний удачно прочитанный, а не пустой: пустой закрыл бы SSH и панель от самого админа.
    None — списка нет ни свежего, ни сохранённого."""
    items = core.allowlist_items() if core.installed() else None
    if items is not None:
        values = [i['value'] for i in items]
        try:
            core.write_json(ALLOW_CACHE, values)
        except OSError:
            pass
        return values
    try:
        with open(ALLOW_CACHE, encoding='utf-8') as f:
            data = json.load(f)
        return data if isinstance(data, list) else None
    except (OSError, ValueError):
        return None


def allow_entries(allowlist, own):
    v4, v6 = list(ALWAYS4), list(ALWAYS6)
    for e in list(allowlist) + list(own):
        try:
            net = ipaddress.ip_network(e, strict=False)
        except ValueError:
            continue
        (v4 if net.version == 4 else v6).append(str(net))
    return v4, v6


def _set(name, typ, items):
    """Набор nftables; пустой набор объявляется без elements (пустой список nft не принимает)."""
    body = 'type %s; flags interval; auto-merge;' % typ
    if items:
        body += ' elements = { %s }' % ', '.join(str(i) for i in items)
    return '    set %s { %s }' % (name, body)


def render(ports, v4, v6, closed=(), int4=None, int6=None):
    """Скрипт для nft -f: таблица создаётся, очищается и описывается заново одним проходом.
    ports — только белый список (allow4/allow6), closed — только внутренние сети и сам сервер (int4/int6)."""
    int4 = v4 if int4 is None else int4
    int6 = v6 if int6 is None else int6
    # add + delete + описание в одном nft -f идут одной транзакцией: окна без правил нет,
    # а наборы пересоздаются с новыми флагами (flush table их не удаляет)
    lines = ['add table inet %s' % TABLE, 'delete table inet %s' % TABLE, 'table inet %s {' % TABLE,
             _set('allow4', 'ipv4_addr', v4), _set('allow6', 'ipv6_addr', v6),
             _set('int4', 'ipv4_addr', int4), _set('int6', 'ipv6_addr', int6),
             _set('ports', 'inet_service', ports), _set('closed', 'inet_service', closed),
             '    chain input {', '        type filter hook input priority -5; policy accept;']
    for setname, a4, a6 in (('closed', 'int4', 'int6'), ('ports', 'allow4', 'allow6')):
        for proto in ('tcp', 'udp'):
            # только новые соединения: ответы на исходящие соединения сервера приходят на эфемерные порты,
            # и закрытый диапазон (пассивный FTP) иначе резал бы apt, DNS и прочее
            lines.append('        ct state new %s dport @%s ip saddr != @%s counter drop' % (proto, setname, a4))
            lines.append('        ct state new %s dport @%s ip6 saddr != @%s counter drop' % (proto, setname, a6))
    lines.append('    }')
    # Порты Docker идут мимо input: Docker делает DNAT в адрес контейнера, и пакет проходит через forward.
    # Исходный порт остаётся в conntrack (ct original proto-dst). Ответы контейнера приходят с его
    # внутреннего адреса, который в наборах разрешённых, поэтому режутся только чужие входящие.
    lines += ['    chain forward {', '        type filter hook forward priority -5; policy accept;']
    for setname, a4, a6 in (('closed', 'int4', 'int6'), ('ports', 'allow4', 'allow6')):
        lines.append('        ct state new meta l4proto { tcp, udp } ct status dnat ct original proto-dst @%s ip saddr != @%s counter drop' % (setname, a4))
        lines.append('        ct state new meta l4proto { tcp, udp } ct status dnat ct original proto-dst @%s ip6 saddr != @%s counter drop' % (setname, a6))
    lines += ['    }', '}', '']
    return '\n'.join(lines)


def render_geo(geo4, geo6, v4, v6):
    """Таблица стран и ASN. v4/v6 — исключения: белый список, свои сети, Cloudflare и свои прокси (их адреса
    на уровне IP чужие, страну посетителя за ними здесь не узнать). Подсети уже схлопнуты, auto-merge не нужен."""
    def gset(name, typ, items):
        body = 'type %s; flags interval;' % typ
        if items:
            body += ' elements = { %s }' % ', '.join(str(i) for i in items)
        return '    set %s { %s }' % (name, body)
    lines = ['add table inet %s' % GEO_TABLE, 'delete table inet %s' % GEO_TABLE, 'table inet %s {' % GEO_TABLE,
             _set('skip4', 'ipv4_addr', v4), _set('skip6', 'ipv6_addr', v6),
             gset('geo4', 'ipv4_addr', geo4), gset('geo6', 'ipv6_addr', geo6),
             '    chain input {', '        type filter hook input priority -5; policy accept;',
             '        ct state new ip saddr @geo4 ip saddr != @skip4 counter drop',
             '        ct state new ip6 saddr @geo6 ip6 saddr != @skip6 counter drop', '    }',
             '    chain forward {', '        type filter hook forward priority -5; policy accept;',
             '        ct state new ct status dnat ip saddr @geo4 ip saddr != @skip4 counter drop',
             '        ct state new ct status dnat ip6 saddr @geo6 ip6 saddr != @skip6 counter drop', '    }', '}', '']
    return '\n'.join(lines)


def _nft_load(text, timeout):
    fd, path = tempfile.mkstemp(prefix='csw-nft-', suffix='.nft')
    try:
        with os.fdopen(fd, 'w') as f:
            f.write(text)
        code, o, e = core.run(['nft', '-c', '-f', path], timeout)
        if code != 0:
            raise core.CsError(_('nftables не принял правила: %s', (e or o).strip()[-300:]))
        code, o, e = core.run(['nft', '-f', path], timeout)
        if code != 0:
            raise core.CsError(_('nftables не применил правила: %s', (e or o).strip()[-300:]))
    finally:
        os.remove(path)


def proxy_sources():
    """Адреса прокси из настройки «настоящий IP»: Cloudflare и свои."""
    import cs_nginx
    cfg = cs_nginx.real_ip_settings()
    return (list(cfg.get('cf_ranges') or cs_nginx.CF_RANGES) if cfg.get('cloudflare') else []) + list(cfg.get('proxies') or [])


def dropped():
    """Сколько пакетов отброшено правилами с момента их последней сборки."""
    # только цепочки: в выводе таблицы были бы все элементы наборов (nft -t есть не во всех версиях)
    total, found = 0, False
    for chain in ('input', 'forward'):
        code, out, __ = core.run(['nft', 'list', 'chain', 'inet', TABLE, chain], 20)
        if code == 0:
            found = True
            total += sum(int(x) for x in re.findall(r'counter packets (\d+)', out))
    return total if found else None


def _load_state():
    try:
        with open(STATE_FILE, encoding='utf-8') as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def needs_rebuild():
    """Таблица собрана со «своими сетями», которых уже нет или стало больше (Docker и VPN поднялись после
    загрузки, новый compose-проект), или без белого списка (CrowdSec ещё не отвечал): пора пересобрать."""
    try:
        with open(STATE_FILE, encoding='utf-8') as f:
            state = json.load(f)
    except (OSError, ValueError):
        return True
    if state.get('degraded') and current_allowlist() is not None:
        return True
    __, out, __ = core.run(['ip', '-o', 'addr', 'show'], 10)
    return sorted(own_networks(out)) != state.get('nets')


def table_exists(table=TABLE):
    code, out, __ = core.run(['nft', 'list', 'tables'], 20)
    return code == 0 and ('table inet %s' % table) in out.splitlines()


def remove(table=None):
    for t in ([table] if table else [TABLE, GEO_TABLE]):
        if table_exists(t):
            core.run(['nft', 'delete', 'table', 'inet', t], 20)


def apply(ports=None, closed=None):
    """Пересобирает таблицы по настройкам и текущему белому списку: порты и страны. Пустая таблица убирается."""
    import cs_geo
    st = settings()
    ports = st['ports'] if ports is None else ports
    closed = st['closed'] if closed is None else closed
    geo4, geo6 = cs_geo.ranges()
    if not ports and not closed and not geo4 and not geo6:
        remove()
        return
    allow = current_allowlist()
    degraded = allow is None
    if allow is None:
        # белого списка нет совсем: критичные порты не трогаем, а страны не режем вовсе, чтобы не закрыть админа
        allow = []
        crit = critical_ports()
        ports = [p for p in ports if not any(port_range(p)[0] <= c <= port_range(p)[1] for c in crit)]
        geo4, geo6 = [], []
    __, out, __ = core.run(['ip', '-o', 'addr', 'show'], 10)
    own = own_networks(out)
    state = {'nets': sorted(own), 'degraded': degraded}
    v4, v6 = allow_entries(allow, own)
    if ports or closed:
        int4, int6 = allow_entries([], own)
        _nft_load(render(ports, v4, v6, closed, int4, int6), 30)
    else:
        remove(TABLE)
    if geo4 or geo6:
        s4, s6 = allow_entries(allow + proxy_sources(), own)
        text = render_geo(geo4, geo6, s4, s6)
        digest = hashlib.sha1(text.encode()).hexdigest()
        # тот же набор уже загружен: не перегружаем сотни тысяч подсетей на каждую правку белого списка
        if digest != _load_state().get('geo_hash') or not table_exists(GEO_TABLE):
            _nft_load(text, 180)
        state['geo_hash'] = digest
    else:
        remove(GEO_TABLE)
    try:
        core.write_json(STATE_FILE, state)
    except OSError:
        pass


def listening():
    """Порты, которые слушают не только loopback: номер, протокол, процессы, известное имя."""
    crit = critical_ports()  # внутри sshd -T: считаем один раз, а не на каждый порт
    code, out, __ = core.run(['ss', '-ltnupH'], 20)
    ports = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        proto, local = parts[0], parts[4]
        m = re.match(r'^(.*):(\d+)$', local)
        if not m:
            continue
        host, port = m.group(1).strip('[]'), int(m.group(2))
        if host.startswith('127.') or host in ('::1', '::ffff:127.0.0.1') or host.startswith('::ffff:127.'):
            continue
        procs = re.findall(r'\("([^"]+)"', line)
        x = ports.setdefault(port, {'port': port, 'proto': set(), 'procs': set(), 'binds': set()})
        x['proto'].add('udp' if proto.startswith('udp') else 'tcp')
        x['procs'].update(procs)
        x['binds'].add(host or '*')
    pp = panel_port()
    out = []
    for p in sorted(ports):
        x = ports[p]
        name = 'aaPanel' if p == pp else KNOWN.get(p, '')
        docker = 'docker-proxy' in x['procs']
        out.append({'port': p, 'proto': sorted(x['proto']), 'procs': sorted(x['procs']), 'name': name,
                    'binds': sorted(x['binds']), 'docker': docker, 'forbidden': p in FORBIDDEN, 'critical': p in crit})
    return out


def range_name(lo, hi):
    """Диапазон пассивных портов pure-ftpd из его конфига aaPanel."""
    try:
        with open('/www/server/pure-ftpd/etc/pure-ftpd.conf') as f:
            m = re.search(r'^PassivePortRange\s+(\d+)\s+(\d+)', f.read(), re.M)
        if m and (int(m.group(1)), int(m.group(2))) == (lo, hi):
            return 'FTP passive'
    except OSError:
        pass
    return ''


def parse_ufw(text):
    """Строки `ufw status`: {'22': [{'action': 'ALLOW', 'from': 'Anywhere', 'proto': 'tcp'}], '39000-40000': [...]}."""
    rules = {}
    for line in text.splitlines():
        if re.search(r'\b(ALLOW|DENY|REJECT|LIMIT) OUT\b', line):
            continue  # исходящие правила к открытым наружу портам отношения не имеют
        m = re.match(r'^(\d{1,5}(?::\d{1,5})?)(?:/(tcp|udp))?(\s+\(v6\))?\s+(ALLOW|DENY|REJECT|LIMIT)(?: IN)?\s+(.+?)\s*$', line)
        if not m:
            continue
        key = m.group(1).replace(':', '-')
        src = m.group(5).replace(' (v6)', '').strip()
        item = {'action': m.group(4), 'from': src, 'proto': m.group(2) or 'tcp/udp'}
        if item not in rules.setdefault(key, []):
            rules[key].append(item)
    return rules


def parse_docker(text):
    """`docker ps --format '{{.Names}}|{{.Ports}}'`: {порт: [{'name', 'proto', 'bind'}]}."""
    out = {}
    for line in text.splitlines():
        name, __, ports = line.partition('|')
        for m in re.finditer(r'\[?([0-9a-fA-F.:]*)\]?:(\d+)->(\d+)/(tcp|udp)', ports):
            item = {'name': name.strip(), 'proto': m.group(4), 'bind': m.group(1) or '*'}
            lst = out.setdefault(int(m.group(2)), [])
            if not any(i['name'] == item['name'] and i['proto'] == item['proto'] for i in lst):
                lst.append(item)
    return out


def overview():
    """Сводка открытых портов: сокеты, правила ufw и публикации Docker в одной таблице."""
    crit = critical_ports()  # внутри sshd -T: считаем один раз, а не на каждый порт
    rows = {}
    for x in listening():
        rows[str(x['port'])] = dict(x, ufw=[], containers=[])
    __, ufw_out, __ = core.run(['ufw', 'status'], 20)
    for key, rules in parse_ufw(ufw_out).items():
        lo, hi = port_range(key)
        r = rows.get(key)
        if r is None:
            r = rows[key] = {'port': key if lo != hi else lo, 'proto': sorted({u['proto'] for u in rules}), 'procs': [], 'name': KNOWN.get(lo, '') if lo == hi else range_name(lo, hi),
                             'binds': [], 'docker': False, 'forbidden': any(lo <= f <= hi for f in FORBIDDEN),
                             'critical': any(lo <= c <= hi for c in crit), 'containers': []}
        r['ufw'] = rules
    code, dk, __ = core.run(['docker', 'ps', '--format', '{{.Names}}|{{.Ports}}'], 20)
    if code == 0:
        for port, items in parse_docker(dk).items():
            r = rows.get(str(port))
            if r is None:
                r = rows[str(port)] = {'port': port, 'proto': sorted({i['proto'] for i in items}), 'procs': [], 'name': '', 'binds': [],
                                       'docker': True, 'forbidden': False, 'critical': False, 'ufw': []}
            r['containers'] = items
            r['docker'] = True
            # контейнер только на localhost наружу не виден
            r['local_only'] = all(i['bind'] in ('127.0.0.1', '::1') for i in items)
    st = settings()
    for key, r in rows.items():
        r.setdefault('ufw', [])
        r.setdefault('containers', [])
        # сокет без процесса (WireGuard в ядре) тоже слушает
        r['listening'] = bool(r.get('procs')) or bool(r.get('containers')) or bool(r.get('binds'))
        lo, hi = port_range(key)
        r['state'] = 'closed' if any(port_range(p) == (lo, hi) for p in st['closed']) else \
            'allow' if any(port_range(p) == (lo, hi) for p in st['ports']) else 'open'
    return sorted(rows.values(), key=lambda r: port_range(r['port']))


# ---------------------------------------------------------------- служба для загрузки

def render_service(python, plugin_dir):
    return '''[Unit]
Description=CrowdSec WAF for aaPanel: restore service port restrictions (nftables)
After=network-online.target crowdsec.service docker.service
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=%s %s/cs_restrict.py apply

[Install]
WantedBy=multi-user.target
''' % (python, plugin_dir)


def ensure_unit(enabled):
    path = os.path.join(UNIT_DIR, UNIT + '.service')
    if not enabled:
        if os.path.exists(path):
            core.run(['systemctl', 'disable', UNIT], 30)
            os.remove(path)
            core.run(['systemctl', 'daemon-reload'], 60)
        return
    py = core.PANEL_PYTHON if os.path.exists(core.PANEL_PYTHON) else '/usr/bin/python3'
    text = render_service(py, core.PLUGIN_DIR)
    if core.read(path) != text:
        core.write_atomic(path, text)
        core.run(['systemctl', 'daemon-reload'], 60)
    core.run(['systemctl', 'enable', UNIT], 30)
    core.run(['systemctl', 'start', UNIT], 60)  # чтобы служба показывала active, а не inactive до перезагрузки


def main(argv):
    if len(argv) > 1 and argv[1] == 'apply':  # служба при загрузке
        apply()
        return 0
    if len(argv) > 1 and argv[1] == 'remove':
        remove()
        return 0
    if len(argv) > 1 and argv[1] == 'off':
        # аварийный выход, если закрыл доступ себе: снимает таблицу и забывает порты, чтобы сторож и
        # служба загрузки не вернули правила обратно
        remove()
        settings = core.load_settings()
        settings['restrict'] = {'ports': [], 'closed': []}
        settings['geo'] = {'countries': [], 'asns': []}
        core.save_settings(settings)
        ensure_unit(False)
        print('port rules removed, all ports are back to ufw')
        return 0
    print('usage: cs_restrict.py apply|remove|off')
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
