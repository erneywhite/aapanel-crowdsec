# coding: utf-8
"""Служебные порты только для белого списка: phpMyAdmin, FTP, панель и т. п.

Своя таблица nftables `inet csw_restrict` (приоритет -5, раньше ufw): на выбранные порты пропускаются
только адреса из белого списка CrowdSec, внутренние сети и сам сервер, остальные получают DROP.
Таблица пересобирается целиком при каждом изменении (nft -f, атомарно, с проверкой nft -c) и
восстанавливается при загрузке службой crowdsec-waf-restrict.

Порты Docker (docker-proxy) так не закрыть: Docker пропускает их через forward, мимо input.
"""
import ipaddress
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
UNIT = 'crowdsec-waf-restrict'
UNIT_DIR = '/etc/systemd/system'
PANEL_PORT_FILE = '/www/server/panel/data/port.pl'
ALWAYS4 = ['127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10']
ALWAYS6 = ['::1/128', 'fc00::/7', 'fe80::/10']
# порты сайтов закрывать здесь нельзя: так пропадут все сайты; для них есть защита по сайтам
FORBIDDEN = {80, 443}

KNOWN = {20: 'FTP data', 21: 'FTP', 22: 'SSH', 25: 'SMTP', 110: 'POP3', 143: 'IMAP', 465: 'SMTPS', 587: 'SMTP submission',
         887: 'phpMyAdmin', 888: 'phpMyAdmin / aaPanel default site', 993: 'IMAPS', 995: 'POP3S', 2021: 'FTP (pure-ftpd)',
         3306: 'MySQL', 33060: 'MySQL X', 5432: 'PostgreSQL', 6379: 'Redis', 8888: 'aaPanel', 7800: 'aaPanel'}


def settings():
    d = {'ports': []}
    d.update(core.load_settings().get('restrict') or {})
    return d


def panel_port():
    try:
        return int(core.read(PANEL_PORT_FILE).strip())
    except ValueError:
        return None


def critical_ports():
    """Закрыв их не с того адреса, можно потерять доступ к серверу."""
    ports = {22}
    p = panel_port()
    if p:
        ports.add(p)
    return ports


def check_ports(ports):
    out = []
    for p in ports:
        try:
            p = int(p)
        except (TypeError, ValueError):
            raise core.CsError(_('Неверный порт: %s', p))
        if not 1 <= p <= 65535:
            raise core.CsError(_('Неверный порт: %s', p))
        if p in FORBIDDEN:
            raise core.CsError(_('Порт %d обслуживает сайты, его здесь не закрыть: включайте защиту сайтов', p))
        if p not in out:
            out.append(p)
    return sorted(out)[:64]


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


def allow_entries(allowlist, own):
    v4, v6 = list(ALWAYS4), list(ALWAYS6)
    for e in list(allowlist) + list(own):
        try:
            net = ipaddress.ip_network(e, strict=False)
        except ValueError:
            continue
        (v4 if net.version == 4 else v6).append(str(net))
    return v4, v6


def render(ports, v4, v6):
    """Скрипт для nft -f: таблица создаётся, очищается и описывается заново одним проходом."""
    plist = ', '.join(str(p) for p in ports)
    return '\n'.join([
        'add table inet %s' % TABLE,
        'flush table inet %s' % TABLE,
        'table inet %s {' % TABLE,
        '    set allow4 { type ipv4_addr; flags interval; auto-merge; elements = { %s } }' % ', '.join(v4),
        '    set allow6 { type ipv6_addr; flags interval; auto-merge; elements = { %s } }' % ', '.join(v6),
        '    set ports { type inet_service; elements = { %s } }' % plist,
        '    chain input {',
        '        type filter hook input priority -5; policy accept;',
        '        tcp dport @ports ip saddr != @allow4 counter drop',
        '        tcp dport @ports ip6 saddr != @allow6 counter drop',
        '        udp dport @ports ip saddr != @allow4 counter drop',
        '        udp dport @ports ip6 saddr != @allow6 counter drop',
        '    }',
        '}',
        '',
    ])


def dropped():
    """Сколько пакетов отброшено правилами с момента их последней сборки."""
    code, out, __ = core.run(['nft', 'list', 'table', 'inet', TABLE], 20)
    if code != 0:
        return None
    return sum(int(x) for x in re.findall(r'counter packets (\d+)', out))


def table_exists():
    code, __, __ = core.run(['nft', 'list', 'table', 'inet', TABLE], 20)
    return code == 0


def remove():
    if table_exists():
        core.run(['nft', 'delete', 'table', 'inet', TABLE], 20)


def apply(ports=None):
    """Пересобирает таблицу по настройкам и текущему белому списку. Без портов таблицы нет."""
    ports = settings()['ports'] if ports is None else ports
    if not ports:
        remove()
        return
    allow = [i['value'] for i in core.allowlist_items() or []] if core.installed() else []
    __, out, __ = core.run(['ip', '-o', 'addr', 'show', 'scope', 'global'], 10)
    v4, v6 = allow_entries(allow, core.public_addresses(out))
    text = render(ports, v4, v6)
    fd, path = tempfile.mkstemp(prefix='csw-nft-', suffix='.nft')
    try:
        with os.fdopen(fd, 'w') as f:
            f.write(text)
        code, o, e = core.run(['nft', '-c', '-f', path], 30)
        if code != 0:
            raise core.CsError(_('nftables не принял правила: %s', (e or o).strip()[-300:]))
        code, o, e = core.run(['nft', '-f', path], 30)
        if code != 0:
            raise core.CsError(_('nftables не применил правила: %s', (e or o).strip()[-300:]))
    finally:
        os.remove(path)


def listening():
    """Порты, которые слушают не только loopback: номер, протокол, процессы, известное имя."""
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
        x = ports.setdefault(port, {'port': port, 'proto': set(), 'procs': set()})
        x['proto'].add('udp' if proto.startswith('udp') else 'tcp')
        x['procs'].update(procs)
    pp = panel_port()
    out = []
    for p in sorted(ports):
        x = ports[p]
        name = 'aaPanel' if p == pp else KNOWN.get(p, '')
        docker = 'docker-proxy' in x['procs']
        out.append({'port': p, 'proto': sorted(x['proto']), 'procs': sorted(x['procs']), 'name': name,
                    'docker': docker, 'forbidden': p in FORBIDDEN, 'critical': p in critical_ports()})
    return out


# ---------------------------------------------------------------- служба для загрузки

def render_service(python, plugin_dir):
    return '''[Unit]
Description=CrowdSec WAF for aaPanel: restore service port restrictions (nftables)
After=network-online.target crowdsec.service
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


def main(argv):
    if len(argv) > 1 and argv[1] == 'apply':
        apply()
        return 0
    if len(argv) > 1 and argv[1] == 'remove':
        remove()
        return 0
    print('usage: cs_restrict.py apply|remove')
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
