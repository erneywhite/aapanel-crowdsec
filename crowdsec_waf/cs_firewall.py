# coding: utf-8
"""Firewall-баунсер CrowdSec (nftables): баны действуют на весь сервер, а не только на сайты.

Пакет crowdsec-firewall-bouncer-nftables из того же репозитория packagecloud. Он держит свои таблицы
nftables (crowdsec, crowdsec6) с приоритетом -10, то есть раньше ufw, и отбрасывает пакеты от адресов
из решений CrowdSec.

Хуки:
  input    всё, что идёт на сам сервер: SSH, почта, сайты, панель. Включён всегда.
  forward  проброшенные порты Docker. Выключен по умолчанию: через forward идёт и трафик клиентов
           VPN в контейнерах, и правило «saddr в блоклисте -> drop» режет ответы интернета этим
           клиентам, если сайт или CDN попал в общий блоклист.
"""
import json
import os
import re

import cs_core as core
from cs_i18n import _

PACKAGE = 'crowdsec-firewall-bouncer-nftables'
SERVICE = 'crowdsec-firewall-bouncer'
CONFIG = '/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml'
LOG = '/var/log/crowdsec-firewall-bouncer.log'
TABLES = (('ip', 'crowdsec'), ('ip6', 'crowdsec6'))
# блок «nftables_hooks:» и строки «  - имя» под ним; пробелы только внутри строки, иначе \s съедает переводы строк
HOOKS_RE = r'^nftables_hooks:[ \t]*\n((?:[ \t]+-[ \t]*\S+[ \t]*(?:\n|$))+)'


PACKAGES = (PACKAGE, 'crowdsec-firewall-bouncer-iptables')


def installed():
    """Версия firewall-баунсера: свой пакет nftables или вариант iptables, поставленный вручную."""
    for pkg in PACKAGES:
        code, out, __ = core.run(['dpkg-query', '-W', '-f', '${Status} ${Version}', pkg], 20)
        if code == 0 and 'install ok installed' in out:
            return out.split()[-1]
    return None


def read_hooks(text):
    """Список хуков из блока nftables_hooks конфига."""
    m = re.search(HOOKS_RE, text, re.M)
    if not m:
        return ['input']
    return [l.strip()[1:].strip() for l in m.group(1).splitlines() if l.strip().startswith('-')]


def set_hooks(text, hooks):
    block = 'nftables_hooks:\n' + ''.join('  - %s\n' % h for h in hooks)
    if re.search(r'^nftables_hooks:', text, re.M):
        return re.sub(HOOKS_RE, block, text, flags=re.M)
    return text.rstrip('\n') + '\n' + block


def set_counts():
    """Сколько адресов в наборах nftables баунсера (по таблицам). None, если nft недоступен."""
    code, out, __ = core.run(['nft', '-j', 'list', 'sets'], 30)
    if code != 0:
        return None
    try:
        data = json.loads(out)
    except ValueError:
        return None
    counts = {}
    for item in data.get('nftables', []):
        st = item.get('set')
        if not st or st.get('table') not in ('crowdsec', 'crowdsec6'):
            continue
        n = len(st.get('elem') or [])
        counts[st['table']] = counts.get(st['table'], 0) + n
    return counts


def contains(ip):
    """Есть ли адрес в наборах баунсера прямо сейчас (проверка, что себя не заблокировали)."""
    fam = 'ip6' if ':' in ip else 'ip'
    table = 'crowdsec6' if fam == 'ip6' else 'crowdsec'
    code, out, __ = core.run(['nft', '-j', 'list', 'table', fam, table], 30)
    if code != 0:
        return False
    try:
        data = json.loads(out)
    except ValueError:
        return False
    for item in data.get('nftables', []):
        for el in (item.get('set') or {}).get('elem') or []:
            if el == ip or (isinstance(el, dict) and (el.get('elem', {}).get('val') == ip)):
                return True
    return False


def status():
    ver = installed()
    data = {'installed': bool(ver), 'version': ver or '', 'service': 'absent', 'hooks': [], 'counts': None,
            'settings': core.load_settings().get('firewall') or {}}
    if not ver:
        return data
    data['service'] = core.service_state(SERVICE)
    data['hooks'] = read_hooks(core.read(CONFIG))
    if data['service'] == 'active':
        data['counts'] = set_counts()
    return data


def write_hooks(forward):
    text = core.read(CONFIG)
    if not text:
        raise core.CsError(_('Нет конфига %s', CONFIG))
    hooks = ['input', 'forward'] if forward else ['input']
    new = set_hooks(text, hooks)
    if new != text:
        core.write_atomic(CONFIG, new, 0o600)
        return True
    return False


def restart():
    code, out, err = core.run(['systemctl', 'restart', SERVICE], 60)
    if code != 0:
        raise core.CsError(_('Firewall-баунсер не перезапустился: %s', (err or out).strip()[-300:]))


def enable(on):
    if on:
        core.run(['systemctl', 'enable', SERVICE], 30)
        restart()
    else:
        # при остановке баунсер сам удаляет свои таблицы nftables
        core.run(['systemctl', 'disable', '--now', SERVICE], 60)
