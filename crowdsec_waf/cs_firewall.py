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
    data['web_page'] = web_page_enabled()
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


# ---------------------------------------------------------------- страница бана для сайтов
# Обычно баунсер сам держит таблицы и режет забаненных на всех портах, и до страницы бана в nginx
# они не доходят. В режиме «страница бана» баунсер работает в set-only: только наполняет наборы,
# а таблицу и правила пишет плагин, пропуская 80 и 443 к nginx. Там баунсер в nginx видит те же
# решения и отдаёт страницу бана. Таблицу перед каждым стартом баунсера создаёт drop-in systemd.
DROPIN_DIR = '/etc/systemd/system/%s.service.d' % SERVICE
DROPIN = os.path.join(DROPIN_DIR, 'aapanel-csw.conf')
WEB_PORTS = '80, 443'


def render_tables(forward):
    """Скрипт nft: таблицы баунсера с наборами под set-only и правилами, пропускающими веб-порты.
    add для таблицы и набора не трогает уже набранные адреса; цепочки пересобираются."""
    out = []
    for fam, table, setname, saddr in (('ip', 'crowdsec', 'crowdsec-blacklists', 'ip'), ('ip6', 'crowdsec6', 'crowdsec6-blacklists', 'ip6')):
        typ = 'ipv4_addr' if fam == 'ip' else 'ipv6_addr'
        out += ['add table %s %s' % (fam, table),
                'add set %s %s %s { type %s; flags timeout; }' % (fam, table, setname, typ)]
        hooks = ['input'] + (['forward'] if forward else [])
        for hook in hooks:
            chain = '%s-chain%s' % (table, '' if hook == 'input' else '-' + hook)
            out += ['add chain %s %s %s { type filter hook %s priority -10; policy accept; }' % (fam, table, chain, hook),
                    'flush chain %s %s %s' % (fam, table, chain)]
            if hook == 'input':
                out += ['add rule %s %s %s tcp dport { %s } return' % (fam, table, chain, WEB_PORTS),
                        'add rule %s %s %s udp dport 443 return' % (fam, table, chain)]
            out.append('add rule %s %s %s %s saddr @%s counter drop' % (fam, table, chain, saddr, setname))
        if not forward:
            out.append('delete chain %s %s %s-chain-forward' % (fam, table, table))
    return '\n'.join(out) + '\n'


def apply_tables(forward):
    import tempfile
    text = render_tables(forward)
    if not forward:
        # удалять несуществующую цепочку nft не даёт: убираем такие строки, если цепочки нет
        code, out, __ = core.run(['nft', 'list', 'tables'], 10)
        lines = []
        for line in text.splitlines():
            if line.startswith('delete chain'):
                fam, table, chain = line.split()[2:5]
                if core.run(['nft', 'list', 'chain', fam, table, chain], 10)[0] != 0:
                    continue
            lines.append(line)
        text = '\n'.join(lines) + '\n'
    fd, path = tempfile.mkstemp(suffix='.nft')
    try:
        with os.fdopen(fd, 'w') as f:
            f.write(text)
        code, out, err = core.run(['nft', '-f', path], 30)
    finally:
        os.remove(path)
    if code != 0:
        raise core.CsError(_('nftables не применил правила: %s', (err or out).strip()[-300:]))


def set_only(text, on):
    """set-only в обоих блоках nftables (ipv4 и ipv6) конфига баунсера."""
    return re.sub(r'^([ \t]+set-only:[ \t]*)(true|false)', lambda m: m.group(1) + ('true' if on else 'false'), text, flags=re.M)


def render_dropin(py):
    """У службы баунсера свой ExecStartPre (проверка конфига -t), и в set-only он падает, если таблицы ещё
    нет. Пустой ExecStartPre= сбрасывает список: сначала создаём таблицы, потом возвращаем проверку."""
    return ('[Service]\nExecStartPre=\nExecStartPre=%s %s/cs_firewall.py tables\n'
            'ExecStartPre=/usr/bin/crowdsec-firewall-bouncer -c %s -t\n' % (py, core.PLUGIN_DIR, CONFIG))


def web_page_enabled():
    return bool((core.load_settings().get('firewall') or {}).get('web_page'))


def set_web_page(on, forward):
    """Включает или выключает режим страницы бана и перезапускает баунсер."""
    text = core.read(CONFIG)
    if not text:
        raise core.CsError(_('Нет конфига %s', CONFIG))
    py = core.PANEL_PYTHON if os.path.exists(core.PANEL_PYTHON) else '/usr/bin/python3'
    if on:
        apply_tables(forward)
        os.makedirs(DROPIN_DIR, exist_ok=True)
        core.write_atomic(DROPIN, render_dropin(py))
    elif os.path.exists(DROPIN):
        os.remove(DROPIN)
    core.write_atomic(CONFIG, set_only(text, on), 0o600)
    core.run(['systemctl', 'daemon-reload'], 60)
    if not on:
        # свои таблицы убираем: баунсер без set-only создаст свои при старте
        for fam, table in TABLES:
            core.run(['nft', 'delete', 'table', fam, table], 20)
    try:
        restart()
    except core.CsError:
        if on:
            # не поднялся в новом режиме: возвращаем обычный, чтобы сервер не остался без firewall-баунсера
            if os.path.exists(DROPIN):
                os.remove(DROPIN)
            core.write_atomic(CONFIG, set_only(core.read(CONFIG), False), 0o600)
            core.run(['systemctl', 'daemon-reload'], 60)
            for fam, table in TABLES:
                core.run(['nft', 'delete', 'table', fam, table], 20)
            core.run(['systemctl', 'restart', SERVICE], 60)
        raise


def restart():
    code, out, err = core.run(['systemctl', 'restart', SERVICE], 60)
    if code != 0:
        raise core.CsError(_('Firewall-баунсер не перезапустился: %s', (err or out).strip()[-300:]))


def enable(on):
    if on:
        core.run(['systemctl', 'enable', SERVICE], 30)
        restart()
    else:
        # при остановке баунсер сам удаляет свои таблицы nftables; в set-only их держит плагин,
        # и без баунсера в наборах остались бы старые баны: убираем сами
        core.run(['systemctl', 'disable', '--now', SERVICE], 60)
        if web_page_enabled():
            for fam, table in TABLES:
                core.run(['nft', 'delete', 'table', fam, table], 20)


def main(argv):
    """ExecStartPre баунсера в режиме страницы бана: таблицы должны быть до его старта."""
    if len(argv) > 1 and argv[1] == 'tables':
        apply_tables('forward' in read_hooks(core.read(CONFIG)))
        return 0
    print('usage: cs_firewall.py tables')
    return 2


if __name__ == '__main__':
    import sys
    sys.exit(main(sys.argv))
