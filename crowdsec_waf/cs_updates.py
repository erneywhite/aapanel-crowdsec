# coding: utf-8
"""Новые версии пакетов CrowdSec из репозитория packagecloud.

unattended-upgrades пакеты packagecloud не трогает, поэтому окно показывает, что вышла новая версия,
а обновление запускается кнопкой (задача upgrade в cs_setup). Списки apt для нашего репозитория
сторож обновляет раз в сутки; сама проверка версий читает только локальный кеш apt.
"""
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import cs_core as core  # noqa: E402

SOURCE_LIST = '/etc/apt/sources.list.d/crowdsec_crowdsec.list'
PACKAGES = ('crowdsec', 'crowdsec-firewall-bouncer-nftables', 'crowdsec-firewall-bouncer-iptables')
STAMP = os.path.join(core.DATA_DIR, 'apt-lists-refreshed')
REFRESH_EVERY = 86400


def parse_policy(text):
    """Вывод apt-cache policy: {пакет: {'installed': ..., 'candidate': ...}}; '(none)' становится ''."""
    out, cur = {}, None
    for line in text.splitlines():
        m = re.match(r'^(\S+):\s*$', line)
        if m:
            cur = out.setdefault(m.group(1), {'installed': '', 'candidate': ''})
            continue
        m = re.match(r'^\s+(Installed|Candidate):\s*(\S+)', line)
        if m and cur is not None:
            cur[m.group(1).lower()] = '' if m.group(2) == '(none)' else m.group(2)
    return out


def newer(candidate, installed):
    if not candidate or not installed or candidate == installed:
        return False
    code, __, __ = core.run(['dpkg', '--compare-versions', candidate, 'gt', installed], 10)
    return code == 0


def status():
    """Установленные пакеты CrowdSec и есть ли для них новая версия в уже скачанных списках apt."""
    code, out, __ = core.run(['apt-cache', 'policy'] + list(PACKAGES), 20)
    if code != 0:
        return {}
    res = {}
    for pkg, v in parse_policy(out).items():
        if v['installed']:
            res[pkg] = dict(v, newer=newer(v['candidate'], v['installed']))
    return res


def refresh_lists(force=False):
    """apt-get update только для репозитория CrowdSec, не чаще раза в сутки. True — списки обновлены."""
    if not os.path.exists(SOURCE_LIST):
        return False
    try:
        if not force and time.time() - os.path.getmtime(STAMP) < REFRESH_EVERY:
            return False
    except OSError:
        pass
    code, __, __ = core.run(['apt-get', 'update', '-o', 'Dir::Etc::sourcelist=' + SOURCE_LIST, '-o', 'Dir::Etc::sourceparts=-',
                             '-o', 'APT::Get::List-Cleanup=0', '-o', 'DPkg::Lock::Timeout=60'], 180)
    if code == 0:
        with open(STAMP, 'w') as f:
            f.write(str(int(time.time())))
    return code == 0
