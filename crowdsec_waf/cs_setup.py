# coding: utf-8
"""Установка и настройка CrowdSec для плагина. Запускается фоновой задачей:
    python3 cs_setup.py setup

Каждый шаг можно повторять: что уже сделано, пропускается. Порядок:
  1. репозиторий packagecloud (ключ проверяется по зашитому отпечатку) и pin поверх ESM Ubuntu
  2. apt install crowdsec (или обновление старой версии из ESM)
  3. коллекции хаба, чтение логов сайтов aaPanel, белый список
  4. AppSec по настройкам плагина
  5. регистрация баунсера, Lua-библиотеки, конфиг nginx (nginx -t, при ошибке откат)
Сайты здесь не включаются: защиту каждого сайта пользователь включает сам.
"""
import glob
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import cs_core as core  # noqa: E402
import cs_nginx as nginx  # noqa: E402
import cs_traffic as traffic  # noqa: E402
import cs_rules as rules  # noqa: E402
import cs_firewall as firewall  # noqa: E402
import cs_watch as watch  # noqa: E402
import cs_restrict as restrict  # noqa: E402
from cs_i18n import _  # noqa: E402

KEY_URL = 'https://packagecloud.io/crowdsec/crowdsec/gpgkey'
# Отпечаток ключа packagecloud для crowdsec/crowdsec (rsa4096, 2021-06-09). Ключ скачивается
# по HTTPS, но доверяем ему только при совпадении отпечатка.
KEY_FPR = '6A89E3C2303A901A889971D3376ED5326E93CD0C'
KEYRING = '/etc/apt/keyrings/crowdsec_crowdsec-archive-keyring.gpg'
SOURCE_LIST = '/etc/apt/sources.list.d/crowdsec_crowdsec.list'
SOURCE_LINE = 'deb [signed-by=%s] https://packagecloud.io/crowdsec/crowdsec/any/ any main\n' % KEYRING
PIN_FILE = '/etc/apt/preferences.d/crowdsec'
# ESM-репозиторий Ubuntu идёт с приоритетом 510 и без pin перебивает packagecloud (500)
PIN_TEXT = ('# aaPanel CrowdSec WAF: the Ubuntu ESM repository (priority 510) ships the old 1.4.6\n'
            'Package: crowdsec*\nPin: origin packagecloud.io\nPin-Priority: 900\n')

ACQUIS_FILE = '/etc/crowdsec/acquis.d/aapanel.yaml'
ACQUIS_TEXT = '''# aaPanel CrowdSec WAF: access logs of aaPanel sites
source: file
filenames:
  - /www/wwwlogs/*.log
exclude_regexps:
  - '\\.error\\.log$'
labels:
  type: nginx
'''
BASE_COLLECTIONS = ['crowdsecurity/linux', 'crowdsecurity/sshd', 'crowdsecurity/nginx',
                    'crowdsecurity/base-http-scenarios', 'crowdsecurity/http-cve',
                    'crowdsecurity/whitelist-good-actors']
# службы aaPanel: ставим коллекцию и подключаем лог, только если служба есть на сервере
MYSQL_ACQUIS = '/etc/crowdsec/acquis.d/aapanel-mysql.yaml'
MYSQL_ACQUIS_TEXT = '''# aaPanel CrowdSec WAF: MySQL error logs written by aaPanel's MySQL
source: file
filenames:
  - /www/server/data/*.err
labels:
  type: mysql
'''
PUREFTPD_COLLECTION = 'fulljackz/pureftpd'
PGSQL_ACQUIS = '/etc/crowdsec/acquis.d/aapanel-pgsql.yaml'
PGSQL_ACQUIS_TEXT = '''# aaPanel CrowdSec WAF: PostgreSQL logs written by aaPanel's PostgreSQL
source: file
filenames:
  - /www/server/pgsql/logs/postgresql-*.log
labels:
  type: postgres
'''


def setup_services():
    """FTP (pure-ftpd пишет в syslog, его CrowdSec уже читает) и логи MySQL по путям aaPanel."""
    if os.path.exists('/www/server/pure-ftpd') or os.path.exists('/etc/init.d/pure-ftpd'):
        if ensure_collections([PUREFTPD_COLLECTION]):
            say(_('Защита FTP: коллекция %s', PUREFTPD_COLLECTION))
    if os.path.isdir('/www/server/data'):
        if ensure_file(MYSQL_ACQUIS, MYSQL_ACQUIS_TEXT):
            say(_('Логи MySQL aaPanel подключены: /www/server/data/*.err'))
    if os.path.exists('/www/server/pgsql/bin/postgres'):
        if ensure_collections(['crowdsecurity/pgsql']):
            say(_('Защита PostgreSQL: коллекция %s', 'crowdsecurity/pgsql'))
        if ensure_file(PGSQL_ACQUIS, PGSQL_ACQUIS_TEXT):
            say(_('Логи PostgreSQL подключены'))
    dedupe_acquisition()
    ensure_messages_rotation()


MESSAGES_ROTATE = '/etc/logrotate.d/aapanel-messages'
MESSAGES_ROTATE_TEXT = '''# aaPanel CrowdSec WAF: rsyslog writes /var/log/messages, but no logrotate rule rotated it
/var/log/messages
{
\tsu root syslog
\trotate 4
\tweekly
\tmissingok
\tnotifempty
\tcompress
\tdelaycompress
\tsharedscripts
\tpostrotate
\t\t/usr/lib/rsyslog/rsyslog-rotate
\tendscript
}
'''


def ensure_messages_rotation():
    """Если rsyslog пишет /var/log/messages, а ни одно правило logrotate его не ротирует, добавляем своё."""
    if '/var/log/messages' not in rsyslog_targets([core.read(p) for p in RSYSLOG_CONFS]):
        return False
    for path in glob.glob('/etc/logrotate.d/*'):
        if path != MESSAGES_ROTATE and re.search(r'^\s*/var/log/messages\b', core.read(path), re.M):
            return False
    if ensure_file(MESSAGES_ROTATE, MESSAGES_ROTATE_TEXT):
        say(_('Добавлена ротация /var/log/messages: раз в неделю, 4 сжатых копии'))
        return True
    return False


ACQUIS_DIR = '/etc/crowdsec/acquis.d'
RSYSLOG_CONFS = ['/etc/rsyslog.conf'] + sorted(glob.glob('/etc/rsyslog.d/*.conf'))


def rsyslog_targets(texts):
    """{файл лога: селектор rsyslog} из конфигов rsyslog (строки вида «*.*;auth,authpriv.none -/var/log/syslog»)."""
    out = {}
    for text in texts:
        for line in text.splitlines():
            m = re.match(r'^\s*([^#\s$][^\s]*)\s+-?(/var/log/\S+)\s*$', line)
            if m:
                out[m.group(2)] = out.get(m.group(2), '') + ';' + m.group(1)
    return out


def duplicate_sources(sources, targets):
    """Какие файлы из acquisition повторяют события других: тогда сценарии считают каждый отказ дважды.
    /var/log/messages: всё уровня info, кроме почты и authpriv, — то же, что syslog плюс auth.log.
    /var/log/mail.log: почта, которая и так попадает в syslog, если syslog её не исключает."""
    dup = []
    sel = targets.get('/var/log/syslog', '')
    if '/var/log/messages' in sources and '/var/log/syslog' in sources and '/var/log/auth.log' in sources:
        dup.append('/var/log/messages')
    if '/var/log/mail.log' in sources and '/var/log/syslog' in sources and sel and '*.*' in sel and 'mail.none' not in sel:
        dup.append('/var/log/mail.log')
    return dup


def dedupe_acquisition():
    """Убирает из файлов cscli setup источники, которые дублируют события. Проверка crowdsec -t и откат —
    через rules.apply; трогаем только списки filenames."""
    files = {}
    sources = set()
    for path in sorted(glob.glob(os.path.join(ACQUIS_DIR, '*.yaml'))) + ['/etc/crowdsec/acquis.yaml']:
        text = core.read(path)
        if not text:
            continue
        files[path] = text
        sources.update(re.findall(r'^\s*-\s*(/var/log/\S+)\s*$', text, re.M))
    dup = duplicate_sources(sources, rsyslog_targets([core.read(p) for p in RSYSLOG_CONFS]))
    # пути других дистрибутивов и не-aaPanel nginx/MySQL: файлов нет, CrowdSec на каждом старте предупреждает
    absent = [p for p in ABSENT_CANDIDATES if p in sources and not glob.glob(p)]
    if not dup and not absent:
        return []
    changes = {}
    for path, text in files.items():
        if path not in absent_files(files) and not dup:
            continue
        new = text
        for d in dup + (absent if os.path.basename(path).startswith('setup.') else []):
            new = re.sub(r'^\s*-\s*' + re.escape(d) + r'\s*\n', '', new, flags=re.M)
        # файл, где не осталось ни одного файла, CrowdSec не примет: такой удаляем целиком
        if new != text:
            changes[path] = None if not re.search(r'^\s*-\s*\S', new.split('filenames:', 1)[-1], re.M) and 'filename:' not in new else new
    if changes:
        rules.apply(changes)
        if dup:
            say(_('CrowdSec больше не читает дубли: %s', ', '.join(dup)))
        if absent:
            say(_('Из acquisition убраны пути, которых нет на сервере: %s', ', '.join(absent)))
    return dup + absent


# файлы, которые cscli setup подключает «на всякий случай»; на сервере aaPanel с Ubuntu/Debian их нет
ABSENT_CANDIDATES = ['/var/log/secure', '/var/log/maillog', '/var/log/nginx/*.log', '/var/log/mysql/mysqld.log',
                     '/var/log/mysql/error.log']


def absent_files(files):
    return [p for p in files if os.path.basename(p).startswith('setup.')]


APPSEC_COLLECTIONS = ['crowdsecurity/appsec-virtual-patching', 'crowdsecurity/appsec-generic-rules']
CRS_COLLECTION = 'crowdsecurity/appsec-crs'
APT_OPTS = ['-o', 'DPkg::Lock::Timeout=300', '-o', 'Dpkg::Options::=--force-confold']


class StepError(Exception):
    pass


def say(text):
    print(time.strftime('[%H:%M:%S] ') + text, flush=True)


def sh(cmd, timeout=600, check=True):
    """Команда с выводом прямо в лог задачи."""
    print('$ ' + ' '.join(cmd), flush=True)
    env = dict(os.environ)
    env.update(core.ENV)
    try:
        p = subprocess.run(cmd, stdin=subprocess.DEVNULL, timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        raise StepError(_('Команда не уложилась в %d с', timeout))
    if check and p.returncode != 0:
        raise StepError(_('Команда завершилась с кодом %d', p.returncode))
    return p.returncode


# ---------------------------------------------------------------- шаги

def key_fingerprint(path):
    code, out, err = core.run(['gpg', '--show-keys', '--with-colons', path], timeout=30)
    if code != 0:
        raise StepError('gpg: ' + (err or out).strip()[-300:])
    # в файле должен быть ровно один ключ; первый fpr — отпечаток основного ключа, следом идут подключи
    if sum(1 for l in out.splitlines() if l.startswith('pub:')) != 1:
        return ''
    for line in out.splitlines():
        if line.startswith('fpr:'):
            return line.split(':')[9]
    return ''


def ensure_repo():
    if os.path.exists(KEYRING) and core.read(SOURCE_LIST).strip() == SOURCE_LINE.strip():
        if key_fingerprint(KEYRING) == KEY_FPR:
            say(_('Репозиторий CrowdSec уже подключён'))
            return
    say(_('Подключаю репозиторий packagecloud.io/crowdsec'))
    with tempfile.TemporaryDirectory() as tmp:
        asc = os.path.join(tmp, 'key.asc')
        with urllib.request.urlopen(KEY_URL, timeout=30) as r, open(asc, 'wb') as f:
            f.write(r.read(256 * 1024))
        got = key_fingerprint(asc)
        if got != KEY_FPR:
            raise StepError(_('Отпечаток ключа не совпал: ждали %s, пришёл %s. Репозиторий не подключён.', KEY_FPR, got or '-'))
        say(_('Отпечаток ключа совпал: %s', KEY_FPR))
        os.makedirs(os.path.dirname(KEYRING), mode=0o755, exist_ok=True)
        gpg = os.path.join(tmp, 'key.gpg')
        sh(['gpg', '--batch', '--yes', '--dearmor', '-o', gpg, asc], 60)
        os.chmod(gpg, 0o644)
        os.replace(gpg, KEYRING)
    core.write_atomic(SOURCE_LIST, SOURCE_LINE)


def ensure_pin():
    if core.read(PIN_FILE) != PIN_TEXT:
        core.write_atomic(PIN_FILE, PIN_TEXT)


def ensure_crowdsec():
    ver = core.version()
    if ver and ver >= core.MIN_VERSION:
        say(_('CrowdSec %s уже установлен', '.'.join(map(str, ver))))
        # стоит, но не поднимается, потому что 8080 занят чужой программой: переносим LAPI и перезапускаем
        if core.service_state('crowdsec') != 'active' and not os.path.exists(LAPI_LOCAL):
            owner = core.port_owner(8080)
            if core.lapi_listen().endswith(':8080') and owner is not None and 'crowdsec' not in owner:
                choose_lapi_port()
                sync_lapi_credentials()
                core.run(['systemctl', 'restart', 'crowdsec'], 120)
                if core.service_state(firewall.SERVICE) == 'active':
                    core.run(['systemctl', 'restart', firewall.SERVICE], 60)
        return
    ensure_repo()
    ensure_pin()
    # списки обновляем только для нашего репозитория: так быстрее и чужие сломанные репозитории не мешают
    sh(['apt-get', 'update', '-o', 'Dir::Etc::sourcelist=' + SOURCE_LIST,
        '-o', 'Dir::Etc::sourceparts=-', '-o', 'APT::Get::List-Cleanup=0'], 300)
    choose_lapi_port()
    say(_('Устанавливаю CrowdSec'))
    sh(['apt-get', 'install', '-y'] + APT_OPTS + ['crowdsec'], 900)
    sync_lapi_credentials()
    ver = core.version()
    if not ver or ver < core.MIN_VERSION:
        raise StepError(_('После установки версия CrowdSec %s, нужна не ниже %s',
                          '.'.join(map(str, ver or ())) or '-', '.'.join(map(str, core.MIN_VERSION))))


LAPI_LOCAL = '/etc/crowdsec/config.yaml.local'
LAPI_CREDENTIALS = '/etc/crowdsec/local_api_credentials.yaml'


def choose_lapi_port():
    """До установки CrowdSec: если 8080 уже занят (Tomcat, Java, Docker), Local API переносится на свободный
    порт через config.yaml.local, иначе CrowdSec просто не стартует."""
    port = int(core.lapi_listen().rsplit(':', 1)[1])
    owner = core.port_owner(port)
    if os.path.exists(LAPI_LOCAL) or port != 8080 or owner is None or 'crowdsec' in owner:
        # свой порт LAPI пользователь мог задать сам: тогда его настройку не трогаем
        return
    port = core.free_port(8081, 8100)
    if not port:
        raise StepError(_('Порт 8080 занят, и свободного порта для Local API CrowdSec не нашлось (8081–8099)'))
    os.makedirs(os.path.dirname(LAPI_LOCAL), exist_ok=True)
    core.write_atomic(LAPI_LOCAL, '# aaPanel CrowdSec WAF: port 8080 was busy\napi:\n  server:\n    listen_uri: 127.0.0.1:%d\n' % port)
    say(_('Порт 8080 занят другой программой, Local API CrowdSec будет слушать 127.0.0.1:%d', port))


def sync_lapi_credentials():
    """Учётные данные агента и firewall-баунсера должны смотреть на тот же адрес, что и Local API."""
    url = core.lapi_url() + '/'
    for path, key in ((LAPI_CREDENTIALS, 'url'), (firewall.CONFIG, 'api_url')):
        text = core.read(path)
        m = re.search(r'^%s:\s*(\S+)' % key, text or '', re.M)
        # трогаем только локальный адрес: агент, настроенный на удалённый LAPI, оставляем как есть
        if not m or not re.match(r'^https?://(127\.0\.0\.1|localhost|\[::1\])(:|/|$)', m.group(1)):
            continue
        new = re.sub(r'^(%s:\s*).*$' % key, r'\g<1>' + url, text, count=1, flags=re.M)
        if new != text:
            core.write_atomic(path, new, 0o600)


def choose_appsec_port(settings):
    """AppSec слушает 7422; если порт занят не CrowdSec, берём свободный и запоминаем в настройках."""
    if settings.get('appsec_listen'):
        return
    owner = core.port_owner(7422)
    if owner is None or 'crowdsec' in owner:
        return
    port = core.free_port(7423, 7450)
    if not port:
        raise StepError(_('Порт 7422 занят, и свободного порта для AppSec не нашлось'))
    settings['appsec_listen'] = '127.0.0.1:%d' % port
    core.save_settings(settings)
    say(_('Порт 7422 занят (%s), AppSec будет слушать %s', owner or '?', settings['appsec_listen']))


def wait_lapi(seconds=90):
    for __ in range(seconds // 3):
        if core.lapi_ok():
            return
        time.sleep(3)
    raise StepError(_('Local API CrowdSec не отвечает. Посмотрите /var/log/crowdsec.log'))


def installed_names(kind):
    try:
        return {i['name'] for i in core.hub_items(kind)}
    except core.CsError:
        return set()


def ensure_collections(names):
    have = installed_names('collections')
    missing = [n for n in names if n not in have]
    if missing:
        sh([core.CSCLI, 'collections', 'install'] + missing, 300)
    return bool(missing)


def ensure_file(path, text):
    if core.read(path) == text:
        return False
    core.write_atomic(path, text)
    return True


def configure_appsec(settings):
    """Коллекции AppSec и все файлы правил плагина (профили, исключения, appsec-config, acquis)."""
    if settings.get('appsec'):
        ensure_collections(APPSEC_COLLECTIONS + ([CRS_COLLECTION] if settings.get('crs') else []))
        choose_appsec_port(settings)
    say(_('Записываю правила плагина и проверяю их через crowdsec -t'))
    rules.apply(rules.build_changes(settings), reload=False)


def ensure_bouncer(settings):
    appsec_url = nginx.appsec_url() if settings.get('appsec') else ''
    conf = nginx.bouncer_conf()
    key = conf.get('API_KEY', '')
    registered = set()
    try:
        registered = {b.get('name') for b in core.cscli_json(['bouncers', 'list']) or []}
    except core.CsError:
        pass
    if not key or nginx.BOUNCER_NAME not in registered:
        if nginx.BOUNCER_NAME in registered:
            sh([core.CSCLI, 'bouncers', 'delete', nginx.BOUNCER_NAME], 60)
        say(_('Регистрирую баунсер %s', nginx.BOUNCER_NAME))
        key = core.cscli(['bouncers', 'add', nginx.BOUNCER_NAME, '-o', 'raw']).strip()
        if not key or '\n' in key:
            raise StepError(_('cscli не выдал ключ баунсера'))
    text = nginx.render_bouncer_conf(key, appsec_url, rules.captcha_settings(settings))
    if core.read(nginx.BOUNCER_CONF) != text:
        os.makedirs(os.path.dirname(nginx.BOUNCER_CONF), exist_ok=True)
        core.write_atomic(nginx.BOUNCER_CONF, text, 0o600)
        return True
    return False


def ensure_cjson():
    """Баунсеру нужен модуль cjson. В одних сборках nginx aaPanel он есть, в других нет: тогда ставим
    пакет lua-cjson из репозитория дистрибутива."""
    if nginx.cjson_dirs():
        return False
    say(_('В nginx нет модуля cjson, ставлю пакет lua-cjson'))
    code, out, err = core.run(['apt-get', 'install', '-y'] + APT_OPTS + ['lua-cjson'], 600)
    if code != 0:
        sh(['apt-get', 'update'], 600)
        sh(['apt-get', 'install', '-y'] + APT_OPTS + ['lua-cjson'], 600)
    if not nginx.cjson_dirs():
        raise core.CsError(_('Пакет lua-cjson установлен, но cjson.so для Lua 5.1 не найден'))
    return True


def connect_nginx(settings):
    """Баунсер, библиотеки и http-конфиг. Возвращает True, если nginx перезагружен."""
    lua = nginx.lua_status()
    if not lua['nginx']:
        say(_('nginx aaPanel не найден, баунсер не подключаю'))
        return False
    if not lua['lua']:
        say(_('В nginx нет модуля Lua: баунсер не подключаю. CrowdSec будет только находить атаки. '
              'Как добавить Lua, написано в README плагина.'))
        return False
    ensure_cjson()
    changed = ensure_bouncer(settings)
    say(_('Копирую Lua-библиотеки в %s', nginx.LUA_HOME))
    nginx.deploy_lua(core.PLUGIN_DIR)
    refresh = nginx.refresh_sites()
    if refresh:
        say(_('Обновляю файлы защищённых сайтов: %d', len([p for p in refresh if p.endswith(nginx.SITE_CONF)])))
        nginx.apply(refresh, reload=False)
    http = nginx.render_http_conf(rules.captcha_settings(settings)['enabled'])
    if core.read(nginx.HTTP_CONF) != http or changed:
        say(_('Подключаю баунсер к nginx: nginx -t и перезагрузка'))
        nginx.apply({nginx.HTTP_CONF: http})
        return True
    # библиотеки могли обновиться вместе с плагином: перечитываем их перезагрузкой
    nginx.reload_nginx()
    return True


def setup():
    os.makedirs(core.DATA_DIR, mode=0o700, exist_ok=True)
    settings = core.load_settings()
    ensure_crowdsec()
    sh(['systemctl', 'enable', '--now', 'crowdsec'], 120)
    wait_lapi()
    say(_('Обновляю индекс хаба'))
    sh([core.CSCLI, 'hub', 'update'], 300, check=False)
    ensure_collections(BASE_COLLECTIONS)
    ensure_file(ACQUIS_FILE, ACQUIS_TEXT)
    setup_services()
    core.ensure_allowlist()
    for addr in core.allow_own_addresses():
        say(_('Адрес сервера %s добавлен в белый список', addr))
    configure_appsec(settings)
    say(_('Перезапускаю CrowdSec с новыми настройками'))
    sh(['systemctl', 'restart', 'crowdsec'], 180)
    wait_lapi()
    connect_nginx(settings)
    setup_traffic(settings)
    say(_('Включаю сторожа (таймер %s)', watch.UNIT))
    watch.ensure_timer()
    # юнит правил портов мог устареть с прошлой версией (порядок старта после Docker): обновляем
    if restrict.wanted():
        restrict.ensure_unit(True)
    say(_('Готово. Защиту сайтов включайте на вкладке «Сайты».'))


def aapanel_log_cutting():
    """Включено ли в cron панели своё обрезание логов сайтов: тогда наша ротация была бы второй."""
    code, out, __ = core.run(['crontab', '-l'], 20)
    for line in out.splitlines():
        if line.strip().startswith('#'):
            continue
        for path in re.findall(r'/www/server/cron/[0-9a-f]{32}', line):
            if re.search(r'logsBackup|cut_?log', core.read(path), re.I):
                return True
    return False


def setup_traffic(settings):
    say(_('Включаю сбор статистики трафика (таймер %s)', traffic.UNIT))
    traffic.ensure_timer()
    if settings.get('rotation') is None:
        # первый запуск: включаем ротацию, если панель не режет логи сама
        if aapanel_log_cutting():
            say(_('В cron панели уже есть обрезание логов, ротацию плагина не включаю'))
            settings['rotation'] = False
        else:
            settings['rotation'] = True
        core.save_settings(settings)
    if settings.get('rotation'):
        traffic.set_rotation(True, int(settings.get('rotation_keep') or 14))
        say(_('Ротация логов сайтов: хранить %d дней', int(settings.get('rotation_keep') or 14)))


def collect_traffic():
    say(_('Собираю статистику из логов сайтов'))
    n = traffic.collect_locked(verbose=True)
    say(_('Обработано строк: %d', n))


def rotate_now():
    if not os.path.exists(traffic.LOGROTATE_CONF):
        raise StepError(_('Ротация логов выключена'))
    say(_('Ротирую логи сайтов'))
    sh(['logrotate', '-f', '-v', traffic.LOGROTATE_CONF], 1800)
    say(_('Готово'))


def apply_appsec():
    """После переключения AppSec в окне: коллекции, acquis, перезапуск, конфиг баунсера."""
    settings = core.load_settings()
    configure_appsec(settings)
    sh(['systemctl', 'restart', 'crowdsec'], 180)
    wait_lapi()
    if os.path.exists(nginx.HTTP_CONF):
        if ensure_bouncer(settings):
            nginx.reload_nginx()
    say(_('AppSec включён') if settings.get('appsec') else _('AppSec выключен'))


def uninstall_fallback(changes):
    """Аварийная уборка, когда nginx -t не проходит: удаляем только то, что плагин хотел удалить (свои
    файлы), а то, что он хотел переписать (конфиги сайтов), переписываем. Удалять чужие файлы нельзя."""
    for path, text in changes.items():
        try:
            if text is None:
                if os.path.exists(path):
                    os.remove(path)
            elif os.path.exists(path):
                core.write_atomic(path, text, 0o644)
        except OSError as e:
            say(str(e))


def uninstall():
    """При удалении плагина: убрать баунсер из nginx и его регистрацию. Сам CrowdSec остаётся:
    им могут пользоваться и без плагина, а удалить пакет можно одной командой apt."""
    import shutil
    if nginx.nginx_installed():
        changes = {}
        for s in nginx.list_sites():
            if s['protected']:
                changes.update(nginx.site_changes(s['site'], False, info=s))
        changes[nginx.HTTP_CONF] = None
        try:
            nginx.apply(changes)
        except core.CsError as e:
            # nginx -t не прошёл и до нас: свои файлы убираем всё равно (после удаления Lua-библиотек они
            # сломали бы nginx), а конфиги сайтов не удаляем, только возвращаем им строку CSP без переменной
            say(str(e))
            uninstall_fallback(changes)
    if core.installed():
        core.run([core.CSCLI, 'bouncers', 'delete', nginx.BOUNCER_NAME], 60)
        # правила плагина: исходные профили назад, свои исключения и appsec-config убираем
        changes = {rules.PARSER: None, rules.APPSEC_CONFIG: None, rules.APPSEC_ACQUIS: None}
        import cs_services
        for path in glob.glob(os.path.join(cs_services.SCENARIO_DIR, cs_services.SCENARIO_PREFIX + '*.yaml')):
            changes[path] = None
        # ловушка и свои правила AppSec: без плагина их нечем выключить, а ловушка продолжала бы банить
        changes[rules.TRAP_FILE] = None
        changes[rules.REPEAT_FILE] = None
        for path in glob.glob(os.path.join(rules.CUSTOM_DIR, rules.CUSTOM_PREFIX + '*.yaml')):
            changes[path] = None
        if os.path.exists(rules.PROFILES_ORIGINAL):
            changes[rules.PROFILES] = core.read(rules.PROFILES_ORIGINAL)
        try:
            rules.apply(changes)
        except core.CsError as e:
            say(str(e))
    for path in (nginx.BOUNCER_CONF,):
        if os.path.exists(path):
            os.remove(path)
    shutil.rmtree(nginx.LUA_HOME, ignore_errors=True)
    traffic.remove_timer()
    traffic.set_rotation(False)
    watch.remove_timer()
    restrict.remove()
    restrict.ensure_unit(False)
    # режим страницы блокировки: drop-in баунсера вызывает файл из папки плагина, которой скоро не будет.
    # Возвращаем баунсер в обычный режим, иначе после удаления плагина он не стартует
    import cs_firewall
    if cs_firewall.installed() and (cs_firewall.web_page_enabled() or os.path.exists(cs_firewall.DROPIN)):
        try:
            cs_firewall.set_web_page(False, False)
            say(_('Firewall-баунсер возвращён в обычный режим: забаненные снова отрезаны на всех портах'))
        except core.CsError as e:
            say(str(e))
    # SSH без плагина: jail fail2ban, выключенный из окна, возвращаем; если fail2ban нет совсем,
    # SSH остаётся на CrowdSec (он и firewall-баунсер не удаляются) — говорим об этом прямо
    import cs_services
    import cs_firewall
    if os.path.exists(cs_services.FAIL2BAN_OVERRIDE):
        try:
            cs_services.set_fail2ban(True)
            say(_('fail2ban снова охраняет SSH'))
        except core.CsError as e:
            say(str(e))
    elif cs_services.fail2ban_status('sshd') is None:
        if core.service_state(cs_firewall.SERVICE) == 'active':
            say(_('fail2ban на сервере нет: SSH и дальше охраняет CrowdSec через firewall-баунсер. Если удалите и их, поставьте fail2ban (apt install fail2ban).'))
        else:
            say(_('Внимание: ни fail2ban, ни firewall-баунсера нет, перебор паролей SSH никто не блокирует. Поставьте fail2ban (apt install fail2ban) или firewall-баунсер.'))
    say(_('Плагин отключён от nginx. CrowdSec остался установлен.'))


def install_firewall():
    """Firewall-баунсер nftables. Сначала белый список для адреса администратора, потом пакет,
    потом проверка, что этот адрес не попал в наборы блокировки (иначе баунсер сразу останавливаем)."""
    settings = core.load_settings()
    fw = settings.get('firewall') or {}
    admin = fw.get('admin_ip') or ''
    core.ensure_allowlist()
    if admin:
        have = {i['value'] for i in core.allowlist_items() or []}
        if admin not in have:
            core.cscli(['allowlists', 'add', core.ALLOWLIST, admin, '-d', 'admin (firewall setup)'])
            say(_('Ваш адрес %s добавлен в белый список, чтобы файрвол его не закрыл', admin))
    if not firewall.installed():
        ensure_repo()
        ensure_pin()
        sh(['apt-get', 'update', '-o', 'Dir::Etc::sourcelist=' + SOURCE_LIST,
            '-o', 'Dir::Etc::sourceparts=-', '-o', 'APT::Get::List-Cleanup=0'], 300)
        say(_('Устанавливаю %s', firewall.PACKAGE))
        sh(['apt-get', 'install', '-y'] + APT_OPTS + [firewall.PACKAGE], 600)
    if not firewall.installed():
        raise StepError(_('Пакет %s не установился', firewall.PACKAGE))
    firewall.write_hooks(bool(fw.get('forward')))
    sync_lapi_credentials()
    say(_('Хуки nftables: %s', 'input, forward' if fw.get('forward') else 'input'))
    firewall.enable(True)
    time.sleep(12)  # первая выгрузка решений из LAPI
    st = firewall.status()
    if st['service'] != 'active':
        raise StepError(_('Служба %s не запустилась: %s', firewall.SERVICE, st['service']))
    if admin and firewall.contains(admin):
        firewall.enable(False)
        raise StepError(_('Ваш адрес %s оказался в наборе блокировки, firewall-баунсер остановлен. Проверьте белый список.', admin))
    counts = st['counts'] or {}
    say(_('Firewall-баунсер работает. Адресов в блокировке: IPv4 %d, IPv6 %d', counts.get('crowdsec', 0), counts.get('crowdsec6', 0)))


def upgrade_packages():
    """Обновление CrowdSec и firewall-баунсера из packagecloud. Свои настройки пакета не трогаем (--force-confold)."""
    import cs_updates
    ensure_repo()
    ensure_pin()
    say(_('Обновляю списки пакетов репозитория CrowdSec'))
    cs_updates.refresh_lists(force=True)
    st = cs_updates.status()
    todo = [p for p, v in st.items() if v['newer']]
    if not todo:
        say(_('Новых версий нет'))
        return
    for p in todo:
        say('%s: %s → %s' % (p, st[p]['installed'], st[p]['candidate']))
    fw_was = core.service_state(firewall.SERVICE)
    sh(['apt-get', 'install', '-y', '--only-upgrade'] + APT_OPTS + todo, 900)
    sync_lapi_credentials()
    # пакет перезапускает службы сам; ждём, пока CrowdSec снова ответит
    for __ in range(30):
        if core.service_state('crowdsec') == 'active' and core.lapi_ok():
            break
        time.sleep(2)
    if core.service_state('crowdsec') != 'active':
        raise StepError(_('CrowdSec не запустился после обновления, смотрите journalctl -u crowdsec'))
    if fw_was == 'active' and core.service_state(firewall.SERVICE) != 'active':
        core.run(['systemctl', 'restart', firewall.SERVICE], 60)
        time.sleep(3)
        if core.service_state(firewall.SERVICE) != 'active':
            raise StepError(_('Firewall-баунсер не запустился после обновления, смотрите journalctl -u %s', firewall.SERVICE))
    after = cs_updates.status()
    for p in todo:
        say(_('%s теперь версии %s', p, (after.get(p) or {}).get('installed', '?')))


def main(argv):
    kind = argv[1] if len(argv) > 1 else ''
    steps = {'setup': setup, 'appsec': apply_appsec, 'uninstall': uninstall,
             'traffic': collect_traffic, 'rotate': rotate_now, 'firewall': install_firewall, 'upgrade': upgrade_packages}
    if kind not in steps:
        print('usage: cs_setup.py setup|appsec')
        return 2
    try:
        steps[kind]()
    except (StepError, core.CsError) as e:
        say(_('Ошибка: %s', e))
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
