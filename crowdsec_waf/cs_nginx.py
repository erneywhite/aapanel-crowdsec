# coding: utf-8
"""Связка CrowdSec с nginx aaPanel через Lua-баунсер (lua-cs-bouncer).

Где что лежит (всё вне /www/server/nginx, чтобы пересборка nginx панелью ничего не стёрла):
  LUA_HOME/lua        библиотеки баунсера и lua-resty-http, 644: их читают воркеры nginx
  LUA_HOME/templates  страница блокировки
  HTTP_CONF           уровень http: shared dict, init_by_lua, init_worker_by_lua
  extension/<сайт>/crowdsec_waf.conf   access_by_lua на сайте; нет файла — сайт не защищён
  BOUNCER_CONF        ключ LAPI и настройки баунсера, 600 root (читает мастер nginx в init_by_lua)

Каждое изменение конфигов nginx проходит через apply(): бэкап, запись, nginx -t, при ошибке откат.
"""
import glob
import os
import re
import shutil
import time

import cs_core as core
from cs_i18n import _

NGINX_BIN = '/www/server/nginx/sbin/nginx'
NGINX_CONF = '/www/server/nginx/conf/nginx.conf'
VHOST_DIR = '/www/server/panel/vhost/nginx'
EXT_DIR = VHOST_DIR + '/extension'
HTTP_CONF = VHOST_DIR + '/0.crowdsec_waf.conf'
SITE_CONF = 'crowdsec_waf.conf'
LUA_HOME = '/usr/local/lib/aapanel-crowdsec'
BOUNCER_CONF = '/etc/crowdsec/bouncers/aapanel-nginx.conf'
BOUNCER_NAME = 'aapanel-nginx'
BACKUP_DIR = os.path.join(core.DATA_DIR, 'nginx-backup')
INIT_STATE = LUA_HOME + '/init-state'
def appsec_url():
    return 'http://' + core.appsec_listen()
MARK = '# Managed by the aaPanel CrowdSec WAF plugin. Changes here will be overwritten.'

SITE_RE = re.compile(r'^[A-Za-z0-9_.-]{1,128}$')
EXT_INCLUDE_RE = re.compile(r'include\s+' + re.escape(EXT_DIR) + r'/([^/\s;]+)/\*\.conf\s*;')


class NginxError(core.CsError):
    pass


# ---------------------------------------------------------------- проверки

def nginx_installed():
    return os.path.exists(NGINX_BIN)


def lua_status():
    """Есть ли в nginx модуль Lua: вшит (--add-module) или подключён load_module."""
    if not nginx_installed():
        # Apache и OpenLiteSpeed aaPanel: баунсера для них у плагина нет, окно скажет это прямо
        other = 'apache' if os.path.exists('/www/server/apache/bin/httpd') else \
            'openlitespeed' if os.path.exists('/usr/local/lsws/bin/lswsctrl') else ''
        return {'nginx': False, 'lua': False, 'version': '', 'other': other}
    __, out, err = core.run([NGINX_BIN, '-V'], timeout=15)
    text = out + err
    m = re.search(r'nginx/(\S+)', text)
    lua = bool(re.search(r'lua[-_]nginx[-_]module|http_lua_module', text))
    if not lua:
        conf = core.read(NGINX_CONF)
        lua = bool(re.search(r'^\s*load_module\s+\S*ngx_http_lua_module\.so', conf, re.M))
    return {'nginx': True, 'lua': lua, 'version': m.group(1) if m else ''}


def test_config():
    code, out, err = core.run([NGINX_BIN, '-t'], timeout=60)
    return code == 0, (err or out).strip()


def reload_nginx():
    code, out, err = core.run([NGINX_BIN, '-s', 'reload'], timeout=60)
    if code != 0:
        raise NginxError(_('nginx не перезагрузился: %s', (err or out).strip()[-300:]))


# ---------------------------------------------------------------- шаблоны

def cjson_dirs():
    """Каталоги с cjson.so для LuaJIT (C API Lua 5.1): сборка aaPanel кладёт его в /usr/local/lib/lua/5.1,
    пакет lua-cjson — в /usr/lib/<arch>/lua/5.1. Без cjson баунсер не загрузится."""
    import glob
    return [d for d in ['/usr/local/lib/lua/5.1'] + sorted(glob.glob('/usr/lib/*/lua/5.1'))
            if os.path.exists(os.path.join(d, 'cjson.so'))]


# Адреса Cloudflare (https://www.cloudflare.com/ips/). Их можно обновить из окна, свежий список ляжет в настройки.
CF_RANGES = ['173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18', '108.162.192.0/18',
             '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
             '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22', '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32',
             '2405:b500::/32', '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32']
REAL_IP_HEADERS = ('CF-Connecting-IP', 'X-Forwarded-For', 'X-Real-IP', 'True-Client-IP')


def real_ip_settings(settings=None):
    d = {'cloudflare': False, 'proxies': [], 'header': 'CF-Connecting-IP', 'cf_ranges': []}
    d.update((core.load_settings() if settings is None else settings).get('real_ip') or {})
    return d


def check_real_ip(data):
    """Свои прокси: адреса и подсети, не больше 50; заголовок из списка."""
    import ipaddress
    proxies = []
    for v in data.get('proxies') or []:
        v = str(v).strip()
        if not v:
            continue
        try:
            net = ipaddress.ip_network(v, strict=False)
        except ValueError:
            raise NginxError(_('Неверный адрес прокси: %s', v))
        if net.prefixlen == 0:
            raise NginxError(_('Неверный адрес прокси: %s', v))
        proxies.append(str(net))
    header = data.get('header') or 'CF-Connecting-IP'
    if header not in REAL_IP_HEADERS:
        raise NginxError(_('Неизвестный заголовок: %s', header))
    if data.get('cloudflare') and header not in ('CF-Connecting-IP', 'X-Forwarded-For'):
        # X-Real-IP и True-Client-IP Cloudflare не вычищает (второй ставит только на Enterprise): их подделает любой
        raise NginxError(_('С Cloudflare подходят только CF-Connecting-IP и X-Forwarded-For'))
    if data.get('cloudflare') and proxies and header == 'CF-Connecting-IP':
        # свой балансировщик CF-Connecting-IP обычно не вычищает: клиент подставил бы любой адрес
        raise NginxError(_('С Cloudflare и своими прокси вместе выберите X-Forwarded-For: его Cloudflare тоже передаёт, а CF-Connecting-IP через свой прокси можно подделать'))
    return {'cloudflare': bool(data.get('cloudflare')), 'proxies': proxies[:50], 'header': header}


def realip_lines(cfg):
    """Строки realip для уровня http. Сайт со своими set_real_ip_from перекрывает их своими."""
    sources = (list(cfg.get('cf_ranges') or CF_RANGES) if cfg.get('cloudflare') else []) + list(cfg.get('proxies') or [])
    if not sources:
        return ''
    header = cfg.get('header') or 'CF-Connecting-IP'
    if not cfg.get('cloudflare') and header == 'CF-Connecting-IP':
        header = 'X-Forwarded-For'
    lines = ['# настоящий адрес посетителя за CDN и прокси: его видят баунсер и логи, а значит и CrowdSec']
    lines += ['set_real_ip_from %s;' % s for s in sources]
    lines += ['real_ip_header %s;' % header, 'real_ip_recursive on;']
    return '\n'.join(lines)


def sites_with_own_realip():
    """Сайты, где realip настроен в собственном конфиге: там действует их настройка, а не плагина."""
    out = []
    for path in sorted(glob.glob(os.path.join(VHOST_DIR, '*.conf'))):
        text = core.read(path)
        if re.search(r'^\s*set_real_ip_from\s', text, re.M):
            info = parse_vhost(text)
            if info:
                out.append(info['site'])
    return out


def realip_supported():
    __, out, err = core.run([NGINX_BIN, '-V'], timeout=15)
    return 'http_realip_module' in (out + err)


def render_http_conf(captcha=False, cpath=None, real_ip=None):
    # Ошибка в init_by_lua не должна валить nginx: при сбое пишем в error.log и оставляем
    # сайты без проверки. Иначе одна проблема с ключом LAPI положила бы все сайты сервера.
    # Общий error_log в nginx aaPanel стоит на уровне crit, ошибки init туда не попадут:
    # результат запуска пишем в свой файл, его показывает вкладка «Статус».
    return '''%(mark)s
lua_shared_dict crowdsec_cache 50m;
lua_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;
lua_ssl_verify_depth 5;
%(resolver)s
%(realip)s
init_by_lua_block {
    local function report(text)
        local f = io.open("%(state)s", "w")
        if f then
            f:write(text)
            f:close()
        end
    end
    package.path = "%(lua)s/lua/?.lua;" .. package.path
    package.cpath = "%(cpath)s" .. package.cpath
    local ok, cs = pcall(require, "crowdsec")
    if not ok then
        ngx.log(ngx.ERR, "[CrowdSec WAF] cannot load the bouncer: ", cs)
        report("error: cannot load the bouncer: " .. tostring(cs))
        return
    end
    local res, err = cs.init("%(conf)s", "crowdsec-aapanel-nginx/v1")
    if res == nil then
        ngx.log(ngx.ERR, "[CrowdSec WAF] bouncer init failed: ", err)
        report("error: bouncer init failed: " .. tostring(err))
        return
    end
    crowdsec_waf_ready = true
    report("ok " .. ngx.time())
}

init_worker_by_lua_block {
    if not crowdsec_waf_ready then
        return
    end
    local cs = require "crowdsec"
    if string.lower(cs.get_mode()) == "stream" then
        cs.SetupStream()
    end
    if ngx.worker.id() == 0 then
        cs.SetupMetrics()
    end
}
''' % {'mark': MARK, 'lua': LUA_HOME, 'conf': BOUNCER_CONF, 'state': INIT_STATE,
       'resolver': resolver_line() if captcha else '',
       'cpath': ''.join(d + '/?.so;' for d in (cjson_dirs() if cpath is None else cpath)),
       'realip': realip_lines(real_ip_settings() if real_ip is None else real_ip)}


def init_state():
    """Что записал init_by_lua при последнем старте или перезагрузке nginx."""
    text = core.read(INIT_STATE).strip()
    if not text:
        return None
    try:
        at = int(os.path.getmtime(INIT_STATE))
    except OSError:
        at = 0
    return {'ok': text.startswith('ok'), 'text': text[:500], 'at': at}


def render_site_conf(appsec=True):
    # $csw_captcha_src пуст на обычных страницах; в ответе с капчей баунсер кладёт туда адрес сервиса
    # капчи, и строка CSP сайта (её правит csp_patch) пропускает виджет только на этой странице
    lines = [MARK, 'set $csw_captcha_src "";']
    if not appsec:
        lines.append('set $crowdsec_disable_appsec 1;')
    lines += [
        'access_by_lua_block {',
        '    if crowdsec_waf_ready then',
        '        require("crowdsec").Allow(ngx.var.remote_addr)',
        '    end',
        '}',
        '',
    ]
    return '\n'.join(lines)


def resolver_line():
    """Капча проверяет ответ у сервиса капчи по HTTPS: Lua в nginx нужен DNS. Берём серверы
    из /etc/resolv.conf (в Ubuntu это systemd-resolved на 127.0.0.53)."""
    ns = re.findall(r'^\s*nameserver\s+([0-9a-fA-F.:]+)', core.read('/etc/resolv.conf'), re.M)
    ns = [n if ':' not in n else '[%s]' % n for n in ns[:3]] or ['127.0.0.53']
    return 'resolver %s valid=300s ipv6=off;' % ' '.join(ns)


def render_bouncer_conf(api_key, appsec_url='', captcha=None):
    captcha = captcha or {}
    on = bool(captcha.get('enabled'))
    return '\n'.join([
        MARK,
        'ENABLED=true',
        'API_URL=' + core.lapi_url(),
        'API_KEY=' + api_key,
        'CACHE_EXPIRATION=1',
        'BOUNCING_ON_TYPE=all',
        'FALLBACK_REMEDIATION=ban',
        'REQUEST_TIMEOUT=3000',
        'UPDATE_FREQUENCY=10',
        'ENABLE_INTERNAL=false',
        # stream: решения раз в 10 секунд забираются в shared dict, запросы не ходят в LAPI
        'MODE=stream',
        'EXCLUDE_LOCATION=',
        'BAN_TEMPLATE_PATH=%s/templates/ban.html' % LUA_HOME,
        'REDIRECT_LOCATION=',
        'RET_CODE=403',
        'CAPTCHA_PROVIDER=' + (captcha.get('provider', '') if on else ''),
        'SECRET_KEY=' + (captcha.get('secret_key', '') if on else ''),
        'SITE_KEY=' + (captcha.get('site_key', '') if on else ''),
        'CAPTCHA_TEMPLATE_PATH=%s/templates/captcha.html' % LUA_HOME,
        'CAPTCHA_EXPIRATION=3600',
        'APPSEC_URL=' + appsec_url,
        # AppSec недоступен: пропускаем запрос, а не блокируем весь сайт
        'APPSEC_FAILURE_ACTION=passthrough',
        'APPSEC_CONNECT_TIMEOUT=100',
        'APPSEC_SEND_TIMEOUT=100',
        'APPSEC_PROCESS_TIMEOUT=500',
        'ALWAYS_SEND_TO_APPSEC=false',
        'APPSEC_DROP_UNREADABLE_BODY=false',
        'SSL_VERIFY=true',
        '',
    ])


def parse_bouncer_conf(text):
    out = {}
    for line in (text or '').splitlines():
        line = line.strip()
        if line and not line.startswith('#') and '=' in line:
            k, __, v = line.partition('=')
            out[k.strip()] = v.strip()
    return out


def bouncer_conf():
    return parse_bouncer_conf(core.read(BOUNCER_CONF))


# ---------------------------------------------------------------- сайты

def site_conf_path(site):
    if not SITE_RE.match(site or '') or site in ('.', '..'):
        raise NginxError(_('Неверное имя сайта: %s', site))
    return '%s/%s/%s' % (EXT_DIR, site, SITE_CONF)


def parse_vhost(text):
    """Из конфига сайта aaPanel: имя папки extension, server_name, есть ли https."""
    m = EXT_INCLUDE_RE.search(text)
    if not m:
        return None
    names = []
    for sm in re.finditer(r'^\s*server_name\s+([^;]+);', text, re.M):
        for n in sm.group(1).split():
            if n not in names and n != '_':
                names.append(n)
    return {'site': m.group(1), 'domains': names,
            'ssl': bool(re.search(r'^\s*listen\s+[^;]*\b443\b', text, re.M))}


def list_sites():
    sites = {}
    for path in sorted(glob.glob(os.path.join(VHOST_DIR, '*.conf'))):
        info = parse_vhost(core.read(path))
        if not info or info['site'] in sites:
            continue
        conf = '%s/%s/%s' % (EXT_DIR, info['site'], SITE_CONF)
        text = core.read(conf) if os.path.exists(conf) else None
        info['vhost'] = os.path.basename(path)
        info['protected'] = text is not None
        info['appsec'] = text is not None and 'crowdsec_disable_appsec' not in text
        sites[info['site']] = info
    return sorted(sites.values(), key=lambda s: s['site'])


def known_site(site):
    for s in list_sites():
        if s['site'] == site:
            return s
    raise NginxError(_('Сайт не найден: %s', site))


# ---------------------------------------------------------------- запись с откатом

def apply(changes, reload=True):
    """changes: {путь: текст или None (удалить)}. Пишет, проверяет nginx -t, при ошибке
    возвращает всё как было. Если nginx -t не прошёл ещё ДО наших правок, ничего не трогаем:
    иначе сломанный чужой конфиг выглядел бы как наша ошибка."""
    ok, out = test_config()
    if not ok:
        raise NginxError(_('nginx -t не проходит ещё до изменений, сначала исправьте конфиг: %s', out[-400:]))
    stamp = time.strftime('%Y%m%d-%H%M%S')
    os.makedirs(BACKUP_DIR, mode=0o700, exist_ok=True)
    saved = {}
    for path in changes:
        saved[path] = core.read(path) if os.path.exists(path) else None
        if saved[path] is not None:
            backup = os.path.join(BACKUP_DIR, '%s-%s' % (stamp, re.sub(r'[^A-Za-z0-9_.-]', '_', path)))
            shutil.copy2(path, backup)
    try:
        for path, text in changes.items():
            if text is None:
                if os.path.exists(path):
                    os.remove(path)
            else:
                os.makedirs(os.path.dirname(path), exist_ok=True)
                core.write_atomic(path, text, 0o644)
        ok, out = test_config()
        if not ok:
            raise NginxError(_('nginx -t не прошёл, изменения отменены: %s', out[-400:]))
    except Exception:
        _restore(saved)
        raise
    if reload:
        reload_nginx()
    _prune_backups()


def _restore(saved):
    for path, text in saved.items():
        try:
            if text is None:
                if os.path.exists(path):
                    os.remove(path)
            else:
                core.write_atomic(path, text, 0o644)
        except OSError:
            pass


def _prune_backups(keep=60):
    try:
        names = sorted(os.listdir(BACKUP_DIR), reverse=True)
    except OSError:
        return
    for n in names[keep:]:
        try:
            os.remove(os.path.join(BACKUP_DIR, n))
        except OSError:
            pass


def set_site(site, protect, appsec=True):
    known_site(site)
    if protect and not os.path.exists(HTTP_CONF):
        raise NginxError(_('Сначала подключите CrowdSec к nginx (вкладка «Статус»)'))
    apply(site_changes(site, protect, appsec))


CSP_RE = re.compile(r'^(\s*add_header\s+Content-Security-Policy\s+)(["\'])(.*?)\2', re.M | re.I)
CSP_VAR = '$csw_captcha_src'


def _csp_value(value, on):
    """script-src и frame-src получают $csw_captcha_src. Если директивы нет, она создаётся из default-src:
    политика на обычных страницах от этого не меняется. Снятие убирает только переменную."""
    if not on:
        return re.sub(r'\s*' + re.escape(CSP_VAR), '', value)
    if CSP_VAR in value:
        return value
    parts = [p.strip() for p in value.split(';') if p.strip()]
    names = [p.split()[0].lower() for p in parts]
    # без default-src отсутствующая директива ничего не ограничивает: её не добавляем, иначе сайт потерял бы
    # свои внешние скрипты и фреймы. Тогда и капче ничего не мешает
    default = parts[names.index('default-src')].split()[1:] if 'default-src' in names else None
    if default == ["'none'"]:
        default = []
    for d in ('script-src', 'frame-src'):
        if d in names:
            i = names.index(d)
            vals = [v for v in parts[i].split()[1:] if v != "'none'"]
            parts[i] = ' '.join([d] + vals + [CSP_VAR])
        elif d == 'frame-src' and 'child-src' in names:
            # без frame-src фреймы подчиняются child-src: берём его значения, а не default-src
            base = [v for v in parts[names.index('child-src')].split()[1:] if v != "'none'"]
            parts.append(' '.join([d] + base + [CSP_VAR]))
            names.append(d)
        elif default is not None:
            parts.append(' '.join([d] + default + [CSP_VAR]))
            names.append(d)
    return '; '.join(parts)


def csp_patch(text, on):
    """Правит все строки add_header Content-Security-Policy в конфиге сайта."""
    return CSP_RE.sub(lambda m: m.group(1) + m.group(2) + _csp_value(m.group(3), on) + m.group(2), text)


def site_changes(site, protect, appsec=True, info=None):
    """Файл защиты сайта и, если у сайта есть CSP, правка его строки в конфиге aaPanel — одной транзакцией."""
    changes = {site_conf_path(site): render_site_conf(appsec) if protect else None}
    info = info or next((s for s in list_sites() if s['site'] == site), None)
    if info and info.get('vhost'):
        path = os.path.join(VHOST_DIR, info['vhost'])
        text = core.read(path)
        new = csp_patch(text, protect)
        if new != text:
            changes[path] = new
    return changes


def refresh_sites():
    """Файлы защищённых сайтов под текущую версию плагина (переменная капчи, правка CSP). Возвращает
    изменения, которые ещё не применены; пусто, если всё и так актуально."""
    changes = {}
    for s in list_sites():
        if not s['protected']:
            continue
        for path, text in site_changes(s['site'], True, s['appsec'], info=s).items():
            if core.read(path) != text:
                changes[path] = text
    return changes



def disconnect():
    """Убирает баунсер из nginx целиком: файлы сайтов и http-уровня. Lua-библиотеки остаются."""
    changes = {}
    for s in list_sites():
        if s['protected']:
            changes.update(site_changes(s['site'], False, info=s))
    changes[HTTP_CONF] = None
    apply(changes)


def deploy_lua(src_dir):
    """Копирует библиотеки и шаблон из плагина в LUA_HOME (в папке плагина файлы 600, воркеры
    nginx от www их бы не прочитали)."""
    for sub in ('lua', 'templates'):
        src = os.path.join(src_dir, sub)
        dst = os.path.join(LUA_HOME, sub)
        tmp = dst + '.new'
        if os.path.exists(tmp):
            shutil.rmtree(tmp)
        shutil.copytree(src, tmp)
        for root, dirs, files in os.walk(tmp):
            os.chmod(root, 0o755)
            for f in files:
                os.chmod(os.path.join(root, f), 0o644)
        if os.path.exists(dst):
            shutil.rmtree(dst)
        os.rename(tmp, dst)
    os.chmod(LUA_HOME, 0o755)
