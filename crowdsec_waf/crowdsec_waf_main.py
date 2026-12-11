# coding: utf-8
# -----------------------------
# CrowdSec WAF для aaPanel: CrowdSec, Lua-баунсер в nginx и AppSec
# Author: Erney White
# -----------------------------
import os
import sys

PLUGIN_DIR = '/www/server/panel/plugin/crowdsec_waf'
if PLUGIN_DIR not in sys.path:
    sys.path.insert(0, PLUGIN_DIR)

import importlib  # noqa: E402

import cs_i18n as i18n  # noqa: E402
import cs_core as core  # noqa: E402
import cs_nginx as nginx  # noqa: E402
import cs_traffic as traffic  # noqa: E402
from cs_i18n import _  # noqa: E402

# Процесс панели живёт долго и держит модули в памяти: без reload новая версия плагина
# подхватилась бы только после перезапуска панели.
i18n = importlib.reload(i18n)
core = importlib.reload(core)
nginx = importlib.reload(nginx)
traffic = importlib.reload(traffic)


def ok(data=None, msg=''):
    return {'status': True, 'msg': msg, 'data': data}


def err(msg):
    return {'status': False, 'msg': msg}


def arg(get, name, default=None):
    value = getattr(get, name, default)
    return default if value is None else value


def arg_bool(get, name):
    return str(arg(get, name, '')).lower() in ('1', 'true', 'on', 'yes')


def guarded(fn):
    """Ошибки CrowdSec и nginx показываем текстом, а не трейсбеком панели."""
    def wrapper(self, get):
        try:
            return fn(self, get)
        except core.CsError as e:
            return err(str(e))
    wrapper.__name__ = fn.__name__
    return wrapper


def client_ip():
    try:
        from flask import request
        return request.remote_addr or ''
    except Exception:  # вне панели (тесты) запроса нет
        return ''


class crowdsec_waf_main:

    def __init__(self):
        os.makedirs(core.JOBS_DIR, mode=0o700, exist_ok=True)

    # ------------------------------------------------------------ статус

    @guarded
    def get_status(self, get):
        ver = core.version()
        data = {
            'lang': i18n.current(),
            'installed': core.installed(),
            'version': '.'.join(map(str, ver)) if ver else '',
            'version_ok': bool(ver and ver >= core.MIN_VERSION),
            'min_version': '.'.join(map(str, core.MIN_VERSION)),
            'service': core.service_state('crowdsec') if core.installed() else 'absent',
            'nginx': nginx.lua_status(),
            'connected': os.path.exists(nginx.HTTP_CONF),
            'init_state': nginx.init_state(),
            'settings': core.load_settings(),
            'job': None,
            'my_ip': client_ip(),
        }
        jobs = core.list_jobs(1)
        if jobs:
            data['job'] = jobs[0]
        if data['service'] == 'active':
            data['lapi'] = core.lapi_ok()
            data['bouncer'] = self._bouncer_info()
            data['appsec_listen'] = self._port_open(7422)
            try:
                data['decision_counts'] = core.decision_counts(
                    core.cscli_json(['metrics', 'show', 'decisions'], 30))
            except core.CsError:
                data['decision_counts'] = {}
        sites = nginx.list_sites()
        data['sites_total'] = len(sites)
        data['sites_protected'] = sum(1 for s in sites if s['protected'])
        return ok(data)

    def _bouncer_info(self):
        try:
            for b in core.cscli_json(['bouncers', 'list'], 20) or []:
                if b.get('name') == nginx.BOUNCER_NAME:
                    return {'last_pull': b.get('last_pull'), 'version': b.get('version', ''),
                            'valid': b.get('revoked') is not True}
        except core.CsError:
            pass
        return None

    def _port_open(self, port):
        import socket
        s = socket.socket()
        s.settimeout(1)
        try:
            s.connect(('127.0.0.1', port))
            return True
        except OSError:
            return False
        finally:
            s.close()

    @guarded
    def capi_status(self, get):
        return ok(core.capi_status())

    # ------------------------------------------------------------ задачи

    @guarded
    def setup_start(self, get):
        job_id = core.start_job('setup', 'setup')
        return ok({'id': job_id})

    @guarded
    def job_log(self, get):
        job_id = arg(get, 'id', '')
        try:
            offset = int(arg(get, 'offset', 0))
        except ValueError:
            offset = 0
        text, new_offset = core.job_log(job_id, offset)
        return ok({'job': core.job_state(job_id), 'text': text, 'offset': new_offset})

    @guarded
    def job_list(self, get):
        return ok(core.list_jobs())

    # ------------------------------------------------------------ nginx и сайты

    @guarded
    def sites_list(self, get):
        return ok({'sites': nginx.list_sites(), 'connected': os.path.exists(nginx.HTTP_CONF),
                   'appsec': core.load_settings().get('appsec')})

    # Имя сайта приходит в поле site: поле name занято роутером панели (name=crowdsec_waf)
    @guarded
    def site_set(self, get):
        site = arg(get, 'site', '')
        protect = arg_bool(get, 'protect')
        appsec = arg_bool(get, 'appsec') if hasattr(get, 'appsec') else True
        nginx.set_site(site, protect, appsec)
        if not protect:
            return ok(msg=_('Защита сайта %s выключена', site))
        return ok(msg=_('Сайт %s защищён', site))

    @guarded
    def disconnect(self, get):
        nginx.disconnect()
        return ok(msg=_('Баунсер отключён от nginx, сайты работают без проверки'))

    # ------------------------------------------------------------ AppSec

    @guarded
    def appsec_set(self, get):
        settings = core.load_settings()
        settings['appsec'] = arg_bool(get, 'appsec')
        settings['crs'] = arg_bool(get, 'crs') and settings['appsec']
        core.save_settings(settings)
        job_id = core.start_job('appsec', 'appsec')
        return ok({'id': job_id})

    # ------------------------------------------------------------ решения

    @guarded
    def decisions_list(self, get):
        alerts = core.cscli_json(['decisions', 'list'], 60)
        return ok(core.flatten_decisions(alerts))

    @guarded
    def decision_add(self, get):
        scope, value = core.check_target(arg(get, 'ip', ''))
        duration = core.check_duration(arg(get, 'duration', '4h'))
        reason = core.check_text(arg(get, 'reason', '')) or 'manual ban from aaPanel'
        mine = client_ip()
        if mine and scope == 'ip' and value == mine:
            return err(_('Это ваш текущий IP: так вы закроете себе доступ к сайтам'))
        flag = '-i' if scope == 'ip' else '-r'
        core.cscli(['decisions', 'add', flag, value, '-d', duration, '-R', reason, '-t', 'ban'])
        return ok(msg=_('%s заблокирован на %s', value, duration))

    @guarded
    def decision_delete(self, get):
        did = str(arg(get, 'id', '')).strip()
        if did:
            if not did.isdigit():
                return err(_('Неверный id решения'))
            core.cscli(['decisions', 'delete', '--id', did])
            return ok(msg=_('Блокировка снята'))
        scope, value = core.check_target(arg(get, 'ip', ''))
        core.cscli(['decisions', 'delete', '-i' if scope == 'ip' else '-r', value])
        return ok(msg=_('Все блокировки %s сняты', value))

    # ------------------------------------------------------------ алерты

    @guarded
    def alerts_list(self, get):
        try:
            limit = max(1, min(500, int(arg(get, 'limit', 100))))
        except ValueError:
            limit = 100
        alerts = core.cscli_json(['alerts', 'list', '-l', str(limit)], 60) or []
        return ok([core.simplify_alert(a) for a in alerts])

    @guarded
    def alert_info(self, get):
        aid = str(arg(get, 'id', '')).strip()
        if not aid.isdigit():
            return err(_('Неверный id атаки'))
        a = core.cscli_json(['alerts', 'inspect', aid, '--details'], 60) or {}
        data = core.simplify_alert(a)
        data['events_list'] = core.alert_events(a)
        return ok(data)

    # ------------------------------------------------------------ хаб

    @guarded
    def hub_list(self, get):
        kind = arg(get, 'kind', 'collections')
        core.check_hub_item(kind, 'x/x')
        return ok(core.hub_items(kind, arg_bool(get, 'all')))

    def _hub_change(self, get, verb):
        kind, item = core.check_hub_item(arg(get, 'kind', ''), arg(get, 'item', ''))
        core.cscli([kind, verb, item], 300)
        code, out, e = core.run(['systemctl', 'reload', 'crowdsec'], 60)
        if code != 0:
            return err(_('Готово, но CrowdSec не перечитал настройки: %s', (e or out).strip()[-200:]))
        return ok(msg=_('Готово: %s', item))

    @guarded
    def hub_install(self, get):
        return self._hub_change(get, 'install')

    @guarded
    def hub_remove(self, get):
        return self._hub_change(get, 'remove')

    @guarded
    def hub_upgrade(self, get):
        core.cscli(['hub', 'update'], 300)
        core.cscli(['hub', 'upgrade'], 600)
        core.run(['systemctl', 'reload', 'crowdsec'], 60)
        return ok(msg=_('Хаб обновлён'))

    # ------------------------------------------------------------ белый список

    @guarded
    def allow_list(self, get):
        items = core.allowlist_items()
        return ok({'items': items or [], 'exists': items is not None, 'my_ip': client_ip()})

    @guarded
    def allow_add(self, get):
        scope, value = core.check_target(arg(get, 'ip', ''))
        comment = core.check_text(arg(get, 'comment', ''), 100)
        core.ensure_allowlist()
        cmd = ['allowlists', 'add', core.ALLOWLIST, value]
        if comment:
            cmd += ['-d', comment]
        core.cscli(cmd)
        return ok(msg=_('%s в белом списке', value))

    @guarded
    def allow_remove(self, get):
        scope, value = core.check_target(arg(get, 'ip', ''))
        core.cscli(['allowlists', 'remove', core.ALLOWLIST, value])
        return ok(msg=_('%s убран из белого списка', value))

    # ------------------------------------------------------------ трафик и логи

    @guarded
    def traffic_summary(self, get):
        site = arg(get, 'site', '')
        if site and not nginx.SITE_RE.match(site):
            return err(_('Неверное имя сайта: %s', site))
        period = arg(get, 'period', '24h')
        if period not in traffic.PERIODS:
            return err(_('Неизвестный период'))
        data = traffic.summary(site, period)
        data['site'] = site
        data['period'] = period
        return ok(data)

    @guarded
    def traffic_collect(self, get):
        return ok({'id': core.start_job('traffic', 'traffic')})

    @guarded
    def logs_info(self, get):
        data = traffic.logs_overview()
        data['settings'] = core.load_settings()
        return ok(data)

    @guarded
    def rotation_set(self, get):
        enabled = arg_bool(get, 'enabled')
        try:
            keep = int(arg(get, 'keep', 14))
        except ValueError:
            return err(_('Неверный срок хранения'))
        if keep not in traffic.KEEP_CHOICES:
            return err(_('Неверный срок хранения'))
        traffic.set_rotation(enabled, keep)
        settings = core.load_settings()
        settings['rotation'] = enabled
        settings['rotation_keep'] = keep
        core.save_settings(settings)
        return ok(msg=_('Ротация включена: логи хранятся %d дней', keep) if enabled else _('Ротация логов выключена'))

    @guarded
    def rotation_run(self, get):
        return ok({'id': core.start_job('rotate', 'rotate')})

    # ------------------------------------------------------------ журнал

    @guarded
    def get_logs(self, get):
        kind = arg(get, 'kind', 'crowdsec')
        if kind == 'crowdsec':
            return ok({'path': core.CROWDSEC_LOG, 'text': core.tail(core.CROWDSEC_LOG)})
        if kind == 'nginx':
            # общий error_log nginx в aaPanel на уровне crit, сообщения баунсера лежат в логах сайтов
            import glob
            lines = []
            for path in glob.glob('/www/wwwlogs/*.error.log'):
                for l in core.tail(path, 256 * 1024, 3000).splitlines():
                    if 'crowdsec' in l.lower():
                        lines.append(l)
            lines.sort()
            return ok({'path': '/www/wwwlogs/*.error.log', 'text': '\n'.join(lines[-300:])})
        return err(_('Неизвестный журнал'))
