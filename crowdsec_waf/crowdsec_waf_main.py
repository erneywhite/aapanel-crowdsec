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
import cs_rules as rules  # noqa: E402
import cs_dash as dash  # noqa: E402
import cs_firewall as firewall  # noqa: E402
import cs_watch as watch  # noqa: E402
import cs_restrict as restrict  # noqa: E402
import cs_services as services  # noqa: E402
import cs_geo as geo  # noqa: E402
import cs_updates as updates  # noqa: E402
from cs_i18n import _  # noqa: E402

# Процесс панели живёт долго и держит модули в памяти: без reload новая версия плагина
# подхватилась бы только после перезапуска панели.
i18n = importlib.reload(i18n)
core = importlib.reload(core)
nginx = importlib.reload(nginx)
traffic = importlib.reload(traffic)
rules = importlib.reload(rules)
dash = importlib.reload(dash)
firewall = importlib.reload(firewall)
watch = importlib.reload(watch)
restrict = importlib.reload(restrict)
geo = importlib.reload(geo)
updates = importlib.reload(updates)
services = importlib.reload(services)


def ok(data=None, msg=''):
    return {'status': True, 'msg': msg, 'data': data}


def err(msg):
    return {'status': False, 'msg': msg}


def arg(get, name, default=None):
    value = getattr(get, name, default)
    return default if value is None else value


def arg_bool(get, name):
    return str(arg(get, name, '')).lower() in ('1', 'true', 'on', 'yes')


def http_method():
    """Метод HTTP-запроса панели, '' вне запроса (вызов из консоли через public.run_plugin)."""
    try:
        from flask import request
        return request.method or ''
    except Exception:
        return ''


def guarded(fn):
    """Ошибки CrowdSec и nginx показываем текстом, а не трейсбеком панели. Вызовы из окна идут только
    POST-запросами; GET отклоняем, чтобы действие нельзя было запустить ссылкой или картинкой."""
    def wrapper(self, get):
        if http_method() not in ('', 'POST'):
            return err(_('Метод доступен только через POST'))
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
            'settings': core.public_settings(),
            'job': None,
            'my_ip': client_ip(),
        }
        jobs = core.list_jobs(1)
        if jobs:
            data['job'] = jobs[0]
        if data['service'] == 'active':
            data['lapi'] = core.lapi_ok()
            data['bouncer'] = self._bouncer_info()
            data['appsec_listen'] = self._port_open(int(core.appsec_listen().rsplit(':', 1)[1]))
            data['appsec_addr'] = core.appsec_listen()
        if data.get('installed'):
            # apt-cache policy читает только локальные списки; раз в 5 минут хватает
            data['updates'] = dash._cached('updates', 300, updates.status)
            try:
                data['decision_counts'] = core.decision_counts(
                    core.cscli_json(['metrics', 'show', 'decisions'], 30))
            except core.CsError:
                data['decision_counts'] = {}
            # метрики считают и уже истёкшие решения: число своих блокировок берём из списка
            try:
                data['local_bans'] = len(core.flatten_decisions(core.cscli_json(['decisions', 'list'], 30)))
            except core.CsError:
                data['local_bans'] = None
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
        # проверка ходит в сеть к CAPI: при автообновлении окна берём результат из кеша на 10 минут
        if arg_bool(get, 'force'):
            dash.drop_cache()
        return ok(dash._cached('capi', 600, core.capi_status))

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
        sites = nginx.list_sites()
        # статистика за сутки рядом с каждым сайтом: трафик из базы сборщика, атаки из сводки
        try:
            per = {s['site']: s for s in traffic.summary('', '24h')['sites']}
        except Exception:
            per = {}
        try:
            attacks = dash.dashboard()['sites'] if core.installed() else {}
        except core.CsError:
            attacks = {}
        for s in sites:
            t = per.get(s['site']) or {}
            s['stats'] = {'human': t.get('human', 0), 'bot': t.get('bot', 0), 'human_ips': t.get('human_ips', 0),
                          'attacks': attacks.get(s['site'], 0)}
        return ok({'sites': sites, 'connected': os.path.exists(nginx.HTTP_CONF),
                   'appsec': core.load_settings().get('appsec')})

    @guarded
    def site_set_bulk(self, get):
        """Защита всех сайтов разом: один проход nginx -t и одна перезагрузка."""
        protect = arg_bool(get, 'protect')
        if protect and not os.path.exists(nginx.HTTP_CONF):
            return err(_('Сначала подключите CrowdSec к nginx (вкладка «Статус»)'))
        changes = {}
        for s in nginx.list_sites():
            if protect != s['protected']:
                changes.update(nginx.site_changes(s['site'], protect, True, info=s))
        if not changes:
            return ok(msg=_('Ничего не изменилось'))
        nginx.apply(changes)
        n = len([k for k in changes if k.endswith(nginx.SITE_CONF)])
        return ok(msg=_('Защита включена на сайтах: %d', n) if protect else _('Защита снята с сайтов: %d', n))

    # ------------------------------------------------------------ файрвол

    @guarded
    def firewall_status(self, get):
        data = firewall.status()
        data['my_ip'] = client_ip()
        return ok(data)

    @guarded
    def packages_upgrade(self, get):
        """Обновить CrowdSec и firewall-баунсер до версий из packagecloud: фоновая задача с логом."""
        if not core.installed():
            return err(_('CrowdSec не установлен'))
        try:
            os.remove(os.path.join(dash.CACHE_DIR, 'updates.json'))  # после обновления окно сразу покажет новые версии
        except OSError:
            pass
        return ok({'id': core.start_job('upgrade', 'upgrade')})

    @guarded
    def firewall_install(self, get):
        if not core.installed():
            return err(_('CrowdSec не установлен'))
        settings = core.load_settings()
        fw = dict(settings.get('firewall') or {})
        fw['forward'] = arg_bool(get, 'forward')
        fw['admin_ip'] = client_ip()
        settings['firewall'] = fw
        core.save_settings(settings)
        return ok({'id': core.start_job('firewall', 'firewall')})

    @guarded
    def real_ip_get(self, get):
        cfg = nginx.real_ip_settings()
        return ok({'cloudflare': cfg['cloudflare'], 'proxies': cfg['proxies'], 'header': cfg['header'],
                   'cf_count': len(cfg.get('cf_ranges') or nginx.CF_RANGES), 'own_sites': nginx.sites_with_own_realip(),
                   'supported': nginx.realip_supported(), 'headers': list(nginx.REAL_IP_HEADERS)})

    @guarded
    def real_ip_set(self, get):
        """Настоящий IP за Cloudflare и своими прокси: realip на уровне http плагина."""
        if not os.path.exists(nginx.HTTP_CONF):
            return err(_('Сначала подключите CrowdSec к nginx (вкладка «Статус»)'))
        if not nginx.realip_supported():
            return err(_('В nginx нет модуля realip'))
        data = self._json_arg(get, 'real_ip')
        cfg = nginx.check_real_ip(data)
        settings = core.load_settings()
        old = nginx.real_ip_settings(settings)
        cfg['cf_ranges'] = old.get('cf_ranges') or []
        if arg_bool(get, 'refresh'):
            cfg['cf_ranges'] = self._cloudflare_ranges()
        settings['real_ip'] = cfg
        nginx.apply({nginx.HTTP_CONF: nginx.render_http_conf(rules.captcha_settings(settings)['enabled'], real_ip=cfg)})
        core.save_settings(settings)
        if restrict.wanted():
            restrict.apply()  # адреса прокси — исключения в блокировке по странам
        on = cfg['cloudflare'] or cfg['proxies']
        return ok(msg=_('Настоящий IP берётся из заголовка %s', cfg['header'] if cfg['cloudflare'] or cfg['header'] != 'CF-Connecting-IP' else 'X-Forwarded-For') if on
                  else _('Настоящий IP за прокси не определяется'))

    def _cloudflare_ranges(self):
        """Свежий список адресов Cloudflare с их сайта. Каждая строка проверяется как подсеть."""
        import ipaddress
        import urllib.request
        out = []
        for url in ('https://www.cloudflare.com/ips-v4', 'https://www.cloudflare.com/ips-v6'):
            try:
                with urllib.request.urlopen(urllib.request.Request(url, headers={'User-Agent': 'aapanel-crowdsec'}), timeout=15) as r:
                    text = r.read(65536).decode('ascii', 'replace')
            except Exception as e:
                raise core.CsError(_('Не удалось получить список адресов Cloudflare: %s', str(e)[:200]))
            for line in text.split():
                try:
                    net = ipaddress.ip_network(line.strip(), strict=False)
                except ValueError:
                    continue
                if net.prefixlen >= 8:
                    out.append(str(net))
        if len(out) < 10:
            raise core.CsError(_('Список адресов Cloudflare подозрительно короткий, оставляю прежний'))
        return out

    @guarded
    def firewall_web_page(self, get):
        """Забаненным на сайтах показывать страницу бана: firewall пропускает 80 и 443 к nginx."""
        if not firewall.installed() or core.service_state(firewall.SERVICE) != 'active':
            return err(_('Сначала включите firewall-баунсер'))
        on = arg_bool(get, 'enabled')
        unprotected = 0
        if on:
            # 80 и 443 открываются забаненным, а встречать их должен баунсер в nginx: без него они попали бы
            # на сайты без всякой проверки
            init = nginx.init_state()
            if not os.path.exists(nginx.HTTP_CONF) or not init or not init.get('ok'):
                return err(_('Баунсер в nginx не работает: без него забаненные попадут на сайты без проверки. Сначала подключите его на «Статусе».'))
            unprotected = len([s for s in nginx.list_sites() if not s['protected']])
        settings = core.load_settings()
        fw = dict(settings.get('firewall') or {})
        firewall.set_web_page(on, bool(fw.get('forward')))
        fw['web_page'] = on
        settings['firewall'] = fw
        core.save_settings(settings)
        msg = _('Забаненные увидят страницу блокировки на сайтах; остальные порты закрыты для них как раньше') if on \
            else _('Забаненные отрезаны на всех портах, страница блокировки не показывается')
        if unprotected:
            msg += ' · ' + _('Внимание: сайтов без защиты %d, на них забаненные попадут без проверки', unprotected)
        return ok(msg=msg)

    @guarded
    def firewall_set(self, get):
        if not firewall.installed():
            return err(_('Firewall-баунсер не установлен'))
        settings = core.load_settings()
        fw = dict(settings.get('firewall') or {})
        on = arg_bool(get, 'enabled')
        fw['forward'] = arg_bool(get, 'forward')
        settings['firewall'] = fw
        core.save_settings(settings)
        changed = firewall.write_hooks(fw['forward'])
        if on:
            mine = client_ip()
            if mine:
                have = [i['value'] for i in core.allowlist_items() or []]
                if not restrict.covered(mine, have):
                    core.ensure_allowlist()
                    core.cscli(['allowlists', 'add', core.ALLOWLIST, mine, '-d', 'admin (firewall)'])
            firewall.enable(True)
        else:
            firewall.enable(False)
        return ok(msg=(_('Firewall-баунсер работает') if on else _('Firewall-баунсер остановлен')) +
                  ('' if not changed else ' · ' + (_('хуки: input, forward') if fw['forward'] else _('хуки: input'))))

    # ------------------------------------------------------------ служебные порты

    def _allow_values(self):
        return [i['value'] for i in core.allowlist_items() or []]

    def _guard_critical(self, ports, allow):
        """SSH и порт панели закрываем, только если текущий адрес администратора в белом списке."""
        crit = restrict.critical_in(ports)
        if not crit:
            return None
        mine = client_ip()
        if not mine or not restrict.covered(mine, allow):
            return err(_('Порты %s нельзя закрыть: ваш текущий адрес %s не в белом списке, вы потеряете доступ. Сначала добавьте его в белый список.',
                         ', '.join(map(str, crit)), mine or '?'))
        return None

    @guarded
    def restrict_get(self, get):
        s = restrict.settings()
        mine = client_ip()
        return ok({'ports': s['ports'], 'closed': s['closed'], 'rows': restrict.overview(), 'active': restrict.table_exists(),
                   'dropped': restrict.dropped(), 'my_ip': mine,
                   'my_ip_allowed': bool(mine) and restrict.covered(mine, self._allow_values()),
                   'critical': sorted(restrict.critical_ports())})

    @guarded
    def restrict_set(self, get):
        """Состояние одного порта или диапазона: open, allow (только белый список) или closed."""
        state = arg(get, 'state', '')
        if state not in ('open', 'allow', 'closed'):
            return err(_('Неверные данные'))
        port = restrict.check_ports([arg(get, 'port', '')])[0]
        if state == 'closed' and restrict.critical_in([port]):
            return err(_('SSH и порт панели нельзя закрыть совсем, только оставить белому списку'))
        ports, closed = restrict.set_state(restrict.settings(), port, state)
        bad = self._guard_critical(ports, self._allow_values())
        if bad:
            return bad
        restrict.apply(ports, closed)
        settings = core.load_settings()
        settings['restrict'] = {'ports': ports, 'closed': closed}
        core.save_settings(settings)
        restrict.ensure_unit(restrict.wanted())
        msg = {'open': _('Порт %s открыт для всех'), 'allow': _('Порт %s только для белого списка'), 'closed': _('Порт %s закрыт')}[state]
        return ok(msg=msg % port)

    @guarded
    def geo_get(self, get):
        cfg = geo.settings()
        data = geo.cached(cfg, fresh=False) or {}
        st = geo.status()
        mine = client_ip()
        me = geo.lookup(mine) if mine and geo.available() else {}
        return ok({'countries': cfg['countries'], 'asns': cfg['asns'], 'available': geo.available(),
                   'ready': bool(data) or not (cfg['countries'] or cfg['asns']), 'running': bool(st.get('running')),
                   'error': st.get('error', ''), 'v4': len(data.get('v4', [])), 'v6': len(data.get('v6', [])),
                   'orgs': data.get('orgs', {}), 'me': me, 'my_ip': mine})

    @guarded
    def geo_set(self, get):
        """Страны и ASN, чей трафик режется на всех портах. Подсети собираются в фоне."""
        if not geo.available():
            return err(_('Нет баз GeoLite2 CrowdSec или модуля maxminddb'))
        cfg = geo.check(self._json_arg(get, 'geo'))
        mine = client_ip()
        if mine and (cfg['countries'] or cfg['asns']) and not restrict.covered(mine, self._allow_values()):
            me = geo.lookup(mine)
            if me['country'] in cfg['countries'] or me['asn'] in cfg['asns']:
                return err(_('Ваш текущий адрес %s (%s, AS%s) попадает под блокировку, вы потеряете доступ. Сначала добавьте его в белый список.',
                             mine, me['country'] or '?', me['asn'] or '?'))
        settings = core.load_settings()
        settings['geo'] = cfg
        core.save_settings(settings)
        if cfg['countries'] or cfg['asns']:
            if geo.cached(cfg) is None:
                try:
                    geo.spawn_build()
                except core.CsError:
                    if not geo.running():
                        raise
            else:
                restrict.apply()
        else:
            restrict.apply()
        restrict.ensure_unit(restrict.wanted())
        return ok(msg=_('Подсети собираются в фоне, около минуты') if geo.status().get('running') else _('Сохранено'))

    def _restrict_refresh(self):
        """Белый список изменился: пересобираем правила служебных портов, если они есть."""
        if restrict.wanted():
            restrict.apply()

    # ------------------------------------------------------------ службы

    def _service(self, get):
        sid = arg(get, 'service', '')
        if sid not in services.BY_ID:
            raise core.CsError(_('Неизвестная служба'))
        return sid

    @guarded
    def services_overview(self, get):
        return ok(services.overview())

    @guarded
    def service_detail(self, get):
        data = services.detail(self._service(get))
        data['simulated'] = rules.simulation_status()['scenarios'] if core.installed() else []
        return ok(data)

    @guarded
    def service_logins(self, get):
        sid = self._service(get)
        items = services.logins(sid)
        summary = services.login_summary(items)
        status = arg(get, 'status', 'all')
        q = (arg(get, 'q', '') or '').strip().lower()[:100]
        if status == 'ok':
            items = [i for i in items if i['ok']]
        elif status == 'fail':
            items = [i for i in items if not i['ok']]
        if q:
            items = [i for i in items if q in i['ip'].lower() or q in i['user'].lower()]
        return ok({'summary': summary, 'items': items[:200], 'total': len(items)})

    @guarded
    def service_fix(self, get):
        sid = self._service(get)
        fix = arg(get, 'fix', '')
        if fix == 'collection':
            services.install_collections(sid)
            return ok(msg=_('Коллекции установлены, CrowdSec перезагружен'))
        if fix == 'mysql_log' and sid == 'mysql':
            import cs_setup
            cs_setup.setup_services()
            core.run(['systemctl', 'reload', 'crowdsec'], 60)
            return ok(msg=_('Логи MySQL aaPanel подключены: /www/server/data/*.err'))
        if fix == 'pgsql_prefix' and sid == 'pgsql':
            services.set_pgsql_prefix()
            return ok(msg=_('PostgreSQL теперь пишет адрес клиента в лог'))
        if fix == 'pgsql_log' and sid == 'pgsql':
            import cs_setup
            cs_setup.setup_services()
            core.run(['systemctl', 'reload', 'crowdsec'], 60)
            return ok(msg=_('Логи PostgreSQL подключены'))
        if fix == 'mysql_verbosity' and sid == 'mysql':
            services.set_mysql_verbosity(3)
            return ok(msg=_('MySQL теперь пишет неудачные входы в лог'))
        return err(_('Неверные данные'))

    @guarded
    def service_rule_set(self, get):
        """Своё условие службы: N отказов за M минут -> бан на срок. enabled=0 возвращает общие правила."""
        sid = self._service(get)
        settings = core.load_settings()
        rules_ = dict(settings.get('service_rules') or {})
        if arg_bool(get, 'enabled'):
            r = services.check_rule(sid, {'attempts': arg(get, 'attempts'), 'minutes': arg(get, 'minutes'), 'duration': arg(get, 'duration')})
            rules_[sid] = r
            msg = _('Условие сохранено: %s за %d мин -> бан на %s', i18n.failures(r['attempts']), r['minutes'], r['duration'])
        else:
            rules_.pop(sid, None)
            msg = _('Служба банится по общим правилам')
        settings['service_rules'] = rules_
        settings.pop('service_bans', None)
        self._apply_rules(settings)
        return ok(msg=msg)

    @guarded
    def fail2ban_set(self, get):
        enabled = arg_bool(get, 'enabled')
        if not enabled:
            import cs_firewall
            ssh = services.BY_ID['ssh']
            if core.service_state(cs_firewall.SERVICE) != 'active':
                return err(_('Сначала включите firewall-баунсер: без него CrowdSec не закроет SSH'))
            if not all(c in services.installed_collections() for c in ssh['collections']):
                return err(_('Сначала поставьте коллекцию crowdsecurity/sshd'))
        services.set_fail2ban(enabled)
        return ok(msg=_('fail2ban снова охраняет SSH') if enabled else _('Jail sshd в fail2ban выключен, SSH охраняет CrowdSec'))

    # ------------------------------------------------------------ уведомления

    @guarded
    def notify_get(self, get):
        s = dict(watch.settings())
        s['has_token'] = bool(s.pop('tg_token', ''))
        hook = s.pop('webhook', '')
        # сам адрес webhook — секрет (в нём ключ доступа), показываем только хост
        s['webhook_host'] = hook.split('/')[2].rsplit('@', 1)[-1] if hook.count('/') >= 2 else ''  # без логина и пароля
        st = watch.load_state()
        __, timer, __ = core.run(['systemctl', 'is-active', watch.UNIT + '.timer'], 10)
        return ok({'settings': s, 'last_check': st.get('last_check'), 'last_send': st.get('last_send'), 'timer': timer.strip()})

    @guarded
    def notify_set(self, get):
        data = self._json_arg(get, 'notify')
        settings = core.load_settings()
        cur = dict(watch.settings())
        token = (data.get('tg_token') or '').strip() or cur.get('tg_token', '')  # пустое поле: токен не меняем
        chat = (data.get('tg_chat') or '').strip()
        if token and not watch.check_token(token):
            return err(_('Неверный токен бота: он выглядит как 123456789:AA…'))
        if chat and not watch.check_chat(chat):
            return err(_('Неверный chat id: число (у групп с минусом) или @имя канала'))
        webhook = (data.get('webhook') or '').strip() or ('' if data.get('webhook_clear') else cur.get('webhook', ''))
        if webhook and not watch.check_webhook(webhook):
            return err(_('Адрес webhook должен начинаться с https:// или http://'))
        fmt = data.get('webhook_format') or 'slack'
        if fmt not in watch.WEBHOOK_FORMATS:
            return err(_('Неверные данные'))
        try:
            surge = int(data.get('surge', 50))
            hour = int(data.get('daily_hour', 9))
        except (TypeError, ValueError):
            return err(_('Неверные данные'))
        if not 5 <= surge <= 100000 or not 0 <= hour <= 23:
            return err(_('Порог всплеска от 5, час сводки от 0 до 23'))
        settings['notify'] = {'enabled': bool(data.get('enabled')), 'restart': bool(data.get('restart')),
                              'tg_token': token, 'tg_chat': chat, 'webhook': webhook, 'webhook_format': fmt, 'on_down': True, 'on_surge': bool(data.get('on_surge')),
                              'surge': surge, 'daily': bool(data.get('daily')), 'daily_hour': hour}
        core.save_settings(settings)
        watch.ensure_timer()
        return ok(msg=_('Настройки сторожа сохранены'))

    @guarded
    def notify_test(self, get):
        # тест берёт то, что сейчас в полях формы: сохранять перед проверкой не обязательно
        s = dict(watch.settings())
        token = (arg(get, 'tg_token', '') or '').strip()
        chat = (arg(get, 'tg_chat', '') or '').strip()
        if token:
            if not watch.check_token(token):
                return err(_('Неверный токен бота: он выглядит как 123456789:AA…'))
            s['tg_token'] = token
        if chat:
            if not watch.check_chat(chat):
                return err(_('Неверный chat id: число (у групп с минусом) или @имя канала'))
            s['tg_chat'] = chat
        hook = (arg(get, 'webhook', '') or '').strip()
        if hook:
            if not watch.check_webhook(hook):
                return err(_('Адрес webhook должен начинаться с https:// или http://'))
            s['webhook'] = hook
        if arg(get, 'webhook_format', '') in watch.WEBHOOK_FORMATS:
            s['webhook_format'] = arg(get, 'webhook_format', '')
        okay, error = watch.send(watch.block('✅', _('Проверка связи'), [_('Уведомления CrowdSec WAF работают.')]), s)
        return ok(msg=_('Сообщение отправлено')) if okay else err(_('Сообщение не доставлено: %s', error))

    # ------------------------------------------------------------ сводка и опрос

    @guarded
    def dashboard(self, get):
        return ok(dash.dashboard())

    @guarded
    def live(self, get):
        return ok(dash.live())

    @guarded
    def orphans_list(self, get):
        return ok(dash.find_orphans())

    @guarded
    def orphans_remove(self, get):
        data = self._json_arg(get, 'items')
        ext = [str(x) for x in data.get('extensions') or []][:200]
        logs = [str(x) for x in data.get('logs') or []][:500]
        removed, freed = dash.remove_orphans(ext, logs)
        return ok(msg=_('Удалено: %d, освобождено %s', removed, '%.1f MB' % (freed / 1048576.0)))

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
    def decision_lookup(self, get):
        """Все решения по одному адресу, включая блоклист сообщества и подписки: их список «Блокировок» не грузит."""
        import ipaddress
        scope, value = core.check_target(arg(get, 'ip', ''))
        rows = core.flatten_decisions(core.cscli_json(['decisions', 'list', '--' + ('range' if scope.lower() == 'range' else 'ip'), value, '-a'], 60))
        # cscli отдаёт алерт целиком, со всеми его решениями: оставляем только те, что касаются адреса
        try:
            target = ipaddress.ip_network(value, strict=False)
        except ValueError:
            target = None

        def hits(v):
            try:
                return target is not None and ipaddress.ip_network(v, strict=False).overlaps(target)
            except ValueError:
                return v == value
        rows = [d for d in rows if hits(d.get('value') or '')]
        allow = [i['value'] for i in core.allowlist_items() or []]
        # история: атаки по адресу остаются в базе и после разблокировки
        hist = [core.simplify_alert(x) for x in core.ip_alerts('range' if scope.lower() == 'range' else 'ip', value, 20)]
        return ok({'value': value, 'decisions': rows, 'allowlisted': restrict.covered(value.split('/')[0], allow), 'history': hist})

    @guarded
    def decision_add(self, get):
        scope, value = core.check_target(arg(get, 'ip', ''))
        duration = core.check_duration(arg(get, 'duration', '4h'))
        reason = core.check_text(arg(get, 'reason', '')) or 'manual ban from aaPanel'
        mine = client_ip()
        if mine and restrict.covered(mine, [value]):
            return err(_('Это ваш текущий IP: так вы закроете себе доступ к сайтам'))
        flag = '-i' if scope == 'ip' else '-r'
        core.cscli(['decisions', 'add', flag, value, '-d', duration, '-R', reason, '-t', 'ban'])
        if flag == '--ip':
            try:
                core.drop_shadowed_captchas(value)  # бан главнее: капча этого адреса больше не нужна
            except core.CsError:
                pass
        dash.drop_cache()
        return ok(msg=_('%s заблокирован на %s', value, duration))

    @guarded
    def decisions_delete_many(self, get):
        import json
        try:
            ids = json.loads(arg(get, 'ids', '[]'))
        except ValueError:
            return err(_('Неверный id решения'))
        ids = [str(i) for i in ids if str(i).isdigit()][:500]
        if not ids:
            return err(_('Не выбрано ни одной блокировки'))
        for did in ids:
            core.cscli(['decisions', 'delete', '--id', did])
        dash.drop_cache()
        return ok(msg=_('Снято блокировок: %d', len(ids)))

    @guarded
    def decision_delete(self, get):
        did = str(arg(get, 'id', '')).strip()
        if did:
            if not did.isdigit():
                return err(_('Неверный id решения'))
            core.cscli(['decisions', 'delete', '--id', did])
            dash.drop_cache()
            return ok(msg=_('Блокировка снята'))
        scope, value = core.check_target(arg(get, 'ip', ''))
        core.cscli(['decisions', 'delete', '-i' if scope == 'ip' else '-r', value])
        return ok(msg=_('Все блокировки %s сняты', value))

    @guarded
    def decision_extend(self, get):
        """Новый срок бана: cscli не умеет менять срок, поэтому решение пересоздаём с тем же
        адресом, типом и причиной."""
        did = str(arg(get, 'id', '')).strip()
        if not did.isdigit():
            return err(_('Неверный id решения'))
        duration = core.check_duration(arg(get, 'duration', ''))
        found = None
        for d in core.flatten_decisions(core.cscli_json(['decisions', 'list'], 60)):
            if str(d['id']) == did:
                found = d
        if not found:
            return err(_('Блокировка не найдена, возможно, уже истекла'))
        scope = (found.get('scope') or 'Ip').lower()
        flag = '-r' if scope == 'range' else '-i'
        core.cscli(['decisions', 'add', flag, found['value'], '-d', duration,
                    '-R', found.get('scenario') or 'manual', '-t', found.get('type') or 'ban'])
        core.cscli(['decisions', 'delete', '--id', did])
        return ok(msg=_('Новый срок блокировки %s: %s', found['value'], duration))

    @guarded
    def ip_info(self, get):
        scope, value = core.check_target(arg(get, 'ip', ''))
        flag = '-i' if scope == 'ip' else '-r'
        decisions = core.flatten_decisions(core.cscli_json(['decisions', 'list', flag, value], 60))
        alerts = core.ip_alerts(scope, value)
        out = {'ip': value, 'decisions': decisions, 'alerts': [core.simplify_alert(a) for a in alerts],
               'events': [], 'traffic': [], 'flags': [], 'allowlisted': False}
        # запросы, которые выдали адрес: подробности пяти последних атак
        logs, __ = rules.site_maps()
        for a in alerts[:5]:
            full = core.cscli_json(['alerts', 'inspect', str(a.get('id')), '--details'], 60) or {}
            for ev in core.alert_events(full, 20):
                ev['scenario'] = a.get('scenario')
                path = ev.pop('datasource_path', '')
                ev['site'] = ev.get('target_fqdn') or logs.get(path, '')
                out['events'].append(ev)
        if scope == 'ip':
            act = traffic.ip_activity(value) or {'sites': [], 'flags': []}
            out['traffic'], out['flags'] = act['sites'], act['flags']
        for i in core.allowlist_items() or []:
            if i.get('value') == value:
                out['allowlisted'] = True
        if alerts:
            src = alerts[0].get('source') or {}
            out.update(country=src.get('cn', ''), as_name=src.get('as_name', ''), as_number=src.get('as_number', ''),
                       range=src.get('range', ''))
        return ok(out)

    # ------------------------------------------------------------ правила

    @guarded
    def rules_get(self, get):
        settings = core.load_settings()
        cap = dict(rules.captcha_settings(settings))
        cap['has_secret'] = bool(cap.pop('secret_key', ''))
        sim = rules.simulation_status() if core.installed() else {'global': False, 'scenarios': []}
        logs, domains = rules.site_maps()
        return ok({'bans': rules.bans_settings(settings), 'captcha': cap, 'trap': rules.trap_enabled(settings),
                   'exclusions': settings.get('exclusions') or [], 'appsec_rules': settings.get('appsec_rules') or {},
                   'custom_rules': settings.get('custom_rules') or [],
                   'simulation': sim, 'sites': sorted(domains), 'appsec': bool(settings.get('appsec')),
                   'connected': os.path.exists(nginx.HTTP_CONF)})

    def _apply_rules(self, settings):
        rules.apply(rules.build_changes(settings))
        core.save_settings(settings)

    def _json_arg(self, get, name):
        import json
        try:
            data = json.loads(arg(get, name, '{}') or '{}')
        except ValueError:
            raise core.CsError(_('Неверные данные'))
        if not isinstance(data, dict):
            raise core.CsError(_('Неверные данные'))
        return data

    @guarded
    def bans_set(self, get):
        settings = core.load_settings()
        settings['bans'] = rules.check_bans(self._json_arg(get, 'bans'))
        self._apply_rules(settings)
        return ok(msg=_('Сроки банов сохранены. Они действуют на новые блокировки.'))

    @guarded
    def trap_set(self, get):
        settings = core.load_settings()
        settings['trap'] = arg_bool(get, 'enabled')
        self._apply_rules(settings)
        return ok(msg=_('Ловушка включена: запрос к секретному файлу сразу даёт бан') if settings['trap'] else _('Ловушка выключена'))

    @guarded
    def captcha_set(self, get):
        settings = core.load_settings()
        data = self._json_arg(get, 'captcha')
        old = rules.captcha_settings(settings)
        if not data.get('secret_key') and old.get('secret_key'):
            data['secret_key'] = old['secret_key']  # секрет в окно не отдаём: пустое поле значит «не менять»
        settings['captcha'] = rules.check_captcha(data)
        self._apply_rules(settings)
        # баунсер читает ключи капчи при старте nginx: обновляем его конфиг и http-уровень
        if os.path.exists(nginx.HTTP_CONF):
            # шаблон капчи мог появиться с новой версией плагина: без него капча не поднимется,
            # и баунсер вместо неё молча выдаёт бан
            nginx.deploy_lua(core.PLUGIN_DIR)
            conf = nginx.bouncer_conf()
            appsec_url = nginx.appsec_url() if settings.get('appsec') else ''
            core.write_atomic(nginx.BOUNCER_CONF, nginx.render_bouncer_conf(conf.get('API_KEY', ''), appsec_url,
                                                                            settings['captcha']), 0o600)
            nginx.apply({nginx.HTTP_CONF: nginx.render_http_conf(settings['captcha']['enabled'])})
        return ok(msg=_('Капча включена для HTTP-атак') if settings['captcha']['enabled'] else _('Капча выключена, нарушители получают бан'))

    @guarded
    def exclusion_add(self, get):
        settings = core.load_settings()
        logs, domains = rules.site_maps()
        ex = rules.check_exclusion(self._json_arg(get, 'exclusion'), set(domains))
        items = settings.get('exclusions') or []
        if any(e.get('id') == ex['id'] for e in items):
            # изменение: заменяем на месте, порядок списка сохраняется
            settings['exclusions'] = [ex if e.get('id') == ex['id'] else e for e in items]
            self._apply_rules(settings)
            return ok(msg=_('Исключение изменено'))
        if len(items) >= 100:
            return err(_('Не больше 100 исключений'))
        settings['exclusions'] = items + [ex]
        self._apply_rules(settings)
        return ok(msg=_('Исключение добавлено'))

    @guarded
    def exclusion_remove(self, get):
        settings = core.load_settings()
        eid = str(arg(get, 'id', ''))
        items = settings.get('exclusions') or []
        settings['exclusions'] = [e for e in items if e.get('id') != eid]
        if len(settings['exclusions']) == len(items):
            return err(_('Исключение не найдено'))
        self._apply_rules(settings)
        return ok(msg=_('Исключение удалено'))

    @guarded
    def appsec_rule_mode(self, get):
        settings = core.load_settings()
        kind, name = core.check_hub_item('appsec-rules', arg(get, 'item', ''))
        mode = arg(get, 'mode', '')
        modes = dict(settings.get('appsec_rules') or {})
        if mode in rules.RULE_MODES:
            modes[name] = mode
        elif mode in ('', 'on'):
            modes.pop(name, None)
        else:
            return err(_('Неизвестный режим правила'))
        settings['appsec_rules'] = modes
        self._apply_rules(settings)
        return ok(msg={'observe': _('Правило %s только наблюдает', name), 'off': _('Правило %s выключено', name)}
                  .get(mode, _('Правило %s работает', name)))

    @guarded
    def custom_rule_save(self, get):
        settings = core.load_settings()
        rule = rules.check_custom_rule(self._json_arg(get, 'rule'))
        items = [r for r in settings.get('custom_rules') or [] if r['slug'] != rule['slug']]
        if len(items) >= 50:
            return err(_('Не больше 50 своих правил'))
        settings['custom_rules'] = items + [rule]
        self._apply_rules(settings)
        return ok(msg=_('Правило %s сохранено', rule['slug']))

    @guarded
    def custom_rule_remove(self, get):
        settings = core.load_settings()
        slug = str(arg(get, 'slug', ''))
        items = settings.get('custom_rules') or []
        settings['custom_rules'] = [r for r in items if r['slug'] != slug]
        if len(settings['custom_rules']) == len(items):
            return err(_('Правило не найдено'))
        self._apply_rules(settings)
        return ok(msg=_('Правило %s удалено', slug))

    @guarded
    def rules_export(self, get):
        settings = core.load_settings()
        sim = rules.simulation_status()['scenarios'] if core.installed() else []
        return ok(rules.export_rules(settings, sim, core.allowlist_items() or []))

    @guarded
    def rules_import(self, get):
        settings = core.load_settings()
        logs, domains = rules.site_maps()
        try:
            new, sim, allow = rules.import_rules(settings, self._json_arg(get, 'data'), set(domains))
        except (TypeError, AttributeError, ValueError, KeyError):
            # кривой файл (не тот тип в поле): понятная ошибка вместо трейсбека панели
            return err(_('Файл правил повреждён или не той версии'))
        self._apply_rules(new)
        # режим «наблюдать» сценариев: ровно как в файле
        if sim is not None:
            current = set(rules.simulation_status()['scenarios'])
            for name in set(sim) - current:
                core.cscli(['simulation', 'enable', name])
            for name in current - set(sim):
                core.cscli(['simulation', 'disable', name])
            core.run(['systemctl', 'reload', 'crowdsec'], 120)
        have = {i['value'] for i in core.allowlist_items() or []}
        core.ensure_allowlist()
        added = 0
        for i in allow:
            if i['value'] not in have:
                cmd = ['allowlists', 'add', core.ALLOWLIST, i['value']]
                if i['comment']:
                    cmd += ['-d', i['comment']]
                core.cscli(cmd)
                added += 1
        if os.path.exists(nginx.HTTP_CONF):
            conf = nginx.bouncer_conf()
            appsec_url = nginx.appsec_url() if new.get('appsec') else ''
            core.write_atomic(nginx.BOUNCER_CONF, nginx.render_bouncer_conf(
                conf.get('API_KEY', ''), appsec_url, rules.captcha_settings(new)), 0o600)
            nginx.deploy_lua(core.PLUGIN_DIR)
            nginx.apply({nginx.HTTP_CONF: nginx.render_http_conf(rules.captcha_settings(new)['enabled'])})
        if added:
            self._restrict_refresh()
        return ok(msg=_('Правила импортированы, в белый список добавлено адресов: %d', added))

    @guarded
    def scenario_simulation(self, get):
        kind, name = core.check_hub_item('scenarios', arg(get, 'item', ''))
        on = arg_bool(get, 'on')
        rules.set_simulation(name, on)
        return ok(msg=_('Сценарий %s только наблюдает', name) if on else _('Сценарий %s снова банит', name))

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
        logs, __ = rules.site_maps()
        data['events_list'] = core.alert_events(a)
        for ev in data['events_list']:
            path = ev.pop('datasource_path', '')
            if not ev.get('target_fqdn') and logs.get(path):
                ev['target_fqdn'] = logs[path]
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
        self._restrict_refresh()
        return ok(msg=_('%s в белом списке', value))

    @guarded
    def allow_remove(self, get):
        scope, value = core.check_target(arg(get, 'ip', ''))
        if restrict.critical_in(restrict.settings()['ports']):
            rest = [v for v in self._allow_values() if v != value]
            mine = client_ip()
            if mine and restrict.covered(mine, self._allow_values()) and not restrict.covered(mine, rest):
                return err(_('Нельзя убрать %s: это ваш текущий адрес, а SSH или панель открыты только для белого списка', value))
        core.cscli(['allowlists', 'remove', core.ALLOWLIST, value])
        self._restrict_refresh()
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
        if period == '24h' and arg_bool(get, 'live'):
            # окно открыто на «24 часа»: перед ответом дочитываем логи, данные идут вживую
            try:
                traffic.collect_if_stale(5)
            except Exception:
                pass
        data = traffic.summary(site, period)
        data['live'] = period == '24h'
        data['site'] = site
        data['period'] = period
        return ok(data)

    @guarded
    def traffic_collect(self, get):
        return ok({'id': core.start_job('traffic', 'traffic')})

    @guarded
    def logs_info(self, get):
        data = traffic.logs_overview()
        data['settings'] = core.public_settings()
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
