# coding: utf-8
"""Сторож и уведомления. Таймер systemd раз в 5 минут запускает `cs_watch.py check`:

  * CrowdSec не работает -> перезапуск, сообщение о падении и о том, поднялся ли;
  * firewall-баунсер включён в плагине, но служба стоит -> перезапуск и сообщение;
  * баунсер в nginx не запустился (init-state с ошибкой) -> сообщение;
  * за последний час атак больше порога -> сообщение (не чаще раза в час);
  * сводка за сутки в заданный час, если включена.

Сообщения уходят в Telegram через бота пользователя (токен и chat id в настройках плагина).
Повторно о том же состоянии сторож не пишет: прошлые состояния лежат в watchdog-state.json.
"""
import json
import os
import sys
import time
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import cs_core as core  # noqa: E402
from cs_i18n import _  # noqa: E402

STATE_FILE = os.path.join(core.DATA_DIR, 'watchdog-state.json')
UNIT = 'crowdsec-waf-watchdog'
UNIT_DIR = '/etc/systemd/system'
TG_API = 'https://api.telegram.org/bot%s/sendMessage'

WEBHOOK_FORMATS = ('slack', 'discord', 'ntfy', 'json')
DEFAULTS = {'enabled': True, 'restart': True, 'tg_token': '', 'tg_chat': '', 'webhook': '', 'webhook_format': 'slack',
            'on_down': True, 'on_surge': True, 'surge': 50, 'daily': False, 'daily_hour': 9}


def settings():
    d = dict(DEFAULTS)
    d.update(core.load_settings().get('notify') or {})
    return d


def load_state():
    try:
        return json.loads(core.read(STATE_FILE, '{}') or '{}')
    except ValueError:
        return {}


def save_state(st):
    core.write_json(STATE_FILE, st)


# ---------------------------------------------------------------- Telegram

def check_token(token):
    import re
    return bool(re.match(r'^\d{5,15}:[A-Za-z0-9_-]{30,64}$', token or ''))


def check_chat(chat):
    import re
    return bool(re.match(r'^(-?\d{3,20}|@[A-Za-z0-9_]{5,64})$', chat or ''))


def check_webhook(url):
    import re
    return bool(re.match(r'^https?://[^\s/?#]+[^\s]*$', url or '')) and len(url) <= 500


def plain(text):
    """Текст сообщения без HTML-разметки Telegram: для webhook."""
    import html
    import re
    return html.unescape(re.sub(r'</?(b|code|i)>', '', text))


def channels(s):
    """Куда слать: Telegram и/или webhook. Пусто — уведомления не настроены."""
    out = []
    if s.get('tg_token') and s.get('tg_chat'):
        out.append('telegram')
    if s.get('webhook'):
        out.append('webhook')
    return out


def esc(text):
    import html
    return html.escape(str(text), quote=False)


def block(icon, title, lines=(), items=None, items_title=None):
    """Одно событие для Telegram: жирный заголовок со значком, строки цифр, по желанию список «чаще всего».
    Всё, кроме разметки заголовка, экранируется: сообщение уходит с parse_mode=HTML."""
    out = ['<b>%s %s</b>' % (icon, esc(title))]
    out += [esc(x) for x in lines if x]
    if items:
        out.append('')
        if items_title:
            out.append(esc(items_title))
        out += ['• <code>%s</code> — %s' % (esc(k), esc(v)) for k, v in items]
    return '\n'.join(out)


def send(text, s=None):
    """Отправка во все настроенные каналы. Возвращает (ok, ошибка): ok, только если дошло везде."""
    s = s or settings()
    ch = channels(s)
    if not ch:
        return False, _('Уведомления не настроены')
    errors = []
    for name in ch:
        okay, error = (send_telegram if name == 'telegram' else send_webhook)(text, s)
        if not okay:
            errors.append('%s: %s' % ('Telegram' if name == 'telegram' else 'webhook', error))
    return not errors, '; '.join(errors)


def send_webhook(text, s):
    """Slack и совместимые (Mattermost, Rocket.Chat), Discord, ntfy или просто JSON."""
    host = os.uname().nodename if hasattr(os, 'uname') else ''
    body = plain(text)
    fmt = s.get('webhook_format') or 'slack'
    headers = {'User-Agent': 'aapanel-crowdsec'}
    if fmt == 'ntfy':
        data = body.encode('utf-8')
        headers.update({'Title': 'CrowdSec WAF - %s' % host, 'Content-Type': 'text/plain; charset=utf-8'})
    else:
        title = 'CrowdSec WAF · %s' % host
        payload = {'slack': {'text': '*%s*\n\n%s' % (title, body)}, 'discord': {'content': ('**%s**\n\n%s' % (title, body))[:1990]},
                   'json': {'title': 'CrowdSec WAF', 'host': host, 'text': body}}[fmt]
        data = json.dumps(payload, ensure_ascii=False).encode('utf-8')
        headers['Content-Type'] = 'application/json'
    try:
        with urllib.request.urlopen(urllib.request.Request(s['webhook'], data=data, headers=headers), timeout=15) as r:
            return 200 <= r.status < 300, '' if 200 <= r.status < 300 else 'HTTP %d' % r.status
    except Exception as e:  # адрес недоступен, 4xx/5xx: в ответ окну и в лог сторожа
        return False, str(e)[:200]


def send_telegram(text, s):
    """Отправка в Telegram (HTML-разметка). Возвращает (ok, ошибка)."""
    host = os.uname().nodename if hasattr(os, 'uname') else ''
    body = urllib.parse.urlencode({'chat_id': s['tg_chat'], 'text': '🛡 <b>CrowdSec WAF</b> · %s\n\n%s' % (esc(host), text),
                                   'parse_mode': 'HTML', 'disable_web_page_preview': 'true'}).encode()
    try:
        with urllib.request.urlopen(urllib.request.Request(TG_API % s['tg_token'], data=body), timeout=15) as r:
            data = json.loads(r.read() or b'{}')
        return bool(data.get('ok')), data.get('description', '')
    except Exception as e:  # сеть, неверный токен, chat id: в ответ окну и в лог сторожа
        return False, str(e)[:200]


# ---------------------------------------------------------------- проверки

def _restart(unit):
    code, out, err = core.run(['systemctl', 'restart', unit], 120)
    time.sleep(5)
    return core.service_state(unit) == 'active'


def restrict_check():
    """Таблица портов на месте и собрана с актуальными своими сетями и белым списком. True — таблицы нет."""
    import cs_restrict
    import cs_geo
    if cs_geo.stale():
        try:
            cs_geo.spawn_build()  # базы GeoLite обновились или выбор поменялся: собрать подсети заново
        except core.CsError:
            pass  # сборку уже запустило окно: следующий проход проверит снова
    st = cs_restrict.settings()
    geo4, geo6 = cs_geo.ranges()
    # таблица нужна, только когда в ней есть что применять (подсети стран могут ещё собираться)
    if not (st['ports'] or st['closed'] or geo4 or geo6):
        return False
    def lost():
        # без белого списка таблица стран намеренно не собирается: её отсутствие тогда не поломка
        return ((st['ports'] or st['closed']) and not cs_restrict.table_exists()) or \
            ((geo4 or geo6) and not cs_restrict.table_exists(cs_restrict.GEO_TABLE) and cs_restrict.current_allowlist() is not None)
    missing = lost()
    try:
        if missing or cs_restrict.needs_rebuild():
            cs_restrict.apply()
            missing = lost()
    except core.CsError:
        pass
    return bool(missing)


def check(now=None):
    """Один проход сторожа. Возвращает список отправленных сообщений (для лога и тестов)."""
    import cs_firewall
    import cs_nginx
    now = int(now or time.time())
    s = settings()
    if core.installed():
        try:
            import cs_updates
            cs_updates.refresh_lists()  # раз в сутки, только репозиторий CrowdSec
        except Exception:  # сеть или блокировка dpkg: проверим завтра, сторож из-за этого не падает
            pass
    if core.installed() and core.service_state('crowdsec') == 'active':
        try:
            core.drop_shadowed_captchas()  # капча при бане того же адреса лишняя
        except core.CsError:
            pass
    if not s['enabled']:
        # правила портов держим в порядке всегда: это защита, а не уведомления
        restrict_check()
        return []
    st = load_state()
    msgs = []

    def transition(key, bad, text_bad, text_ok):
        """Сообщение только при смене состояния: упало -> поднялось."""
        was = st.get(key)
        if bad and was != 'bad':
            msgs.append(text_bad)
        elif not bad and was == 'bad':
            msgs.append(text_ok)
        st[key] = 'bad' if bad else 'ok'

    if core.installed():
        state = core.service_state('crowdsec')
        if state != 'active' and s['restart']:
            up = _restart('crowdsec')
            transition('crowdsec', not up,
                       block('🔴', _('CrowdSec упал, перезапуск не помог'), [_('Состояние: %s', state), _('Сайты работают, но новых решений нет.')]),
                       block('🟢', _('CrowdSec снова работает')))
            if up:
                msgs.append(block('🟠', _('CrowdSec упал и перезапущен сторожем'), [_('Было: %s', state)]))
        else:
            transition('crowdsec', state != 'active', block('🔴', _('CrowdSec не работает'), [_('Состояние: %s', state)]),
                       block('🟢', _('CrowdSec снова работает')))

    fw = (core.load_settings().get('firewall') or {})
    if cs_firewall.installed() and core.run(['systemctl', 'is-enabled', cs_firewall.SERVICE], 10)[1].strip() == 'enabled':
        state = core.service_state(cs_firewall.SERVICE)
        if state != 'active' and s['restart']:
            up = _restart(cs_firewall.SERVICE)
            transition('firewall', not up, block('🔴', _('Firewall-баунсер упал, перезапуск не помог'), [_('Состояние: %s', state)]),
                       block('🟢', _('Firewall-баунсер снова работает')))
            if up:
                msgs.append(block('🟠', _('Firewall-баунсер упал и перезапущен сторожем'), [_('Было: %s', state)]))
        else:
            transition('firewall', state != 'active', block('🔴', _('Firewall-баунсер не работает'), [_('Состояние: %s', state)]),
                       block('🟢', _('Firewall-баунсер снова работает')))

    if os.path.exists(cs_nginx.HTTP_CONF):
        init = cs_nginx.init_state()
        transition('nginx_bouncer', bool(init and not init['ok']),
                   block('🔴', _('Баунсер в nginx не запустился'), [(init or {}).get('text', '')[:200]]),
                   block('🟢', _('Баунсер в nginx снова работает')))

    # условие бана для входа в панель исполняет сторож: у панели нет лога для CrowdSec
    if core.installed():
        try:
            import cs_services
            banned = cs_services.enforce_panel_rule(now)
            if banned:
                msgs.append(block('🔒', _('Перебор входа в панель'), [_('Забанены: %s', ', '.join(banned))]))
        except Exception:
            pass

    import cs_restrict
    if cs_restrict.wanted():
        missing = restrict_check()
        transition('restrict', missing, block('🔴', _('Правила портов пропали из nftables'), [_('Восстановить не удалось.')]),
                   block('🟢', _('Правила портов снова на месте')))

    if core.installed():
        # о новой версии пакета пишем один раз
        import cs_updates
        seen = st.setdefault('updates_seen', {})
        for pkg, v in cs_updates.status().items():
            if v['newer'] and seen.get(pkg) != v['candidate']:
                msgs.append(block('🆕', _('Вышла новая версия'), ['%s: %s → %s' % (pkg, v['installed'], v['candidate']),
                                                                   _('Обновить можно в окне плагина: «Статус» → «Сводка».')]))
                seen[pkg] = v['candidate']

    if s['on_surge'] and core.installed():
        try:
            alerts = core.cscli_json(['alerts', 'list', '--since', '1h', '-l', '0'], 60) or []
        except core.CsError:
            alerts = []
        # атака = пара «адрес + сценарий»: AppSec пишет алерт на каждый отклонённый запрос, и один сканер
        # за пару секунд дал бы сотню «атак», хотя его уже забанили
        pairs = {((a.get('source') or {}).get('ip') or (a.get('source') or {}).get('range'), a.get('scenario')) for a in alerts}
        if len(pairs) >= int(s['surge']) and now - int(st.get('surge_at', 0)) >= 3600:
            top = {}
            for __, scen in pairs:
                top[scen] = top.get(scen, 0) + 1
            first = sorted(top.items(), key=lambda x: -x[1])[:5]
            ips = len({ip for ip, __ in pairs} - {None})
            msgs.append(block('⚠️', _('Всплеск атак'), [_('За последний час: %d с %d адресов', len(pairs), ips)],
                              first, _('Чаще всего:')))
            st['surge_at'] = now

    if s['daily'] and core.installed():
        hour = time.localtime(now).tm_hour
        day = time.strftime('%Y-%m-%d', time.localtime(now))
        if hour == int(s['daily_hour']) and st.get('daily_day') != day:
            import cs_dash
            try:
                d = cs_dash.dashboard()
                t = d['totals']
                sc = [(x['key'], x['n']) for x in d['scenarios'][:5]]
                cn = ', '.join('%s %d' % (x['key'], x['n']) for x in d.get('countries', [])[:5])
                msgs.append(block('📊', _('Сводка за сутки'), [
                    _('⚔️ Атак: %d с %d адресов', t['alerts'], t['ips']),
                    _('🧱 AppSec заблокировал: %d', t['waf']),
                    _('⛔ Банов выдано: %d', t['with_ban']),
                    _('🌍 Страны: %s', cn) if cn else '',
                ], sc, _('Чаще всего:')))
            except core.CsError:
                pass
            st['daily_day'] = day

    if msgs and channels(s):
        okay, error = send('\n\n'.join(msgs), s)
        st['last_send'] = {'at': now, 'ok': okay, 'error': error}
    st['last_check'] = now
    save_state(st)
    return msgs


# ---------------------------------------------------------------- таймер

def render_service(python, plugin_dir):
    return '''[Unit]
Description=CrowdSec WAF for aaPanel: watchdog and notifications

[Service]
Type=oneshot
ExecStart=%s %s/cs_watch.py check
Nice=10
''' % (python, plugin_dir)


def render_timer():
    return '''[Unit]
Description=CrowdSec WAF for aaPanel: watchdog every 5 minutes

[Timer]
OnCalendar=*:0/5
RandomizedDelaySec=30
Persistent=true

[Install]
WantedBy=timers.target
'''


def ensure_timer():
    py = core.PANEL_PYTHON if os.path.exists(core.PANEL_PYTHON) else '/usr/bin/python3'
    changed = False
    for name, text in ((UNIT + '.service', render_service(py, core.PLUGIN_DIR)), (UNIT + '.timer', render_timer())):
        path = os.path.join(UNIT_DIR, name)
        if core.read(path) != text:
            core.write_atomic(path, text)
            changed = True
    if changed:
        core.run(['systemctl', 'daemon-reload'], 60)
    core.run(['systemctl', 'enable', UNIT + '.timer'], 60)
    core.run(['systemctl', 'restart' if changed else 'start', UNIT + '.timer'], 60)


def remove_timer():
    core.run(['systemctl', 'disable', '--now', UNIT + '.timer'], 60)
    for name in (UNIT + '.service', UNIT + '.timer'):
        try:
            os.remove(os.path.join(UNIT_DIR, name))
        except OSError:
            pass
    core.run(['systemctl', 'daemon-reload'], 60)


def main(argv):
    if len(argv) > 1 and argv[1] == 'check':
        for m in check():
            print(m)
        return 0
    print('usage: cs_watch.py check')
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
