# coding: utf-8
"""Перевод сообщений бэкенда CrowdSec WAF.

Исходный язык — русский: в коде строки пишутся по-русски и оборачиваются в _(). Если панель
на русском, строка возвращается как есть, при любом другом языке — английский вариант из EN.
tests/test_i18n.py проверяет, что у каждой строки из _() в коде есть английский вариант.
"""
import json
import os
import time

SETTINGS = '/www/server/panel/BTPanel/languages/settings.json'
_cache = {'lang': None, 'at': 0}


def current():
    """ru или en. Язык панели берём так же, как сама панель (public.get_set_language),
    а не из config.json: там остаётся язык установки. CSW_LANG переопределяет (для тестов)."""
    forced = os.environ.get('CSW_LANG')
    if forced:
        return 'ru' if forced.startswith('ru') else 'en'
    now = time.time()
    if _cache['lang'] and now - _cache['at'] < 5:
        return _cache['lang']
    lang = 'en'
    try:
        with open(SETTINGS, encoding='utf-8') as f:
            lang = 'ru' if str(json.load(f).get('default', '')).startswith('ru') else 'en'
    except (OSError, ValueError, AttributeError):
        pass
    _cache.update(lang=lang, at=now)
    return lang


def _(text, *args):
    if current() != 'ru':
        text = EN.get(text, text)
    return text % args if args else text


def ru_plural(n, one, few, many):
    """Форма слова после числа: 1 отказ, 2 отказа, 5 отказов, 11 отказов, 21 отказ."""
    n = abs(int(n))
    if n % 10 == 1 and n % 100 != 11:
        return one
    if 2 <= n % 10 <= 4 and not 12 <= n % 100 <= 14:
        return few
    return many


def failures(n):
    """«3 отказа» / «3 failures» — число со словом в нужной форме."""
    if current() == 'ru':
        return '%d %s' % (n, ru_plural(n, 'отказ', 'отказа', 'отказов'))
    return '%d %s' % (n, 'failure' if int(n) == 1 else 'failures')


# Русский → английский. Ключ — строка ровно как в _() в коде.
EN = {
    # cs_core
    'CrowdSec не установлен': 'CrowdSec is not installed',
    'cscli вернул не JSON: %s': 'cscli did not return JSON: %s',
    'Укажите IP-адрес или подсеть': 'Enter an IP address or a subnet',
    'Слишком широкая подсеть: %s': 'The subnet is too wide: %s',
    'Неверный IP-адрес или подсеть: %s': 'Invalid IP address or subnet: %s',
    'Срок: число и m, h или d, например 4h или 7d': 'Duration: a number and m, h or d, for example 4h or 7d',
    'Срок должен быть больше нуля': 'The duration must be greater than zero',
    'Срок не больше года': 'The duration cannot exceed one year',
    'Слишком длинный текст (до %d символов)': 'The text is too long (up to %d characters)',
    'В тексте есть управляющие символы': 'The text contains control characters',
    'Неизвестный тип элемента хаба': 'Unknown hub item type',
    'Неверное имя элемента хаба: %s': 'Invalid hub item name: %s',
    'Неверный id задачи': 'Invalid job id',
    'Задача не найдена': 'Job not found',
    'Уже выполняется задача %s': 'Job %s is already running',
    'Не удалось запустить задачу: %s': 'Could not start the job: %s',
    # cs_nginx
    'nginx не перезагрузился: %s': 'nginx did not reload: %s',
    'Неверное имя сайта: %s': 'Invalid site name: %s',
    'Сайт не найден: %s': 'Site not found: %s',
    'nginx -t не проходит ещё до изменений, сначала исправьте конфиг: %s':
        'nginx -t fails even before the changes, fix the configuration first: %s',
    'nginx -t не прошёл, изменения отменены: %s': 'nginx -t failed, the changes were rolled back: %s',
    'Сначала подключите CrowdSec к nginx (вкладка «Статус»)': 'Connect CrowdSec to nginx first (the Status tab)',
    # cs_setup
    'Команда не уложилась в %d с': 'The command did not finish in %d s',
    'Команда завершилась с кодом %d': 'The command exited with code %d',
    'Репозиторий CrowdSec уже подключён': 'The CrowdSec repository is already set up',
    'Подключаю репозиторий packagecloud.io/crowdsec': 'Adding the packagecloud.io/crowdsec repository',
    'Отпечаток ключа не совпал: ждали %s, пришёл %s. Репозиторий не подключён.':
        'The key fingerprint does not match: expected %s, got %s. The repository was not added.',
    'Отпечаток ключа совпал: %s': 'The key fingerprint matches: %s',
    'CrowdSec %s уже установлен': 'CrowdSec %s is already installed',
    'Устанавливаю CrowdSec': 'Installing CrowdSec',
    'После установки версия CrowdSec %s, нужна не ниже %s': 'CrowdSec %s is installed, but at least %s is required',
    'Local API CrowdSec не отвечает. Посмотрите /var/log/crowdsec.log': 'The CrowdSec Local API does not respond. Check /var/log/crowdsec.log',
    'Регистрирую баунсер %s': 'Registering the %s bouncer',
    'cscli не выдал ключ баунсера': 'cscli did not return a bouncer key',
    'nginx aaPanel не найден, баунсер не подключаю': 'aaPanel nginx not found, the bouncer is not connected',
    'В nginx нет модуля Lua: баунсер не подключаю. CrowdSec будет только находить атаки. Как добавить Lua, написано в README плагина.':
        'nginx has no Lua module, so the bouncer is not connected. CrowdSec will only detect attacks. The plugin README explains how to add Lua.',
    'Копирую Lua-библиотеки в %s': 'Copying the Lua libraries to %s',
    'Подключаю баунсер к nginx: nginx -t и перезагрузка': 'Connecting the bouncer to nginx: nginx -t and reload',
    'Обновляю индекс хаба': 'Updating the hub index',
    'Перезапускаю CrowdSec с новыми настройками': 'Restarting CrowdSec with the new settings',
    'Готово. Защиту сайтов включайте на вкладке «Сайты».': 'Done. Turn on protection for sites on the Sites tab.',
    'AppSec включён': 'AppSec is on',
    'AppSec выключен': 'AppSec is off',
    'Плагин отключён от nginx. CrowdSec остался установлен.': 'The plugin is disconnected from nginx. CrowdSec stays installed.',
    'Ошибка: %s': 'Error: %s',
    'Адрес сервера %s добавлен в белый список': 'Server address %s added to the allowlist',
    # crowdsec_waf_main
    'Защита сайта %s выключена': 'Protection for %s is off',
    'Сайт %s защищён': '%s is protected',
    'Баунсер отключён от nginx, сайты работают без проверки': 'The bouncer is disconnected from nginx, sites run without checks',
    'Это ваш текущий IP: так вы закроете себе доступ к сайтам': 'This is your current IP: you would lock yourself out of the sites',
    '%s заблокирован на %s': '%s is banned for %s',
    'Неверный id решения': 'Invalid decision id',
    'Блокировка снята': 'Ban removed',
    'Все блокировки %s сняты': 'All bans for %s removed',
    'Неверный id атаки': 'Invalid attack id',
    'Готово, но CrowdSec не перечитал настройки: %s': 'Done, but CrowdSec did not reload its settings: %s',
    'Готово: %s': 'Done: %s',
    'Хаб обновлён': 'Hub updated',
    '%s в белом списке': '%s is in the allowlist',
    '%s убран из белого списка': '%s removed from the allowlist',
    'Неизвестный журнал': 'Unknown log',
    'Ничего не изменилось': 'Nothing changed',
    'Защита включена на сайтах: %d': 'Protection turned on for sites: %d',
    'Защита снята с сайтов: %d': 'Protection turned off for sites: %d',
    'Удалено: %d, освобождено %s': 'Removed: %d, freed %s',
    'Не выбрано ни одной блокировки': 'No bans selected',
    'Снято блокировок: %d': 'Bans removed: %d',
    'Firewall-баунсер не установлен': 'The firewall bouncer is not installed',
    'Firewall-баунсер работает': 'The firewall bouncer is running',
    'Firewall-баунсер остановлен': 'The firewall bouncer is stopped',
    'хуки: input, forward': 'hooks: input, forward',
    'хуки: input': 'hooks: input',
    # cs_firewall
    'Нет конфига %s': 'No config %s',
    'Firewall-баунсер не перезапустился: %s': 'The firewall bouncer did not restart: %s',
    # cs_setup: файрвол
    'Ваш адрес %s добавлен в белый список, чтобы файрвол его не закрыл': 'Your address %s was added to the allowlist so the firewall does not lock it out',
    'Устанавливаю %s': 'Installing %s',
    'Пакет %s не установился': 'Package %s was not installed',
    'Хуки nftables: %s': 'nftables hooks: %s',
    'Служба %s не запустилась: %s': 'Service %s did not start: %s',
    'Ваш адрес %s оказался в наборе блокировки, firewall-баунсер остановлен. Проверьте белый список.': 'Your address %s ended up in the block set, the firewall bouncer was stopped. Check the allowlist.',
    'Firewall-баунсер работает. Адресов в блокировке: IPv4 %d, IPv6 %d': 'The firewall bouncer is running. Blocked addresses: IPv4 %d, IPv6 %d',
    'Неверный токен бота: он выглядит как 123456789:AA…': 'Invalid bot token: it looks like 123456789:AA…',
    'Неверный chat id: число (у групп с минусом) или @имя канала': 'Invalid chat id: a number (negative for groups) or @channel_name',
    'Порог всплеска от 5, час сводки от 0 до 23': 'Surge threshold from 5, digest hour from 0 to 23',
    'Настройки сторожа сохранены': 'Watchdog settings saved',
    'Проверка связи: уведомления CrowdSec WAF работают.': 'Connection test: CrowdSec WAF notifications work.',
    'Сообщение отправлено': 'Message sent',
    'Включаю сторожа (таймер %s)': 'Turning on the watchdog (timer %s)',
    # cs_watch
    'CrowdSec упал (%s), перезапуск не помог. Сайты работают без новых решений.': 'CrowdSec went down (%s), the restart did not help. Sites run without new decisions.',
    'CrowdSec снова работает': 'CrowdSec is running again',
    'CrowdSec упал (%s) и перезапущен сторожем': 'CrowdSec went down (%s) and was restarted by the watchdog',
    'CrowdSec не работает: %s': 'CrowdSec is not running: %s',
    'Firewall-баунсер упал (%s), перезапуск не помог': 'The firewall bouncer went down (%s), the restart did not help',
    'Firewall-баунсер снова работает': 'The firewall bouncer is running again',
    'Firewall-баунсер упал (%s) и перезапущен сторожем': 'The firewall bouncer went down (%s) and was restarted by the watchdog',
    'Firewall-баунсер не работает: %s': 'The firewall bouncer is not running: %s',
    'Баунсер в nginx не запустился: %s': 'The nginx bouncer did not start: %s',
    'Баунсер в nginx снова работает': 'The nginx bouncer is running again',
    'Всплеск атак: %d за последний час. Чаще всего: %s': 'Attack surge: %d in the last hour. Most frequent: %s',
    'Сводка за сутки: атак %d с %d адресов, AppSec заблокировал %d, банов выдано %d. Чаще всего: %s': 'Last 24 h: %d attacks from %d addresses, AppSec blocked %d, bans issued %d. Most frequent: %s',
    'Порты %s нельзя закрыть: ваш текущий адрес %s не в белом списке, вы потеряете доступ. Сначала добавьте его в белый список.':
        'Ports %s cannot be closed: your current address %s is not in the allowlist, you would lose access. Add it to the allowlist first.',
    'SSH и порт панели нельзя закрыть совсем, только оставить белому списку': 'SSH and the panel port cannot be closed completely, only limited to the allowlist',
    'Порт %s открыт для всех': 'Port %s is open to everyone',
    'Порт %s только для белого списка': 'Port %s is allowlist only',
    'Порт %s закрыт': 'Port %s is closed',
    'Нельзя убрать %s: это ваш текущий адрес, а SSH или панель открыты только для белого списка': 'Cannot remove %s: it is your current address, and SSH or the panel are open to the allowlist only',
    # cs_restrict
    'Неверный порт: %s': 'Invalid port: %s',
    'Порт %d обслуживает сайты, его здесь не закрыть: включайте защиту сайтов': 'Port %d serves the sites and cannot be closed here: turn on site protection instead',
    'nftables не принял правила: %s': 'nftables rejected the rules: %s',
    'nftables не применил правила: %s': 'nftables did not apply the rules: %s',
    'Правила служебных портов пропали из nftables, восстановить не удалось': 'The service port rules disappeared from nftables and could not be restored',
    'Правила служебных портов снова на месте': 'The service port rules are back',
    'Защита FTP: коллекция %s': 'FTP protection: collection %s',
    'Логи MySQL aaPanel подключены: /www/server/data/*.err': 'aaPanel MySQL logs connected: /www/server/data/*.err',
    # cs_watch: уведомления
    'CrowdSec не работает': 'CrowdSec is not running',
    'CrowdSec упал и перезапущен сторожем': 'CrowdSec went down and the watchdog restarted it',
    'CrowdSec упал, перезапуск не помог': 'CrowdSec went down, the restart did not help',
    'Firewall-баунсер не работает': 'The firewall bouncer is not running',
    'Firewall-баунсер упал и перезапущен сторожем': 'The firewall bouncer went down and the watchdog restarted it',
    'Firewall-баунсер упал, перезапуск не помог': 'The firewall bouncer went down, the restart did not help',
    'Баунсер в nginx не запустился': 'The nginx bouncer did not start',
    'Было: %s': 'Was: %s',
    'Восстановить не удалось.': 'Could not restore them.',
    'Всплеск атак': 'Attack surge',
    'За последний час: %d с %d адресов': 'In the last hour: %d from %d addresses',
    'Забанены: %s': 'Banned: %s',
    'Перебор входа в панель': 'Panel login guessing',
    'Правила портов пропали из nftables': 'Port rules disappeared from nftables',
    'Правила портов снова на месте': 'Port rules are back',
    'Проверка связи': 'Connection test',
    'Сайты работают, но новых решений нет.': 'Sites work, but there are no new decisions.',
    'Сводка за сутки': 'Daily digest',
    'Состояние: %s': 'State: %s',
    'Уведомления CrowdSec WAF работают.': 'CrowdSec WAF notifications work.',
    'Чаще всего:': 'Most frequent:',
    '⚔️ Атак: %d с %d адресов': '⚔️ Attacks: %d from %d addresses',
    '⛔ Банов выдано: %d': '⛔ Bans issued: %d',
    '🌍 Страны: %s': '🌍 Countries: %s',
    '🧱 AppSec заблокировал: %d': '🧱 Blocked by AppSec: %d',
    # cs_services
    'Обновляю списки пакетов репозитория CrowdSec': 'Refreshing the package lists of the CrowdSec repository',
    'Новых версий нет': 'No new versions',
    'CrowdSec не запустился после обновления, смотрите journalctl -u crowdsec': 'CrowdSec did not start after the upgrade, see journalctl -u crowdsec',
    'Firewall-баунсер не запустился после обновления, смотрите journalctl -u %s': 'The firewall bouncer did not start after the upgrade, see journalctl -u %s',
    '%s теперь версии %s': '%s is now version %s',
    'Вышла новая версия': 'A new version is out',
    'Обновить можно в окне плагина: «Статус» → «Сводка».': 'You can upgrade in the plugin window: Status → Summary.',
    'С Cloudflare подходят только CF-Connecting-IP и X-Forwarded-For': 'With Cloudflare only CF-Connecting-IP and X-Forwarded-For are safe',
    'С Cloudflare и своими прокси вместе выберите X-Forwarded-For: его Cloudflare тоже передаёт, а CF-Connecting-IP через свой прокси можно подделать': 'With both Cloudflare and your own proxies choose X-Forwarded-For: Cloudflare sends it too, while CF-Connecting-IP can be forged through your own proxy',
    'Слишком много подсетей (%d), выберите меньше стран': 'Too many subnets (%d), choose fewer countries',
    'Не удалось запустить сборку подсетей: %s': 'Could not start collecting subnets: %s',
    'Уведомления не настроены': 'Notifications are not set up',
    'Адрес webhook должен начинаться с https:// или http://': 'The webhook address must start with https:// or http://',
    'Сообщение не доставлено: %s': 'The message was not delivered: %s',
    'Неверный код страны: %s': 'Invalid country code: %s',
    'Неверный номер ASN: %s': 'Invalid ASN: %s',
    'Не больше %d стран и %d ASN': 'No more than %d countries and %d ASNs',
    'Нет баз GeoLite2 CrowdSec или модуля maxminddb': 'CrowdSec GeoLite2 databases or the maxminddb module are missing',
    'Ваш текущий адрес %s (%s, AS%s) попадает под блокировку, вы потеряете доступ. Сначала добавьте его в белый список.': 'Your current address %s (%s, AS%s) falls under the block, you would lose access. Add it to the allowlist first.',
    'Подсети собираются в фоне, около минуты': 'Subnets are being collected in the background, about a minute',
    'Сохранено': 'Saved',
    'Неверный адрес прокси: %s': 'Invalid proxy address: %s',
    'Неизвестный заголовок: %s': 'Unknown header: %s',
    'В nginx нет модуля realip': 'nginx has no realip module',
    'Настоящий IP берётся из заголовка %s': 'The real IP is taken from the %s header',
    'Настоящий IP за прокси не определяется': 'The real IP behind proxies is not resolved',
    'Не удалось получить список адресов Cloudflare: %s': 'Could not get the Cloudflare address list: %s',
    'Список адресов Cloudflare подозрительно короткий, оставляю прежний': 'The Cloudflare address list is suspiciously short, keeping the previous one',
    'Метод доступен только через POST': 'This method is available over POST only',
    'Файл правил повреждён или не той версии': 'The rules file is damaged or from another version',
    'Баунсер в nginx не работает: без него забаненные попадут на сайты без проверки. Сначала подключите его на «Статусе».': 'The nginx bouncer is not working: without it banned addresses would reach the sites unchecked. Connect it on the Status tab first.',
    'Внимание: сайтов без защиты %d, на них забаненные попадут без проверки': 'Warning: %d sites are unprotected, banned addresses will reach them unchecked',
    'Порт 8080 занят, и свободного порта для Local API CrowdSec не нашлось (8081–8099)': 'Port 8080 is busy and no free port for the CrowdSec Local API was found (8081–8099)',
    'Порт 8080 занят другой программой, Local API CrowdSec будет слушать 127.0.0.1:%d': 'Port 8080 is taken by another program, the CrowdSec Local API will listen on 127.0.0.1:%d',
    'Порт 7422 занят, и свободного порта для AppSec не нашлось': 'Port 7422 is busy and no free port for AppSec was found',
    'Порт 7422 занят (%s), AppSec будет слушать %s': 'Port 7422 is busy (%s), AppSec will listen on %s',
    'Firewall-баунсер возвращён в обычный режим: забаненные снова отрезаны на всех портах': 'The firewall bouncer is back in normal mode: banned addresses are cut off on all ports again',
    'Обновляю файлы защищённых сайтов: %d': 'Updating the files of protected sites: %d',
    'Сначала включите firewall-баунсер': 'Turn on the firewall bouncer first',
    'Забаненные увидят страницу блокировки на сайтах; остальные порты закрыты для них как раньше': 'Banned addresses will see the block page on sites; other ports stay closed to them as before',
    'Забаненные отрезаны на всех портах, страница блокировки не показывается': 'Banned addresses are cut off on all ports, the block page is not shown',
    'Из acquisition убраны пути, которых нет на сервере: %s': 'Removed from acquisition the paths that do not exist on the server: %s',
    'Ловушка включена: запрос к секретному файлу сразу даёт бан': 'Trap on: a request for a secret file means an instant ban',
    'Ловушка выключена': 'Trap off',
    'PostgreSQL пишет адрес клиента в лог': 'PostgreSQL logs the client address',
    'В логе PostgreSQL нет адреса клиента (log_line_prefix = %s)': 'The PostgreSQL log has no client address (log_line_prefix = %s)',
    'PostgreSQL не принял настройку': 'PostgreSQL did not accept the setting',
    'PostgreSQL теперь пишет адрес клиента в лог': 'PostgreSQL now logs the client address',
    'Логи PostgreSQL подключены': 'PostgreSQL logs connected',
    'CrowdSec не читает логи PostgreSQL': 'CrowdSec does not read the PostgreSQL logs',
    'Защита PostgreSQL: коллекция %s': 'PostgreSQL protection: collection %s',
    'Слушает только localhost, снаружи недоступен': 'Listens on localhost only, not reachable from outside',
    'Firewall-баунсер не установлен: баны по этой службе ничего не блокируют': 'The firewall bouncer is not installed: bans for this service block nothing',
    'В nginx нет модуля cjson, ставлю пакет lua-cjson': 'nginx has no cjson module, installing the lua-cjson package',
    'Пакет lua-cjson установлен, но cjson.so для Lua 5.1 не найден': 'The lua-cjson package is installed, but cjson.so for Lua 5.1 was not found',
    'Добавлена ротация /var/log/messages: раз в неделю, 4 сжатых копии': 'Added rotation for /var/log/messages: weekly, 4 compressed copies',
    'Перебор входа в панель: забанены %s': 'Panel login guessing: banned %s',
    'CrowdSec больше не читает дубли: %s': 'CrowdSec no longer reads duplicate sources: %s',
    'Безопасный вход включён': 'Security entrance is on',
    'Безопасный вход не задан: страница входа открыта всем': 'No security entrance: the login page is open to everyone',
    'Двухфакторная авторизация включена': 'Two-factor authentication is on',
    'Двухфакторная авторизация выключена': 'Two-factor authentication is off',
    'Бан: %s за %d мин': 'Ban: %s in %d min',
    'Своё условие бана не задано': 'No ban condition of its own',
    'fail2ban на сервере нет: SSH и дальше охраняет CrowdSec через firewall-баунсер. Если удалите и их, поставьте fail2ban (apt install fail2ban).': 'There is no fail2ban on the server: CrowdSec keeps protecting SSH through the firewall bouncer. If you remove them too, install fail2ban (apt install fail2ban).',
    'Внимание: ни fail2ban, ни firewall-баунсера нет, перебор паролей SSH никто не блокирует. Поставьте fail2ban (apt install fail2ban) или firewall-баунсер.': 'Warning: there is neither fail2ban nor the firewall bouncer, nothing blocks SSH password guessing. Install fail2ban (apt install fail2ban) or the firewall bouncer.',
    'Условие сохранено: %s за %d мин -> бан на %s': 'Condition saved: %s in %d min -> ban for %s',
    'Служба банится по общим правилам': 'The service uses the common rules',
    'Порог: число попыток и число минут': 'Threshold: a number of attempts and a number of minutes',
    'Попыток от 2 до 100, минут от 1 до 1440': 'Attempts from 2 to 100, minutes from 1 to 1440',
    'Лог подключён, новых строк пока не было': 'The log is connected, no new lines yet',
    'CrowdSec не перезагрузился: %s': 'CrowdSec did not reload: %s',
    'CrowdSec не читает %s': 'CrowdSec does not read %s',
    'CrowdSec не читает логи MySQL aaPanel': 'CrowdSec does not read the aaPanel MySQL logs',
    'Firewall-баунсер не работает: баны по этой службе ничего не блокируют': 'The firewall bouncer is not running: bans for this service block nothing',
    'Jail sshd в fail2ban выключен, SSH охраняет CrowdSec': 'The fail2ban sshd jail is off, CrowdSec protects SSH',
    'MySQL не пишет неудачные входы (log_error_verbosity = %s)': 'MySQL does not log failed logins (log_error_verbosity = %s)',
    'MySQL не принял настройку': 'MySQL did not accept the setting',
    'MySQL пишет неудачные входы в лог': 'MySQL logs failed logins',
    'MySQL теперь пишет неудачные входы в лог': 'MySQL now logs failed logins',
    'fail2ban не перезагрузился: %s': 'fail2ban did not reload: %s',
    'fail2ban снова охраняет SSH': 'fail2ban protects SSH again',
    'Баны действуют на весь сервер (firewall-баунсер)': 'Bans apply to the whole server (firewall bouncer)',
    'Коллекции установлены, CrowdSec перезагружен': 'Collections installed, CrowdSec reloaded',
    'Коллекция %s': 'Collection %s',
    'Лог читается: строк %d, разобрано %d': 'Log is read: %d lines, %d parsed',
    'Неизвестная служба': 'Unknown service',
    'Нет коллекции %s': 'Collection %s is missing',
    'Порты открыты всем: %s': 'Ports open to everyone: %s',
    'Порты только для белого списка': 'Ports are allowlist only',
    'Почта': 'Mail',
    'Служба не запущена': 'The service is not running',
    'Служба работает': 'The service is running',
    'Сначала включите firewall-баунсер: без него CrowdSec не закроет SSH': 'Turn on the firewall bouncer first: without it CrowdSec cannot close SSH',
    'Сначала поставьте коллекцию crowdsecurity/sshd': 'Install the crowdsecurity/sshd collection first',
    'У этой службы нет своих сценариев, её баны идут по общим срокам': 'This service has no scenarios of its own, its bans use the common durations',
    # cs_dash
    'Нельзя удалить: %s': 'Cannot remove: %s',
    'Блокировка не найдена, возможно, уже истекла': 'Ban not found, it may have expired',
    'Новый срок блокировки %s: %s': 'New ban duration for %s: %s',
    'Неверные данные': 'Invalid data',
    'Сроки банов сохранены. Они действуют на новые блокировки.': 'Ban durations saved. They apply to new bans.',
    'Капча включена для HTTP-атак': 'Captcha is on for HTTP attacks',
    'Капча выключена, нарушители получают бан': 'Captcha is off, offenders get banned',
    'Не больше 100 исключений': 'No more than 100 exclusions',
    'Исключение добавлено': 'Exclusion added',
    'Исключение изменено': 'Exclusion updated',
    'Исключение удалено': 'Exclusion removed',
    'Исключение не найдено': 'Exclusion not found',
    'Неизвестный режим правила': 'Unknown rule mode',
    'Правило %s только наблюдает': 'Rule %s only observes',
    'Правило %s выключено': 'Rule %s is off',
    'Правило %s работает': 'Rule %s is on',
    'Сценарий %s только наблюдает': 'Scenario %s only observes',
    'Сценарий %s снова банит': 'Scenario %s bans again',
    'Не больше 50 своих правил': 'No more than 50 custom rules',
    'Правило %s сохранено': 'Rule %s saved',
    'Правило не найдено': 'Rule not found',
    'Правило %s удалено': 'Rule %s removed',
    'Правила импортированы, в белый список добавлено адресов: %d': 'Rules imported, addresses added to the allowlist: %d',
    # cs_rules
    'Имя правила: латиница, цифры и дефис, от 2 до 41 символа': 'Rule name: Latin letters, digits and hyphens, 2 to 41 characters',
    'Неизвестная зона запроса': 'Unknown request zone',
    'Укажите имя заголовка, например User-Agent': 'Enter the header name, for example User-Agent',
    'Неизвестный тип совпадения': 'Unknown match type',
    'Значение: от 1 до 300 символов, без переводов строки': 'Value: 1 to 300 characters, no line breaks',
    'Ошибка в регулярном выражении: %s': 'Regular expression error: %s',
    'Это не файл правил CrowdSec WAF': 'This is not a CrowdSec WAF rules file',
    'Имена своих правил повторяются': 'Custom rule names repeat',
    'Срок: число и m или h, например 4h': 'Duration: a number and m or h, for example 4h',
    'Срок от минуты до года': 'Duration from one minute to one year',
    'Ступеней прогрессии от 2 до 6': 'Progression needs 2 to 6 steps',
    'Неизвестный сервис капчи': 'Unknown captcha service',
    'Для капчи нужны ключи сайта и секретный ключ сервиса капчи': 'Captcha needs the site key and the secret key of the captcha service',
    'Неизвестная область исключения': 'Unknown exclusion scope',
    'Укажите сайт, путь или User-Agent': 'Enter a site, a path or a User-Agent',
    'Путь начинается с / и без кавычек и обратной косой черты': 'The path starts with / and has no quotes or backslashes',
    'User-Agent без кавычек и обратной косой черты': 'The User-Agent cannot contain quotes or backslashes',
    'CrowdSec не принял настройки, изменения отменены: %s': 'CrowdSec rejected the settings, the changes were rolled back: %s',
    'CrowdSec не перечитал настройки: %s': 'CrowdSec did not reload its settings: %s',
    'Записываю правила плагина и проверяю их через crowdsec -t': 'Writing the plugin rules and checking them with crowdsec -t',
    'Неизвестный период': 'Unknown period',
    'Неверный срок хранения': 'Invalid retention period',
    'Ротация включена: логи хранятся %d дней': 'Rotation is on: logs are kept for %d days',
    'Ротация логов выключена': 'Log rotation is off',
    # cs_setup: трафик и ротация
    'Включаю сбор статистики трафика (таймер %s)': 'Turning on traffic statistics (timer %s)',
    'В cron панели уже есть обрезание логов, ротацию плагина не включаю': 'The panel cron already cuts the logs, the plugin rotation stays off',
    'Ротация логов сайтов: хранить %d дней': 'Site log rotation: keep %d days',
    'Собираю статистику из логов сайтов': 'Collecting statistics from the site logs',
    'Обработано строк: %d': 'Lines processed: %d',
    'Ротирую логи сайтов': 'Rotating the site logs',
    'Готово': 'Done',
}
