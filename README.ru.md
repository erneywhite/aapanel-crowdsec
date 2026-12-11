# <img src="crowdsec_waf/icon.png" width="48" align="top" alt=""> CrowdSec WAF для aaPanel

[![tests](https://github.com/erneywhite/aapanel-crowdsec/actions/workflows/tests.yml/badge.svg)](https://github.com/erneywhite/aapanel-crowdsec/actions/workflows/tests.yml)

Бесплатный WAF-плагин для [aaPanel](https://www.aapanel.com/) на основе [CrowdSec](https://www.crowdsec.net/). Он ставит CrowdSec, подключает Lua-баунсер к nginx, который собирает aaPanel, включает AppSec (виртуальные патчи, общие правила и по желанию OWASP CRS) и даёт окно в панели, чтобы всем этим управлять. Плюс статистика трафика сайтов, где люди, боты и мониторинг посчитаны отдельно, и ежедневная ротация логов сайтов.

[English version](README.md)

## Что умеет

- **Ставит CrowdSec** из официального репозитория packagecloud. Ключ репозитория сверяется с зашитым отпечатком (`6A89E3C2303A901A889971D3376ED5326E93CD0C`), и только потом apt ему доверяет. Pin в apt не даёт сборке из ESM Ubuntu (1.4.6, без AppSec) перебить свежую.
- **Читает access-логи всех сайтов aaPanel** (`/www/wwwlogs/*.log`) и `auth.log`. Коллекции: nginx, http-cve, base-http-scenarios, sshd.
- **Блокирует на уровне nginx** через [lua-cs-bouncer](https://github.com/crowdsecurity/lua-cs-bouncer) в режиме stream. Решения раз в 10 секунд загружаются в память nginx, поэтому запросы не ждут ответа Local API. Защита включается для каждого сайта отдельно.
- **AppSec** проверяет сам запрос: виртуальные патчи под известные CVE и общие правила блокируют атаку сразу. OWASP CRS можно добавить в режиме out-of-band: он только сигналит и ничего не блокирует, потому что на WordPress и админках даёт много ложных срабатываний.
- **Сроки банов**: срок по умолчанию и прогрессивные баны, когда попавшийся снова получает следующую ступень (например, 4 ч → сутки → неделя). Работает через `profiles.yaml`, который ведёт плагин.
- **Капча вместо бана** включается тумблером, по умолчанию выключена. Атакующие по HTTP видят Cloudflare Turnstile, hCaptcha или reCAPTCHA вместо 403, а после трёх капч за сутки получают обычный бан. Атаки на SSH и блокировки AppSec остаются банами.
- **Режим «наблюдать»**: любой сценарий по логам (`cscli simulation`) или правило AppSec находит и записывает атаки, но не блокирует. Правило AppSec можно и выключить совсем.
- **Исключения** против ложных срабатываний: по сайту, началу пути и User-Agent. Действуют на сценарии по логам (парсер-whitelist), на AppSec (хук `SkipProcessing`) или на то и другое.
- **Свои правила AppSec** прямо в окне: зона (путь, параметры, тело, заголовок, метод, имя загружаемого файла), совпадение (содержит, начинается или заканчивается на, равно, регулярное выражение, SQLi или XSS через libinjection), режим «блокировать» или «наблюдать». Каждое правило пишется файлом в `/etc/crowdsec/appsec-rules/`.
- **Экспорт и импорт** всех настроек правил плагина одним JSON: сроки, капча без секретного ключа, исключения, режимы правил, свои правила, сценарии в режиме наблюдения, белый список.
- **Карточка IP**: все атаки адреса, запросы, на которых сработали правила (сайт, метод, путь, код, User-Agent), его трафик за 31 день, точное время окончания бана, кнопки смены срока, разбана, бана и белого списка.
- **Окно**: слева разделы (Статус, Защита, Атаки, Трафик, Сценарии, Логи), сверху в каждом свои вкладки.
- **Трафик.** Сборщик раз в 10 минут читает access-логи и делит запросы на людей, ботов и служебные. Служебные — это мониторинг аптайма, сам сервер, сети Docker и адреса из белого списка. Обычно именно они превращают пустой сайт в «тысячи посещений» в других статистиках. «Человек», который за сутки делает 20+ запросов и 80%+ из них с ошибкой (перебирает адреса), или на которого у CrowdSec есть решение (свой бан или блоклист сообщества), переводится в боты, в том числе задним числом за эти сутки. На вкладке: итоги, график по часам или дням, таблица сайтов, топ IP (с пометкой «сканер?» и кнопками бана), страниц, 404, рефереров и User-Agent.
- **Ротация логов** `/www/wwwlogs/*.log` раз в сутки: по умолчанию хранится 14 дней (можно от 7 до 90), старые файлы сжимаются, после ротации nginx делает `reopen`. Если в cron панели уже настроено обрезание логов, ротация плагина не включается.

Пока вы не включите защиту сайта, плагин его не трогает. Публичные адреса самого сервера он сам добавляет в белый список, чтобы не забанить себя. Свой домашний IP добавьте кнопкой «Мой IP».

## Что нужно

- aaPanel 8 на Debian или Ubuntu с systemd. Проверено на aaPanel 8.0.8, Ubuntu 24.04, nginx 1.31.
- nginx, установленный через aaPanel, **с модулем Lua**. На x86_64 aaPanel собирает nginx с Lua по умолчанию. Проверить можно так:

  ```
  /www/server/nginx/sbin/nginx -V 2>&1 | grep -o lua_nginx_module
  ```

  Без Lua плагин всё равно поставит CrowdSec и будет показывать атаки, но блокировать запросы не сможет. Чтобы добавить Lua, пересоберите nginx в aaPanel (Магазин → Nginx → Компиляция) с пользовательским модулем, который подключает `ngx_devel_kit` и `lua-nginx-module`. Известная ловушка: `nginx.sh` aaPanel считает процессор ARM, если в выводе `uname -a` есть «arm». Поэтому с именем хоста вроде `farm.example.com` Lua молча выпадает из сборки.

## Установка

1. Скачайте `crowdsec_waf-<версия>.zip` из [Releases](https://github.com/erneywhite/aapanel-crowdsec/releases).
2. В aaPanel откройте Магазин → Сторонние плагины → Import plugins и выберите zip.
3. Откройте плагин. Настройка запускается в фоне сразу после импорта, её лог виден на вкладке «Статус». Занимает минуту-две.
4. Добавьте свой IP на вкладке «Белый список», потом включите защиту сайтов на вкладке «Сайты».

Окно подстраивается под язык панели (русский или английский) и её тему.

## Что меняется на сервере

| Путь | Что там |
|---|---|
| `/etc/apt/keyrings/crowdsec_crowdsec-archive-keyring.gpg`, `/etc/apt/sources.list.d/crowdsec_crowdsec.list`, `/etc/apt/preferences.d/crowdsec` | репозиторий CrowdSec, ключ и pin |
| `/etc/crowdsec/acquis.d/aapanel.yaml`, `aapanel-appsec.yaml` | логи сайтов и AppSec на `127.0.0.1:7422` |
| `/etc/crowdsec/bouncers/aapanel-nginx.conf` | настройки баунсера и его ключ LAPI (права 600) |
| `/usr/local/lib/aapanel-crowdsec/` | Lua-библиотеки и страница блокировки, их читают воркеры nginx |
| `/www/server/panel/vhost/nginx/0.crowdsec_waf.conf` | уровень http: shared dict, `init_by_lua`, `init_worker_by_lua` |
| `/www/server/panel/vhost/nginx/extension/<сайт>/crowdsec_waf.conf` | `access_by_lua` для защищённого сайта |
| `/etc/crowdsec/profiles.yaml` | сроки банов и капча; оригинал сохраняется в папку данных плагина и возвращается при удалении |
| `/etc/crowdsec/parsers/s02-enrich/aapanel-exclusions.yaml`, `/etc/crowdsec/appsec-configs/aapanel-waf.yaml` | исключения и режимы правил AppSec (файлы есть, только пока в них что-то настроено) |
| `/etc/systemd/system/crowdsec-waf-traffic.{service,timer}` | сборщик статистики трафика |
| `/etc/logrotate.d/aapanel-wwwlogs` | ротация логов |
| `/www/server/panel/data/crowdsec_waf/` | настройки плагина, логи задач, база статистики, бэкапы конфигов nginx |

В `/www/server/nginx` плагин ничего не пишет, так что пересборка nginx из панели не сносит интеграцию. Любая правка nginx проходит `nginx -t`, любая правка CrowdSec проходит `crowdsec -t`, и при ошибке всё откатывается. Если баунсер не загрузился (нет библиотеки, неверный ключ), nginx продолжает отдавать сайты без проверки, а ошибка видна на вкладке «Статус».

## Удаление

При удалении плагина в панели баунсер убирается из nginx, удаляются его регистрация в LAPI, Lua-библиотеки, таймер, файл logrotate, файлы исключений и appsec-config, а исходный `profiles.yaml` возвращается на место. Сам CrowdSec остаётся. Чтобы удалить и его:

```
apt purge crowdsec
rm /etc/apt/sources.list.d/crowdsec_crowdsec.list /etc/apt/preferences.d/crowdsec /etc/apt/keyrings/crowdsec_crowdsec-archive-keyring.gpg
```

## Разработка

```
python -m unittest discover -s tests     # юнит-тесты, CrowdSec не нужен
python tools/build.py                     # dist/crowdsec_waf-<версия>.zip
bash tools/deploy.sh <ssh-хост>           # залить файлы на тестовый сервер без импорта
```

`tests/smoke_panel.py` вызывает все методы плагина через роутер панели на живом сервере (только чтение).

### Заметки для авторов плагинов aaPanel

Панель направляет вызовы плагина по полям `action`, `name` и `s` из `/plugin?action=a&name=<плагин>&s=<метод>`. Поле POST с таким же именем перебивает маршрут, поэтому этот плагин передаёт сайт в поле `site`, элемент хаба в `item` и так далее.

Панель держит модули плагина в памяти и перечитывает их по времени изменения файла. В zip файлы получают время сборки, `install.sh` делает им `touch`, подмодули перезагружаются через `importlib.reload`.

Общий `error_log` nginx в aaPanel стоит на уровне `crit`, и сообщения `ngx.ERR` из `init_by_lua` никуда не попадают. Поэтому результат запуска баунсер пишет в отдельный файл.

## Чужой код

Лежит в `crowdsec_waf/lua/`, версии в `VERSIONS.txt`:

- [lua-cs-bouncer](https://github.com/crowdsecurity/lua-cs-bouncer) v1.0.19, MIT, © CrowdSec
- [lua-resty-http](https://github.com/ledgetech/lua-resty-http) v0.18.0, BSD-2-Clause, © James Hurst
- `resty/string.lua` из [lua-resty-string](https://github.com/openresty/lua-resty-string) v0.19, BSD, © Yichun Zhang, OpenResty Inc.

## Лицензия

MIT, © 2026 Erney White
