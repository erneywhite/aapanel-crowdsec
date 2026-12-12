# <img src="crowdsec_waf/icon.png" width="48" align="top" alt=""> CrowdSec WAF for aaPanel

[![tests](https://github.com/erneywhite/aapanel-crowdsec/actions/workflows/tests.yml/badge.svg)](https://github.com/erneywhite/aapanel-crowdsec/actions/workflows/tests.yml)

A free WAF plugin for [aaPanel](https://www.aapanel.com/) built on [CrowdSec](https://www.crowdsec.net/). It installs CrowdSec, plugs a Lua bouncer into the nginx that aaPanel builds, turns on AppSec (virtual patching, generic rules and, if you want, OWASP CRS) and gives you a window in the panel to run it all. Beyond the sites it covers the server services (the panel login, SSH, FTP, mail, MySQL, PostgreSQL, phpMyAdmin) with login journals and ban conditions, and controls which ports are visible from outside, Docker ones included. It also has site traffic statistics that tell people, bots and monitoring apart, and daily rotation of site logs.

[Русская версия](README.ru.md)

![Status overview](docs/screenshots/status.png)

## What it does

- **Installs CrowdSec** from the official packagecloud repository. The repository key is checked against a pinned fingerprint (`6A89E3C2303A901A889971D3376ED5326E93CD0C`) before apt trusts it, and an apt pin keeps the Ubuntu ESM build (1.4.6, no AppSec) from winning.
- **Reads the access logs of every aaPanel site** (`/www/wwwlogs/*.log`) and the system logs, with the nginx, http-cve, base-http-scenarios, sshd, postfix, dovecot, mysql, pgsql and pure-ftpd collections. A source that repeats another one (`/var/log/messages`, `mail.log` when syslog already has mail) is dropped from acquisition, so every failed login is counted once.
- **Blocks at the nginx level** with [lua-cs-bouncer](https://github.com/crowdsecurity/lua-cs-bouncer) in stream mode: decisions are pulled into nginx memory every 10 seconds, requests never wait for the Local API. Protection is turned on per site.
- **AppSec**: virtual patches for known CVEs and generic rules block attacks in the request itself. OWASP CRS can be added in out-of-band mode (alerts only, no blocking), because CRS is noisy on WordPress and admin panels.
- **Ban durations**: the default ban length and progressive bans (repeat offenders get the next step, for example 4 h → 1 day → 1 week), through a managed `profiles.yaml`.
- **Captcha instead of a ban**, off by default and turned on with a switch: HTTP attackers get a Cloudflare Turnstile, hCaptcha or reCAPTCHA challenge instead of a 403, and a regular ban after more than three captchas a day. SSH attacks and AppSec blocks stay bans.
- **Observe mode**: any log scenario (`cscli simulation`) or AppSec rule can detect and record attacks without blocking. AppSec rules can also be turned off.
- **Exclusions** against false positives: by site, path prefix and User-Agent, for log scenarios (parser whitelist), AppSec (`SkipProcessing` hook) or both.
- **Block page for banned visitors** (optional): normally the firewall bouncer cuts a banned address on every port and the browser just says it cannot connect. With the switch on, the firewall bouncer runs in `set-only` mode, the plugin writes its nftables rules and lets ports 80 and 443 through to nginx, where the nginx bouncer answers 403 with a short page in Russian or English: the visitor's IP, the site, the request and the time (all HTML-escaped). SSH, mail, the panel and Docker ports stay cut off. A systemd drop-in creates the tables before every bouncer start.
- **Scanner trap**: a log scenario bans an address on its first request for `.env`, `.git`, SSH and AWS keys, SQL dumps or `wp-config` copies, without captcha. aaPanel answers many of these with its own `return 404` before the bouncer runs, so AppSec never sees them; the trap works from the logs and catches them anyway. On by default, switch in Protection → Durations and captcha.
- **Custom AppSec rules** written in the window: zone (path, parameters, body, a header, method, uploaded file name), match (contains, starts or ends with, equals, regex, libinjection SQLi or XSS), block or observe. Each rule becomes a file in `/etc/crowdsec/appsec-rules/`.
- **Export and import** of all plugin rule settings (durations, captcha without its secret, exclusions, rule modes, custom rules, observed scenarios, allowlist) as one JSON file.
- **IP card**: every attack of an address, the requests that triggered the rules (site, method, path, status, user agent), its traffic over 31 days, the exact ban end time, and buttons to change the ban duration, unban, ban or allowlist.
- **Firewall bouncer (nftables)**, installed and switched from the window: bans apply to the whole server (SSH, mail, the panel, any port), not only to sites. Only the `input` hook by default; `forward` (Docker published ports) is a separate switch, because through it the shared blocklist would also cut replies to VPN clients running in Docker. On install your current IP goes to the allowlist, and the setup stops the bouncer if that IP somehow ends up in the block set.
- **Services**: the aaPanel login itself, SSH, FTP (pure-ftpd), mail (Postfix and Dovecot), MySQL, PostgreSQL and phpMyAdmin each get a tab. The overview shows the protection chain of every service: it runs, CrowdSec has its collection and reads its log, its port is not exposed without need, bans are enforced server-wide by the firewall bouncer. A broken link is marked red and most can be fixed with one button. Each service has a login journal for the last 24 hours (successful and failed logins, most active addresses and tried logins, failures by hour, a quick ban), its attacks and bans, a ban condition of its own (N failed logins in M minutes, ban for T: a separate CrowdSec scenario plus a profile that also applies T to the hub scenarios of the service), observe mode for its scenarios and its ports. For the panel the journal comes from its own login database, the chain checks the security entrance, two-factor authentication and the panel port, the window counts requests that hit the panel port past the security entrance, and the ban condition is enforced by the watchdog every 5 minutes. For SSH the window shows the fail2ban sshd jail and can turn it off once CrowdSec covers SSH. On install the plugin adds the pure-ftpd collection and reads MySQL and PostgreSQL logs where aaPanel keeps them. PostgreSQL needs the client address in its log lines: one button sets `log_line_prefix = '%m [%p] %h %u@%d '` through `ALTER SYSTEM`, no restart. A port that listens on localhost only is shown as not reachable from outside.
- **Open ports**: everything visible from outside in one table: listening sockets, ufw rules with nothing behind them, Docker published ports and the containers they lead to, bind addresses. Each port can be open to everyone, limited to the allowlist, or closed (internal networks and the server itself only), with an nftables table of its own that drops packets before ufw and is restored at boot. SSH and the panel port can only be limited to the allowlist, and only while your current address is in it. Docker published ports bypass ufw and the input hook, so the plugin closes them on the forward hook by the original port kept in conntrack; container replies and outgoing traffic are not affected.
- **Watchdog and Telegram notifications**: every 5 minutes a timer checks CrowdSec, the firewall bouncer and the nginx bouncer, restarts a service that went down and writes to your Telegram bot once per state change. Optional alerts on attack surges and a daily digest. The watchdog also enforces the panel login ban condition and reports those bans.
- **Live traffic**: with the 24-hour period open, the window asks for fresh numbers every 6 seconds and the server reads the new log lines before answering.
- **Status overview**: attacks in the last 24 hours by hour, active bans, the community blocklist size, AppSec blocks, top scenarios and countries. The window refreshes itself every 3 seconds with a light, cached request.
- **Lists**: per-site people, bots and attacks for the last 24 hours, protect or unprotect all sites at once, attacks grouped by IP, scenario or country, ban search and bulk unban, log highlighting and filtering, a cleanup tab for folders and logs left behind by removed sites.
- **Window**: sections on the left (Status, Protection, Services, Attacks, Traffic, Scenarios, Logs), tabs inside each section; on a narrow screen the menu collapses to icons.
- **Traffic**: a collector reads the access logs every 10 minutes and splits requests into people, bots and service traffic (uptime monitors, the server itself, Docker networks, allowlisted IPs). That last class is usually what turns an empty site into "thousands of visits" in other statistics. A "person" that sends 20+ requests a day with 80%+ errors (path scanning), or that CrowdSec has a decision on (a local ban or the community blocklist), is moved to bots, retroactively for that day. Totals, an hourly or daily chart, a per-site table, top IPs (with a "scanner?" hint and ban buttons), pages, 404s, referrers and user agents.
- **Log rotation**: `/www/wwwlogs/*.log` daily, 14 days by default (7 to 90), compressed, with `nginx -s reopen`. It is not turned on if the panel cron already cuts the logs.

Sites are not protected until you turn them on. The plugin adds the server's own public addresses to the allowlist so it never bans itself; add your home IP with the "My IP" button.

## Screenshots

![Sites with protection and 24 h stats](docs/screenshots/sites.png)

![Traffic: people, bots and service](docs/screenshots/traffic.png)

![IP card](docs/screenshots/ip-card.png)

![Custom AppSec rules](docs/screenshots/custom-rules.png)

![Services: the protection chain of every service](docs/screenshots/services.png)

![SSH: login journal for the last 24 hours](docs/screenshots/service-ssh.png)

![Open ports: who listens, ufw, Docker, access](docs/screenshots/ports.png)

## Requirements

- aaPanel 8 on Debian or Ubuntu with systemd (tested on aaPanel 8.0.8, Ubuntu 24.04, nginx 1.31).
- nginx installed by aaPanel **with the Lua module**. On x86_64 aaPanel builds nginx with Lua by default. Check with:

  ```
  /www/server/nginx/sbin/nginx -V 2>&1 | grep -o lua_nginx_module
  ```

  Without Lua the plugin still installs CrowdSec and shows attacks, but it cannot block requests. To add Lua, recompile nginx in aaPanel (App Store → Nginx → Compile) with a custom module that adds `ngx_devel_kit` and `lua-nginx-module`. One known trap: aaPanel's `nginx.sh` decides the CPU is ARM if `uname -a` contains "arm", so a host name like `farm.example.com` silently drops Lua from the build.

  The bouncer also needs the `cjson` Lua module. Some aaPanel builds of nginx do not have it; then the plugin installs the `lua-cjson` package from the distribution repository and adds its path to the bouncer.

## Install

1. Download `crowdsec_waf-<version>.zip` from [Releases](https://github.com/erneywhite/aapanel-crowdsec/releases).
2. In aaPanel: App Store → Third-party plugins → Import plugins, pick the zip.
3. Open the plugin. Setup runs in the background right after the import; the Status tab shows its log. It takes a minute or two.
4. Add your IP on the Allowlist tab, then turn on protection for sites on the Sites tab.

The window follows the panel language (Russian or English) and theme.

## What it changes on the server

| Path | What |
|---|---|
| `/etc/apt/keyrings/crowdsec_crowdsec-archive-keyring.gpg`, `/etc/apt/sources.list.d/crowdsec_crowdsec.list`, `/etc/apt/preferences.d/crowdsec` | CrowdSec repository, key and pin |
| `/etc/crowdsec/acquis.d/aapanel.yaml`, `aapanel-appsec.yaml` | site logs and the AppSec listener on `127.0.0.1:7422` |
| `/etc/crowdsec/bouncers/aapanel-nginx.conf` | bouncer settings and its LAPI key (mode 600) |
| `/usr/local/lib/aapanel-crowdsec/` | Lua libraries and the ban page, readable by nginx workers |
| package `lua-cjson` | only if nginx has no `cjson` module of its own |
| `/www/server/panel/vhost/nginx/0.crowdsec_waf.conf` | http level: shared dict, `init_by_lua`, `init_worker_by_lua` |
| `/www/server/panel/vhost/nginx/extension/<site>/crowdsec_waf.conf` | `access_by_lua` for a protected site |
| `/etc/crowdsec/profiles.yaml` | ban durations and captcha; the original is saved to the plugin data folder and restored on uninstall |
| `/etc/crowdsec/parsers/s02-enrich/aapanel-exclusions.yaml`, `/etc/crowdsec/appsec-configs/aapanel-waf.yaml` | exclusions and AppSec rule modes (only while there is something to put there) |
| `/etc/systemd/system/crowdsec-waf-traffic.{service,timer}` | traffic collector |
| `/etc/systemd/system/crowdsec-waf-watchdog.{service,timer}` | watchdog and notifications |
| `/etc/systemd/system/crowdsec-waf-restrict.service`, nftables table `inet csw_restrict` | port access rules (only if you limit or close a port) |
| `/etc/logrotate.d/aapanel-messages` | weekly rotation of `/var/log/messages`, only if rsyslog writes it and nothing rotated it; stays after removal |
| `/etc/crowdsec/scenarios/aapanel-svc-*.yaml` | ban conditions of services (only if you set one) |
| `/etc/crowdsec/acquis.d/aapanel-pgsql.yaml` | PostgreSQL logs in `/www/server/pgsql/logs` |
| `/etc/crowdsec/acquis.d/aapanel-mysql.yaml` | MySQL error logs in `/www/server/data` |
| `/etc/fail2ban/jail.d/zz-crowdsec-waf.local` | only if you turn off the fail2ban sshd jail from the window |
| package `crowdsec-firewall-bouncer-nftables`, nftables tables `crowdsec` / `crowdsec6` | firewall bouncer (only if you install it from the window) |
| `/etc/logrotate.d/aapanel-wwwlogs` | log rotation |
| `/www/server/panel/data/crowdsec_waf/` | plugin settings, job logs, traffic database, nginx config backups |

Nothing is written under `/www/server/nginx`, so rebuilding nginx from the panel does not wipe the integration. Every nginx change goes through `nginx -t` and every CrowdSec change through `crowdsec -t`; a failed test rolls the change back. If the bouncer fails to load (a missing library, a bad key), nginx keeps serving sites without checks and the Status tab shows the error.

## Uninstall

Removing the plugin in the panel takes the bouncer out of nginx, deletes its LAPI registration, the Lua libraries, the timer, the logrotate file, the exclusion and AppSec config files, and puts the original `profiles.yaml` back. CrowdSec itself stays installed. To remove it as well:

```
apt purge crowdsec
rm /etc/apt/sources.list.d/crowdsec_crowdsec.list /etc/apt/preferences.d/crowdsec /etc/apt/keyrings/crowdsec_crowdsec-archive-keyring.gpg
```

## Development

```
python -m unittest discover -s tests     # unit tests, no CrowdSec needed
python tools/build.py                     # dist/crowdsec_waf-<version>.zip
bash tools/deploy.sh <ssh-host>           # copy files to a test server without importing
```

`tests/smoke_panel.py` calls every plugin method through the panel router on a live server (read-only).

### Notes for aaPanel plugin authors

aaPanel routes plugin calls by the `action`, `name` and `s` fields of `/plugin?action=a&name=<plugin>&s=<method>`. A POST field with one of those names overrides the route, so this plugin sends the site as `site`, the hub item as `item` and so on.

The panel keeps plugin modules in memory and reloads them by file time. Zip entries get the build time and `install.sh` touches the files; submodules are reloaded with `importlib.reload`.

aaPanel sets the global nginx `error_log` to `crit`, so `ngx.ERR` messages from `init_by_lua` go nowhere. The bouncer init writes its result to a file instead.

## Third-party code

Bundled in `crowdsec_waf/lua/`, see `VERSIONS.txt` there:

- [lua-cs-bouncer](https://github.com/crowdsecurity/lua-cs-bouncer) v1.0.19, MIT, © CrowdSec
- [lua-resty-http](https://github.com/ledgetech/lua-resty-http) v0.18.0, BSD-2-Clause, © James Hurst
- `resty/string.lua` from [lua-resty-string](https://github.com/openresty/lua-resty-string) v0.19, BSD, © Yichun Zhang, OpenResty Inc.

## License

MIT, © 2026 Erney White
