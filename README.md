# <img src="crowdsec_waf/icon.png" width="48" align="top" alt=""> CrowdSec WAF for aaPanel

[![tests](https://github.com/erneywhite/aapanel-crowdsec/actions/workflows/tests.yml/badge.svg)](https://github.com/erneywhite/aapanel-crowdsec/actions/workflows/tests.yml)

A free WAF plugin for [aaPanel](https://www.aapanel.com/) built on [CrowdSec](https://www.crowdsec.net/). It installs CrowdSec, plugs a Lua bouncer into the nginx that aaPanel builds, turns on AppSec (virtual patching, generic rules and, if you want, OWASP CRS) and gives you a window in the panel to run it all. Beyond the sites it covers the server services (the panel login, SSH, FTP, mail, MySQL, PostgreSQL, phpMyAdmin) with login journals and ban conditions, and controls which ports are visible from outside, Docker ones included. It also has site traffic statistics that tell people, bots and monitoring apart, and daily rotation of site logs.

[Русская версия](README.ru.md)

![Status overview](docs/screenshots/status.png)

## What it does

### Sites

- **Installs CrowdSec** from the official packagecloud repository; if port 8080 or 7422 is already taken, the Local API or AppSec moves to a free port. The repository key is checked against a pinned fingerprint (`6A89E3C2303A901A889971D3376ED5326E93CD0C`) before apt trusts it, and an apt pin keeps the Ubuntu ESM build (1.4.6, no AppSec) from winning.
- **Blocks at the nginx level** with [lua-cs-bouncer](https://github.com/crowdsecurity/lua-cs-bouncer) in stream mode: decisions are pulled into nginx memory every 10 seconds, requests never wait for the Local API. Protection is turned on per site, or for all sites with one button.
- **AppSec** checks the request itself: virtual patches for known CVEs and generic rules block an attack on the first request. The address is banned after its third blocked request within about 10 minutes, even when it keeps hitting the same rule (the stock `appsec-vpatch` scenario bans only for two different rules). OWASP CRS can be added in out-of-band mode (alerts only), because it is noisy on WordPress and admin panels.
- **Custom AppSec rules** written in the window: zone (path, parameters, body, a header, method, uploaded file name), match (contains, starts or ends with, equals, regex, libinjection SQLi or XSS), block or observe.
- **Scanner trap**: a log scenario bans an address on its first request for `.env`, `.git`, SSH and AWS keys, SQL dumps or `wp-config` copies. aaPanel answers many of these paths with its own `return 404` before the bouncer runs, so AppSec never sees them; the trap reads the logs and catches them anyway. On by default.
- **Ban durations**: a default length and progressive bans for repeat offenders (for example 4 h → 1 day → 1 week).
- **Captcha instead of a ban**, off by default: HTTP attackers get Cloudflare Turnstile, hCaptcha or reCAPTCHA instead of a 403, and a regular ban after more than three captchas a day.
- **Block page**, optional: by default the firewall bouncer cuts a banned address on every port and the browser says it cannot connect. With the switch on, ports 80 and 443 stay open to banned addresses and the nginx bouncer answers 403 with a short page: the visitor's IP, the site, the request and the time. The page is in English, or in Russian when the browser is Russian, and has no buttons.
- **Strict Content-Security-Policy is fine**: the block and captcha pages load their styles and scripts as files from the same domain. If a protected site has a CSP line in its config, the plugin adds a `$csw_captcha_src` variable to its `script-src` and `frame-src`: it is empty on normal pages and holds the captcha provider only on the captcha page.
- **Sites behind Cloudflare or a proxy**: nginx can take the visitor's real address from `CF-Connecting-IP`, `X-Forwarded-For` or another header, but only from Cloudflare networks (the list is built in and can be refreshed from cloudflare.com) or proxy addresses you list. Then the bouncer, the logs and CrowdSec see the visitor, not the proxy. Sites with their own `set_real_ip_from` keep their setting.
- **Observe mode** for any log scenario or AppSec rule, and **exclusions** against false positives by site, path prefix and User-Agent.
- **Export and import** of all rule settings (durations, captcha without its secret, exclusions, rule modes, custom rules, observed scenarios, allowlist) as one JSON file.

### The whole server

- **Firewall bouncer (nftables)**, installed and switched from the window: bans apply to every port, not only to sites. Only the `input` hook by default; `forward` (Docker published ports) is a separate switch, because the shared blocklist would also cut replies to VPN clients in Docker. On install your current IP goes to the allowlist.
- **Services**: the aaPanel login, SSH, FTP (pure-ftpd), mail (Postfix and Dovecot), MySQL, PostgreSQL and phpMyAdmin each get a tab. The overview shows the protection chain of every service: it runs, CrowdSec has its collection and reads its log, its port is not exposed without need, bans are enforced by the firewall bouncer. A broken link is marked red, and most can be fixed with one button (a missing collection, MySQL not logging failed logins, PostgreSQL logs without the client address).
- **Login journals** for the last 24 hours: successful and failed logins, the most active addresses and tried logins, failures by hour, a quick ban. The panel journal comes from the panel's own login database.
- **Ban conditions per service**: N failed logins in M minutes, ban for T. For SSH, FTP, mail, MySQL and PostgreSQL this is a CrowdSec scenario plus a profile that also gives T to the hub scenarios of the service; for the panel the watchdog enforces it every 5 minutes.
- **fail2ban**: the SSH tab shows the sshd jail and can turn it off once CrowdSec covers SSH.
- **Open ports**: listening sockets, ufw rules with nothing behind them, Docker published ports and their containers, bind addresses, in one table. Each port can be open to everyone, limited to the allowlist, or closed (only the server's own networks: loopback, Docker, VPN interfaces and its own addresses), with an nftables table of the plugin's own that drops new connections before ufw and is restored at boot. Replies to the server's own outgoing connections are never touched. If CrowdSec is not up yet after a reboot, the rules use the last allowlist read successfully; without one, SSH and the panel port are left open rather than closed to you. Docker ports are closed on the forward hook by the original port kept in conntrack. SSH and the panel port can only be limited to the allowlist, and only while your current address is in it.
- **Countries and networks**: new connections from chosen countries (ISO codes) and autonomous systems (ASN) are dropped on every port, in the same nftables table of the plugin. Subnets come from the GeoLite2 databases CrowdSec already keeps up to date; building them takes about a minute in the background and repeats when the databases update. The allowlist and the server's own networks are never blocked, and the plugin refuses a block that would cover your current address.
- **Watchdog and notifications**: every 5 minutes a timer checks CrowdSec, the firewall bouncer, the nginx bouncer and the port rules, restarts what went down and writes once per state change to your Telegram bot and/or a webhook (Slack and Mattermost, Discord, ntfy or plain JSON). Optional alerts on attack surges and a daily digest, laid out with a title, one figure per line and a list of the most frequent scenarios.
- **Log sources are deduplicated**: a file that repeats another one (`/var/log/messages`, `mail.log` when syslog already has mail) and paths an aaPanel server never has (`/var/log/secure`, `/var/log/nginx`) are dropped from acquisition, so every failed login is counted once and CrowdSec does not warn on every start.

### Window

- Sections on the left (Status, Protection, Services, Attacks, Traffic, Scenarios, Logs), tabs inside each; on a narrow screen the menu collapses to icons. The window follows the panel language and theme.
- **Status**: attacks in the last 24 hours by hour, active bans, the community blocklist size, AppSec blocks, top scenarios and countries, the state of CrowdSec, nginx, both bouncers and the Central API. It refreshes every 3 seconds and only redraws what changed.
- **Bans**: search, sorting, bulk unban, a ban form in a popup. Searching an address that is not among your own bans asks the server about the community blocklist, subscriptions, the allowlist and the attack history; one click opens the IP card.
- **IP card**: every attack of an address, the requests that triggered the rules, its traffic over 31 days, the ban end time, buttons to change the duration, unban, ban or allowlist.
- **Attacks** grouped by IP, scenario or country, log highlighting and filtering, a cleanup tab for folders and logs left by removed sites.

### Traffic and logs

- **Traffic statistics**: a collector reads the access logs every 10 minutes and splits requests into people, bots and service traffic (uptime monitors, the server itself, Docker networks, allowlisted addresses). A "person" that sends 20+ requests a day with 80%+ errors, or that CrowdSec has a decision on, is moved to bots retroactively for that day. With the 24-hour period open the numbers update live. Totals, a chart, per-site table, top IPs, pages, 404s, referrers and user agents.
- **Log rotation**: `/www/wwwlogs/*.log` daily, 14 days by default (7 to 90), compressed. It is not turned on if the panel cron already cuts the logs. `/var/log/messages` gets weekly rotation if rsyslog writes it and nothing rotated it.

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

- aaPanel 8 on Debian or Ubuntu with systemd (tested on aaPanel 8.0.8, Ubuntu 24.04, nginx 1.31, nftables 1.0.9). Service log checks expect rsyslog files (`/var/log/auth.log`, `/var/log/syslog`); on a journald-only system protection works, but the Services tab shows those logs as not read and the login journals stay empty.
- nginx installed by aaPanel **with the Lua module**. On x86_64 aaPanel builds nginx with Lua by default. Check with:

  ```
  /www/server/nginx/sbin/nginx -V 2>&1 | grep -o lua_nginx_module
  ```

  Without Lua the plugin still installs CrowdSec and shows attacks, but it cannot block requests. To add Lua, recompile nginx in aaPanel (App Store → Nginx → Compile) with a custom module that adds `ngx_devel_kit` and `lua-nginx-module`. One known trap: aaPanel's `nginx.sh` decides the CPU is ARM if `uname -a` contains "arm", so a host name like `farm.example.com` silently drops Lua from the build.

  On Apache or OpenLiteSpeed the plugin has no bouncer and says so on the Status tab: CrowdSec still reads the logs, and the firewall bouncer, services and ports work.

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
| `/www/server/panel/vhost/nginx/0.crowdsec_waf.conf` | http level: shared dict, `init_by_lua`, `init_worker_by_lua`; `set_real_ip_from` if you turn on the real IP behind a proxy |
| `/www/server/panel/vhost/nginx/extension/<site>/crowdsec_waf.conf` | `access_by_lua` for a protected site and the `$csw_captcha_src` variable |
| `/www/server/panel/vhost/nginx/<site>.conf` | only if the site has a `Content-Security-Policy` line: `$csw_captcha_src` is added to its `script-src` and `frame-src`, and removed when protection is turned off |
| `/etc/crowdsec/profiles.yaml` | ban durations and captcha. The file is replaced as a whole, so your own profiles (for example notifications) stop working while the plugin manages it; the original is saved to the plugin data folder and restored on uninstall |
| `/etc/crowdsec/parsers/s02-enrich/aapanel-exclusions.yaml`, `/etc/crowdsec/appsec-configs/aapanel-waf.yaml` | exclusions and AppSec rule modes (only while there is something to put there) |
| `/etc/systemd/system/crowdsec-waf-traffic.{service,timer}` | traffic collector |
| `/etc/systemd/system/crowdsec-waf-watchdog.{service,timer}` | watchdog and notifications |
| `/etc/systemd/system/crowdsec-waf-restrict.service`, nftables table `inet csw_restrict` | port access rules and blocks by country and ASN (only if you set them) |
| `/etc/logrotate.d/aapanel-messages` | weekly rotation of `/var/log/messages`, only if rsyslog writes it and nothing rotated it; stays after removal |
| `/etc/crowdsec/scenarios/aapanel-svc-*.yaml` | ban conditions of services (only if you set one) |
| `/etc/crowdsec/scenarios/aapanel-appsec-repeat.yaml` | ban after repeated AppSec blocks (while AppSec is on) |
| `/etc/crowdsec/scenarios/aapanel-trap.yaml` | scanner trap (while it is on) |
| `/etc/crowdsec/acquis.d/setup.*.yaml` | files from `cscli setup`: duplicate sources and paths that do not exist are removed from them; a backup of the originals goes to the plugin data folder |
| `/etc/crowdsec/acquis.d/aapanel-pgsql.yaml` | PostgreSQL logs in `/www/server/pgsql/logs` |
| `/etc/crowdsec/acquis.d/aapanel-mysql.yaml` | MySQL error logs in `/www/server/data` |
| `/etc/fail2ban/jail.d/zz-crowdsec-waf.local` | only if you turn off the fail2ban sshd jail from the window |
| package `crowdsec-firewall-bouncer-nftables`, nftables tables `crowdsec` / `crowdsec6` | firewall bouncer (only if you install it from the window) |
| `/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml` (`nftables_hooks`, `set-only`), `/etc/systemd/system/crowdsec-firewall-bouncer.service.d/aapanel-csw.conf` | hooks of the firewall bouncer; in block page mode `set-only: true` and a drop-in that creates the tables before the bouncer starts |
| `/etc/logrotate.d/aapanel-wwwlogs` | log rotation |
| `/www/server/panel/data/crowdsec_waf/` | plugin settings, job logs, traffic database, nginx config backups |

Nothing is written under `/www/server/nginx`, so rebuilding nginx from the panel does not wipe the integration. The only edit to a site's own config is the CSP variable above. Every nginx change goes through `nginx -t` and every CrowdSec change through `crowdsec -t`; a failed test rolls the change back. If the bouncer fails to load (a missing library, a bad key), nginx keeps serving sites without checks and the Status tab shows the error.

## If you locked yourself out

Use the console of your hosting provider (VNC or serial), since SSH may be closed. Each command undoes one thing:

```
# port rules and country blocks: all ports go back to ufw, the rules do not come back
/www/server/panel/pyenv/bin/python3 /www/server/panel/plugin/crowdsec_waf/cs_restrict.py off

# a ban on your address (add yourself to the allowlist so it does not repeat)
cscli decisions delete --ip 203.0.113.5
cscli allowlists add aapanel 203.0.113.5 -d "my address"

# the firewall bouncer: stops cutting banned addresses on all ports
systemctl disable --now crowdsec-firewall-bouncer
```

Replace `203.0.113.5` with your address. Sites keep the nginx bouncer; to take it out of nginx too, use "Disconnect from nginx" on the Status tab or remove `/www/server/panel/vhost/nginx/0.crowdsec_waf.conf` and reload nginx.

## Uninstall

Removing the plugin in the panel takes the bouncer out of nginx (and the CSP variable out of site configs), deletes its LAPI registration, the Lua libraries, the timers, the logrotate file, the port rules, the exclusion, AppSec config and service scenario files, puts the original `profiles.yaml` back and returns the firewall bouncer to normal mode. A fail2ban sshd jail turned off from the window is turned back on; if there is no fail2ban, the log says that SSH stays protected by CrowdSec and the firewall bouncer, which are not removed. To remove CrowdSec as well:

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

Local changes to lua-cs-bouncer are listed in `VERSIONS.txt`: the block page fills in the IP, site, request and time, serves its own styles and scripts, and the captcha page sets the CSP variable.

## License

MIT, © 2026 Erney White
