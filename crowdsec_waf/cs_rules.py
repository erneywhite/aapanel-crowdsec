# coding: utf-8
"""Настройки правил CrowdSec, которыми управляет плагин.

  сроки банов и капча   /etc/crowdsec/profiles.yaml (оригинал сохраняется в DATA_DIR при первой записи)
  исключения для логов  парсер-whitelist /etc/crowdsec/parsers/s02-enrich/aapanel-exclusions.yaml
  исключения и режимы
  правил AppSec         свой appsec-config /etc/crowdsec/appsec-configs/aapanel-waf.yaml
  «наблюдать» для
  сценариев логов       cscli simulation (файл /etc/crowdsec/simulation.yaml)

Все записи идут через apply(): бэкап, запись, `crowdsec -t`, при ошибке откат, потом reload.
Настройки хранятся в settings.json плагина, файлы CrowdSec строятся из них заново целиком.
"""
import json
import os
import re
import shutil
import time

import cs_core as core
from cs_i18n import _

PROFILES = '/etc/crowdsec/profiles.yaml'
PARSER = '/etc/crowdsec/parsers/s02-enrich/aapanel-exclusions.yaml'
APPSEC_CONFIG = '/etc/crowdsec/appsec-configs/aapanel-waf.yaml'
APPSEC_CONFIG_NAME = 'aapanel/waf'
CUSTOM_DIR = '/etc/crowdsec/appsec-rules'
CUSTOM_PREFIX = 'aapanel-custom-'
CUSTOM_NAME = 'aapanel/custom-'
PROFILES_ORIGINAL = os.path.join(core.DATA_DIR, 'profiles.yaml.orig')
BACKUP_DIR = os.path.join(core.DATA_DIR, 'crowdsec-backup')
CROWDSEC_BIN = '/usr/bin/crowdsec'
CROWDSEC_CONFIG = '/etc/crowdsec/config.yaml'
MARK = '# Managed by the aaPanel CrowdSec WAF plugin. Changes here will be overwritten.'

DURATION_RE = re.compile(r'^\d{1,5}[mh]$')
CAPTCHA_PROVIDERS = ('turnstile', 'hcaptcha', 'recaptcha')
KEY_RE = re.compile(r'^[A-Za-z0-9_.-]{8,200}$')
RULE_MODES = ('observe', 'off')
TARGETS = ('logs', 'appsec', 'both')

# Свои правила AppSec: зона запроса -> зона CrowdSec
CUSTOM_ZONES = {'uri': 'URI', 'args': 'ARGS', 'args_names': 'ARGS_NAMES', 'body': 'RAW_BODY',
                'header': 'HEADERS', 'method': 'METHOD', 'filename': 'FILENAMES'}
CUSTOM_MATCH = ('contains', 'startsWith', 'endsWith', 'equals', 'regex', 'libinjectionSQL', 'libinjectionXSS')
CUSTOM_MODES = ('block', 'observe')
SLUG_RE = re.compile(r'^[a-z0-9][a-z0-9-]{1,40}$')
HEADER_RE = re.compile(r'^[A-Za-z0-9-]{1,64}$')

DEFAULT_BANS = {'duration': '4h', 'progressive': False, 'steps': ['4h', '24h', '168h']}
DEFAULT_CAPTCHA = {'enabled': False, 'provider': 'turnstile', 'site_key': '', 'secret_key': ''}


class RulesError(core.CsError):
    pass


# ---------------------------------------------------------------- настройки

# Ловушка: запросы к секретным файлам. Человек туда не ходит, а aaPanel отвечает на .env и .git
# своим return 404 ещё до баунсера, поэтому AppSec их не видит. Сценарий по логам банит с первого запроса.
TRAP_FILE = '/etc/crowdsec/scenarios/aapanel-trap.yaml'
TRAP_NAME = 'aapanel/secret-probe'
TRAP_REGEX = (r'(^|/)\.(env([.~_-][^/?]*)?($|[/?])|git($|[/?]|-credentials)|svn/|hg/|aws/|ssh/|docker(cfg|/)|npmrc|pypirc|netrc|ds_store)'
              r'|(^|/)[^/?]*\.sql(\.gz|\.zip|\.bz2)?($|\?)|(^|/)wp-config\.php[.~_-]')


def trap_enabled(settings):
    return settings.get('trap', True) is not False


def render_trap():
    # в выражении expr обратный слеш внутри '...' экранируется ещё раз; блок YAML «|» ничего не меняет
    expr_re = TRAP_REGEX.replace('\\', '\\\\')
    return '\n'.join([
        MARK,
        'type: trigger',
        'name: ' + TRAP_NAME,
        'description: "Requests to secret files (.env, .git, keys, SQL dumps): only scanners ask for them"',
        'filter: |',
        "  evt.Meta.service == 'http' && evt.Meta.log_type in ['http_access-log', 'http_error-log'] &&",
        "  Lower(evt.Meta.http_path) matches '%s'" % expr_re,
        'groupby: evt.Meta.source_ip',
        'blackhole: 1m',
        'labels:',
        '  service: http',
        '  remediation: true',
        '  confidence: 3',
        '  spoofable: 0',
        '  classification:',
        '    - attack.T1595',
        '  behavior: "http:scan"',
        '  label: "Secret file probing (aaPanel trap)"',
        '',
    ])


REPEAT_FILE = '/etc/crowdsec/scenarios/aapanel-appsec-repeat.yaml'
REPEAT_NAME = 'aapanel/appsec-repeat'


def render_appsec_repeat():
    """Бан за повторные отказы AppSec. crowdsecurity/appsec-vpatch банит только за два РАЗНЫХ правила
    за минуту (distinct rule_name), и сканер, который долбит одну уязвимость, не банится никогда.
    Здесь правило любое: третий отказ за ~10 минут (ёмкость 2, утечка раз в 5 минут) даёт бан."""
    return '\n'.join([
        MARK,
        'type: leaky',
        'name: ' + REPEAT_NAME,
        'description: "Repeated requests blocked by AppSec, even by the same rule"',
        "filter: \"evt.Meta.log_type == 'appsec-block' && evt.Meta.rule_name not startsWith 'native_rule'\"",
        'groupby: evt.Meta.source_ip',
        'capacity: 2',
        'leakspeed: 5m',
        'blackhole: 5m',
        'labels:',
        '  service: http',
        '  remediation: true',
        '  confidence: 3',
        '  spoofable: 0',
        '  classification:',
        '    - attack.T1190',
        '  behavior: "http:exploit"',
        '  label: "Repeated AppSec blocks (aaPanel)"',
        '',
    ])


def bans_settings(settings):
    b = dict(DEFAULT_BANS)
    b.update(settings.get('bans') or {})
    return b


def captcha_settings(settings):
    c = dict(DEFAULT_CAPTCHA)
    c.update(settings.get('captcha') or {})
    return c


def check_duration(value):
    """'30m', '4h', '168h' (часы и минуты: profiles.yaml понимает формат Go)."""
    value = (value or '').strip()
    if not DURATION_RE.match(value):
        raise RulesError(_('Срок: число и m или h, например 4h'))
    n, unit = int(value[:-1]), value[-1]
    minutes = n if unit == 'm' else n * 60
    if minutes < 1 or minutes > 365 * 24 * 60:
        raise RulesError(_('Срок от минуты до года'))
    return value


def service_bans(settings):
    import cs_services
    return cs_services.ban_scenarios(settings.get('service_rules') or {})


def check_service_rules(data):
    import cs_services
    if not isinstance(data, dict):
        raise RulesError(_('Неверные данные'))
    out = {}
    for k, v in data.items():
        if k in cs_services.RULE_IDS and isinstance(v, dict):
            try:
                out[k] = cs_services.check_rule(k, v)
            except core.CsError as e:
                raise RulesError(str(e))
    return out


def check_bans(data):
    duration = check_duration(data.get('duration'))
    steps = data.get('steps') or []
    if not isinstance(steps, list) or not 2 <= len(steps) <= 6:
        raise RulesError(_('Ступеней прогрессии от 2 до 6'))
    steps = [check_duration(s) for s in steps]
    return {'duration': duration, 'progressive': bool(data.get('progressive')), 'steps': steps}


def check_captcha(data):
    enabled = bool(data.get('enabled'))
    provider = data.get('provider') or 'turnstile'
    if provider not in CAPTCHA_PROVIDERS:
        raise RulesError(_('Неизвестный сервис капчи'))
    site_key = (data.get('site_key') or '').strip()
    secret = (data.get('secret_key') or '').strip()
    if enabled and not (KEY_RE.match(site_key) and KEY_RE.match(secret)):
        raise RulesError(_('Для капчи нужны ключи сайта и секретный ключ сервиса капчи'))
    return {'enabled': enabled, 'provider': provider, 'site_key': site_key, 'secret_key': secret}


SAFE_TEXT_RE = re.compile(r'^[^\x00-\x1f"\'\\`]{1,200}$')


def check_exclusion(data, sites):
    """{site, path, ua, target, comment}: хотя бы одно из site/path/ua."""
    site = (data.get('site') or '').strip()
    path = (data.get('path') or '').strip()
    ua = (data.get('ua') or '').strip()
    target = data.get('target') or 'both'
    if target not in TARGETS:
        raise RulesError(_('Неизвестная область исключения'))
    if not (site or path or ua):
        raise RulesError(_('Укажите сайт, путь или User-Agent'))
    if site and site not in sites:
        raise RulesError(_('Сайт не найден: %s', site))
    if path and (not path.startswith('/') or not SAFE_TEXT_RE.match(path)):
        raise RulesError(_('Путь начинается с / и без кавычек и обратной косой черты'))
    if ua and not SAFE_TEXT_RE.match(ua):
        raise RulesError(_('User-Agent без кавычек и обратной косой черты'))
    comment = core.check_text(data.get('comment'), 100)
    return {'id': data.get('id') or '%x' % int(time.time() * 1000), 'site': site, 'path': path,
            'ua': ua, 'target': target, 'comment': comment}


def check_custom_rule(data):
    slug = (data.get('slug') or '').strip().lower()
    if not SLUG_RE.match(slug):
        raise RulesError(_('Имя правила: латиница, цифры и дефис, от 2 до 41 символа'))
    zone = data.get('zone') or 'uri'
    if zone not in CUSTOM_ZONES:
        raise RulesError(_('Неизвестная зона запроса'))
    header = (data.get('header') or '').strip()
    if zone == 'header' and not HEADER_RE.match(header):
        raise RulesError(_('Укажите имя заголовка, например User-Agent'))
    match = data.get('match') or 'contains'
    if match not in CUSTOM_MATCH:
        raise RulesError(_('Неизвестный тип совпадения'))
    value = data.get('value') or ''
    if match.startswith('libinjection'):
        value = ''
    else:
        if not value or len(value) > 300 or re.search(r'[\x00-\x1f]', value):
            raise RulesError(_('Значение: от 1 до 300 символов, без переводов строки'))
        if match == 'regex':
            try:
                re.compile(value)
            except re.error as e:
                raise RulesError(_('Ошибка в регулярном выражении: %s', e))
    mode = data.get('mode') or 'block'
    if mode not in CUSTOM_MODES:
        raise RulesError(_('Неизвестный режим правила'))
    return {'slug': slug, 'zone': zone, 'header': header if zone == 'header' else '', 'match': match,
            'value': value, 'lowercase': bool(data.get('lowercase')), 'mode': mode,
            'comment': core.check_text(data.get('comment'), 100)}


# ---------------------------------------------------------------- шаблоны

def duration_expr(steps):
    """Прогрессия: 0 прошлых решений -> steps[0], 1 -> steps[1], ..., дальше последняя ступень."""
    parts = []
    for i, s in enumerate(steps[:-1]):
        parts.append("n == %d ? '%s' : " % (i, s))
    expr = ''.join(parts) + "'%s'" % steps[-1]
    # expr-lang не умеет let в старых версиях: подставляем GetDecisionsCount вместо n
    return expr.replace('n ==', 'GetDecisionsCount(Alert.GetValue()) ==')


def render_profiles(bans, captcha, service_bans=()):
    """service_bans: [(служба, [сценарии], срок)] — свои сроки бана для служб, раньше общих профилей."""
    out = [MARK]
    dur = bans['steps'][0] if bans['progressive'] else bans['duration']
    expr = duration_expr(bans['steps']) if bans['progressive'] else None
    for sid, scenarios, sdur in service_bans:
        out += [
            'name: aapanel_service_%s' % sid,
            'filters:',
            ' - Alert.Remediation == true && Alert.GetScope() == "Ip" && Alert.GetScenario() in [%s]'
            % ', '.join('"%s"' % s for s in scenarios),
            'decisions:',
            ' - type: ban',
            '   duration: %s' % sdur,
            'on_success: break',
            '---',
        ]
    if captcha['enabled']:
        # HTTP-сценарии получают капчу; кто не решает её и попадается снова (3 раза за сутки), получает бан
        out += [
            'name: aapanel_captcha',
            'filters:',
            ' - Alert.Remediation == true && Alert.GetScope() == "Ip" && Alert.GetScenario() contains "http"'
            ' && GetDecisionsSinceCount(Alert.GetValue(), "24h") <= 3',
            'decisions:',
            ' - type: captcha',
            '   duration: %s' % dur,
            'on_success: break',
            '---',
        ]
    for name, scope in (('aapanel_ip_ban', 'Ip'), ('aapanel_range_ban', 'Range')):
        out += [
            'name: %s' % name,
            'filters:',
            ' - Alert.Remediation == true && Alert.GetScope() == "%s"' % scope,
            'decisions:',
            ' - type: ban',
            '   duration: %s' % dur,
        ]
        if expr:
            out.append('duration_expr: "%s"' % expr)
        out += ['on_success: break', '---']
    return '\n'.join(out[:-1]) + '\n'


def _expr_str(s):
    # строки в expr в одинарных кавычках; check_exclusion уже не пускает кавычки и \
    return "'%s'" % s


def log_condition(ex, site_logs):
    parts = []
    if ex['site']:
        files = [p for p, s in site_logs.items() if s == ex['site']]
        if not files:
            return None
        parts.append('(' + ' || '.join('evt.Meta.datasource_path == %s' % _expr_str(f) for f in files) + ')')
    if ex['path']:
        parts.append('evt.Meta.http_path startsWith %s' % _expr_str(ex['path']))
    if ex['ua']:
        parts.append('evt.Meta.http_user_agent contains %s' % _expr_str(ex['ua']))
    return ' && '.join(parts)


def render_parser(exclusions, site_logs):
    conds = []
    for ex in exclusions:
        if ex['target'] in ('logs', 'both'):
            c = log_condition(ex, site_logs)
            if c:
                conds.append(c)
    if not conds:
        return None
    return '\n'.join([
        MARK,
        'name: aapanel/exclusions',
        'description: "Exclusions configured in the aaPanel CrowdSec WAF plugin"',
        "filter: \"evt.Meta.service == 'http'\"",
        'whitelist:',
        '  reason: "aaPanel CrowdSec WAF exclusion"',
        '  expression:',
    ] + ['    - "%s"' % c for c in conds]) + '\n'


def appsec_condition(ex, site_domains):
    parts = []
    if ex['site']:
        hosts = site_domains.get(ex['site']) or []
        if not hosts:
            return None
        parts.append('(' + ' || '.join('req.Host == %s' % _expr_str(h) for h in hosts) + ')')
    if ex['path']:
        parts.append('req.URL.Path startsWith %s' % _expr_str(ex['path']))
    if ex['ua']:
        parts.append('req.UserAgent() contains %s' % _expr_str(ex['ua']))
    return ' && '.join(parts)


def render_custom_rule(rule):
    """Своё правило AppSec. Строки через json.dumps: JSON-строка — это и валидная строка YAML."""
    q = json.dumps
    zone = CUSTOM_ZONES[rule['zone']]
    out = [MARK, 'name: %s' % q(CUSTOM_NAME + rule['slug']),
           'description: %s' % q(rule.get('comment') or 'aaPanel CrowdSec WAF custom rule'),
           'rules:', '  - zones:', '      - %s' % zone]
    if rule['zone'] == 'header':
        out += ['    variables:', '      - %s' % q(rule['header'])]
    if rule.get('lowercase'):
        out += ['    transform:', '      - lowercase']
    out += ['    match:', '      type: %s' % rule['match']]
    # libinjection значение не использует, но CrowdSec без него не загружает правило («no match value defined»)
    out.append('      value: %s' % q(rule['value'] or 'libinjection'))
    out += ['labels:', '  type: exploit', '  service: http', '  confidence: 2', '  spoofable: 0',
            '  behavior: "http:exploit"', '  label: %s' % q('aaPanel custom: ' + rule['slug'])]
    return '\n'.join(out) + '\n'


def render_appsec_config(exclusions, rule_modes, site_domains, custom=()):
    """None, если настраивать нечего: тогда файл не нужен и из acquis его убираем."""
    conds = [c for c in (appsec_condition(ex, site_domains) for ex in exclusions
                         if ex['target'] in ('appsec', 'both')) if c]
    off = sorted(n for n, m in rule_modes.items() if m == 'off')
    observe = sorted([n for n, m in rule_modes.items() if m == 'observe'] +
                     [CUSTOM_NAME + r['slug'] for r in custom if r['mode'] == 'observe'])
    if not (conds or off or observe or custom):
        return None
    out = [MARK, 'name: %s' % APPSEC_CONFIG_NAME]
    if off:
        out += ['on_load:', '  - apply:'] + ['      - RemoveInBandRuleByName(%s)' % _expr_str(n) for n in off]
    blocks = []
    if custom:
        blocks += ['  rules:'] + ['    - %s%s' % (CUSTOM_NAME, r['slug']) for r in custom]
    if conds:
        blocks += ['  pre_eval:'] + sum((['    - filter: "%s"' % c, '      apply:',
                                          '        - SkipProcessing("aapanel exclusion")'] for c in conds), [])
    if observe:
        # «наблюдать»: алерт остаётся, но запрос пропускаем, если сработали только такие правила
        names = ', '.join(_expr_str(n) for n in observe)
        blocks += ['  on_match:',
                   '    - filter: "all(evt.Appsec.MatchedRules, #.name in [%s])"' % names,
                   '      apply:',
                   '        - SetRemediation("allow")']
    if blocks:
        out += ['inband:'] + blocks
    if conds:
        out += ['outofband:', '  pre_eval:'] + sum((['    - filter: "%s"' % c, '      apply:',
                                                      '        - SkipProcessing("aapanel exclusion")'] for c in conds), [])
    return '\n'.join(out) + '\n'


# ---------------------------------------------------------------- запись с проверкой

def test_crowdsec():
    code, out, err = core.run([CROWDSEC_BIN, '-c', CROWDSEC_CONFIG, '-t', '-error'], timeout=120)
    return code == 0, (err or out).strip()


def apply(changes, reload=True):
    """changes: {путь: текст или None}. Бэкап, запись, crowdsec -t, при ошибке откат."""
    os.makedirs(BACKUP_DIR, mode=0o700, exist_ok=True)
    if PROFILES in changes and os.path.exists(PROFILES) and not os.path.exists(PROFILES_ORIGINAL):
        shutil.copy2(PROFILES, PROFILES_ORIGINAL)
    stamp = time.strftime('%Y%m%d-%H%M%S')
    saved = {}
    for path in changes:
        saved[path] = core.read(path) if os.path.exists(path) else None
        if saved[path] is not None:
            shutil.copy2(path, os.path.join(BACKUP_DIR, '%s-%s' % (stamp, re.sub(r'[^A-Za-z0-9_.-]', '_', path))))
    try:
        for path, text in changes.items():
            if text is None:
                if os.path.exists(path):
                    os.remove(path)
            elif core.read(path) != text:
                os.makedirs(os.path.dirname(path), exist_ok=True)
                core.write_atomic(path, text, 0o644)
        ok, out = test_crowdsec()
        if not ok:
            raise RulesError(_('CrowdSec не принял настройки, изменения отменены: %s', out[-400:]))
    except Exception:
        for path, text in saved.items():
            if text is None:
                if os.path.exists(path):
                    os.remove(path)
            else:
                core.write_atomic(path, text, 0o644)
        raise
    if reload:
        code, out, err = core.run(['systemctl', 'reload', 'crowdsec'], 120)
        if code != 0:
            raise RulesError(_('CrowdSec не перечитал настройки: %s', (err or out).strip()[-300:]))
    _prune(BACKUP_DIR)


def _prune(d, keep=80):
    try:
        names = sorted(os.listdir(d), reverse=True)
    except OSError:
        return
    for n in names[keep:]:
        try:
            os.remove(os.path.join(d, n))
        except OSError:
            pass


# ---------------------------------------------------------------- симуляция

def simulation_status():
    """Сценарии в режиме «наблюдать». cscli simulation status пишет в stderr в виде лога."""
    code, out, err = core.run([core.CSCLI, 'simulation', 'status'], 30)
    names, glob = [], False
    for line in (out + '\n' + err).splitlines():
        if 'global simulation: enabled' in line:
            glob = True
        m = re.search(r'-\s+([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)', line)
        if m:
            names.append(m.group(1))
    return {'global': glob, 'scenarios': names}


def set_simulation(scenario, enabled):
    core.check_hub_item('scenarios', scenario)
    core.cscli(['simulation', 'enable' if enabled else 'disable', scenario])
    code, out, err = core.run(['systemctl', 'reload', 'crowdsec'], 120)
    if code != 0:
        raise RulesError(_('CrowdSec не перечитал настройки: %s', (err or out).strip()[-300:]))


# ---------------------------------------------------------------- сборка всего

def appsec_acquis_configs(text):
    """Список appsec_configs из acquis-файла AppSec плагина."""
    m = re.search(r'^appsec_configs:\n((?:\s+- .+\n)+)', text, re.M)
    return [l.strip()[2:].strip() for l in m.group(1).splitlines()] if m else []


APPSEC_ACQUIS = '/etc/crowdsec/acquis.d/aapanel-appsec.yaml'


def appsec_acquis_text(crs, custom=False):
    configs = ['crowdsecurity/appsec-default'] + (['crowdsecurity/crs'] if crs else []) + \
        ([APPSEC_CONFIG_NAME] if custom else [])
    return ('# aaPanel CrowdSec WAF: AppSec component, the nginx bouncer forwards requests here\n'
            'source: appsec\nlisten_addr: %s\nappsec_configs:\n' % core.appsec_listen()
            + ''.join('  - %s\n' % c for c in configs)
            + 'labels:\n  type: appsec\n')


def site_maps():
    """({лог: сайт}, {сайт: [домены]}) по конфигам сайтов aaPanel."""
    import cs_traffic
    logs, domains = {}, {}
    for path, (site, doms) in cs_traffic.site_logs().items():
        logs[path] = site
        domains.setdefault(site, doms)
    return logs, domains


def build_changes(settings, maps=None):
    """Все файлы CrowdSec, которые строит плагин, по его настройкам."""
    logs, domains = maps or site_maps()
    exclusions = settings.get('exclusions') or []
    custom = settings.get('custom_rules') or []
    appsec_conf = render_appsec_config(exclusions, settings.get('appsec_rules') or {}, domains, custom)
    changes = {}
    # файлы своих правил: актуальные пишем, удалённые из настроек убираем
    try:
        existing = [n for n in os.listdir(CUSTOM_DIR) if n.startswith(CUSTOM_PREFIX) and n.endswith('.yaml')]
    except OSError:
        existing = []
    for n in existing:
        changes[os.path.join(CUSTOM_DIR, n)] = None
    for r in custom:
        changes[os.path.join(CUSTOM_DIR, CUSTOM_PREFIX + r['slug'] + '.yaml')] = render_custom_rule(r)
    # свои сценарии служб «N отказов за M минут»: актуальные пишем, лишние убираем
    import cs_services
    try:
        existing = [n for n in os.listdir(cs_services.SCENARIO_DIR) if n.startswith(cs_services.SCENARIO_PREFIX) and n.endswith('.yaml')]
    except OSError:
        existing = []
    for n in existing:
        changes[os.path.join(cs_services.SCENARIO_DIR, n)] = None
    for sid, rule in (settings.get('service_rules') or {}).items():
        if sid in cs_services.FAIL_FILTERS:
            changes[os.path.join(cs_services.SCENARIO_DIR, cs_services.SCENARIO_PREFIX + sid + '.yaml')] = cs_services.render_scenario(sid, rule)
    changes[TRAP_FILE] = render_trap() if trap_enabled(settings) else None
    changes.update({
        PROFILES: render_profiles(bans_settings(settings), captcha_settings(settings), service_bans(settings)),
        PARSER: render_parser(exclusions, logs),
        APPSEC_CONFIG: appsec_conf,
    })
    if settings.get('appsec'):
        changes[APPSEC_ACQUIS] = appsec_acquis_text(settings.get('crs'), appsec_conf is not None)
        changes[REPEAT_FILE] = render_appsec_repeat()
    else:
        changes[APPSEC_ACQUIS] = None
        changes[REPEAT_FILE] = None
    return changes


# ---------------------------------------------------------------- экспорт и импорт

EXPORT_FORMAT = 'aapanel-crowdsec-rules'


def export_rules(settings, simulation, allowlist):
    """Настройки правил одним JSON. Секрет капчи не выгружаем: файл могут переслать."""
    cap = dict(captcha_settings(settings))
    cap.pop('secret_key', None)
    return {'format': EXPORT_FORMAT, 'version': 1, 'exported': int(time.time()),
            'bans': bans_settings(settings), 'captcha': cap, 'service_rules': settings.get('service_rules') or {},
            'exclusions': settings.get('exclusions') or [], 'appsec_rules': settings.get('appsec_rules') or {},
            'custom_rules': settings.get('custom_rules') or [], 'simulation': simulation,
            'allowlist': [{'value': i['value'], 'comment': i.get('comment', '')} for i in allowlist or []]}


def import_rules(settings, data, sites):
    """Проверяет файл экспорта и возвращает (новые настройки, сценарии для симуляции, белый список).
    Секрет капчи берётся из текущих настроек: в файле его нет."""
    if not isinstance(data, dict) or data.get('format') != EXPORT_FORMAT:
        raise RulesError(_('Это не файл правил CrowdSec WAF'))
    new = dict(settings)
    if 'bans' in data:
        new['bans'] = check_bans(data['bans'])
    if 'service_rules' in data:
        new['service_rules'] = check_service_rules(data['service_rules'])
    if 'captcha' in data:
        cap = dict(data['captcha'] or {})
        cap['secret_key'] = captcha_settings(settings).get('secret_key', '')
        if cap.get('enabled') and not cap['secret_key']:
            cap['enabled'] = False  # без секрета капча не заработает: импортируем выключенной
        new['captcha'] = check_captcha(cap)
    if 'exclusions' in data:
        new['exclusions'] = [check_exclusion(e, sites) for e in (data['exclusions'] or [])][:100]
    if 'appsec_rules' in data:
        modes = {}
        for name, mode in (data['appsec_rules'] or {}).items():
            core.check_hub_item('appsec-rules', name)
            if mode not in RULE_MODES:
                raise RulesError(_('Неизвестный режим правила'))
            modes[name] = mode
        new['appsec_rules'] = modes
    if 'custom_rules' in data:
        rules = [check_custom_rule(r) for r in (data['custom_rules'] or [])][:50]
        if len({r['slug'] for r in rules}) != len(rules):
            raise RulesError(_('Имена своих правил повторяются'))
        new['custom_rules'] = rules
    # None: раздела нет в файле, режим наблюдения сценариев не трогаем
    sim = [core.check_hub_item('scenarios', n)[1] for n in data['simulation'] or []] if 'simulation' in data else None
    allow = []
    for i in data.get('allowlist') or []:
        scope, value = core.check_target(i.get('value'))
        allow.append({'value': value, 'comment': core.check_text(i.get('comment'), 100)})
    return new, sim, allow
