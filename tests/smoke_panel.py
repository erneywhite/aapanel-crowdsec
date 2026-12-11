# Проверка методов плагина на живом сервере через роутер панели:
#   cd /www/server/panel && pyenv/bin/python3 /path/to/tests/smoke_panel.py
# Только чтение и безопасные проверки: ничего не включает на сайтах.
import json
import sys

sys.path.insert(0, '/www/server/panel/class')
sys.path.insert(0, '/www/server/panel')
import public  # noqa: E402


def call(method, **kw):
    g = public.dict_obj()
    for k, v in kw.items():
        setattr(g, k, v)
    res = public.run_plugin('crowdsec_waf', method, g)
    data = json.dumps(res.get('data'), ensure_ascii=False)
    print('== %s %s status=%s %s' % (method, kw or '', res.get('status'), res.get('msg') or ''))
    print('   ' + data[:500])
    return res


call('get_status')
call('sites_list')
call('decisions_list')
call('alerts_list', limit='5')
call('allow_list')
call('hub_list', kind='collections')
call('hub_list', kind='bouncers')
call('get_logs', kind='crowdsec')
call('get_logs', kind='nginx')
call('job_list')
call('decision_add', ip='1.2.3.4; id', duration='4h')
call('decision_add', ip='10.0.0.0/7', duration='4h')
call('decision_add', ip='192.0.2.55', duration='1y')
call('site_set', site='../../etc', protect='1')
call('site_set', site='no-such-site.example', protect='1')
call('alert_info', id='x')
