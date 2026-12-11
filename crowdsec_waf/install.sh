#!/bin/bash
PATH=/www/server/panel/pyenv/bin:/bin:/sbin:/usr/bin:/usr/sbin:/usr/local/bin:/usr/local/sbin
export PATH
install_tmp='/tmp/bt_install.pl'
pluginPath=/www/server/panel/plugin/crowdsec_waf
dataPath=/www/server/panel/data/crowdsec_waf
py=/www/server/panel/pyenv/bin/python3
[ -x $py ] || py=python3

Install_crowdsec_waf()
{
	if ! command -v apt-get >/dev/null 2>&1 || ! command -v systemd-run >/dev/null 2>&1; then
		echo 'CrowdSec WAF: only Debian and Ubuntu with systemd are supported' > $install_tmp
		exit 1
	fi
	mkdir -p $pluginPath $dataPath/jobs
	chmod 700 $dataPath $dataPath/jobs
	# Панель держит код плагина в памяти и перечитывает его по времени файла
	touch $pluginPath/*.py $pluginPath/*.html
	# Установка и настройка CrowdSec идут фоновой задачей (apt, хаб, nginx -t): импорт плагина
	# не ждёт её, ход виден в окне плагина
	cd $pluginPath && $py -c 'import cs_core; cs_core.start_job("setup", "setup")' >/dev/null 2>&1
	echo 'Installation complete' > $install_tmp
}

Uninstall_crowdsec_waf()
{
	cd $pluginPath 2>/dev/null && $py cs_setup.py uninstall
	rm -rf $pluginPath $dataPath
}

if [ "${1}" == 'install' ] || [ "${1}" == 'update' ]; then
	Install_crowdsec_waf
elif [ "${1}" == 'uninstall' ]; then
	Uninstall_crowdsec_waf
fi
