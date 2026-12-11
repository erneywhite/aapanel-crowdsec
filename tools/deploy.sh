#!/bin/bash
# Быстрая выкатка на сервер без импорта zip: копирует файлы плагина и ставит права как у импорта (600).
# Использование: bash tools/deploy.sh [ssh-алиас]
set -e
HOST=${1:?usage: bash tools/deploy.sh <ssh-host>}
cd "$(dirname "$0")/../crowdsec_waf"
tar --exclude=__pycache__ -cf - . | ssh -o BatchMode=yes "$HOST" '
  set -e
  d=/www/server/panel/plugin/crowdsec_waf
  mkdir -p $d && cd $d && tar -xf - --no-same-owner
  find $d -type f -exec chmod 600 {} + ; chmod 700 $d/install.sh
  sed -i "s/\r$//" $d/install.sh
  touch $d/*.py $d/*.html 2>/dev/null || true
  echo deployed to $d'
