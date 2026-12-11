"""Собирает dist/crowdsec_waf-<версия>.zip для импорта в aaPanel (Магазин → Сторонние плагины → Import plugins)."""
import json
import os
import time
import zipfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
SRC = os.path.join(ROOT, 'crowdsec_waf')
TEXT = ('.json', '.sh', '.py', '.html', '.lua', '.txt')
SKIP_DIRS = {'__pycache__'}


def files():
    for root, dirs, names in os.walk(SRC):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for n in sorted(names):
            if not n.endswith('.pyc'):
                yield os.path.relpath(os.path.join(root, n), SRC).replace(os.sep, '/')


def main():
    with open(os.path.join(SRC, 'info.json'), encoding='utf-8') as f:
        version = json.load(f)['versions']
    os.makedirs(os.path.join(ROOT, 'dist'), exist_ok=True)
    out = os.path.join(ROOT, 'dist', 'crowdsec_waf-%s.zip' % version)
    now = time.localtime()[:6]
    with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as z:
        for name in files():
            with open(os.path.join(SRC, name), 'rb') as f:
                data = f.read()
            if name.endswith(TEXT) or name.startswith('lua/LICENSE'):
                # install.sh с CRLF bash на сервере не выполнит
                data = data.replace(b'\r\n', b'\n')
            # Время сборки, а не постоянная дата: загрузчик плагинов aaPanel держит модуль
            # в памяти и перечитывает его по времени файла
            info = zipfile.ZipInfo('crowdsec_waf/' + name, date_time=now)
            info.external_attr = (0o755 if name.endswith('.sh') else 0o644) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, data)
    print(out)


if __name__ == '__main__':
    main()
