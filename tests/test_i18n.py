# Полнота перевода: у каждой русской строки в коде есть английский вариант.
# Бэкенд: _('...') в crowdsec_waf/*.py и словарь EN в cs_i18n.py.
# Интерфейс: t('...') и plural(...) в <script> index.html и словарь EN там же,
# плюс русский текст статической разметки (его переводит translateStatic).
import ast
import glob
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
PLUGIN = os.path.join(HERE, '..', 'crowdsec_waf')
sys.path.insert(0, PLUGIN)
os.environ.setdefault('CSW_LANG', 'ru')

import cs_i18n  # noqa: E402

CYR = re.compile('[А-Яа-яЁё]')
JS_STR = r"'((?:[^'\\\n]|\\.)*)'"


def unescape_js(s):
    return re.sub(r'\\(.)', lambda m: {'n': '\n', 't': '\t'}.get(m.group(1), m.group(1)), s)


def read_html():
    with open(os.path.join(PLUGIN, 'index.html'), encoding='utf-8') as f:
        text = f.read()
    i = text.index('<script>')
    j = text.rindex('</script>')
    return text[:i], text[i + len('<script>'):j]


def strip_js_comments(js):
    """Целые строки-комментарии. Хвостовые // не трогаем: внутри строк бывают URL."""
    return '\n'.join(l for l in js.split('\n') if not l.lstrip().startswith('//'))


def js_en_dict(js):
    start = js.index('var EN = {')
    end = js.index('\n  };', start)
    body = strip_js_comments(js[start + len('var EN = {'):end])
    pair = re.compile(r"(?:'((?:[^'\\]|\\.)*)'|\"((?:[^\"\\]|\\.)*)\")\s*:\s*(?:'((?:[^'\\]|\\.)*)'|\"((?:[^\"\\]|\\.)*)\")", re.S)
    out = {}
    for m in pair.finditer(body):
        k = m.group(1) if m.group(1) is not None else m.group(2)
        v = m.group(3) if m.group(3) is not None else m.group(4)
        out[unescape_js(k)] = unescape_js(v)
    return out, body


def js_used_keys(js):
    """(ключ, откуда): строки из t('...') и из plural(n, 'один', 'два', 'много')."""
    code = strip_js_comments(js)
    # словарь EN сам не вызов t(), его вырезаем
    start = code.index('var EN = {')
    end = code.index('\n  };', start)
    code = code[:start] + code[end:]
    found = []
    for m in re.finditer(r"(?<![\w.$])t\(\s*" + JS_STR, code):
        found.append((unescape_js(m.group(1)), 't()'))
    # var JOB_TITLES, CLS_NAMES, MATCH_HINTS = { k: 'Строка', ... }; (можно в несколько строк):
    # значения переводятся при показе через t(JOB_TITLES[k])
    for blk in re.finditer(r'var (?:JOB|CLS|TARGET|ZONE|MATCH|ATTACK)_[A-Z]+ = \{(.*?)\};', code, re.S):
        for m in re.finditer(r':\s*' + JS_STR, blk.group(1)):
            found.append((unescape_js(m.group(1)), 'JOB_*'))
    for m in re.finditer(r"(?<!function )(?<![\w.$])plural\([^'\n]*?" + JS_STR + r"\s*,\s*" + JS_STR + r"\s*,\s*" + JS_STR + r"\s*\)", code):
        for g in (1, 2, 3):
            found.append((unescape_js(m.group(g)), 'plural()'))
    return found


def static_strings(markup):
    markup = re.sub(r'<style.*?</style>', '', markup, flags=re.S)
    markup = re.sub(r'<!--.*?-->', '', markup, flags=re.S)
    found = []
    for m in re.finditer(r'>([^<>]+)<', markup):
        s = m.group(1).strip()
        if CYR.search(s):
            found.append((s, 'текст'))
    for m in re.finditer(r'\b(placeholder|title)="([^"]*)"', markup):
        s = m.group(2).strip()
        if CYR.search(s):
            found.append((s, m.group(1)))
    return found


def py_used_keys():
    found, bad = [], []
    for path in sorted(glob.glob(os.path.join(PLUGIN, '*.py'))):
        name = os.path.basename(path)
        if name == 'cs_i18n.py':
            continue
        with open(path, encoding='utf-8') as f:
            tree = ast.parse(f.read(), path)
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == '_'):
                continue
            if not node.args:
                continue
            a = node.args[0]
            if isinstance(a, ast.Constant) and isinstance(a.value, str):
                found.append((a.value, '%s:%d' % (name, node.lineno)))
            else:
                bad.append('%s:%d' % (name, node.lineno))
    return found, bad


def listing(items):
    return '\n'.join('  %s  <- %s' % (repr(k), where) for k, where in items)


class BackendI18n(unittest.TestCase):

    def test_every_literal_has_english(self):
        used, bad = py_used_keys()
        self.assertFalse(bad, '_() с не строковым литералом первым аргументом:\n  ' + '\n  '.join(bad))
        self.assertTrue(used, 'не нашлось ни одного _()')
        missing = sorted({(k, w) for k, w in used if k not in cs_i18n.EN})
        self.assertFalse(missing, 'нет в cs_i18n.EN:\n' + listing(missing))

    def test_format_markers_match(self):
        pat = re.compile(r'%[sd]')
        bad = [(k, v) for k, v in cs_i18n.EN.items() if len(pat.findall(k)) != len(pat.findall(v))]
        self.assertFalse(bad, 'число %s/%d в ключе и переводе не совпадает:\n' + '\n'.join('  %r -> %r' % b for b in bad))

    def test_no_empty_or_russian_values(self):
        bad = [k for k, v in cs_i18n.EN.items() if not v.strip() or CYR.search(v)]
        self.assertFalse(bad, 'пустой или русский перевод:\n' + '\n'.join('  %r' % k for k in bad))

    def test_lookup(self):
        os.environ['CSW_LANG'] = 'en'
        try:
            self.assertEqual(cs_i18n._('Блокировка снята'), 'Ban removed')
            self.assertEqual(cs_i18n._('Сайт %s защищён', 'a.b'), 'a.b is protected')
            self.assertEqual(cs_i18n._('нет такой строки'), 'нет такой строки')
        finally:
            os.environ['CSW_LANG'] = 'ru'
        self.assertEqual(cs_i18n._('Блокировка снята'), 'Блокировка снята')

    def test_failures_plural(self):
        os.environ['CSW_LANG'] = 'ru'
        cases = {1: '1 отказ', 2: '2 отказа', 3: '3 отказа', 4: '4 отказа', 5: '5 отказов', 11: '11 отказов',
                 12: '12 отказов', 14: '14 отказов', 21: '21 отказ', 22: '22 отказа', 25: '25 отказов',
                 100: '100 отказов', 101: '101 отказ', 111: '111 отказов'}
        for n, want in cases.items():
            self.assertEqual(cs_i18n.failures(n), want)
        os.environ['CSW_LANG'] = 'en'
        try:
            self.assertEqual(cs_i18n.failures(1), '1 failure')
            self.assertEqual(cs_i18n.failures(3), '3 failures')
        finally:
            os.environ['CSW_LANG'] = 'ru'


class FrontendI18n(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.markup, cls.js = read_html()
        cls.en, cls.en_body = js_en_dict(cls.js)

    def test_dictionary_parsed(self):
        self.assertGreater(len(self.en), 50)
        # каждая пара из блока EN разобралась: число строк-ключей совпадает с числом найденных пар
        self.assertEqual(len(re.findall(r"^\s*'[^'\n]*(?:\\.[^'\n]*)*'\s*:", self.en_body, re.M)), len(self.en),
                         'часть пар в var EN не разобралась (дубли ключей или нестандартные кавычки)')

    def test_script_strings_have_english(self):
        used = js_used_keys(self.js)
        self.assertTrue(used, 'не нашлось ни одного t()')
        missing = sorted({(k, w) for k, w in used if k not in self.en})
        self.assertFalse(missing, 'нет в var EN (index.html):\n' + listing(missing))

    def test_static_markup_has_english(self):
        used = static_strings(self.markup)
        self.assertTrue(used, 'в разметке не нашлось русского текста')
        missing = sorted({(k, w) for k, w in used if k not in self.en})
        self.assertFalse(missing, 'статическая разметка без перевода в var EN:\n' + listing(missing))

    def test_placeholders_match(self):
        pat = re.compile(r'\{\w+\}')
        bad = [(k, v) for k, v in self.en.items() if set(pat.findall(k)) != set(pat.findall(v))]
        self.assertFalse(bad, 'плейсхолдеры {x} в ключе и переводе не совпадают:\n' + '\n'.join('  %r -> %r' % b for b in bad))

    def test_html_tags_match(self):
        pat = re.compile(r'<[^>]+>')
        bad = [(k, v) for k, v in self.en.items() if sorted(pat.findall(k)) != sorted(pat.findall(v))]
        self.assertFalse(bad, 'HTML-теги в ключе и переводе не совпадают:\n' + '\n'.join('  %r -> %r' % b for b in bad))

    def test_no_empty_or_russian_values(self):
        bad = [k for k, v in self.en.items() if not v.strip() or CYR.search(v)]
        self.assertFalse(bad, 'пустой или русский перевод:\n' + '\n'.join('  %r' % k for k in bad))

    def test_unused_keys(self):
        # лишние ключи не ошибка для работы, но это мусор после правок текста
        used = {k for k, _ in js_used_keys(self.js)} | {k for k, _ in static_strings(self.markup)}
        unused = sorted(k for k in self.en if k not in used)
        self.assertFalse(unused, 'ключи var EN, которых нет в коде:\n' + '\n'.join('  %r' % k for k in unused))


if __name__ == '__main__':
    unittest.main()


class NoUnderscoreShadowing(unittest.TestCase):
    """`_` — функция перевода. Присваивание `_ = ...` или `_, x = ...` в функции делает её
    локальной переменной, и вызов _() в той же функции падает. Заглушки называть `__`."""

    def test_no_assignments_to_underscore(self):
        import ast
        import glob
        bad = []
        for path in glob.glob(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'crowdsec_waf', '*.py')):
            with open(path, encoding='utf-8') as fh:
                tree = ast.parse(fh.read())
            for node in ast.walk(tree):
                targets = []
                if isinstance(node, (ast.Assign,)):
                    targets = node.targets
                elif isinstance(node, (ast.For, ast.comprehension)):
                    targets = [node.target]
                elif isinstance(node, ast.With):
                    targets = [i.optional_vars for i in node.items if i.optional_vars is not None]
                for tgt in targets:
                    for n in ast.walk(tgt):
                        if isinstance(n, ast.Name) and n.id == '_':
                            bad.append('%s:%d' % (os.path.basename(path), n.lineno))
        self.assertEqual(bad, [], 'присваивание переменной _ затеняет функцию перевода: ' + ', '.join(bad))
