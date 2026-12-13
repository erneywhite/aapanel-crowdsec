(function () {
  // Перевод страницы капчи и отправка ответа сервиса капчи. Ответ уходит через fetch, а не формой:
  // у сайтов со строгим CSP бывает form-action 'none', а connect-src 'self' запросы на свой адрес пропускает.
  var T = {
    en: { title: 'Verification', lead: 'Suspicious requests came from your address. Pass the check and the site will open.',
          note: 'The page will reload by itself after the check.', wait: 'Checking\u2026', fail: 'The check did not pass, try again.',
          btn: '\u0420\u0443\u0441\u0441\u043a\u0438\u0439', doc: 'Verification' },
    ru: { wait: '\u041f\u0440\u043e\u0432\u0435\u0440\u044f\u044e\u2026', fail: '\u041f\u0440\u043e\u0432\u0435\u0440\u043a\u0430 \u043d\u0435 \u043f\u0440\u043e\u0448\u043b\u0430, \u043f\u043e\u043f\u0440\u043e\u0431\u0443\u0439\u0442\u0435 \u0435\u0449\u0451 \u0440\u0430\u0437.' }
  };
  var cur;
  function set(lang) {
    var d = T[lang];
    document.documentElement.lang = lang;
    document.querySelectorAll('[data-t]').forEach(function (el) { if (d[el.getAttribute('data-t')]) el.textContent = d[el.getAttribute('data-t')]; });
    document.getElementById('lang').textContent = d.btn;
    document.title = d.doc;
  }
  window.captchaCallback = function (token) {
    var box = document.getElementById('captcha'), st = document.getElementById('csw-status');
    st.textContent = T[cur].wait;
    var body = encodeURIComponent(box.getAttribute('data-key')) + '=' + encodeURIComponent(token);
    fetch(location.href, { method: 'POST', credentials: 'same-origin', redirect: 'manual',
                           headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: body })
      .then(function () { location.reload(); }, function () { st.textContent = T[cur].fail; });
  };
  document.addEventListener('DOMContentLoaded', function () {
    document.querySelectorAll('[data-t]').forEach(function (el) { T.ru[el.getAttribute('data-t')] = el.textContent; });
    T.ru.btn = 'English'; T.ru.doc = document.title;
    cur = /^ru|^uk|^be|^kk/i.test(navigator.language || '') ? 'ru' : 'en';
    set(cur);
    document.getElementById('lang').addEventListener('click', function () { cur = cur === 'ru' ? 'en' : 'ru'; set(cur); });
  });
})();
