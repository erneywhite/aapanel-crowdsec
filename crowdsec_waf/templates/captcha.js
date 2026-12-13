(function () {
  // Страница по умолчанию на английском, на русском — только если язык браузера русский. Ответ сервиса
  // капчи уходит через fetch, а не формой: у сайтов со строгим CSP бывает form-action 'none'.
  var ru = /^ru\b/i.test(navigator.language || '');
  var T = ru ? { title: 'Проверка', lead: 'С вашего адреса пришли подозрительные запросы. Пройдите проверку, и сайт откроется.',
                 note: 'После проверки страница обновится сама.', wait: 'Проверяю…', fail: 'Проверка не прошла, попробуйте ещё раз.' }
             : { wait: 'Checking…', fail: 'The check did not pass, try again.' };
  window.captchaCallback = function (token) {
    var box = document.getElementById('captcha'), st = document.getElementById('csw-status');
    st.textContent = T.wait;
    var body = encodeURIComponent(box.getAttribute('data-key')) + '=' + encodeURIComponent(token);
    fetch(location.href, { method: 'POST', credentials: 'same-origin', redirect: 'manual',
                           headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: body })
      .then(function () { location.reload(); }, function () { st.textContent = T.fail; });
  };
  if (!ru) return;
  document.addEventListener('DOMContentLoaded', function () {
    document.documentElement.lang = 'ru';
    document.title = T.title;
    document.querySelectorAll('[data-t]').forEach(function (el) {
      var k = el.getAttribute('data-t');
      if (T[k]) el.textContent = T[k];
    });
  });
})();
