(function () {
  var T = {
    en: { title: 'Access restricted', lead: 'The site’s protection has blocked your address.',
          ip: 'Your IP', site: 'Site', req: 'Request', time: 'Time',
          note: 'If this is a mistake, send the site owner your IP and the time.', btn: 'Русский', doc: 'Access restricted' },
    ru: {}
  };
  document.querySelectorAll('[data-t]').forEach(function (el) { T.ru[el.getAttribute('data-t')] = el.textContent; });
  T.ru.btn = 'English'; T.ru.doc = document.title;
  function set(lang) {
    var d = T[lang];
    document.documentElement.lang = lang;
    document.querySelectorAll('[data-t]').forEach(function (el) { el.textContent = d[el.getAttribute('data-t')]; });
    document.getElementById('lang').textContent = d.btn;
    document.title = d.doc;
  }
  var cur = /^ru|^uk|^be|^kk/i.test(navigator.language || '') ? 'ru' : 'en';
  set(cur);
  document.getElementById('lang').addEventListener('click', function () { cur = cur === 'ru' ? 'en' : 'ru'; set(cur); });
})();
