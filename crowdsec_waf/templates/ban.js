(function () {
  // Страница по умолчанию на английском; на русский переходит, только если язык браузера русский.
  // Переключателя нет: на странице блокировки не нужно ничего, с чем посетитель может взаимодействовать.
  var RU = { title: 'Доступ ограничен', lead: 'Система защиты сайта заблокировала ваш адрес.', ip: 'Ваш IP', site: 'Сайт',
             req: 'Запрос', time: 'Время', note: 'Если это ошибка, сообщите владельцу сайта ваш IP и время.' };
  if (!/^ru\b/i.test(navigator.language || '')) return;
  document.documentElement.lang = 'ru';
  document.title = RU.title;
  document.querySelectorAll('[data-t]').forEach(function (el) {
    var k = el.getAttribute('data-t');
    if (RU[k]) el.textContent = RU[k];
  });
})();
