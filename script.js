// "Da향이 무슨 뜻인가요?" 버튼: 마우스 클릭, Enter, Space 모두 같은 동작 (button 요소 기본 동작)
(function () {
  var toggle = document.getElementById('name-toggle');
  var story = document.getElementById('name-story');
  if (!toggle || !story) return;

  toggle.addEventListener('click', function () {
    var open = toggle.getAttribute('aria-expanded') === 'true';
    toggle.setAttribute('aria-expanded', String(!open));
    story.hidden = open;
  });
})();
