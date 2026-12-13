// 과제 8: 비공개 영역 (패스키 등록·로그인·로그아웃·패스키 관리)
// 비공개 내용은 이 파일에도, index.html에도 없다. 로그인 뒤 서버(/api/private)에서만 받는다.
(function () {
  'use strict';
  var DEPLOY_URL = 'https://portfolio-sanghoon-s.vercel.app/#private';
  var W = window.SimpleWebAuthnBrowser;
  var $ = function (id) { return document.getElementById(id); };
  var msg = $('pk-msg');
  var KIND = { project: '프로젝트 메모', apply: '지원하려는 곳', retro: '개인 회고' };

  function say(text, kind) { msg.textContent = text || ''; msg.className = 'private-msg' + (kind ? ' ' + kind : ''); }
  function fmt(d) { if (!d) return '-'; var t = new Date(d); return t.toLocaleString('ko-KR', { dateStyle: 'medium', timeStyle: 'short' }); }
  function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }

  function api(method, path, body) {
    var opt = { method: method, credentials: 'same-origin', headers: {} };
    if (body !== undefined) { opt.headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify(body); }
    return fetch('/api' + path, opt).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (j) { j.status = r.status; return j; });
    });
  }

  function cancelMessage(e, what) {
    if (e && e.name === 'NotAllowedError') return what + '을(를) 취소했거나 시간이 지났어요. 서버에는 아무것도 저장되지 않았습니다.';
    if (e && e.name === 'InvalidStateError') return '이 기기(또는 비밀번호 관리자)에는 이미 이 계정의 패스키가 있어요. 다른 기기·보안 키·다른 관리자로 등록해 주세요.';
    if (e && e.name === 'SecurityError') return '이 주소에서는 패스키를 쓸 수 없어요(https 주소인지 확인).';
    return what + ' 중 문제가 생겼어요: ' + (e && e.message ? e.message : e);
  }

  // ---------- 화면 그리기 ----------
  function showOut() { $('pk-in').hidden = true; $('pk-out').hidden = false; }

  function renderItems(items) {
    var ul = $('pk-items'); ul.textContent = '';
    if (!items.length) { ul.appendChild(el('li', null, '아직 메모가 없어요.')); return; }
    items.forEach(function (it) {
      var li = el('li');
      li.appendChild(el('span', 'tag', KIND[it.kind] || it.kind));
      li.appendChild(el('h4', null, it.title));
      li.appendChild(el('p', null, it.body));
      var act = el('div', 'pk-row-actions');
      var del = el('button', 'btn-small danger', '지우기'); del.type = 'button';
      del.addEventListener('click', function () {
        api('DELETE', '/private/' + it.id).then(function (r) { if (r.ok) { say('메모를 지웠어요.', 'ok'); load(); } else say(r.error, 'err'); });
      });
      act.appendChild(del); li.appendChild(act); ul.appendChild(li);
    });
  }

  function renderKeys(keys) {
    var ul = $('pk-keys'); ul.textContent = '';
    keys.forEach(function (k) {
      var li = el('li');
      li.appendChild(el('h4', null, k.name));
      li.appendChild(el('p', 'meta', '등록: ' + fmt(k.created_at) + ' · 마지막 사용: ' + fmt(k.last_used_at) + ' · 저장 위치(추정): ' + k.storage));
      var act = el('div', 'pk-row-actions');

      var ren = el('button', 'btn-small', '이름 바꾸기'); ren.type = 'button';
      ren.addEventListener('click', function () {
        if (li.querySelector('form')) return;
        var f = el('form', 'pk-row-actions');
        var lab = el('label', 'sr-only', '새 이름'); var inp = el('input'); inp.maxLength = 40; inp.value = k.name;
        inp.id = 'rename-' + k.id.slice(0, 12); lab.htmlFor = inp.id;
        var ok = el('button', 'btn-small', '저장'); ok.type = 'submit';
        f.appendChild(lab); f.appendChild(inp); f.appendChild(ok);
        f.addEventListener('submit', function (ev) {
          ev.preventDefault();
          api('PATCH', '/passkeys/' + k.id, { name: inp.value }).then(function (r) { if (r.ok) { say('패스키 이름을 바꿨어요.', 'ok'); load(); } else say(r.error, 'err'); });
        });
        li.appendChild(f); inp.focus();
      });

      var del = el('button', 'btn-small danger', '삭제'); del.type = 'button';
      if (keys.length <= 1) { del.disabled = true; del.title = '마지막 남은 패스키는 지울 수 없어요'; del.textContent = '삭제 (마지막 하나라 막힘)'; }
      del.addEventListener('click', function () {
        if (del.dataset.armed !== '1') { del.dataset.armed = '1'; del.textContent = '정말 삭제할까요? 한 번 더 누르세요'; return; }
        api('DELETE', '/passkeys/' + k.id).then(function (r) {
          if (r.ok) { say('패스키를 삭제했어요. 남은 패스키: ' + r.remaining + '개. 지운 패스키로는 더 이상 들어올 수 없습니다.', 'ok'); load(); }
          else say(r.error, 'err');
        });
      });
      act.appendChild(ren); act.appendChild(del); li.appendChild(act); ul.appendChild(li);
    });
  }

  function load() {
    return api('GET', '/me').then(function (me) {
      if (!me.ok || !me.user) { showOut(); return; }
      $('pk-who').textContent = me.user.username;
      $('pk-expires').textContent = '(로그인 유지: ' + fmt(me.session.expires_at) + '까지)';
      renderKeys(me.passkeys || []);
      return api('GET', '/private').then(function (pv) {
        if (!pv.ok) { say(pv.error, 'err'); showOut(); return; }
        renderItems(pv.items);
        $('pk-out').hidden = true; $('pk-in').hidden = false;
      });
    }).catch(function () { say('서버에 연결하지 못했어요.', 'err'); });
  }

  // ---------- 등록 ----------
  function register(body, name, what) {
    say(what + ' 준비 중…');
    return api('POST', '/register/options', body).then(function (o) {
      if (!o.ok) throw { server: o.error };
      return W.startRegistration({ optionsJSON: o.options }).catch(function (e) { throw { cancel: e }; });
    }).then(function (att) {
      return api('POST', '/register/verify', { response: att, name: name });
    }).then(function (r) {
      if (!r.ok) throw { server: r.error };
      say(what + ' 완료: "' + r.passkey.name + '" (서버에는 공개키만 저장됐어요)', 'ok');
      return load();
    }).catch(function (e) {
      if (e && e.server) say(e.server, 'err');
      else say(cancelMessage(e && e.cancel, what), 'err');
    });
  }

  // ---------- 로그인 ----------
  function login() {
    say('패스키를 고르는 창을 여는 중…');
    var cred;
    return api('POST', '/login/options').then(function (o) {
      if (!o.ok) throw { server: o.error };
      return W.startAuthentication({ optionsJSON: o.options }).catch(function (e) { throw { cancel: e }; });
    }).then(function (a) {
      cred = a;
      return api('POST', '/login/verify', { response: a });
    }).then(function (r) {
      if (!r.ok) {
        // 서버에서 지운 패스키면, 지원하는 브라우저에 "이 패스키는 없다"고 알려 목록에서 빼게 한다
        if (r.code === 'unknown_credential' && window.PublicKeyCredential && PublicKeyCredential.signalUnknownCredential) {
          PublicKeyCredential.signalUnknownCredential({ rpId: location.hostname, credentialId: cred.id }).catch(function () {});
        }
        throw { server: r.error };
      }
      say('로그인했어요. 사용한 패스키: ' + r.passkey_used, 'ok');
      return load();
    }).catch(function (e) {
      if (e && e.server) say(e.server, 'err');
      else say(cancelMessage(e && e.cancel, '로그인'), 'err');
    });
  }

  // ---------- 시작 ----------
  function init() {
    if (!$('private')) return;
    if (/github\.io$/.test(location.hostname)) {
      var off = $('pk-unavailable'); off.hidden = false;
      off.textContent = '이 주소(GitHub Pages)에는 서버가 없어 패스키 로그인을 할 수 없어요. 비공개 영역은 ';
      var a = el('a', null, DEPLOY_URL.replace('/#private', '')); a.href = DEPLOY_URL; off.appendChild(a);
      off.appendChild(document.createTextNode(' 에서 열립니다.'));
      return;
    }
    if (!W || !W.browserSupportsWebAuthn()) {
      var off2 = $('pk-unavailable'); off2.hidden = false;
      off2.textContent = '이 브라우저는 패스키(WebAuthn)를 지원하지 않아요. 최신 Chrome·Edge·Safari·Firefox에서 열어 주세요.';
      return;
    }
    $('pk-login').addEventListener('click', login);
    $('pk-signup').addEventListener('submit', function (ev) {
      ev.preventDefault();
      var u = $('pk-username').value.trim().toLowerCase();
      if (!/^[a-z0-9_]{3,20}$/.test(u)) { say('아이디는 영문 소문자·숫자·밑줄 3~20자로 정해 주세요.', 'err'); $('pk-username').focus(); return; }
      register({ username: u }, $('pk-name-new').value, '패스키 등록');
    });
    $('pk-add-key').addEventListener('submit', function (ev) {
      ev.preventDefault();
      register({}, $('pk-name-add').value, '패스키 추가').then(function () { $('pk-name-add').value = ''; });
    });
    $('pk-add-item').addEventListener('submit', function (ev) {
      ev.preventDefault();
      api('POST', '/private', { kind: $('pk-kind').value, title: $('pk-title').value, body: $('pk-body').value }).then(function (r) {
        if (r.ok) { say('메모를 추가했어요.', 'ok'); $('pk-title').value = ''; $('pk-body').value = ''; load(); } else say(r.error, 'err');
      });
    });
    $('pk-logout').addEventListener('click', function () {
      api('POST', '/logout').then(function () {
        $('pk-items').textContent = ''; $('pk-keys').textContent = '';
        say('로그아웃했어요. 비공개 내용을 화면에서 지웠습니다.', 'ok'); showOut();
      });
    });
    load();
  }
  init();
})();
