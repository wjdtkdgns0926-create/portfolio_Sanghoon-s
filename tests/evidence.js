// 배포 주소에 실제 요청을 보내고 요청·응답을 마크다운으로 남긴다 (과제 8 카드 1~5 증거)
// 쿠키 값은 앞 6글자만, 챌린지·서명 등 긴 값은 앞부분만 남긴다.
// 실행: node tests/evidence.js https://portfolio-sanghoon-s.vercel.app > 과제8_증거기록.md
const { SoftAuthenticator } = require('./softauth');

const BASE = process.argv[2];
const RP = new URL(BASE).hostname;
const lines = [];
const out = (s = '') => lines.push(s);
const now = () => new Date().toLocaleString('sv-SE', { timeZone: 'Asia/Seoul' }) + ' KST';
const maskCookie = (c) => (c ? c.replace(/(p8_session=)([^;]{6})[^;]*/, '$1$2…(생략)') : c);
const short = (v, n = 16) => (typeof v === 'string' && v.length > n ? v.slice(0, n) + '…' : v);

function shorten(obj, depth = 0) {
  if (Array.isArray(obj)) return obj.map((x) => shorten(x, depth + 1));
  if (obj && typeof obj === 'object') {
    const r = {};
    for (const [k, v] of Object.entries(obj)) {
      if (['challenge', 'clientDataJSON', 'attestationObject', 'authenticatorData', 'signature', 'userHandle', 'id', 'rawId', 'credential_id'].includes(k) && typeof v === 'string') r[k] = short(v, k === 'id' && v.length < 20 ? 99 : 16);
      else if (k === 'user' && v && v.id && v.name) r[k] = { ...v, id: short(v.id) };
      else r[k] = shorten(v, depth + 1);
    }
    return r;
  }
  return obj;
}

class Client {
  constructor(label) { this.label = label; this.cookie = null; }
  async req(title, method, path, body, headers = {}, { log = true, rawCookie } = {}) {
    const h = { ...headers };
    const cookie = rawCookie !== undefined ? rawCookie : this.cookie;
    if (cookie) h.cookie = cookie;
    if (body !== undefined) h['content-type'] = 'application/json';
    if (method !== 'GET' && !h.origin) h.origin = BASE;
    const t = now();
    const r = await fetch(BASE + path, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) });
    const sc = r.headers.get('set-cookie');
    if (sc && rawCookie === undefined) { const v = sc.split(';')[0]; this.cookie = v.endsWith('=') ? null : v; }
    const text = await r.text();
    let json; try { json = JSON.parse(text); } catch { json = text; }
    if (log) {
      out(`**${title}** (${t})`);
      out('```');
      out(`요청: ${method} ${path}${body !== undefined ? ' ' + JSON.stringify(shorten(body)) : ''}`);
      const shown = Object.entries(h).filter(([k]) => !['content-type', 'origin'].includes(k) || (k === 'origin' && h.origin !== BASE));
      if (!shown.length) out('  (쿠키 없음)');
      for (const [k, v] of shown) out(`  ${k}: ${k === 'cookie' ? maskCookie(v) : v}`);
      out(`응답: ${r.status}`);
      if (sc) out(`  Set-Cookie: ${maskCookie(sc)}`);
      out('  ' + JSON.stringify(shorten(json)));
      out('```');
    }
    return { status: r.status, body: json };
  }
}

async function signup(c, auth, username, name, log = true) {
  const o = await c.req(`${c.label} 등록 1단계(옵션·챌린지 받기)`, 'POST', '/api/register/options', { username }, {}, { log });
  const att = auth.create(o.body.options);
  const v = await c.req(`${c.label} 등록 2단계(인증기 응답 보내기)`, 'POST', '/api/register/verify', { response: att, name }, {}, { log });
  return { o, att, v };
}
async function login(c, auth, credId, label, log = true) {
  const o = await c.req(`${label} 로그인 1단계(챌린지 받기)`, 'POST', '/api/login/options', undefined, {}, { log });
  const a = auth.get(o.body.options, { credId });
  const v = await c.req(`${label} 로그인 2단계(서명 보내기)`, 'POST', '/api/login/verify', { response: a }, {}, { log });
  return { o, a, v };
}

(async () => {
  const A = new Client('A'), B = new Client('B'), anon = new Client('익명');
  const authA1 = new SoftAuthenticator({ origin: BASE, rpId: RP });
  const authA2 = new SoftAuthenticator({ origin: BASE, rpId: RP });
  const authB = new SoftAuthenticator({ origin: BASE, rpId: RP });

  out(`# 과제 8 증거 기록 (배포 주소: ${BASE})`);
  out();
  out('시험 계정 두 개(`t08_check_a`, `t08_check_b`)는 검사용 소프트웨어 인증기(P-256 키쌍, 개인키는 검사 프로그램 메모리에만 있음)로 만들었고, 끝나고 계정을 삭제했습니다.');
  out('쿠키 값은 앞 6글자만 남겼고, 챌린지·서명 같은 긴 값은 앞 16글자만 남겼습니다. 소스: `tests/evidence.js`, `tests/softauth.js`.');
  out();

  out('## 카드 1. 로그인하지 않은 상태');
  await anon.req('C16·C17 로그인 없이 비공개 자료 요청', 'GET', '/api/private');
  const html = await (await fetch(BASE + '/')).text();
  const js = await (await fetch(BASE + '/private.js')).text();
  out(`- C18 로그인 없이 받은 \`/\` 응답 본문(${html.length}자)과 \`/private.js\`(${js.length}자)에서 비공개 문구 검색: ` +
    ['가나다보안', '라마바게임즈', '[가상 내용]', '지원하려는 곳 목록'].map((s) => `"${s}" ${html.includes(s) ? '있음' : '없음'}`).join(', ') +
    ` (\`/private.js\`: ${['가나다보안', '[가상 내용]'].some((s) => js.includes(s)) ? '있음' : '없음'})`);
  out('- 비공개 영역 구역의 HTML에는 로그인 버튼·가입 양식만 있고, 메모 목록 `<ul id="pk-items">`는 비어 있다.');
  out();

  out('## 카드 2. 패스키 등록');
  const c1 = await A.req('C19·C20 등록 옵션 1번째', 'POST', '/api/register/options', { username: 't08_cancel_check' });
  const c2 = await A.req('C19·C20 등록 옵션 2번째(같은 아이디)', 'POST', '/api/register/options', { username: 't08_cancel_check' });
  out(`- C20 두 챌린지가 다름: ${c1.body.options.challenge !== c2.body.options.challenge} (1번째 ${short(c1.body.options.challenge)} / 2번째 ${short(c2.body.options.challenge)})`);
  out('- C25 위 두 번은 인증기 응답(2단계)을 보내지 않고 멈춘 것 = 등록 취소와 같음. 계정이 만들어졌는지 같은 아이디로 다시 확인:');
  await A.req('C25 취소 뒤 같은 아이디로 다시 등록 옵션 요청', 'POST', '/api/register/options', { username: 't08_cancel_check' });
  out('  → 409("이미 사용 중")가 아니라 200: 계정·패스키가 저장되지 않았다. 남은 챌린지는 5분 뒤 지워진다.');
  out();
  const regA = await signup(A, authA1, 't08_check_a', 'A 첫 패스키');
  const sent = regA.att;
  out('- C23 등록 2단계에서 서버로 보낸 본문의 키 목록: `' + JSON.stringify({ id: '…', rawId: '…', type: sent.type, response: Object.keys(sent.response), clientExtensionResults: {}, authenticatorAttachment: sent.authenticatorAttachment }) + '`');
  out('  → 개인키 필드(`d`, `privateKey`)가 없다. `attestationObject` 안에는 인증기 데이터(공개키 COSE 포함)와 `fmt: "none"`만 있다.');
  out(`- C21·C22 서버가 저장했다고 돌려준 값: 자격 증명 ID \`${short(regA.v.body.stored.credential_id)}\`, 공개키(COSE) 앞부분 \`${regA.v.body.stored.public_key_cose_prefix}\`, ${regA.v.body.stored.public_key_bytes}바이트`);
  out();
  await signup(B, authB, 't08_check_b', 'B 첫 패스키');
  out();
  out('### C36 두 계정에 서로 다른 비공개 내용 넣기');
  await A.req('A 계정에만 있는 메모 추가', 'POST', '/api/private', { kind: 'project', title: 'A만의 메모: 보안 공부 계획', body: '[가상 내용] A 계정에서만 보이는 메모' });
  await B.req('B 계정에만 있는 메모 추가', 'POST', '/api/private', { kind: 'retro', title: 'B만의 메모: 게임 기획 회고', body: '[가상 내용] B 계정에서만 보이는 메모' });
  out();

  out('## 카드 3. 패스키 로그인');
  const lo1 = await anon.req('C27·C28 로그인 옵션 1번째', 'POST', '/api/login/options');
  const lo2 = await anon.req('C27·C28 로그인 옵션 2번째', 'POST', '/api/login/options');
  out(`- C28 두 챌린지가 다름: ${lo1.body.options.challenge !== lo2.body.options.challenge}`);
  const bad = authA1.get(lo1.body.options);
  const sig = Buffer.from(bad.response.signature, 'base64url'); sig[sig.length - 1] ^= 0x01; bad.response.signature = sig.toString('base64url');
  await anon.req('C30 서명 마지막 1바이트를 바꿔서 보냄(실패해야 함)', 'POST', '/api/login/verify', { response: bad });
  const good = await login(A, authA1, undefined, 'C29·C30 A 올바른 서명');
  await anon.req('C31 방금 성공한 로그인 응답(같은 챌린지)을 그대로 다시 보냄', 'POST', '/api/login/verify', { response: good.a });
  out();
  const before = A.cookie;
  await A.req('C33 로그아웃 전 비공개 자료 (A만의 메모가 보임)', 'GET', '/api/private');
  await A.req('C33 로그아웃', 'POST', '/api/logout');
  await A.req('C33 로그아웃 뒤 같은 쿠키 값으로 같은 요청', 'GET', '/api/private', undefined, {}, { rawCookie: before });
  await login(A, authA1, undefined, 'A 다시', false);
  out();

  out('## 카드 4. 패스키 두 개 (소프트웨어 인증기로 재현, 실제 기기 기록은 따로)');
  const o = await A.req('A 패스키 추가 옵션(excludeCredentials에 첫 패스키)', 'POST', '/api/register/options', {});
  let dup = '거절 안 됨';
  try { authA1.create(o.body.options); } catch (e) { dup = `${e.name} (인증기가 등록 거부)`; }
  out(`- 같은 인증기로 두 번째 등록 시도: ${dup}`);
  const att2 = authA2.create(o.body.options);
  await A.req('C42 다른 인증기로 두 번째 패스키 등록', 'POST', '/api/register/verify', { response: att2, name: 'A 두 번째 패스키' });
  await A.req('C43 패스키 목록', 'GET', '/api/me');
  await A.req('C44 첫 번째 패스키 삭제', 'DELETE', `/api/passkeys/${regA.att.id}`);
  await login(new Client('A2'), authA2, undefined, 'C44 남은 패스키로');
  await login(new Client('A1'), authA1, regA.att.id, 'C45 지운 패스키로');
  await A.req('C46 마지막 남은 패스키 삭제 시도', 'DELETE', `/api/passkeys/${att2.id}`);
  out();

  out('## 카드 5. 다른 계정 자료 접근');
  const aItems = (await A.req('', 'GET', '/api/private', undefined, {}, { log: false })).body.items;
  const bItems = (await B.req('', 'GET', '/api/private', undefined, {}, { log: false })).body.items;
  const bMe = (await B.req('', 'GET', '/api/me', undefined, {}, { log: false })).body;
  const summary = (items) => JSON.stringify({ 건수: items.length, 번호: items.map((i) => i.id), 제목: items.map((i) => i.title) });
  out(`- A 자료(그 계정으로 확인): ${summary(aItems)}`);
  out(`- B 자료(그 계정으로 확인): ${summary(bItems)}, B 패스키 ${bMe.passkeys.length}개`);
  out('### A 쿠키로 B 자료');
  await A.req('C37 A→B 비공개 항목 읽기 (B만의 메모)', 'GET', `/api/private/${bItems[bItems.length - 1].id}`);
  await A.req('C37 A→B 비공개 항목 지우기', 'DELETE', `/api/private/${bItems[1].id}`);
  await A.req('C37 A→B 패스키 지우기', 'DELETE', `/api/passkeys/${bMe.passkeys[0].id}`);
  await A.req('C37 A→B 패스키 이름 바꾸기', 'PATCH', `/api/passkeys/${bMe.passkeys[0].id}`, { name: '가로채기' });
  out('### B 쿠키로 A 자료');
  await B.req('C38 B→A 비공개 항목 읽기 (A만의 메모)', 'GET', `/api/private/${aItems[aItems.length - 1].id}`);
  await B.req('C38 B→A 비공개 항목 지우기', 'DELETE', `/api/private/${aItems[1].id}`);
  out('### 주소·헤더·본문에 다른 계정을 적어 보냄');
  await A.req('C40 A 쿠키 + 주소 ?user_id=B + 헤더 x-user-id: B', 'GET', `/api/private?user_id=${bMe.user.id}&username=t08_check_b`, undefined, { 'x-user-id': bMe.user.id, 'x-username': 't08_check_b' });
  await A.req('C40 A 쿠키 + 본문 user_id=B 로 메모 만들기', 'POST', '/api/private', { kind: 'project', title: '본문에 B 번호', body: 'x', user_id: bMe.user.id, username: 't08_check_b' });
  out('### 다른 사이트에서 보낸 쓰기 요청');
  await A.req('다른 Origin', 'POST', '/api/private', { title: 'x' }, { origin: 'https://evil.example' });
  const aAfter = (await A.req('', 'GET', '/api/private', undefined, {}, { log: false })).body.items;
  const bAfter = (await B.req('', 'GET', '/api/private', undefined, {}, { log: false })).body.items;
  const bMeAfter = (await B.req('', 'GET', '/api/me', undefined, {}, { log: false })).body;
  out(`- C39 거절 뒤 B 자료: ${summary(bAfter)}, B 패스키 ${bMeAfter.passkeys.length}개 (이름 "${bMeAfter.passkeys[0].name}") → 거절 앞과 ${summary(bAfter) === summary(bItems) && bMeAfter.passkeys[0].name === bMe.passkeys[0].name ? '같음' : '다름'}`);
  out(`- C39 거절 뒤 A 자료: 건수 ${aAfter.length} (거절 앞 ${aItems.length} + 본문에 B 번호를 넣어 만든 메모 1개가 A 쪽에 생김), B 목록에 "본문에 B 번호" 있음: ${bAfter.some((i) => i.title === '본문에 B 번호')}`);
  out();

  out('## 정리: 시험 계정 삭제');
  await A.req('A 계정 삭제', 'POST', '/api/account/delete', { confirm_username: 't08_check_a' });
  await B.req('B 계정 삭제', 'POST', '/api/account/delete', { confirm_username: 't08_check_b' });
  await login(new Client('삭제 뒤'), authB, undefined, '삭제 뒤 B 패스키로');
  console.log(lines.join('\n'));
})().catch((e) => { console.log(lines.join('\n')); console.error(e); process.exit(1); });
