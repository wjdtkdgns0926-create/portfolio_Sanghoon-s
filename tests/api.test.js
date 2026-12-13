// 과제 8 자동 검사: 로컬 Postgres + 로컬 서버 + 소프트웨어 인증기
// 실행: DATABASE_URL=postgres://... npm test
const test = require('node:test');
const assert = require('node:assert/strict');
const { start } = require('./dev-server');
const { SoftAuthenticator } = require('./softauth');
const { db, close } = require('../lib/db');

let server, base, p;
const ORIGIN_OF = () => base;

class Client {
  constructor() { this.cookie = null; }
  async req(method, path, body, headers = {}) {
    const h = { ...headers };
    if (this.cookie) h.cookie = this.cookie;
    if (body !== undefined) h['content-type'] = 'application/json';
    const r = await fetch(base + path, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) });
    const sc = r.headers.get('set-cookie');
    if (sc) { const v = sc.split(';')[0]; this.cookie = v.endsWith('=') ? null : v; }
    const text = await r.text();
    let json; try { json = JSON.parse(text); } catch { json = text; }
    return { status: r.status, body: json, setCookie: sc };
  }
}

async function signup(client, auth, username, name) {
  const o = await client.req('POST', '/api/register/options', { username });
  assert.equal(o.status, 200, JSON.stringify(o.body));
  const att = auth.create(o.body.options);
  const v = await client.req('POST', '/api/register/verify', { response: att, name });
  return { o, att, v };
}
async function login(client, auth, credId) {
  const o = await client.req('POST', '/api/login/options');
  const a = auth.get(o.body.options, { credId });
  const v = await client.req('POST', '/api/login/verify', { response: a });
  return { o, a, v };
}

test.before(async () => {
  process.env.DATABASE_URL ||= 'postgres://t8:t8@localhost:5432/t8';
  process.env.COOKIE_INSECURE = '1';
  p = await db();
  await p.query('drop table if exists private_items, sessions, challenges, credentials, users cascade');
  await close();
  server = await start(0);
  base = `http://localhost:${server.address().port}`;
  process.env.ORIGIN = base;
  process.env.RP_ID = 'localhost';
  p = await db();
});
test.after(async () => { server.close(); await close(); });

test('카드 1: 로그인 없이 비공개 자료는 401, HTML에 비공개 내용이 없다', async () => {
  const anon = new Client();
  const r = await anon.req('GET', '/api/private');
  assert.equal(r.status, 401);
  const html = await (await fetch(base + '/')).text();
  assert.ok(html.includes('id="private"'));
  for (const secret of ['가나다보안', '라마바게임즈', '[가상 내용]']) assert.ok(!html.includes(secret), secret);
  const js = await (await fetch(base + '/private.js')).text();
  assert.ok(!js.includes('가나다보안'));
});

test('카드 2~4 전체 흐름', async (t) => {
  const A = new Client(), B = new Client();
  const authA1 = new SoftAuthenticator({ origin: ORIGIN_OF(), rpId: 'localhost', aaguid: 'ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4', backup: true });
  const authA2 = new SoftAuthenticator({ origin: ORIGIN_OF(), rpId: 'localhost' });
  const authB = new SoftAuthenticator({ origin: ORIGIN_OF(), rpId: 'localhost' });

  await t.test('C19·C20 등록 챌린지는 서버에 보관되고 매번 다르다', async () => {
    const c = new Client();
    const o1 = await c.req('POST', '/api/register/options', { username: 'cancel_me' });
    const o2 = await c.req('POST', '/api/register/options', { username: 'cancel_me' });
    assert.notEqual(o1.body.options.challenge, o2.body.options.challenge);
    const rows = await p.query('select challenge from challenges where username = $1', ['cancel_me']);
    assert.equal(rows.rows.length, 2);
    // C25 등록을 중간에 취소(검증 요청을 보내지 않음) → 계정·패스키 없음
    const u = await p.query("select 1 from users where username = 'cancel_me'");
    assert.equal(u.rows.length, 0);
  });

  let regA;
  await t.test('C21~C24 등록 → 공개키만 저장, 개인키는 요청에 없음, 이름 붙음', async () => {
    regA = await signup(A, authA1, 'T08_Check_A', 'A의 첫 패스키');
    assert.equal(regA.v.status, 201, JSON.stringify(regA.v.body));
    assert.equal(regA.v.body.user.username, 't08_check_a');
    assert.equal(regA.v.body.passkey.name, 'A의 첫 패스키');
    assert.equal(regA.v.body.passkey.storage, 'Google 비밀번호 관리자');
    const sent = JSON.stringify({ response: regA.att });
    assert.ok(!/"d"|privateKey|PRIVATE/.test(sent));
    const row = (await p.query('select * from credentials where id = $1', [regA.att.id])).rows[0];
    assert.ok(row.public_key.length > 60 && row.public_key.length < 100); // COSE EC2 공개키 77바이트
    assert.equal(row.public_key[0], 0xa5); // CBOR 맵 5개 항목 = COSE 키
    const cols = (await p.query("select column_name from information_schema.columns where table_name='credentials'")).rows.map((r) => r.column_name);
    assert.ok(!cols.some((c) => /private|secret|password/.test(c)));
    assert.ok(A.cookie);
  });

  await t.test('C98 같은 아이디(대소문자 다름) 가입 거절', async () => {
    const r = await new Client().req('POST', '/api/register/options', { username: 't08_check_a' });
    assert.equal(r.status, 409);
  });

  await t.test('등록 응답 재사용(같은 챌린지) 거절', async () => {
    const r = await new Client().req('POST', '/api/register/verify', { response: regA.att });
    assert.equal(r.status, 400);
    assert.equal(r.body.code, 'challenge_used_or_unknown');
  });

  let loginA;
  await t.test('C27~C30 로그인 챌린지 매번 새로, 서명 성공·실패', async () => {
    const c = new Client();
    const o1 = await c.req('POST', '/api/login/options');
    const o2 = await c.req('POST', '/api/login/options');
    assert.notEqual(o1.body.options.challenge, o2.body.options.challenge);
    // 틀린 서명
    const bad = authA1.get(o1.body.options);
    const sig = Buffer.from(bad.response.signature, 'base64url'); sig[sig.length - 1] ^= 0x01;
    bad.response.signature = sig.toString('base64url');
    const rb = await c.req('POST', '/api/login/verify', { response: bad });
    assert.equal(rb.status, 401, JSON.stringify(rb.body));
    assert.match(rb.body.error, /서명 확인 실패/);
    assert.equal(c.cookie, null);
    // 실패한 요청의 챌린지도 다시 못 씀
    const again = await c.req('POST', '/api/login/verify', { response: authA1.get(o1.body.options) });
    assert.equal(again.status, 400);
    // 올바른 서명
    loginA = await login(A, authA1);
    assert.equal(loginA.v.status, 200, JSON.stringify(loginA.v.body));
    assert.equal(loginA.v.body.user.username, 't08_check_a');
  });

  await t.test('C31 이미 사용한 챌린지로 다시 로그인 → 거절', async () => {
    const r = await new Client().req('POST', '/api/login/verify', { response: loginA.a });
    assert.equal(r.status, 400);
    assert.equal(r.body.code, 'challenge_used_or_unknown');
  });

  await t.test('만료된 챌린지 거절', async () => {
    const c = new Client();
    const o = await c.req('POST', '/api/login/options');
    await p.query("update challenges set expires_at = now() - interval '1 second' where challenge = $1", [o.body.options.challenge]);
    const r = await c.req('POST', '/api/login/verify', { response: authA1.get(o.body.options) });
    assert.equal(r.status, 400);
    assert.equal(r.body.code, 'challenge_expired');
  });

  await t.test('비공개 자료: 가상 내용 3개', async () => {
    const r = await A.req('GET', '/api/private');
    assert.equal(r.status, 200);
    assert.equal(r.body.items.length, 3);
    assert.ok(r.body.items.every((i) => i.body.startsWith('[가상 내용]')));
  });

  let itemB;
  await t.test('C36~C40 다른 계정 자료 접근 거절, 건수 그대로', async () => {
    assert.equal((await signup(B, authB, 't08_check_b')).v.status, 201);
    const bItems = (await B.req('GET', '/api/private')).body.items;
    itemB = bItems[0];
    const aItems = (await A.req('GET', '/api/private')).body.items;
    // A → B
    assert.equal((await A.req('GET', `/api/private/${itemB.id}`)).status, 404);
    assert.equal((await A.req('DELETE', `/api/private/${itemB.id}`)).status, 404);
    // B → A
    assert.equal((await B.req('GET', `/api/private/${aItems[0].id}`)).status, 404);
    assert.equal((await B.req('DELETE', `/api/private/${aItems[0].id}`)).status, 404);
    // 주소·헤더·본문에 다른 계정
    const q = await A.req('GET', '/api/private?user_id=' + (await B.req('GET', '/api/me')).body.user.id, undefined, { 'x-user-id': '999' });
    assert.equal(q.body.owner, 't08_check_a');
    assert.deepEqual(q.body.items.map((i) => i.id), aItems.map((i) => i.id));
    const w = await A.req('POST', '/api/private', { title: '본문에 B를 적음', body: 'x', user_id: '2', username: 't08_check_b' });
    assert.equal(w.status, 201);
    assert.equal(w.body.owner, 't08_check_a');
    assert.equal((await B.req('GET', '/api/private')).body.items.length, 3);
    // B 패스키를 A가 지우거나 이름 바꾸기
    const bKey = (await B.req('GET', '/api/me')).body.passkeys[0].id;
    assert.equal((await A.req('DELETE', `/api/passkeys/${bKey}`)).status, 404);
    assert.equal((await A.req('PATCH', `/api/passkeys/${bKey}`, { name: 'x' })).status, 404);
    assert.equal((await B.req('GET', '/api/me')).body.passkeys.length, 1);
  });

  await t.test('다른 사이트에서 보낸 쓰기 요청 403, JSON 아닌 요청 415', async () => {
    const r = await A.req('POST', '/api/private', { title: 'x' }, { origin: 'https://evil.example' });
    assert.equal(r.status, 403);
    const r2 = await fetch(base + '/api/private', { method: 'POST', headers: { cookie: A.cookie, 'content-type': 'text/plain' }, body: 'title=x' });
    assert.equal(r2.status, 415);
  });

  await t.test('B의 로그인 상태로 A의 패스키 추가 챌린지를 쓸 수 없다', async () => {
    const o = await A.req('POST', '/api/register/options', {});
    const att = new SoftAuthenticator({ origin: ORIGIN_OF(), rpId: 'localhost' }).create(o.body.options);
    const r = await B.req('POST', '/api/register/verify', { response: att });
    assert.equal(r.status, 403);
  });

  let secondId;
  await t.test('C42~C44 패스키 두 개, 같은 인증기 중복 거절, 하나 지운 뒤 남은 것으로 로그인', async () => {
    const o = await A.req('POST', '/api/register/options', {});
    assert.equal(o.body.mode, 'add');
    assert.deepEqual(o.body.options.excludeCredentials.map((c) => c.id), [regA.att.id]);
    assert.throws(() => authA1.create(o.body.options), { name: 'InvalidStateError' });
    const att = authA2.create(o.body.options);
    const v = await A.req('POST', '/api/register/verify', { response: att, name: 'A의 보안 키' });
    assert.equal(v.status, 201);
    assert.equal(v.body.account_created, false);
    secondId = att.id;
    const me = (await A.req('GET', '/api/me')).body;
    assert.equal(me.passkeys.length, 2);
    assert.ok(me.passkeys.every((k) => k.name && k.created_at));
    // 이름 바꾸기
    assert.equal((await A.req('PATCH', `/api/passkeys/${secondId}`, { name: '책상 보안 키' })).body.passkey.name, '책상 보안 키');
    // 첫 번째 삭제
    const d = await A.req('DELETE', `/api/passkeys/${regA.att.id}`);
    assert.equal(d.status, 200);
    assert.equal(d.body.remaining, 1);
    const c = new Client();
    const ok = await login(c, authA2);
    assert.equal(ok.v.status, 200);
    assert.equal(ok.v.body.passkey_used, '책상 보안 키');
  });

  await t.test('C45 지운 패스키로는 로그인 안 됨', async () => {
    const r = await login(new Client(), authA1, regA.att.id);
    assert.equal(r.v.status, 401);
    assert.equal(r.v.body.code, 'unknown_credential');
  });

  await t.test('C46 마지막 패스키는 지울 수 없다', async () => {
    const r = await A.req('DELETE', `/api/passkeys/${secondId}`);
    assert.equal(r.status, 409);
    assert.equal(r.body.code, 'last_passkey');
  });

  await t.test('C33 로그아웃 뒤 같은 쿠키로 요청 → 401', async () => {
    const saved = A.cookie;
    assert.equal((await A.req('GET', '/api/private')).status, 200);
    const out = await A.req('POST', '/api/logout');
    assert.equal(out.body.revoked, 1);
    const again = await fetch(base + '/api/private', { headers: { cookie: saved } });
    assert.equal(again.status, 401);
  });

  await t.test('세션 값은 DB에 해시로만', async () => {
    const r = await p.query('select token_hash from sessions limit 1');
    assert.match(r.rows[0].token_hash, /^[0-9a-f]{64}$/);
  });

  await t.test('계정 삭제 → 패스키·자료 모두 사라짐', async () => {
    const r = await B.req('POST', '/api/account/delete', { confirm_username: 't08_check_b' });
    assert.equal(r.status, 200);
    assert.equal((await login(new Client(), authB)).v.status, 401);
  });
});
