// 과제 8 서버: 패스키(WebAuthn) 등록·로그인·로그아웃과 비공개 자료
// 모든 /api/* 요청이 handle()을 지난다.
const crypto = require('crypto');
const {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
} = require('@simplewebauthn/server');
const { db, tx } = require('./db');
const { createSession, userFromRequest, clearCookie } = require('./session');

const RP_NAME = 'Da향 자기소개';
const CHALLENGE_MINUTES = 5;
const MAX_PASSKEYS = 10;
const MAX_ITEMS = 50;

class HttpError extends Error {
  constructor(status, message, extra) { super(message); this.status = status; this.extra = extra; }
}

function config(req) {
  // 배포에서는 환경변수로 고정한다. 요청 헤더의 Host를 믿지 않기 위해서다.
  const origin = process.env.ORIGIN;
  const rpID = process.env.RP_ID;
  if (!origin || !rpID) throw new HttpError(500, '서버 설정(ORIGIN, RP_ID)이 없습니다');
  return { origin, rpID };
}

// 알려진 인증기 AAGUID → 저장 위치 이름 (passkey-authenticator-aaguids 목록 일부)
const AAGUID_NAMES = {
  'ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4': 'Google 비밀번호 관리자',
  'adce0002-35bc-c60a-648b-0b25f1f05503': 'Mac의 Chrome',
  '08987058-cadc-4b81-b6e1-30de50dcbe96': 'Windows Hello',
  '9ddd1817-af5a-4672-a2b9-3e3dd95000a9': 'Windows Hello',
  '6028b017-b1d4-4c02-b4b3-afcdafc96bb2': 'Windows Hello',
  'fbfc3007-154e-4ecc-8c0b-6e020557d7bd': 'iCloud 키체인',
  'dd4ec289-e01d-41c9-bb89-70fa845d4bf2': 'iCloud 키체인(관리형)',
  '53414d53-554e-4700-0000-000000000000': 'Samsung Pass',
  'bada5566-a7aa-401f-bd96-45619a55120d': '1Password',
  'd548826e-79b4-db40-a3d8-11116f7e8349': 'Bitwarden',
  '531126d6-e717-415c-9320-3d9aa6981239': 'Dashlane',
  'b84e4048-15dc-4dd0-8640-f4f60813c8af': 'NordPass',
  '0ea242b4-43c4-4a1b-8b17-dd6d0b6baec6': 'Keeper',
};
function storageGuess(aaguid, deviceType) {
  if (AAGUID_NAMES[aaguid]) return AAGUID_NAMES[aaguid];
  if (aaguid === '00000000-0000-0000-0000-000000000000') {
    return deviceType === 'multiDevice' ? '동기화되는 패스키(제공자 정보 없음)' : '이 기기·보안 키(제공자 정보 없음)';
  }
  return deviceType === 'multiDevice' ? '동기화되는 패스키' : '이 기기·보안 키';
}

// ---------- 요청 읽기 ----------
async function readBody(req) {
  if (req.body !== undefined && req.body !== null && typeof req.body === 'object' && !Buffer.isBuffer(req.body)) return req.body;
  let raw = typeof req.body === 'string' ? req.body : Buffer.isBuffer(req.body) ? req.body.toString('utf8') : null;
  if (raw === null) {
    raw = await new Promise((resolve, reject) => {
      let s = '';
      req.setEncoding('utf8');
      req.on('data', (d) => { s += d; if (s.length > 64 * 1024) reject(new HttpError(413, '요청이 너무 큽니다')); });
      req.on('end', () => resolve(s));
      req.on('error', reject);
    });
  }
  if (!raw) return {};
  try { return JSON.parse(raw); } catch { throw new HttpError(400, 'JSON 형식이 아닙니다'); }
}

function checkWriteRequest(req, origin) {
  if (req.method === 'GET' || req.method === 'HEAD') return;
  const o = req.headers.origin;
  if (o && o !== origin) throw new HttpError(403, '다른 사이트에서 보낸 요청은 받지 않습니다');
  const len = Number(req.headers['content-length'] || 0);
  const ct = String(req.headers['content-type'] || '');
  if ((len > 0 || req.headers['transfer-encoding']) && !ct.startsWith('application/json')) {
    throw new HttpError(415, 'JSON 요청만 받습니다');
  }
}

function challengeFrom(response) {
  try {
    const json = JSON.parse(Buffer.from(String(response.response.clientDataJSON), 'base64url').toString('utf8'));
    return typeof json.challenge === 'string' ? json.challenge : null;
  } catch { return null; }
}

// 챌린지는 한 번만 쓴다: 찾는 순간 지우고(DELETE ... RETURNING), 만료됐으면 거절
async function takeChallenge(c, response, purpose) {
  const ch = challengeFrom(response);
  if (!ch) throw new HttpError(400, '응답에 챌린지가 없습니다');
  const r = await c.query('delete from challenges where challenge = $1 and purpose = $2 returning *', [ch, purpose]);
  const row = r.rows[0];
  if (!row) throw new HttpError(400, '챌린지가 없거나 이미 사용했습니다. 처음부터 다시 시도해 주세요', { code: 'challenge_used_or_unknown' });
  if (new Date(row.expires_at) <= new Date()) throw new HttpError(400, '챌린지가 만료됐습니다. 처음부터 다시 시도해 주세요', { code: 'challenge_expired' });
  return row;
}

async function saveChallenge(p, row) {
  await p.query('delete from challenges where expires_at < now()');
  await p.query(
    `insert into challenges (challenge, purpose, user_id, username, webauthn_user_id, expires_at)
     values ($1, $2, $3, $4, $5, now() + interval '${CHALLENGE_MINUTES} minutes')`,
    [row.challenge, row.purpose, row.user_id || null, row.username || null, row.webauthn_user_id || null]
  );
}

function usernameOf(v) {
  const u = String(v || '').trim().toLowerCase();
  if (!/^[a-z0-9_]{3,20}$/.test(u)) throw new HttpError(400, '아이디는 영문 소문자·숫자·밑줄 3~20자로 정해 주세요');
  return u;
}
function passkeyNameOf(v, fallback) {
  const s = String(v ?? '').trim().slice(0, 40);
  return s || fallback;
}

function passkeyView(row) {
  return {
    id: row.id,
    name: row.name,
    created_at: row.created_at,
    last_used_at: row.last_used_at,
    storage: storageGuess(row.aaguid, row.device_type),
    device_type: row.device_type,
    backed_up: row.backed_up,
  };
}

const SEED = [
  ['project', '준비 중인 프로젝트 메모', '[가상 내용] 패스키 화면의 "마지막 패스키는 지울 수 없어요" 안내 문구를 더 짧게 다듬기. 다음 주 수업에서 동료 두 명에게 써 보게 하고 헷갈린 곳 적기.'],
  ['apply', '지원하려는 곳 목록', '[가상 내용] 가나다보안(가상 회사) 보안관제 신입 · 마감 1월 말 / 라마바게임즈(가상 회사) 기획 인턴 · 포트폴리오 2개 준비. 실제 회사가 아닙니다.'],
  ['retro', '개인 회고', '[가상 내용] 챌린지를 서버에 보관하고 한 번 쓰면 지워야 같은 응답을 다시 보내는 공격을 막을 수 있다는 걸 직접 확인했다. 다음에는 패스키 분실 대비를 더 공부하기.'],
];

// ---------- 처리 ----------
async function handle(req, res) {
  const send = (status, body, headers = {}) => {
    res.statusCode = status;
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    for (const [k, v] of Object.entries(headers)) res.setHeader(k, v);
    res.end(JSON.stringify(body));
  };
  try {
    const url = new URL(req.url, 'http://x');
    const path = url.pathname.replace(/^\/api/, '').replace(/\/+$/, '') || '/';
    const { origin, rpID } = config(req);
    checkWriteRequest(req, origin);
    const p = await db();
    const user = await userFromRequest(p, req);
    const m = req.method;
    const needUser = () => { if (!user) throw new HttpError(401, '패스키로 로그인해야 볼 수 있습니다'); return user; };

    // --- 상태 ---
    if (m === 'GET' && path === '/me') {
      if (!user) return send(200, { ok: true, user: null });
      const pk = await p.query('select * from credentials where user_id = $1 order by created_at', [user.id]);
      return send(200, {
        ok: true,
        user: { id: String(user.id), username: user.username },
        session: { created_at: user.session_created_at, expires_at: user.session_expires_at },
        passkeys: pk.rows.map(passkeyView),
      });
    }

    // --- 등록 1단계: 서버가 챌린지를 만들어 보관하고 옵션을 보낸다 ---
    if (m === 'POST' && path === '/register/options') {
      const body = await readBody(req);
      let username, webauthnUserId, exclude = [], userId = null;
      if (user) { // 로그인한 사람이 패스키를 하나 더 추가
        const u = await p.query('select username, webauthn_user_id from users where id = $1', [user.id]);
        username = u.rows[0].username; webauthnUserId = u.rows[0].webauthn_user_id; userId = user.id;
        const pk = await p.query('select id, transports from credentials where user_id = $1', [user.id]);
        if (pk.rows.length >= MAX_PASSKEYS) throw new HttpError(409, `패스키는 ${MAX_PASSKEYS}개까지 등록할 수 있습니다`);
        exclude = pk.rows.map((r) => ({ id: r.id, transports: r.transports }));
      } else { // 새 계정
        username = usernameOf(body.username);
        const ex = await p.query('select 1 from users where username = $1', [username]);
        if (ex.rows.length) throw new HttpError(409, '이미 사용 중인 아이디입니다');
        webauthnUserId = crypto.randomBytes(32).toString('base64url');
      }
      const options = await generateRegistrationOptions({
        rpName: RP_NAME,
        rpID,
        userName: username,
        userDisplayName: username,
        userID: Buffer.from(webauthnUserId, 'base64url'),
        attestationType: 'none',
        excludeCredentials: exclude,
        authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
        supportedAlgorithmIDs: [-7, -257],
        timeout: CHALLENGE_MINUTES * 60 * 1000,
      });
      await saveChallenge(p, { challenge: options.challenge, purpose: 'register', user_id: userId, username: userId ? null : username, webauthn_user_id: webauthnUserId });
      return send(200, { ok: true, mode: userId ? 'add' : 'new', options });
    }

    // --- 등록 2단계: 인증기 응답을 검증하고 공개키만 저장 ---
    if (m === 'POST' && path === '/register/verify') {
      const body = await readBody(req);
      if (!body.response || typeof body.response !== 'object') throw new HttpError(400, '등록 응답이 없습니다');
      // 챌린지는 트랜잭션 밖에서 먼저 지운다: 뒤에서 실패해도 되살아나지 않게
      const ch = await takeChallenge(p, body.response, 'register');
      const result = await tx(async (c) => {
        if (ch.user_id && (!user || String(user.id) !== String(ch.user_id))) throw new HttpError(403, '패스키를 추가하려던 계정으로 로그인돼 있지 않습니다');
        let v;
        try {
          v = await verifyRegistrationResponse({
            response: body.response, expectedChallenge: ch.challenge, expectedOrigin: origin, expectedRPID: rpID, requireUserVerification: true,
          });
        } catch (e) { throw new HttpError(400, `등록 응답 확인 실패: ${e.message}`); }
        if (!v.verified || !v.registrationInfo) throw new HttpError(400, '등록 응답 확인 실패');
        const info = v.registrationInfo;
        const cred = info.credential;
        let userId = ch.user_id, username, created = false;
        if (!userId) {
          try {
            const u = await c.query('insert into users (username, webauthn_user_id) values ($1, $2) returning id, username', [ch.username, ch.webauthn_user_id]);
            userId = u.rows[0].id; username = u.rows[0].username; created = true;
          } catch (e) { if (e.code === '23505') throw new HttpError(409, '이미 사용 중인 아이디입니다'); throw e; }
          for (const [kind, title, text] of SEED) {
            await c.query('insert into private_items (user_id, kind, title, body) values ($1,$2,$3,$4)', [userId, kind, title, text]);
          }
        } else {
          username = (await c.query('select username from users where id = $1', [userId])).rows[0].username;
        }
        const count = Number((await c.query('select count(*) from credentials where user_id = $1', [userId])).rows[0].count);
        const name = passkeyNameOf(body.name, `패스키 ${count + 1} · ${storageGuess(info.aaguid, info.credentialDeviceType)}`);
        let row;
        try {
          row = (await c.query(
            `insert into credentials (id, user_id, public_key, counter, transports, device_type, backed_up, aaguid, name)
             values ($1,$2,$3,$4,$5,$6,$7,$8,$9) returning *`,
            [cred.id, userId, Buffer.from(cred.publicKey), cred.counter, cred.transports || [], info.credentialDeviceType, info.credentialBackedUp, info.aaguid, name]
          )).rows[0];
        } catch (e) { if (e.code === '23505') throw new HttpError(409, '이미 등록된 패스키입니다'); throw e; }
        const s = created ? await createSession(c, userId) : null;
        return { s, row, userId, username, created };
      });
      return send(201, {
        ok: true,
        account_created: result.created,
        user: { id: String(result.userId), username: result.username },
        passkey: passkeyView(result.row),
        stored: { // 서버에 저장한 값 요약: 공개키 앞부분과 길이만
          credential_id: result.row.id,
          public_key_cose_prefix: Buffer.from(result.row.public_key).toString('base64url').slice(0, 16) + '…',
          public_key_bytes: Buffer.from(result.row.public_key).length,
        },
      }, result.s ? { 'Set-Cookie': result.s.cookie } : {});
    }

    // --- 로그인 1단계: 매번 새 챌린지 ---
    if (m === 'POST' && path === '/login/options') {
      const options = await generateAuthenticationOptions({ rpID, userVerification: 'required', allowCredentials: [], timeout: CHALLENGE_MINUTES * 60 * 1000 });
      await saveChallenge(p, { challenge: options.challenge, purpose: 'login' });
      return send(200, { ok: true, options });
    }

    // --- 로그인 2단계: 저장된 공개키로 서명 확인 ---
    if (m === 'POST' && path === '/login/verify') {
      const body = await readBody(req);
      const response = body.response;
      if (!response || typeof response !== 'object' || typeof response.id !== 'string') throw new HttpError(400, '로그인 응답이 없습니다');
      const ch = await takeChallenge(p, response, 'login'); // 성공·실패와 상관없이 한 번 쓰면 끝
      const out = await tx(async (c) => {
        const cr = (await c.query('select c.*, u.username, u.webauthn_user_id from credentials c join users u on u.id = c.user_id where c.id = $1 for update of c', [response.id])).rows[0];
        if (!cr) throw new HttpError(401, '등록되지 않았거나 삭제된 패스키입니다', { code: 'unknown_credential', credential_id: response.id });
        const uh = response.response && response.response.userHandle;
        if (uh && uh !== cr.webauthn_user_id) throw new HttpError(401, '패스키와 계정이 맞지 않습니다');
        let v;
        try {
          v = await verifyAuthenticationResponse({
            response, expectedChallenge: ch.challenge, expectedOrigin: origin, expectedRPID: rpID, requireUserVerification: true,
            credential: { id: cr.id, publicKey: new Uint8Array(cr.public_key), counter: Number(cr.counter), transports: cr.transports },
          });
        } catch (e) { throw new HttpError(401, `서명 확인 실패: ${e.message}`); }
        if (!v.verified) throw new HttpError(401, '서명 확인 실패');
        await c.query('update credentials set counter = $2, last_used_at = now() where id = $1', [cr.id, v.authenticationInfo.newCounter]);
        const s = await createSession(c, cr.user_id);
        return { s, cr };
      });
      return send(200, {
        ok: true,
        user: { id: String(out.cr.user_id), username: out.cr.username },
        passkey_used: out.cr.name,
        session: out.s.session,
      }, { 'Set-Cookie': out.s.cookie });
    }

    if (m === 'POST' && path === '/logout') {
      let revoked = 0;
      if (user) revoked = (await p.query('update sessions set revoked_at = now() where token_hash = $1 and revoked_at is null', [user.token_hash])).rowCount;
      return send(200, { ok: true, revoked }, { 'Set-Cookie': clearCookie() });
    }

    // --- 비공개 자료: 로그인한 사람의 user_id로만 찾는다 ---
    if (path === '/private' && m === 'GET') {
      const u = needUser();
      const r = await p.query('select id, kind, title, body, created_at from private_items where user_id = $1 order by id', [u.id]);
      return send(200, { ok: true, owner: u.username, items: r.rows.map((x) => ({ ...x, id: String(x.id) })) });
    }
    if (path === '/private' && m === 'POST') {
      const u = needUser();
      const body = await readBody(req);
      const kind = ['project', 'apply', 'retro'].includes(body.kind) ? body.kind : 'project';
      const title = String(body.title || '').trim().slice(0, 80);
      const text = String(body.body || '').trim().slice(0, 1000);
      if (!title) throw new HttpError(400, '제목을 적어 주세요');
      const n = Number((await p.query('select count(*) from private_items where user_id = $1', [u.id])).rows[0].count);
      if (n >= MAX_ITEMS) throw new HttpError(409, `비공개 항목은 ${MAX_ITEMS}개까지입니다`);
      const r = await p.query('insert into private_items (user_id, kind, title, body) values ($1,$2,$3,$4) returning id, kind, title, body, created_at', [u.id, kind, title, text]);
      return send(201, { ok: true, item: { ...r.rows[0], id: String(r.rows[0].id) }, owner: u.username });
    }
    let mm = path.match(/^\/private\/(\d{1,18})$/);
    if (mm) {
      const u = needUser();
      if (m === 'GET') {
        const r = await p.query('select id, kind, title, body, created_at from private_items where id = $1 and user_id = $2', [mm[1], u.id]);
        if (!r.rows[0]) throw new HttpError(404, '항목을 찾을 수 없습니다');
        return send(200, { ok: true, item: { ...r.rows[0], id: String(r.rows[0].id) } });
      }
      if (m === 'DELETE') {
        const r = await p.query('delete from private_items where id = $1 and user_id = $2', [mm[1], u.id]);
        if (!r.rowCount) throw new HttpError(404, '항목을 찾을 수 없습니다');
        return send(200, { ok: true, deleted: 1 });
      }
    }

    // --- 패스키 관리 ---
    mm = path.match(/^\/passkeys\/([A-Za-z0-9_-]{1,1024})$/);
    if (mm) {
      const u = needUser();
      if (m === 'PATCH') {
        const body = await readBody(req);
        const name = passkeyNameOf(body.name, '');
        if (!name) throw new HttpError(400, '이름을 적어 주세요');
        const r = await p.query('update credentials set name = $3 where id = $1 and user_id = $2 returning *', [mm[1], u.id, name]);
        if (!r.rows[0]) throw new HttpError(404, '패스키를 찾을 수 없습니다');
        return send(200, { ok: true, passkey: passkeyView(r.rows[0]) });
      }
      if (m === 'DELETE') {
        const out = await tx(async (c) => {
          await c.query('select id from users where id = $1 for update', [u.id]); // 동시에 두 개를 지워 0개가 되는 것을 막음
          const all = (await c.query('select id from credentials where user_id = $1', [u.id])).rows;
          if (!all.some((r) => r.id === mm[1])) throw new HttpError(404, '패스키를 찾을 수 없습니다');
          if (all.length <= 1) throw new HttpError(409, '마지막 남은 패스키는 지울 수 없습니다. 다른 패스키를 먼저 추가해 주세요', { code: 'last_passkey' });
          await c.query('delete from credentials where id = $1 and user_id = $2', [mm[1], u.id]);
          return all.length - 1;
        });
        return send(200, { ok: true, deleted: 1, remaining: out });
      }
    }

    // --- 계정 삭제 (시험 계정 정리용) ---
    if (m === 'POST' && path === '/account/delete') {
      const u = needUser();
      const body = await readBody(req);
      if (String(body.confirm_username || '') !== u.username) throw new HttpError(400, '확인용 아이디가 다릅니다');
      await p.query('delete from users where id = $1', [u.id]);
      return send(200, { ok: true, deleted_user: u.username }, { 'Set-Cookie': clearCookie() });
    }

    throw new HttpError(404, '없는 주소입니다');
  } catch (e) {
    if (e instanceof HttpError) return send(e.status, { ok: false, error: e.message, ...(e.extra || {}) });
    console.error(e);
    return send(500, { ok: false, error: '서버 오류가 났습니다' });
  }
}

module.exports = { handle };
