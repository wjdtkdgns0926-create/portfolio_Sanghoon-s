// 로그인 세션: 무작위 32바이트 값을 HttpOnly 쿠키로 주고, DB에는 SHA-256만 저장
const crypto = require('crypto');

const COOKIE = 'p8_session';
const DAYS = 7;

const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');

function readCookie(req, name) {
  const raw = req.headers.cookie || '';
  for (const part of raw.split(';')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === name) return decodeURIComponent(part.slice(i + 1).trim());
  }
  return null;
}

function cookieHeader(value, maxAge) {
  const secure = process.env.COOKIE_INSECURE === '1' ? '' : '; Secure';
  return `${COOKIE}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${secure}`;
}

async function createSession(c, userId) {
  const token = crypto.randomBytes(32).toString('base64url');
  const r = await c.query(
    `insert into sessions (token_hash, user_id, expires_at) values ($1, $2, now() + interval '${DAYS} days')
     returning created_at, expires_at`,
    [sha256(token), userId]
  );
  return { cookie: cookieHeader(token, DAYS * 86400), session: r.rows[0] };
}

async function userFromRequest(p, req) {
  const token = readCookie(req, COOKIE);
  if (!token) return null;
  const r = await p.query(
    `select u.id, u.username, s.token_hash, s.created_at as session_created_at, s.expires_at as session_expires_at
       from sessions s join users u on u.id = s.user_id
      where s.token_hash = $1 and s.revoked_at is null and s.expires_at > now()`,
    [sha256(token)]
  );
  return r.rows[0] || null;
}

const clearCookie = () => cookieHeader('', 0);

module.exports = { createSession, userFromRequest, clearCookie, sha256 };
