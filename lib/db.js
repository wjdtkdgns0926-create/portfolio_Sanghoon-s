// Postgres 연결 (Vercel에서는 Neon, 로컬 검사에서는 로컬 Postgres)
const { Pool } = require('pg');

let pool;
let ready;

function getPool() {
  if (!pool) {
    const url = process.env.DATABASE_URL;
    if (!url) throw new Error('DATABASE_URL이 없습니다');
    const local = /@(localhost|127\.0\.0\.1)[:/]/.test(url);
    pool = new Pool({ connectionString: url, ssl: local ? false : { rejectUnauthorized: true }, max: 3 });
  }
  return pool;
}

const SCHEMA = `
create table if not exists users (
  id bigserial primary key,
  username text not null unique,
  webauthn_user_id text not null unique,          -- 인증기에 넘기는 무작위 사용자 핸들(base64url)
  created_at timestamptz not null default now()
);
create table if not exists credentials (
  id text primary key,                            -- 자격 증명 ID(base64url), 공개 메타데이터
  user_id bigint not null references users(id) on delete cascade,
  public_key bytea not null,                      -- 공개키(COSE). 개인키는 서버에 오지 않는다
  counter bigint not null default 0,
  transports text[] not null default '{}',
  device_type text not null,                      -- singleDevice | multiDevice
  backed_up boolean not null,
  aaguid text not null,
  name text not null,
  created_at timestamptz not null default now(),
  last_used_at timestamptz
);
create index if not exists credentials_user on credentials(user_id);
create table if not exists challenges (
  challenge text primary key,                     -- 서버가 만든 일회용 값. 검증할 때 지운다
  purpose text not null check (purpose in ('register','login')),
  user_id bigint references users(id) on delete cascade,  -- 패스키 추가일 때만
  username text,                                  -- 새 계정 등록일 때만
  webauthn_user_id text,
  expires_at timestamptz not null,
  created_at timestamptz not null default now()
);
create table if not exists sessions (
  token_hash text primary key,                    -- 쿠키 값의 SHA-256만 저장
  user_id bigint not null references users(id) on delete cascade,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  revoked_at timestamptz
);
create table if not exists private_items (
  id bigserial primary key,
  user_id bigint not null references users(id) on delete cascade,
  kind text not null check (kind in ('project','apply','retro')),
  title text not null,
  body text not null,
  created_at timestamptz not null default now()
);
create index if not exists private_items_user on private_items(user_id);
`;

async function db() {
  const p = getPool();
  if (!ready) ready = p.query(SCHEMA).catch((e) => { ready = null; throw e; });
  await ready;
  return p;
}

async function tx(fn) {
  const p = await db();
  const c = await p.connect();
  try {
    await c.query('begin');
    const r = await fn(c);
    await c.query('commit');
    return r;
  } catch (e) {
    await c.query('rollback').catch(() => {});
    throw e;
  } finally {
    c.release();
  }
}

async function close() { if (pool) { await pool.end(); pool = null; ready = null; } }

module.exports = { db, tx, close };
