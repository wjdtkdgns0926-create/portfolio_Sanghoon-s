// 검사용 소프트웨어 인증기: 실제 인증기처럼 P-256 키쌍을 만들고 등록·로그인 응답을 만든다.
// 개인키는 이 객체 안에만 있고, 서버로 보내는 것은 공개키(COSE)와 서명뿐이다.
const crypto = require('crypto');

const b64u = (b) => Buffer.from(b).toString('base64url');
const sha256 = (b) => crypto.createHash('sha256').update(b).digest();

// 아주 작은 CBOR 인코더 (정수·바이트·문자열·맵만)
function cbor(v) {
  const head = (major, n) => {
    if (n < 24) return Buffer.from([(major << 5) | n]);
    if (n < 256) return Buffer.from([(major << 5) | 24, n]);
    if (n < 65536) { const b = Buffer.alloc(3); b[0] = (major << 5) | 25; b.writeUInt16BE(n, 1); return b; }
    const b = Buffer.alloc(5); b[0] = (major << 5) | 26; b.writeUInt32BE(n, 1); return b;
  };
  if (typeof v === 'number') return v >= 0 ? head(0, v) : head(1, -1 - v);
  if (Buffer.isBuffer(v) || v instanceof Uint8Array) return Buffer.concat([head(2, v.length), Buffer.from(v)]);
  if (typeof v === 'string') { const s = Buffer.from(v, 'utf8'); return Buffer.concat([head(3, s.length), s]); }
  if (v instanceof Map) {
    const parts = [head(5, v.size)];
    for (const [k, x] of v) parts.push(cbor(k), cbor(x));
    return Buffer.concat(parts);
  }
  throw new Error('cbor: 지원하지 않는 값');
}

class SoftAuthenticator {
  constructor({ origin, rpId, aaguid = '00000000-0000-0000-0000-000000000000', backup = false } = {}) {
    this.origin = origin; this.rpId = rpId; this.aaguid = aaguid; this.backup = backup;
    this.creds = []; // { id, privateKey, userHandle, count }
  }

  _authData(withCred, cred) {
    const flags = 0x01 | 0x04 | (this.backup ? 0x18 : 0) | (withCred ? 0x40 : 0); // UP·UV(·BE·BS)(·AT)
    const count = Buffer.alloc(4); count.writeUInt32BE(cred.count);
    const parts = [sha256(this.rpId), Buffer.from([flags]), count];
    if (withCred) {
      const jwk = cred.publicKey.export({ format: 'jwk' });
      const cose = cbor(new Map([[1, 2], [3, -7], [-1, 1], [-2, Buffer.from(jwk.x, 'base64url')], [-3, Buffer.from(jwk.y, 'base64url')]]));
      const idLen = Buffer.alloc(2); idLen.writeUInt16BE(cred.rawId.length);
      parts.push(Buffer.from(this.aaguid.replace(/-/g, ''), 'hex'), idLen, cred.rawId, cose);
    }
    return Buffer.concat(parts);
  }

  // navigator.credentials.create() 흉내: 등록 옵션 → 등록 응답(JSON)
  create(options, { origin = this.origin } = {}) {
    if (options.rp.id !== this.rpId) throw new Error('rpId 불일치');
    const excluded = new Set((options.excludeCredentials || []).map((c) => c.id));
    if (this.creds.some((c) => excluded.has(c.id))) { const e = new Error('이미 등록된 인증기'); e.name = 'InvalidStateError'; throw e; }
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const rawId = crypto.randomBytes(16);
    const cred = { id: b64u(rawId), rawId, privateKey, publicKey, userHandle: options.user.id, count: 0 };
    const clientDataJSON = Buffer.from(JSON.stringify({ type: 'webauthn.create', challenge: options.challenge, origin, crossOrigin: false }));
    const attestationObject = cbor(new Map([['fmt', 'none'], ['attStmt', new Map()], ['authData', this._authData(true, cred)]]));
    this.creds.push(cred);
    return {
      id: cred.id, rawId: cred.id, type: 'public-key', clientExtensionResults: {}, authenticatorAttachment: 'platform',
      response: { clientDataJSON: b64u(clientDataJSON), attestationObject: b64u(attestationObject), transports: ['internal'] },
    };
  }

  // navigator.credentials.get() 흉내: 로그인 옵션 → 서명한 응답(JSON)
  get(options, { credId, origin = this.origin } = {}) {
    const cred = credId ? this.creds.find((c) => c.id === credId) : this.creds[this.creds.length - 1];
    if (!cred) throw new Error('인증기에 패스키가 없음');
    cred.count += 1;
    const authData = this._authData(false, cred);
    const clientDataJSON = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge: options.challenge, origin, crossOrigin: false }));
    const signature = crypto.sign('sha256', Buffer.concat([authData, sha256(clientDataJSON)]), cred.privateKey); // DER
    return {
      id: cred.id, rawId: cred.id, type: 'public-key', clientExtensionResults: {}, authenticatorAttachment: 'platform',
      response: { clientDataJSON: b64u(clientDataJSON), authenticatorData: b64u(authData), signature: b64u(signature), userHandle: cred.userHandle },
    };
  }
}

module.exports = { SoftAuthenticator };
