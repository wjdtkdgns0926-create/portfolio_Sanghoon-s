# 정상훈 · Da향 자기소개 페이지 (+ 과제 8 패스키 비공개 영역)

ALEPH 과제 1 · 자기소개 웹사이트에 과제 8 · WebAuthn 패스키 인증 비공개 영역을 이어 붙였습니다.
공개 소개 내용(과제 1)은 그대로이고, 맨 아래 **🔒 비공개 영역**만 패스키로 로그인한 본인에게 보입니다.

- 공개: `index.html` `style.css` `script.js` `assets/` (과제 1 그대로)
- 비공개 영역 화면: `index.html`의 `#private` 구역, `private.css`, `private.js`, `vendor/` (@simplewebauthn/browser 14.2.0)
- 서버: `api/index.js` → `lib/app.js` (등록·로그인·로그아웃·비공개 자료·패스키 관리), `lib/session.js`, `lib/db.js`
- 검사: `npm test` (로컬 Postgres + 소프트웨어 인증기), `tests/ui_check.py` (Chrome 가상 인증기)

## 소스에서 흐름 찾기
| 흐름 | 위치 |
|---|---|
| 등록 | `private.js` register() → `POST /api/register/options` → `POST /api/register/verify` (`lib/app.js`) |
| 로그인 | `private.js` login() → `POST /api/login/options` → `POST /api/login/verify` |
| 로그아웃 | `POST /api/logout` → `sessions.revoked_at` |
| 비공개 자료 조회 | `GET /api/private` → `userFromRequest()`(`lib/session.js`) → 없으면 401 |

비공개 영역 내용은 모두 만들어 넣은 가상 내용입니다. 공개하지 않는 항목은 건강상태, 집 주소, 학교 이름.
