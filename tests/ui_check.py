# 화면 확인: Chrome 가상 인증기로 실제 navigator.credentials 흐름을 돌린다
import sys, json
from playwright.sync_api import sync_playwright
BASE = sys.argv[1]
out = {}
with sync_playwright() as pw:
    b = pw.chromium.launch()
    ctx = b.new_context(viewport={'width': 1366, 'height': 900})
    pg = ctx.new_page()
    errors = []
    pg.on('console', lambda m: errors.append(m.text) if m.type == 'error' else None)
    cdp = ctx.new_cdp_session(pg)
    cdp.send('WebAuthn.enable')
    a1 = cdp.send('WebAuthn.addVirtualAuthenticator', {'options': {'protocol': 'ctap2', 'transport': 'internal', 'hasResidentKey': True, 'hasUserVerification': True, 'isUserVerified': True, 'automaticPresenceSimulation': True}})['authenticatorId']
    pg.goto(BASE + '/#private'); pg.wait_for_timeout(800)
    out['logged_out_private_text_has_secret'] = '가나다보안' in pg.content()
    pg.locator('#private').screenshot(path='tests/out/1_logged_out.png')
    pg.fill('#pk-username', 'ui_user'); pg.fill('#pk-name-new', '노트북 지문')
    pg.click('#pk-signup button[type=submit]'); pg.wait_for_selector('#pk-in:not([hidden])', timeout=8000)
    pg.wait_for_timeout(300)
    out['after_signup_msg'] = pg.inner_text('#pk-msg')
    out['items'] = pg.locator('#pk-items li').count()
    pg.locator('#private').screenshot(path='tests/out/2_logged_in.png')
    # 같은 인증기로 두 번째 등록 → excludeCredentials 때문에 거절
    pg.click('#pk-add-key button[type=submit]'); pg.wait_for_timeout(1500)
    out['same_auth_add_msg'] = pg.inner_text('#pk-msg')
    # 두 번째 인증기(보안 키)로 추가
    cdp.send('WebAuthn.setAutomaticPresenceSimulation', {'authenticatorId': a1, 'enabled': False})
    a2 = cdp.send('WebAuthn.addVirtualAuthenticator', {'options': {'protocol': 'ctap2', 'transport': 'usb', 'hasResidentKey': True, 'hasUserVerification': True, 'isUserVerified': True, 'automaticPresenceSimulation': True}})['authenticatorId']
    pg.fill('#pk-name-add', 'USB 보안 키'); pg.click('#pk-add-key button[type=submit]'); pg.wait_for_timeout(1500)
    out['add_msg'] = pg.inner_text('#pk-msg')
    out['keys'] = [t for t in pg.locator('#pk-keys li h4').all_inner_texts()]
    pg.locator('#pk-keys').screenshot(path='tests/out/3_two_keys.png')
    # 로그아웃
    pg.click('#pk-logout'); pg.wait_for_timeout(500)
    out['after_logout_visible_in'] = pg.is_visible('#pk-in')
    out['after_logout_has_secret'] = '가나다보안' in pg.inner_text('body')
    # 첫 인증기만 켜서 로그인
    cdp.send('WebAuthn.setAutomaticPresenceSimulation', {'authenticatorId': a2, 'enabled': False})
    cdp.send('WebAuthn.removeVirtualAuthenticator', {'authenticatorId': a2})
    cdp.send('WebAuthn.setAutomaticPresenceSimulation', {'authenticatorId': a1, 'enabled': True})
    pg.click('#pk-login'); pg.wait_for_selector('#pk-in:not([hidden])', timeout=8000); pg.wait_for_timeout(300)
    out['login_msg'] = pg.inner_text('#pk-msg')
    # 모바일 폭 가로 넘침
    pg.set_viewport_size({'width': 375, 'height': 812}); pg.wait_for_timeout(300)
    out['overflow_375'] = pg.evaluate('document.documentElement.scrollWidth - document.documentElement.clientWidth')
    pg.locator('#private').screenshot(path='tests/out/4_mobile.png')
    # 등록 취소: 인증기 없음 → 타임아웃 대신 UV 실패 사용
    pg.set_viewport_size({'width': 1366, 'height': 900})
    out['console_errors'] = errors
    b.close()
print(json.dumps(out, ensure_ascii=False, indent=1))
