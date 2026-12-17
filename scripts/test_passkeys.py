"""Optional Playwright test. Run after npm run build, with Chromium installed."""
import base64
import hashlib
import hmac
import os
import secrets
import socket
import subprocess
import tempfile
import time
from pathlib import Path
from playwright.sync_api import sync_playwright


def otp(secret):
    step = (int(time.time()) // 30).to_bytes(8, 'big')
    digest = hmac.new(base64.b32decode(secret), step, hashlib.sha1).digest()
    start = digest[-1] & 15
    return f'{(int.from_bytes(digest[start:start+4], "big") & 0x7fffffff) % 1000000:06}'


def run(browser, url):
    context = browser.new_context(viewport={'width': 390, 'height': 850})
    page = context.new_page()
    page.set_default_timeout(9000)
    cdp = context.new_cdp_session(page)
    cdp.send('WebAuthn.enable')
    cdp.send('WebAuthn.addVirtualAuthenticator', {'options': {
        'protocol': 'ctap2', 'transport': 'internal', 'hasResidentKey': True,
        'hasUserVerification': True, 'isUserVerified': True, 'automaticPresenceSimulation': True,
    }})
    errors = []
    page.on('pageerror', lambda _: errors.append('page error'))
    page.on('response', lambda response: errors.append(response.status) if response.status >= 400 else None)
    password = secrets.token_hex(18)
    page.goto(url + '/settings')
    page.locator('input[type=email]').fill('user@example.test')
    for field in page.locator('input[type=password]').all():
        field.fill(password)
    page.locator('.auth-form .primary-button').click()
    page.locator('.inline-setting-form input[type=password]').fill(password)
    page.get_by_role('button', name='Set up authenticator').click()
    secret = page.locator('.two-factor-setup code').inner_text()
    page.locator('.two-factor-setup input').fill(otp(secret))
    page.locator('.two-factor-setup .primary-button').click()
    page.locator('.recovery-grid').wait_for()
    assert page.locator('.recovery-grid code').count() == 10
    page.get_by_role('button', name='I saved my recovery codes').click()
    card = page.locator('.passkey-card')

    def authorize():
        card.locator('[name=password]').fill(password)
        card.locator('[name=code]').fill(otp(secret))
        card.locator('.primary-button').click()

    authorize()
    row = card.locator('.passkey-row')
    row.wait_for()
    for width in [320, 390, 1280]:
        page.set_viewport_size({'width':width, 'height':850})
        assert card.evaluate('e=>e.scrollWidth<=e.clientWidth+1')
        assert row.locator('button').evaluate('e=>e.scrollWidth<=e.clientWidth+1 && getComputedStyle(e).whiteSpace==="nowrap"')
        if os.getenv('VEYRA_TEST_SCREENSHOTS'):
            row.screenshot(path=str(Path(os.environ['VEYRA_TEST_SCREENSHOTS']) / f'passkey-{width}.png'))
    print('Enrollment, registration and responsive rows OK', flush=True)
    context.clear_cookies()
    page.reload()
    page.get_by_role('button', name='Sign in with a passkey').click()
    page.locator('.auth-form [autocomplete=one-time-code]').fill(otp(secret))
    page.locator('.auth-form .primary-button').click()
    row.locator('button').click()
    authorize()
    row.wait_for(state='detached')
    assert not errors, errors
    print('Passkey sign-in, required MFA and credential removal OK')
    context.close()


if __name__ == '__main__':
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0))
        port = sock.getsockname()[1]
    origin = f'http://localhost:{port}'
    with tempfile.TemporaryDirectory() as data:
        env = {k:v for k,v in os.environ.items() if not k.startswith('VEYRA_')}
        env.update(NODE_ENV='test', VEYRA_PORT=str(port), VEYRA_DATA_DIR=data,
                   VEYRA_HOST='127.0.0.1', VEYRA_BASE_URL=origin, VEYRA_SECRET=secrets.token_hex(32))
        server = subprocess.Popen(['node', 'apps/server/dist/index.js'], env=env)
        try:
            for attempt in range(100):
                if server.poll() is not None:
                    raise RuntimeError('Test server did not start')
                with socket.socket() as sock:
                    if sock.connect_ex(('127.0.0.1',port)) == 0:
                        break
                time.sleep(.1)
            else:
                raise TimeoutError('No local test listener')
            with sync_playwright() as pw:
                chromium = pw.chromium.launch()
                try:
                    run(chromium, origin)
                finally:
                    chromium.close()
        finally:
            server.terminate()
            server.wait(timeout=10)
