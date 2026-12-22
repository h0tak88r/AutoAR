"""Playwright/Chromium regression against an isolated non-mock static build.
All /api requests are intercepted; no DNSLog server or production API is used.
ARTEX_TEST_URL=http://127.0.0.1:18956/hunt python3 scripts/dnslog-browser.py
"""
import json
import os
from pathlib import Path
from playwright.sync_api import expect, sync_playwright

results = []
with sync_playwright() as p:
    browser = p.chromium.launch(channel='chromium', headless=True, args=['--no-sandbox'])
    for width in [375, 1440]:
        context = browser.new_context(viewport={'width': width, 'height': 900})
        context.add_init_script("localStorage.setItem('autoar_local_token','x.eyJzdWIiOiJkbnNsb2ctdGVzdCJ9.x')")
        config = {'enabled': False, 'server': '', 'domain': '', 'token_set': False}
        writes = []
        probes = []
        fail = {'load': True, 'save': False, 'test': False}

        def mock(route):
            path = route.request.url.split('/api/')[-1].split('?')[0]
            data = {}
            if path == 'settings/dnslog':
                if route.request.method == 'PUT':
                    body = route.request.post_data_json
                    writes.append(body)
                    if fail['save']:
                        route.fulfill(status=400, json={'error': 'Invalid DNSLog configuration'})
                        return
                    config.update({key: body[key] for key in ['enabled', 'server', 'domain']})
                    if 'token' in body:
                        config['token_set'] = bool(body['token'])
                elif fail['load']:
                    fail['load'] = False
                    route.fulfill(status=503, json={'error': 'DNSLog configuration unavailable'})
                    return
                data = config
            elif path == 'settings/dnslog/test':
                probes.append(True)
                route.fulfill(status=502 if fail['test'] else 200, json={'error': 'DNSLog connection failed'} if fail['test'] else {'ok': True})
                return
            elif path == 'me':
                data = {'username': 'fixture', 'role': 'admin'}
            elif path == 'settings':
                data = {'workers': 3, 'traffic_capture': True, 'noise_profile': 'off'}
            elif path == 'settings/noise':
                data = {'profile': 'off', 'hosts': []}
            route.fulfill(status=200, json=data)

        context.route('**/api/**', mock)
        page = context.new_page()
        errors = []
        page.on('pageerror', lambda e: errors.append(str(e)))
        page.goto(os.environ.get('ARTEX_TEST_URL', 'http://127.0.0.1:18956/hunt') + '/system/settings/', wait_until='domcontentloaded')
        card = page.get_by_test_id('dnslog-settings')
        expect(card.get_by_role('alert')).to_contain_text('unavailable')
        save = card.get_by_role('button', name='Save', exact=True)
        test = card.get_by_role('button', name='Test connection', exact=True)
        expect(save).to_be_disabled()
        card.get_by_role('button', name='Reload', exact=True).click()
        expect(page.locator('#dnslog-server')).to_be_enabled()
        page.locator('#dnslog-enabled').click()
        page.locator('#dnslog-server').fill('https://dnslog.example')
        page.locator('#dnslog-domain').fill('callbacks.example')
        page.locator('#dnslog-token').fill('synthetic-secret')
        expect(test).to_be_disabled()  # only saved settings may be tested
        fail['save'] = True
        save.click()
        expect(page.locator('#dnslog-token')).to_have_value('synthetic-secret')
        expect(save).to_be_enabled()
        fail['save'] = False
        save.click()
        expect(test).to_be_enabled()
        expect(page.locator('#dnslog-token')).to_have_value('')
        expect(page.locator('#dnslog-token')).to_have_attribute('placeholder', 'Configured')
        test.click()
        expect(test).to_be_enabled()
        assert probes
        fail['test'] = True
        test.click()
        expect(page.get_by_text('Operation failed: DNSLog connection failed', exact=True)).to_be_visible()
        page.locator('#dnslog-domain').fill('callbacks2.example')
        save.click()
        expect(test).to_be_enabled()
        assert 'token' not in writes[-1], writes[-1]
        card.get_by_role('button', name='Clear', exact=True).click()
        save.click()
        expect(test).to_be_enabled()
        assert writes[-1]['token'] == ''
        page.locator('#dnslog-enabled').click()
        save.click()
        expect(save).to_be_disabled()
        expect(test).to_be_disabled()
        assert writes[-1]['enabled'] is False
        assert not page.evaluate("JSON.stringify([localStorage, sessionStorage]).includes('synthetic-secret')")
        box = card.bounding_box()
        assert box['x'] >= 0 and box['x'] + box['width'] <= width + 1, box
        assert not errors, errors
        results.append({'width': width, 'passed': True, 'checks': 'load retry, failed save retention, token masking/preserve/clear, saved-only test, test failure, disable, no secret storage, layout'})
        context.close()
    browser.close()
Path(os.environ.get('ARTEX_TEST_RESULTS', 'dnslog-browser-results.json')).write_text(json.dumps(results, indent=2))
print(json.dumps(results))
