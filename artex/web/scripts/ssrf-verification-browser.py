"""Isolated static-build regression. All API requests are mocked; no SRC URL is fetched.
ARTEX_TEST_URL=http://127.0.0.1:18956/hunt python3 scripts/ssrf-verification-browser.py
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
        context.add_init_script("localStorage.setItem('autoar_local_token','x.eyJzdWIiOiJzc3JmLXRlc3QifQ.x')")
        config = {'url': ''}
        writes = []
        fail = {'load': True, 'save': False}
        unexpected = []
        origin = os.environ.get('ARTEX_TEST_URL', 'http://127.0.0.1:18956/hunt')

        def settings_put(response):
            return response.request.method == 'PUT' and response.url.split('?')[0].endswith('/api/settings/ssrf-verification')

        def mock(route):
            path = route.request.url.split('/api/')[-1].split('?')[0]
            data = {}
            if path == 'settings/ssrf-verification':
                if route.request.method == 'PUT':
                    writes.append(route.request.post_data_json)
                    if fail['save']:
                        route.fulfill(status=400, json={'error': 'Cannot save verification URL'})
                        return
                    config.update(writes[-1])
                elif fail['load']:
                    fail['load'] = False
                    route.fulfill(status=503, json={'error': 'Configuration unavailable'})
                    return
                data = config
            elif path == 'me':
                data = {'username': 'fixture', 'role': 'admin'}
            elif path == 'settings':
                data = {'workers': 3, 'traffic_capture': True, 'noise_profile': 'off'}
            elif path == 'settings/noise':
                data = {'profile': 'off', 'hosts': []}
            elif path == 'settings/dnslog':
                assert route.request.method == 'GET', 'SSRF editing must not write DNSLog settings'
                data = {'enabled': False, 'server': 'https://dnslog.example', 'domain': 'callbacks.example', 'token_set': False}
            route.fulfill(status=200, json=data)

        def block_external(route):
            if route.request.url.startswith(origin + '/'):
                route.fallback()
            else:
                unexpected.append(route.request.url)
                route.abort()

        context.route('**/api/**', mock)
        context.route('**/*', block_external)
        page = context.new_page()
        errors = []
        page.on('pageerror', lambda e: errors.append(str(e)))
        page.goto(origin + '/system/settings/', wait_until='domcontentloaded')
        card = page.get_by_test_id('ssrf-verification-settings')
        expect(card).to_contain_text('Clearing this setting does not delete past recordings.')
        field = page.locator('#ssrf-verification-url')
        save = card.get_by_role('button', name='Save', exact=True)
        expect(card.get_by_role('alert')).to_contain_text('unavailable')
        expect(save).to_be_disabled()
        card.get_by_role('button', name='Reload', exact=True).click()
        expect(field).to_be_enabled()
        url = 'https://src.example/SRC/%2fcheck?a=1&a=2&b=%2B&empty='
        field.fill(url)
        fail['save'] = True
        with page.expect_response(settings_put):
            save.click()
        expect(card.get_by_role('alert')).to_contain_text('Cannot save')
        expect(field).to_have_value(url)
        expect(save).to_be_enabled()
        fail['save'] = False
        with page.expect_response(settings_put):
            save.click()
        expect(save).to_be_disabled()
        assert writes[-1] == {'url': url}
        page.reload(wait_until='domcontentloaded')
        expect(field).to_have_value(url)
        card.get_by_role('button', name='Clear', exact=True).click()
        expect(field).to_have_value('')
        assert config['url'] == url  # clearing an input still requires Save
        with page.expect_response(settings_put):
            save.click()
        expect(save).to_be_disabled()
        assert writes[-1] == {'url': ''}
        page.reload(wait_until='domcontentloaded')
        expect(field).to_be_enabled()
        expect(field).to_have_value('')
        expect(page.get_by_test_id('dnslog-settings')).to_be_attached()
        expect(page.locator('#dnslog-server')).to_have_value('https://dnslog.example')
        expect(page.locator('#dnslog-domain')).to_have_value('callbacks.example')
        assert not page.evaluate("JSON.stringify([localStorage, sessionStorage]).includes('src.example')")
        box = card.bounding_box()
        assert box['x'] >= 0 and box['x'] + box['width'] <= width + 1, box
        assert not errors, errors
        assert not unexpected, unexpected
        results.append({'width': width, 'passed': True, 'checks': 'load retry, failed save retention, exact URL round-trip, reload, clear/save, independent DNSLog card, no external requests, layout'})
        context.close()
    browser.close()
Path(os.environ.get('ARTEX_TEST_RESULTS', 'ssrf-browser-results.json')).write_text(json.dumps(results, indent=2))
print(json.dumps(results))
