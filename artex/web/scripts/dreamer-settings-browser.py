"""Run against a static build at ARTEX_TEST_URL. All HTTP APIs use fixtures."""
import json
import os
import re
from contextlib import suppress
from pathlib import Path
from urllib.parse import urlparse
from playwright.sync_api import Error, expect, sync_playwright

results = []
with sync_playwright() as p:
    browser = p.chromium.launch(channel='chromium', headless=True, args=['--no-sandbox'])
    for width in [375, 1440]:
        context = browser.new_context(viewport={'width': width, 'height': 900})
        context.add_init_script("localStorage.setItem('autoar_local_token','x.eyJzdWIiOiJmaXh0dXJlIn0.x');localStorage.setItem('artex.locale','en')")
        replies, writes, pending, errors = [503], [], [], []

        def mock(route):
            path = urlparse(route.request.url).path.removeprefix('/hunt/api/')
            data = {}
            if route.request.method not in ['GET', 'HEAD']:
                assert path == 'tasks/1/dreamer/settings' and route.request.method == 'PUT', path
                body = route.request.post_data_json
                assert type(body.get('enabled')) is bool and set(body) == {'enabled', 'revision'}, body
                writes.append((body['enabled'], body['revision']))
            if path == 'tasks/1/dreamer/settings':
                reply = replies.pop(0)
                if reply == 'hold':
                    pending.append(route)
                    return
                if isinstance(reply, int):
                    return route.fulfill(status=reply, json={'error': 'fixture'})
                enabled, revision = reply
                data = {'enabled': enabled, 'revision': revision, 'passes_today': 2, 'input_tokens': 11, 'output_tokens': 13}
            elif path == 'tasks/2/dreamer/settings':
                data = {'enabled': False, 'revision': '0'}
            elif path in ['tasks/1', 'tasks/2']:
                data = {'id': path[-1], 'name': 'Memory fixture', 'status': 'paused', 'paused': True,
                        'tokens': {}, 'findings': {}, 'llm_profile_ids': [], 'source_task_ids': [], 'company_ids': []}
            elif path == 'exploration/graph':
                node = {'id': '42', 'type': 'fact', 'origin': 'dreamer', 'state': 'confirmed', 'priority': 5,
                        'ts': '2026-01-01T00:00:00Z', 'payload': '{"summary":"Example note","provenance":"unverified"}'}
                data = {'nodes': [node], 'edges': []}
            elif path.endswith('profiles') or path in ['tasks', 'agents', 'task-categories']:
                data = []
            elif 'pending-summary' in path:
                data = {'total': 0, 'agents': []}
            route.fulfill(status=200, json=data)

        context.route('**/api/**', mock)
        page = context.new_page()
        page.on('pageerror', lambda e: errors.append(str(e)))
        detail = os.environ.get('ARTEX_TEST_URL', 'http://127.0.0.1:18956/hunt') + '/function/tasks/detail/?id=1&tab='
        page.goto(detail + 'dreamer', wait_until='domcontentloaded')
        panel = page.get_by_test_id('dreamer-settings')
        toggle = panel.get_by_role('switch', name='Enable Dreamer for this hunt')
        save = panel.get_by_role('button', name='Save', exact=True)
        reload = panel.get_by_role('button', name='Reload', exact=True)
        status = panel.get_by_test_id('dreamer-saved-status')
        alert = panel.get_by_role('alert')

        def unavailable():
            expect(alert).to_have_text('Could not load Dreamer settings. Reload to retry.')
            expect(status).to_have_count(0)
            expect(toggle).to_be_disabled()
            expect(save).to_be_disabled()

        def saved(label, *, draft=None):
            expect(status.get_by_text(label, exact=True)).to_be_visible()
            expect(toggle).to_be_enabled()
            expect(toggle).to_be_checked(checked=label == 'Enabled' if draft is None else draft)
            expect(save).to_be_enabled(enabled=draft is not None)

        def click(button, *responses, expected=None):
            assert not replies, replies
            replies.extend(responses)
            button.click()
            if expected:
                saved(expected)

        unavailable()
        click(reload, (False, '0'), expected='Disabled')
        expect(toggle).to_have_accessible_description(re.compile(r'without further approval.*facts and intents remain'))
        expect(status).to_contain_text('Dreamer tokens: 11 input / 13 output')
        assert not writes

        # The same save error can mean a rejected write or a lost response.
        toggle.click()
        click(save, 503, (False, '0'))
        expect(alert).to_have_text('Could not save Dreamer settings. Your change is still here.')
        saved('Disabled', draft=True)
        click(save, 503, (True, '1'), expected='Enabled')
        expect(alert).to_have_count(0)
        toggle.click()
        expect(save).to_be_enabled()
        toggle.click()
        expect(save).to_be_disabled()

        click(reload, 503)
        unavailable()
        click(reload, (True, '1'), expected='Enabled')
        toggle.click()
        click(save, 503, 503)
        unavailable()
        click(reload, (False, '2'), expected='Disabled')

        box = panel.bounding_box()
        assert box['x'] >= 0 and box['x'] + box['width'] <= width + 1, box
        expect(panel.get_by_role('link', name='View Dreamer candidates')).to_have_attribute('href', '/hunt/function/tasks/detail/?id=1&tab=broadcast')

        toggle.click()
        click(save, 409, (False, '4'), expected='Disabled')
        expect(alert).to_have_text('Dreamer settings changed elsewhere. Review the current setting before saving again.')
        toggle.click()
        click(save, (True, '5'), expected='Enabled')
        expect(alert).to_have_count(0)
        toggle.click()
        click(save, (False, '6'), expected='Disabled')

        # A late save for the first task must not enable the second one.
        toggle.click()
        with page.expect_request('**/tasks/1/dreamer/settings'):
            click(save, 'hold')
        expect(toggle).to_be_disabled()
        expect(reload).to_be_disabled()
        assert len(pending) == 1 and not replies
        page.evaluate("history.pushState(null, '', '/hunt/function/tasks/detail/?id=2&tab=dreamer')")
        saved('Disabled')
        with suppress(Error):  # Navigation may already have aborted the request.
            pending[0].fulfill(json={'enabled': True, 'revision': '7'})
        saved('Disabled')
        assert writes == [(True, '0'), (True, '0'), (False, '1'), (True, '2'),
                          (True, '4'), (False, '5'), (True, '6')], writes

        page.goto(detail + 'graph')
        page.get_by_text('Example note', exact=True).click()
        dialog = page.get_by_role('dialog')
        expect(dialog.get_by_text('Unverified', exact=True)).to_be_visible()
        expect(dialog.get_by_text('confirmed', exact=True)).to_have_count(0)
        assert not errors, errors
        results.append({'width': width, 'passed': True, 'checks': 'settings, save recovery, revisions, task switch, graph status, layout'})
        context.close()
    browser.close()
Path(os.environ.get('ARTEX_TEST_RESULTS', 'dreamer-settings-browser-results.json')).write_text(json.dumps(results, indent=2))
print(json.dumps(results))
