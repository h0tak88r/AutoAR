"""Chromium checks against an isolated non-mock static build; all APIs are fixtures.
ARTEX_TEST_URL=http://127.0.0.1:18956/hunt python3 scripts/dreamer-facts-browser.py
"""
import json
import os
import re
from pathlib import Path
from urllib.parse import urlparse, parse_qs
from playwright.sync_api import expect, sync_playwright, Error

results = []
with sync_playwright() as p:
    browser = p.chromium.launch(channel='chromium', headless=True, args=['--no-sandbox'])
    for width in [375, 1440]:
        context = browser.new_context(viewport={'width': width, 'height': 900})
        context.add_init_script("localStorage.setItem('autoar_local_token','x.eyJzdWIiOiJmaXh0dXJlIn0.x');localStorage.setItem('artex.locale','en')")
        fail = {'load': True, 'hold': False}
        pending = []
        writes = []
        source = {'kind': 'activity', 'id': '9007199254740993', 'origin': 'worker#1', 'recorded_at': '2026-01-02T03:04:05Z', 'text': 'Report omitted 3 records. <img src=x onerror="window.dreamerXSS=true">'}
        batch = {'id': '20', 'origin': 'dreamer', 'created_at': '2026-01-03T03:04:05Z', 'sources': [source], 'proposals': [{'kind': 'candidate_fact', 'record_id': '9007199254740995', 'text': 'Three records were omitted.', 'evidence': [{'kind': 'activity', 'id': source['id'], 'quote': 'omitted 3 records'}]}]}

        def mock(route):
            u = urlparse(route.request.url)
            path = u.path.removeprefix('/hunt/api/')
            data = {}
            if route.request.method not in ['GET', 'HEAD']:
                writes.append(path)
            if path.endswith('/dreamer/candidates'):
                if path.startswith('tasks/2/'):
                    data = {'items': [], 'next_before': ''}
                elif fail['load']:
                    fail['load'] = False
                    route.fulfill(status=503, json={'error': 'fixture unavailable'})
                    return
                elif fail['hold']:
                    pending.append(route)
                    return
                elif parse_qs(u.query).get('before') == ['20']:
                    data = {'items': [], 'next_before': ''}
                else:
                    data = {'items': [batch], 'next_before': '20'}
            elif path in ['tasks/1', 'tasks/2']:
                data = {'id': path[-1], 'name': 'Memory fixture', 'description': 'Compare existing records', 'goal': 'Review records', 'status': 'paused', 'paused': True, 'created_at': '2026-01-01T00:00:00Z', 'created_unix': 1767225600, 'tokens': {'input_tokens': 0, 'output_tokens': 0, 'cache_read_tokens': 0, 'cache_write_tokens': 0}, 'findings': {'critical': 0, 'high': 0, 'medium': 0, 'low': 0}, 'llm_profile_ids': [], 'source_task_ids': [], 'company_ids': []}
            elif path == 'exploration/nodes':
                node = {'id': '9007199254740995', 'type': 'fact', 'origin': 'dreamer', 'priority': 0, 'state': 'confirmed', 'ts': '2026-01-03T03:04:05Z', 'payload': '{"summary":"Example note","provenance":"unverified"}'}
                data = {'items': [node], 'total': 1, 'page': 1, 'size': 20, 'edges': [], 'refs': {}, 'assets': {}}
            elif path.endswith('profiles') or path in ['tasks', 'agents', 'task-categories']:
                data = []
            elif 'pending-summary' in path:
                data = {'total': 0, 'agents': []}
            route.fulfill(status=200, json=data)

        context.route('**/api/**', mock)
        page = context.new_page()
        errors = []
        page.on('pageerror', lambda e: errors.append(str(e)))
        page.goto(os.environ.get('ARTEX_TEST_URL', 'http://127.0.0.1:18956/hunt') + '/function/tasks/detail/?id=1&tab=broadcast', wait_until='domcontentloaded')
        panel = page.get_by_test_id('dreamer-facts')
        expect(panel.get_by_text(re.compile(r'automatically adds .*existing candidates and hunt records in place'))).to_be_visible()
        expect(page.get_by_text('Unverified', exact=True).first).to_be_visible()
        expect(page.get_by_text('Confirmed', exact=True)).to_have_count(0)
        expect(panel.get_by_role('alert')).to_be_visible()
        panel.get_by_role('button', name='Reload', exact=True).click()
        expect(panel.get_by_text('Three records were omitted.', exact=False)).to_be_visible()
        panel.locator('summary').filter(has_text='Three records were omitted.').click()
        expect(panel.get_by_text('Node #9007199254740995', exact=True)).to_be_visible()
        expect(panel.get_by_text('Activity #9007199254740993 · worker#1', exact=True)).to_be_visible()
        expect(panel.get_by_text('omitted 3 records', exact=True)).to_be_visible()
        panel.get_by_text('Original excerpt', exact=True).click()
        expect(panel.get_by_text(source['text'], exact=True)).to_be_visible()
        assert not page.evaluate('Boolean(window.dreamerXSS)')
        assert panel.locator('img').count() == 0
        fail['load'] = True
        with page.expect_response(lambda r: '/dreamer/candidates?' in r.url and r.status == 503):
            page.get_by_role('button', name='Pause auto-refresh', exact=True).click()
        expect(panel.get_by_role('alert')).to_be_visible()
        expect(panel.get_by_text('Three records were omitted.', exact=False)).to_be_visible()
        expect(panel.get_by_text(source['text'], exact=True)).to_be_visible()
        with page.expect_response(lambda r: '/dreamer/candidates?' in r.url and r.status == 200):
            page.get_by_role('button', name='Resume auto-refresh', exact=True).click()
        expect(panel.get_by_role('alert')).to_have_count(0)
        expect(panel.get_by_text(source['text'], exact=True)).to_be_visible()
        box = panel.bounding_box()
        assert box['x'] >= 0 and box['x'] + box['width'] <= width + 1, box
        panel.get_by_role('button', name='Older candidates').click()
        expect(panel.get_by_text('No Dreamer candidates yet.')).to_be_visible()
        fail['hold'] = True
        with page.expect_request('**/tasks/1/dreamer/candidates?before='):
            panel.get_by_role('button', name='Reload', exact=True).click()
        expect(panel.get_by_text('Loading…', exact=True)).to_be_visible()
        assert len(pending) == 1
        page.evaluate("history.pushState(null, '', '/hunt/function/tasks/detail/?id=2&tab=broadcast')")
        expect(panel.get_by_text('No Dreamer candidates yet.')).to_be_visible()
        for route in pending:
            try:
                route.fulfill(status=200, json={'items': [batch], 'next_before': ''})
            except Error:
                pass  # The task switch aborts the old read.
        expect(panel.get_by_text('Three records were omitted.', exact=False)).to_have_count(0)
        assert not writes, writes
        assert not errors, errors
        results.append({'width': width, 'passed': True, 'checks': 'load retry, source identity/quote, escaped content, pause/resume preserves evidence on error, paging, task switch, no writes, layout'})
        context.close()
    browser.close()
Path(os.environ.get('ARTEX_TEST_RESULTS', 'dreamer-facts-browser-results.json')).write_text(json.dumps(results, indent=2))
print(json.dumps(results))
