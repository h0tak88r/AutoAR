"""Run with Playwright/Chromium against an isolated NEXT_PUBLIC_MOCK=1 build.
ARTEX_TEST_URL=http://127.0.0.1:18944/hunt python3 scripts/drawer-layout-browser.py
"""
import json
import os
from pathlib import Path
from playwright.sync_api import expect, sync_playwright

base = os.environ.get('ARTEX_TEST_URL', 'http://127.0.0.1:18944/hunt')
results = []
with sync_playwright() as p:
    browser = p.chromium.launch(channel='chromium', headless=True, args=['--no-sandbox'])
    for width in ([int(os.environ['ARTEX_TEST_WIDTH'])] if os.environ.get('ARTEX_TEST_WIDTH') else [375, 768, 1440]):
        for path, trigger in [('/system/llm', 'Create'), ('/system/tools?tab=custom', 'Create custom tool'),
                              ('/system/tools', None), ('/system/agents', None)]:
            context = browser.new_context(viewport={'width': width, 'height': 900}, has_touch=width == 375)
            page = context.new_page()
            try:
                page.goto(base + path, wait_until='domcontentloaded', timeout=120000)
                if trigger:
                    page.get_by_role('button', name=trigger, exact=True).click()
                else:
                    page.locator('button.flex-col.text-left').first.click()
                sheet = page.locator('[data-slot=sheet-content]')
                expect(sheet).to_be_visible()
                page.wait_for_function("""() => {
                    const r = document.querySelector('[data-slot=sheet-content]').getBoundingClientRect();
                    return r.x >= -1 && r.right <= innerWidth + 1;
                }""", timeout=2000)
                box = sheet.bounding_box()
                assert box['width'] >= min(350, width - 1), box
                if width == 375:
                    sheet.get_by_role('button', name='Close', exact=True).last.tap()
                else:
                    sheet.get_by_role('button', name='Close', exact=True).last.click()
                expect(sheet).to_have_count(0)
                results.append({'width': width, 'path': path, 'passed': True})
            except Exception as error:
                results.append({'width': width, 'path': path, 'passed': False, 'error': str(error)[:1200]})
            finally:
                context.close()
            print(json.dumps(results[-1]), flush=True)
    browser.close()
Path(os.environ.get('ARTEX_TEST_RESULTS', 'drawer-layout-results.json')).write_text(json.dumps(results, indent=2))
assert all(row['passed'] for row in results), 'drawer layout regressions failed'
