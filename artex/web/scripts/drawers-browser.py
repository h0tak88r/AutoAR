"""Run against an isolated NEXT_PUBLIC_MOCK=1 server; never a production API.
ARTEX_TEST_URL=http://127.0.0.1:18943/hunt python3 scripts/drawers-browser.py
Requires Playwright + Chromium. Drafts intentionally last only while the page is mounted.
"""
import json
import os
import re
from pathlib import Path
from playwright.sync_api import expect, sync_playwright

base = os.environ.get('ARTEX_TEST_URL', 'http://127.0.0.1:18943/hunt')
results = []
cases = [
    ('/system/llm', 'Create'),
    ('/system/mcp', 'Add MCP'),
    ('/system/notify', 'Add channel'),
    ('/system/intercept/rules', 'Create rule'),
    ('/system/intercept/assets', 'Create rule'),
    ('/function/assets', 'Add company'),
    ('/system/tools?tab=custom', 'Create custom tool'),
    ('/system/skills', 'Create skill'),
    ('/function/tasks', 'New hunt'),
]
with sync_playwright() as p:
    browser = p.chromium.launch(channel='chromium', headless=True, args=['--no-sandbox'])
    def run(name, fn, mobile=False):
        if os.environ.get('ARTEX_TEST_FILTER') and os.environ['ARTEX_TEST_FILTER'] not in name:
            return
        context = browser.new_context(viewport={'width': 375 if mobile else 1440, 'height': 900},
                                      has_touch=mobile, locale='en-US')
        page = context.new_page()
        page.set_default_timeout(30000)
        errors = []
        page.on('pageerror', lambda error: errors.append(str(error)))
        try:
            fn(page)
            assert not errors, errors
            results.append({'name': name, 'passed': True})
        except Exception as error:
            results.append({'name': name, 'passed': False, 'error': str(error)[:1500]})
        finally:
            context.close()
        print(json.dumps(results[-1]), flush=True)

    def open_sheet(page, path, trigger):
        page.goto(base + path, wait_until='domcontentloaded', timeout=120000)
        page.get_by_role('button', name=trigger, exact=True).first.click()
        sheet = page.locator('[data-slot=sheet-content]')
        expect(sheet).to_be_visible()
        return sheet

    def draft(page, path, trigger):
        sheet = open_sheet(page, path, trigger)
        field = sheet.locator('#name') if path == '/function/tasks' else sheet.locator('input:not([type=hidden]):not([type=checkbox])').first
        field.fill('unfinished-draft')
        # The gap belongs to the sheet, not to the input.
        box = field.bounding_box()
        page.mouse.click(box['x'] - 5, box['y'] + box['height'] / 2)
        expect(field).to_have_value('unfinished-draft')
        sheet.get_by_role('button', name='Close', exact=True).last.click()
        expect(sheet).to_have_count(0)
        page.get_by_role('button', name=trigger, exact=True).first.click()
        expect(field).to_have_value('unfinished-draft')
        page.keyboard.press('Escape')
        expect(sheet).to_have_count(0)
        page.get_by_role('button', name=trigger, exact=True).first.click()
        expect(field).to_have_value('unfinished-draft')

    for path, trigger in cases:
        run(path + ' draft + internal whitespace + close/Escape', lambda page, path=path, trigger=trigger: draft(page, path, trigger))

    def popup(page):
        sheet = open_sheet(page, '/system/llm', 'Create')
        field = page.locator('#p-name')
        field.fill('keep')
        sheet.locator('[data-slot=select-trigger]').first.click()
        expect(page.get_by_role('listbox')).to_be_visible()
        # Radix installs its document outside-pointer listener after the opening event.
        page.get_by_role('listbox').evaluate("async el => { await Promise.all(el.getAnimations().map(a => a.finished)); await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r))); }")
        box = field.bounding_box()
        page.mouse.click(box['x'] - 8, box['y'] + 15)
        expect(page.get_by_role('listbox')).to_have_count(0)
        field.fill('still interactive')
        sheet.locator('[data-slot=select-trigger]').first.click()
        page.get_by_role('option', name='OpenAI (Chat Completions)', exact=True).click()
        field.fill('selection preserved the sheet')
        # A deliberate click outside the sheet must still dismiss it.
        page.mouse.click(5, 450)
        expect(sheet).to_have_count(0)
    run('LLM dropdown, blank click, selection and deliberate backdrop close', popup)

    def profile_advanced(page):
        sheet = open_sheet(page, '/system/llm', 'Create')
        advanced = sheet.get_by_role('button', name='Advanced settings', exact=True)
        expect(advanced).to_have_attribute('aria-expanded', 'false')
        expect(sheet.locator('input:visible, textarea:visible')).to_have_count(4)
        expect(sheet.get_by_role('combobox')).to_have_count(1)
        expect(sheet.get_by_role('switch')).to_have_count(0)
        for field in ['p-name', 'p-model', 'p-base-url', 'p-api-key']:
            expect(sheet.locator('#' + field)).to_be_visible()
        expect(sheet.get_by_role('button', name='Test connection')).to_be_visible()
        expect(sheet.get_by_role('button', name='Create')).to_be_visible()
        expect(sheet.locator('#p-proxy')).to_be_hidden()
        advanced.press('Enter')
        expect(advanced).to_have_attribute('aria-expanded', 'true')
        sheet.locator('#p-proxy').fill('http://proxy.example.test')
        sheet.locator('#pf-connect-n').fill('0')
        advanced.press('Space')
        expect(sheet.locator('#pf-connect-n')).to_be_hidden()
        sheet.get_by_role('combobox', name='Format').click()
        page.get_by_role('option', name='OpenAI (Responses API)', exact=True).click()
        expect(sheet.locator('#p-extra-body')).to_be_hidden()
        advanced.click()
        expect(sheet.locator('#p-proxy')).to_have_value('http://proxy.example.test')
        expect(sheet.locator('#pf-connect-n')).to_have_value('0')
        expect(sheet.locator('#p-extra-body')).to_be_visible()
        expect(sheet.locator('#p-custom-headers')).to_have_count(0)
        sheet.locator('#p-extra-body').fill('[]')
        advanced.click()
        sheet.get_by_role('button', name='Test connection').click()
        expect(page.get_by_text('Extra arguments must be a JSON object', exact=True)).to_be_visible()
        advanced.click()
        expect(sheet.locator('#p-extra-body')).to_have_value('[]')
        sheet.get_by_role('combobox', name='Format').click()
        page.get_by_role('option', name='Bedrock gateway', exact=True).click()
        expect(sheet.locator('#p-extra-body')).to_have_count(0)
        expect(sheet.locator('#p-custom-headers')).to_be_visible()
    run('LLM advanced settings preserve inputs and follow the format', profile_advanced, mobile=True)

    def model_catalog(page):
        sheet = open_sheet(page, '/system/llm', 'Create')
        catalog = sheet.get_by_role('button', name='Catalog', exact=True)
        catalog.click()
        expect(page.get_by_role('option')).to_have_count(15)
        search = page.get_by_placeholder('Search 15 models…')
        search.fill('codex')
        search.press('Enter')
        expect(sheet.locator('#p-model')).to_have_value('gpt-5.3-codex')
        expect(sheet.locator('#p-format')).to_have_text('OpenAI (Responses API)')
        expect(sheet.get_by_text('Context: 400K', exact=False)).to_be_visible()
        catalog.click()
        page.get_by_role('option', name=re.compile('DeepSeek V4 Pro')).click()
        expect(sheet.locator('#p-model')).to_have_value('deepseek-v4-pro')
        expect(sheet.locator('#p-format')).to_have_text('Custom OpenAI-compatible')
        expect(sheet.locator('#p-base-url')).to_have_value('')
        expect(sheet.locator('#p-api-key')).to_have_value('')
        expect(sheet.get_by_role('button', name='Use https://api.deepseek.com/v1')).to_be_visible()
        sheet.get_by_role('button', name='Test connection').click()
        expect(page.get_by_text('A custom endpoint needs a base URL')).to_be_visible()
        advanced = sheet.get_by_role('button', name='Advanced settings', exact=True)
        advanced.click()
        expect(sheet.locator('#p-cw')).to_have_value('1000')
        sheet.locator('#p-cw').fill('96')
        advanced.click()
        catalog.click()
        page.get_by_role('option', name=re.compile('Kimi K3')).click()
        expect(sheet.get_by_text('Context: 96K', exact=False)).to_be_visible()
        sheet.get_by_role('button', name='Use 1M (Catalog)').click()
        sheet.get_by_role('button', name='Use https://api.moonshot.ai/v1').click()
        expect(sheet.locator('#p-base-url')).to_have_value('https://api.moonshot.ai/v1')
        expect(sheet.get_by_role('button', name='Use https://api.moonshot.ai/v1')).to_have_count(0)
        advanced.click()
        expect(sheet.locator('#p-cw')).to_have_value('1000')
        sheet.locator('#p-model').fill('custom-model')
        expect(sheet.locator('#p-cw')).to_have_value('0')
    run('LLM model catalog before credentials and manual context', model_catalog, mobile=True)

    def create_clear(page):
        sheet = open_sheet(page, '/system/llm', 'Create')
        page.locator('#p-name').fill('draft-clear')
        # Invalid submission must not lose the form.
        sheet.get_by_role('button', name='Create', exact=True).click()
        expect(page.locator('#p-name')).to_have_value('draft-clear')
        page.locator('#p-model').fill('test-model')
        sheet.get_by_role('button', name='Create', exact=True).click()
        expect(sheet).to_have_count(0)
        page.get_by_role('button', name='Create', exact=True).click()
        expect(page.locator('#p-name')).to_have_value('')
    run('LLM validation retains draft; successful create clears it', create_clear)
    def edit_isolation(page):
        sheet = open_sheet(page, '/system/llm', 'Create')
        page.locator('#p-name').fill('new draft')
        page.locator('#p-api-key').fill('draft-secret-not-for-storage')
        advanced = sheet.get_by_role('button', name='Advanced settings', exact=True)
        advanced.click()
        sheet.locator('#p-rpm').fill('42')
        sheet.get_by_role('button', name='Close', exact=True).last.click()
        expect(sheet).to_have_count(0)
        page.locator('[data-slot=card][role=button]').first.click()
        expect(advanced).to_have_attribute('aria-expanded', 'false')
        expect(sheet.locator('#p-api-key')).to_have_value('')
        expect(sheet.locator('#p-api-key')).to_have_attribute('placeholder', re.compile(r'^Set \(.+\); leave empty to keep it$'))
        advanced.click()
        expect(sheet.locator('#p-rpm')).not_to_have_value('42')
        expect(page.locator('#p-name')).not_to_have_value('new draft')
        page.locator('#p-name').fill('unsaved edit')
        sheet.get_by_role('button', name='Close', exact=True).last.click()
        expect(sheet).to_have_count(0)
        page.get_by_role('button', name='Create', exact=True).click()
        expect(page.locator('#p-name')).to_have_value('new draft')
        expect(page.locator('#p-api-key')).to_have_value('draft-secret-not-for-storage')
        expect(advanced).to_have_attribute('aria-expanded', 'false')
        advanced.click()
        expect(sheet.locator('#p-rpm')).to_have_value('42')
        assert not page.evaluate("JSON.stringify([localStorage, sessionStorage]).includes('draft-secret-not-for-storage')")
    run('LLM new draft survives editing another record; secrets stay in memory', edit_isolation)

    def categories(page):
        sheet = open_sheet(page, '/function/tasks', 'Category management')
        sheet.get_by_role('button', name='New category', exact=True).click()
        page.locator('#task-category-name').fill('draft-category')
        sheet.get_by_role('button', name='Close', exact=True).last.click()
        expect(sheet).to_have_count(0)
        page.get_by_role('button', name='Category management', exact=True).click()
        expect(page.locator('#task-category-name')).to_have_value('draft-category')
    run('category management resumes new draft', categories)

    def templates(page):
        open_sheet(page, '/function/tasks', 'New hunt')
        page.get_by_role('button', name='Manage templates', exact=True).click()
        sheets = page.locator('[data-slot=sheet-content]')
        manager = sheets.last
        manager.get_by_role('button', name='Create template', exact=True).first.click()
        page.locator('#task-template-name').fill('draft-template')
        manager.get_by_role('button', name='Close', exact=True).first.click()
        expect(sheets).to_have_count(1)
        page.get_by_role('button', name='Manage templates', exact=True).click()
        expect(page.locator('#task-template-name')).to_have_value('draft-template')
        manager.get_by_role('button', name='Close', exact=True).last.click()
        expect(sheets).to_have_count(1)
        # The forwarded content ref must still mount Base UI popups inside the task sheet.
        page.locator('#task-template-picker').click()
        expect(page.locator('[data-slot=combobox-content]').last).to_be_visible()
        page.keyboard.press('Escape')
        expect(page.locator('[data-slot=combobox-content]')).to_have_count(0)
        expect(sheets).to_have_attribute('data-state', 'open')
        page.locator('#name').fill('parent remains usable')
        page.keyboard.press('Escape')
        expect(sheets).to_have_count(0)
        page.get_by_role('button', name='New hunt', exact=True).click()
        page.get_by_role('button', name='Manage templates', exact=True).click()
        expect(page.locator('#task-template-name')).to_have_value('draft-template')
    run('nested template draft, parent lifetime and forwarded combobox ref', templates)
    def empty_and_seed(page):
        open_sheet(page, '/function/tasks', 'New hunt')
        page.get_by_role('button', name='Manage templates', exact=True).click()
        sheets = page.locator('[data-slot=sheet-content]')
        manager = sheets.last
        expect(page.locator('#task-template-name')).not_to_have_value('')
        original = page.locator('#task-template-name').input_value()
        manager.get_by_role('button', name='Create template', exact=True).first.click()
        manager.get_by_role('button', name='Close', exact=True).last.click()
        page.get_by_role('button', name='Manage templates', exact=True).click()
        expect(page.locator('#task-template-name')).to_have_value(original)
        manager.get_by_role('button', name='Create template', exact=True).first.click()
        page.locator('#task-template-name').fill('keep-normal-draft')
        manager.get_by_role('button', name='Close', exact=True).last.click()
        page.locator('#description').fill('seed description')
        page.locator('#goal').fill('seed goal')
        page.get_by_role('button', name='Save as template', exact=True).click()
        manager.get_by_role('button', name='Close', exact=True).last.click()
        page.get_by_role('button', name='Manage templates', exact=True).click()
        expect(page.locator('#task-template-name')).to_have_value('keep-normal-draft')
        manager.get_by_role('button', name='Close', exact=True).last.click()
        page.get_by_role('button', name='Save as template', exact=True).click()
        page.locator('#task-template-name').fill('keep-seed-draft')
        manager.get_by_role('button', name='Close', exact=True).last.click()
        expect(sheets).to_have_count(1)
        sheets.last.get_by_role('button', name='Close', exact=True).last.click()
        expect(sheets).to_have_count(0)
        page.get_by_role('button', name='New hunt', exact=True).click()
        page.get_by_role('button', name='Save as template', exact=True).click()
        expect(page.locator('#task-template-name')).to_have_value('keep-seed-draft')
        manager.get_by_role('button', name='Close', exact=True).last.click()
        page.get_by_role('button', name='Manage templates', exact=True).click()
        expect(page.locator('#task-template-name')).to_have_value('keep-normal-draft')
    run('empty template and abandoned seed preserve normal draft', empty_and_seed)

    def pending_save(page, origin):
        open_sheet(page, '/function/tasks', 'New hunt')
        page.locator('#description').fill('seed description')
        page.locator('#goal').fill('seed goal')
        page.get_by_role('button', name='Manage templates', exact=True).click()
        manager = page.locator('[data-slot=sheet-content]').last
        manager.get_by_role('button', name='Create template', exact=True).first.click()
        page.locator('#task-template-name').fill('normal draft')
        page.locator('#task-template-description').fill('normal description')
        page.locator('#task-template-goal').fill('normal goal')
        if origin != 'normal':
            manager.get_by_role('button', name='Close', exact=True).last.click()
            page.get_by_role('button', name='Save as template', exact=True).click()
            page.locator('#task-template-name').fill('saved seed')
        # Hold the mock handler's next 120 ms response, without delaying UI animations.
        page.evaluate("""() => {
            const schedule = window.setTimeout.bind(window);
            window.setTimeout = (fn, ms, ...args) => {
                if (ms === 120) {
                    window.setTimeout = schedule;
                    window.releaseMockSave = () => fn(...args);
                    return 0;
                }
                return schedule(fn, ms, ...args);
            };
        }""")
        manager.get_by_role('button', name='Create template', exact=True).last.click()
        page.wait_for_function('typeof window.releaseMockSave === "function"')
        if origin == 'seed':
            manager.get_by_role('button', name='Create template', exact=True).first.click()
            expected = 'normal draft'
        elif origin == 'normal':
            manager.get_by_role('button', name='Close', exact=True).last.click()
            page.get_by_role('button', name='Save as template', exact=True).click()
            page.locator('#task-template-name').fill('new seed')
            expected = 'new seed'
        else:
            page.locator('#task-template-name').fill('newer seed edit')
            expected = 'newer seed edit'
        # Stash the newer form while the old request is pending.
        manager.get_by_role('button', name='Close', exact=True).last.click()
        page.evaluate('window.releaseMockSave()')
        expect(page.get_by_text('Template created', exact=True)).to_be_visible()
        page.get_by_role('button', name='Manage templates' if origin == 'seed' else 'Save as template', exact=True).click()
        expect(page.locator('#task-template-name')).to_have_value(expected)
        if origin == 'seed':
            manager.get_by_role('button', name='Close', exact=True).last.click()
            page.get_by_role('button', name='Save as template', exact=True).click()
            expect(page.locator('#task-template-name')).to_have_value('')

    for origin in ['seed', 'normal', 'edited_seed']:
        run('pending template save preserves ' + origin + ' draft identity', lambda page, origin=origin: pending_save(page, origin))

    def cleared_category(page):
        sheet = open_sheet(page, '/function/tasks', 'Category management')
        # Select a loaded fixture category before testing a new/cleared draft.
        sheet.get_by_text('External assessment', exact=True).click()
        expect(page.locator('#task-category-name')).not_to_have_value('')
        original = page.locator('#task-category-name').input_value()
        sheet.get_by_role('button', name='New category', exact=True).click()
        page.locator('#task-category-name').fill('temporary')
        page.locator('#task-category-name').fill('')
        sheet.get_by_role('button', name='Close', exact=True).last.click()
        page.get_by_role('button', name='Category management', exact=True).click()
        expect(page.locator('#task-category-name')).to_have_value(original)
    run('cleared category restores default selection', cleared_category)
    for path, trigger in [('/function/assets','Add company'),('/system/intercept/rules','Create rule'),('/system/intercept/assets','Create rule')]:
        def canceled(page, path=path, trigger=trigger):
            sheet = open_sheet(page,path,trigger)
            field = sheet.locator('input:not([type=hidden]):not([type=checkbox])').first
            field.fill('discard-me')
            sheet.get_by_role('button',name='Cancel',exact=True).click()
            page.get_by_role('button',name=trigger,exact=True).first.click()
            expect(field).to_have_value('')
        run(path+' explicit cancel clears draft',canceled)
    browser.close()

Path(os.environ.get('ARTEX_TEST_RESULTS', '/tmp/artex-drawers-browser-results.json')).write_text(json.dumps(results, indent=2))
assert all(row['passed'] for row in results), 'drawer regressions failed'
