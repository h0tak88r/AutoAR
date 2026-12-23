const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

// What makes a page heavy or broken in Safari and looks fine in Chromium.

const ui = (file) => fs.readFileSync(path.resolve(__dirname, '../../internal/api/ui', file), 'utf8');
const css = ui('styles.css');

/** The text between the braces that open after `head`. */
function block(head) {
  const start = css.indexOf(head);
  assert.ok(start >= 0, `styles.css has ${head}`);
  let depth = 0;
  for (let i = css.indexOf('{', start); i < css.length; i++) {
    if (css[i] === '{') depth++;
    if (css[i] === '}' && --depth === 0) return css.slice(css.indexOf('{', start) + 1, i);
  }
  throw new Error(`${head} is not closed`);
}

test('an animation without an end changes only opacity and transform', () => {
  // Safari draws the page again for each step of anything else: a glowing dot in the
  // sidebar cost a whole core on the Domains page. The two shimmers go away with the
  // loading they stand for.
  const loading = new Set(['skeleton-shimmer', 't-shimmer']);
  const names = [...css.matchAll(/animation:\s*([\w-]+)[^;}]*\binfinite\b/g)].map((m) => m[1]);
  assert.ok(names.includes('statusPulse'), 'the dot of the sidebar is among them');
  for (const name of new Set(names)) {
    if (loading.has(name)) continue;
    const props = [...block(`@keyframes ${name} `).matchAll(/([a-z-]+)\s*:/g)].map((m) => m[1]);
    assert.deepEqual(props.filter((p) => p !== 'opacity' && p !== 'transform'), [], `${name} repaints the page`);
  }
});

test('the cards of Keyhacks blur nothing behind them', () => {
  // 867 cards with a blur each were 8,310 layers and up to 2.7 GB in Safari.
  assert.doesNotMatch(block('.keyhack-card {'), /backdrop-filter/);
});

test('the cards of the launch dialog come in without a blur', () => {
  // 3 of the 30 cards stayed blurred in Safari after the animation had ended.
  assert.doesNotMatch(block('@keyframes wiz-card-in '), /filter/);
});

test('hidden labels stay inside their table', () => {
  // .cv-sr is absolute. Without a parent that is positioned it counts for the size of
  // the document, and the whole page scrolls next to the table's own scrollbar.
  assert.match(block('.cv-sr {'), /position: absolute/);
  for (const parent of ['.eg-scroll {', '.eg-schip {', '.eg-pri {']) {
    assert.match(block(`\n${parent}`), /position: relative/, parent);
  }
});

test('an empty date of the Traffic filter does not look like a set one', () => {
  // Safari writes the time of day into an empty date field, in a darker colour than a set value has.
  const page = fs.readFileSync(path.resolve(__dirname, '../../artex/web/src/app/(main)/function/traffic/page.tsx'), 'utf8');
  const fields = page.split('<Input').map((p) => p.slice(0, p.indexOf('/>'))).filter((p) => p.includes('type="datetime-local"'));
  assert.equal(fields.length, 2);
  for (const field of fields) {
    const value = field.match(/value=\{([\w.]+)\}/)[1];
    assert.ok(field.includes(`${value} ? "text-foreground" : "text-muted-foreground/70"`), `${value} is pale while it is empty`);
  }
});

test('the skills and the tools of an agent stay inside the page', () => {
  // A column without a width grows with its longest line: the rows of the skills were 3,190 pixels wide.
  const page = fs.readFileSync(path.resolve(__dirname, '../../artex/web/src/components/agent-editor.tsx'), 'utf8');
  for (const tab of ['skill', 'tools']) {
    const start = page.indexOf(`<TabsContent value="${tab}"`);
    const list = page.slice(start, page.indexOf('</TabsContent>', start));
    assert.match(list, /className="grid grid-cols-1 gap-2"/, tab);
    assert.doesNotMatch(list, /className="grid gap-2"/, tab);
  }
});

test('Copy all on Assets hands the list to the clipboard before it has loaded', async () => {
  // Safari refuses what a page writes long after the click: 41,000 names load for a while.
  const events = [], toasts = [];
  const clipboard = {
    writeText: async () => { throw new Error('NotAllowedError'); },
    write: async ([item]) => { events.push('handed over'); events.push(await (await item['text/plain']).text()); },
  };
  const window = { API: '', state: { view: 'assets' }, buildAuthHeaders: async () => ({}), showToast: (...args) => toasts.push(args) };
  const parts = {};
  const part = (id) => (parts[id] ||= { dataset: {}, on: {}, value: '', addEventListener(type, fn) { this.on[type] = fn; }, querySelector: () => part('any'), classList: { contains: () => true, add() {}, remove() {}, toggle() {} }, setAttribute() {}, removeAttribute() {}, scrollTo() {} });
  let text = 'a.example.com\nb.example.com\n';
  const context = vm.createContext({
    window, navigator: { clipboard }, ClipboardItem: function (data) { return data; }, Blob, console, URLSearchParams, setTimeout, clearTimeout,
    document: { getElementById: part, addEventListener() {} }, location: { pathname: '/assets', search: '' }, history: { replaceState() {} }, localStorage: { getItem: () => null, setItem() {} },
    fetch: async () => { await new Promise((done) => setTimeout(done, 5)); events.push('loaded'); return text === null ? { ok: false, status: 500, json: async () => ({}) } : { ok: true, text: async () => text }; },
  });
  for (const f of ['clipboard-utils.js', 'html-escape.js', 'ui-helpers.js', 'assets.js']) vm.runInContext(ui(`pages/${f}`), context);
  Object.assign(window, { esc: String, uiIcon: () => '', copyToClipboard: window.ClipboardUtilsPage.copyToClipboard, apiFetch: async () => ({ total: 2, items: [] }) });
  await window.loadAssetsPage();
  part('as-actions').on.toggle();
  const copy = async () => {
    part('view-assets').on.click({ target: { closest: (sel) => (sel === '[data-as]' ? { dataset: { as: 'copy' } } : null) } });
    await new Promise((done) => setTimeout(done, 20));
  };
  await copy();
  assert.deepEqual(events, ['handed over', 'loaded', 'a.example.com\nb.example.com\n']);
  assert.deepEqual(toasts.map((t) => t[0]), ['success']);
  text = null;
  await copy();
  assert.deepEqual(toasts.at(-1), ['error', 'Not copied', 'HTTP 500']);
});
