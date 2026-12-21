const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

// Motion polish via transitions.dev's free CSS transitions (v5.94.0). These
// tests assert the transition CSS is present with its licence note and its
// reduced-motion guards, that the subset is wired to the real elements, and
// that the number-counter JS builds the "subtle change" slot markup.

const repoRoot = path.resolve(__dirname, '../..');
const read = (rel) => fs.readFileSync(path.join(repoRoot, rel), 'utf8');

test('styles.css carries the transitions.dev attribution and the applied selectors', () => {
  const css = read('internal/api/ui/styles.css');
  assert.match(css, /Motion via transitions\.dev \(free tier\) — https:\/\/transitions\.dev/,
    'the licence attribution comment is kept at the top of the motion block');
  // Each applied transition lands on a real selector.
  for (const sel of [
    '.ui-confirm, .ff-dialog',      // 06 modal
    '.notif-panel {',               // 05 dropdown
    '.t-shimmer',                   // 15 shimmer text
    '.toast.t-toast',               // 22 toast
    '.t-subtle-number',             // 36 number subtle change
    '.btn:not(:disabled):active',   // 39 press
    '.btn:focus-visible',           // 41 focus ring
    '.tri-drawer { animation: t-sheet-in-right', // 44 drawer / sheet
  ]) {
    assert.ok(css.includes(sel), `motion selector present: ${sel}`);
  }
  // The old slide-from-right toast keyframe is gone (superseded by .t-toast).
  assert.ok(!css.includes('@keyframes toastIn'), 'legacy toastIn keyframe removed');
});

test('every new transition keeps a prefers-reduced-motion guard', () => {
  const css = read('internal/api/ui/styles.css');
  for (const guarded of [
    '.ui-confirm-overlay, .ff-overlay, .ui-confirm, .ff-dialog { animation: none !important; }',
    '.notif-panel { animation: none !important; }',
    '.t-shimmer::before { animation: none !important; }',
    '.toast.t-toast { transition: none !important; }',
    '.t-subtle-number .t-subtle-new { animation: none !important; }',
    '.tri-overlay, .tri-drawer { animation: none !important; }',
  ]) {
    assert.ok(css.includes(guarded), `reduced-motion guard present: ${guarded}`);
  }
});

test('colour-bearing motion tokens reference theme variables, not hardcoded colours', () => {
  const css = read('internal/api/ui/styles.css');
  assert.match(css, /--shimmer-base:\s*var\(--text-muted\)/);
  assert.match(css, /--shimmer-highlight:\s*var\(--text-primary\)/);
  assert.match(css, /--focus-ring-color:\s*var\(--accent-cyan\)/);
});

test('showToast adds the t-toast class and toggles .is-open', () => {
  const src = read('internal/api/ui/pages/ui-helpers.js');
  assert.match(src, /el\.className = `toast t-toast \$\{type\}`/);
  assert.match(src, /classList\.add\('is-open'\)/);
  assert.match(src, /classList\.remove\('is-open'\)/);
});

test('loading labels are wired to the shimmer with a matching data-text', () => {
  const findings = read('internal/api/ui/pages/findings.js');
  assert.ok(findings.includes('<span class="t-shimmer" data-text="Loading…">Loading…</span>'));
  const programs = read('internal/api/ui/pages/programs.js');
  assert.ok(programs.includes('<span class="t-shimmer" data-text="Loading policy…">Loading policy…</span>'));
});

// ── OverviewPage.animateCount builds the subtle-change slot markup ────────────
function makeEl() {
  return {
    dataset: {},
    className: '',
    style: { _p: {}, setProperty(k, v) { this._p[k] = v; } },
    attrs: {},
    setAttribute(k, v) { this.attrs[k] = v; },
    children: [],
    textContent: '',
    append(...nodes) { for (const n of nodes) this.children.push(n); },
    appendChild(n) { this.children.push(n); return n; },
    replaceChildren(...nodes) { this.children = nodes.slice(); },
    classList: { _s: new Set(), add(c) { this._s.add(c); }, contains(c) { return this._s.has(c); } },
    get offsetHeight() { return 1; },
  };
}

function loadOverview() {
  const context = {
    console,
    document: { createElement: () => makeEl(), getElementById: () => null },
    window: { state: {}, apiFetch: async () => ({}), esc: (v) => String(v ?? '') },
  };
  context.window.scanItemHtml = () => '';
  vm.createContext(context);
  const rel = 'internal/api/ui/pages/overview.js';
  vm.runInContext(read(rel), context, { filename: rel });
  return context.window;
}

test('animateCount sets plain text on first paint, then builds slots on change', () => {
  const win = loadOverview();
  const el = makeEl();

  win.OverviewPage.animateCount(el, 5);
  assert.equal(el.textContent, '5', 'first value is plain text (no animation)');
  assert.equal(el.dataset.count, '5');
  assert.equal(el.children.length, 0, 'no slot wrapper on first paint');

  win.OverviewPage.animateCount(el, 5);
  assert.equal(el.children.length, 0, 'unchanged value is a no-op');

  win.OverviewPage.animateCount(el, 12);
  const wrap = el.children[0];
  assert.equal(wrap.className, 't-subtle-number', 'changed value wraps in a subtle-number span');
  assert.ok(wrap.classList.contains('is-animating'), 'animation class applied');
  assert.equal(wrap.style._p['--subtle-dir'], '1', 'rising value shifts up (dir 1)');
  assert.equal(wrap.attrs['aria-label'], '12', 'accessible label is the full number');

  win.OverviewPage.animateCount(el, 7);
  assert.equal(el.children[0].style._p['--subtle-dir'], '-1', 'falling value shifts down (dir -1)');
});
