// Built-in Hunt Runs page: the model labels say what was recorded, and a finding
// check leads to its finding.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const page = fs.readFileSync(path.resolve(__dirname, '../../internal/api/ui/hunt/index.html'), 'utf8');

// cut returns the page's own source from start up to the next line equal to end.
function cut(start, end) {
  const from = page.indexOf(start);
  assert.notEqual(from, -1, start);
  return page.slice(from, page.indexOf('\n' + end + '\n', from) + end.length + 1);
}
function evaluate(expr) {
  return vm.runInNewContext([
    page.match(/^ *const esc = .*$/m)[0],
    cut('  const modelText = ', '  };'),
    cut('  function findingLink(', '  }'),
    page.match(/^ *const SECRET_HINT = .*$/m)[0],
    expr,
  ].join('\n'));
}

test('model labels never guess', () => {
  const text = (n) => evaluate('modelText(' + JSON.stringify(n) + ')');
  assert.equal(text({ model: 'acme/real-1' }), 'acme/real-1');
  assert.equal(text({ model: 'unknown' }), 'model unknown');
  assert.equal(text({}), 'model unknown');
  assert.equal(text({ model: 'none' }), '');
  assert.equal(text({ model: 'old-label', model_note: 'configured, not measured' }), 'old-label (configured, not measured)');
  assert.equal(text({ model: 'acme/a', validator_model: 'acme/b' }), 'acme/a \u00b7 judged by acme/b');
});

test('finding cells link to the finding or the candidate, escaped', () => {
  const link = (c) => evaluate('findingLink(' + JSON.stringify(c) + ')');
  assert.match(link({ finding_id: 42 }), /href="\/findings\?id=42"/);
  assert.match(link({ candidate_id: '"><b>' }), /data-candidate="&quot;&gt;&lt;b&gt;"/);
  assert.equal(link({ result: 'clean' }), '');
});

test('links lead to dashboard pages the router knows', () => {
  const window = {};
  const router = fs.readFileSync(path.resolve(__dirname, '../../internal/api/ui/pages/router-core.js'), 'utf8');
  vm.runInNewContext(router, { window, location: { pathname: '/' } });
  const links = Array.from(page.matchAll(/(?:<a href="|window\.open\(')(\/[^"'?#]*)/g), (m) => m[1]);
  assert.ok(links.includes('/findings') && links.includes('/coverage'));
  for (const l of links) assert.notEqual(window.viewForPath(l), null, l);
});

test('the form notices a pasted secret and leaves ordinary text alone', () => {
  const hit = (s) => evaluate('SECRET_HINT.test(' + JSON.stringify(s) + ')');
  for (const s of ['Authorization: Bearer abcdef0123456789', 'password=hunter22', 'key ' + 'gh' + 'p_0123456789abcd']) assert.equal(hit(s), true, s);
  for (const s of ['Hunt IDOR on *.example.com, no DoS', 'check the password reset flow']) assert.equal(hit(s), false, s);
});

test('the page asks for the view that is selected', () => {
  assert.match(page, /data-view="run"[^>]*>Recorded by this run</);
  assert.match(page, /data-view="all"[^>]*>Everything known about this target</);
  assert.match(page, /'\/coverage\?view=' \+ view/);
  assert.doesNotMatch(page, /MODEL_SHORT/);
});

// board runs the page's own refreshRun against runs that answer when told to.
function board() {
  const nodes = {};
  const $ = (id) => (nodes[id] ||= { textContent: '', innerHTML: '', disabled: false, classList: { add() {}, remove() {}, toggle() {} } });
  const waiting = [];
  const ctx = { $, console, waiting, api: (url) => new Promise((resolve, reject) => waiting.push({ url, resolve, reject })) };
  const noop = ['renderOperatorBanner', 'renderPlan', 'renderGraph', 'renderObservations', 'renderChecks', 'renderFindings', 'clearErr'];
  vm.runInNewContext([
    page.match(/^ *const esc = .*$/m)[0],
    "let activeRun = 'a', checksView = 'run', refreshing = 0, errors = [];",
    'const showErr = (m) => errors.push(m);',
    ...noop.map((n) => 'function ' + n + '() {}'),
    cut('  async function refreshRun(', '  }'),
    (page.match(/^ *function autoRefresh\(\) .*$/m) || ['function autoRefresh() { refreshRun(); }'])[0],
    'this.open = (id) => { activeRun = id; return refreshRun(); }; this.auto = autoRefresh; this.errors = errors;',
  ].join('\n'), ctx);
  return { ...ctx, open: ctx.open, auto: ctx.auto, errors: ctx.errors, nodes };
}
const settled = () => new Promise((r) => setImmediate(r));

test('a late answer for the run before does not name or control the open one', async () => {
  const b = board();
  b.open('a');
  b.open('b');
  b.waiting[1].resolve({ run: { target: 'b.example.com', status: 'done' }, live: false });
  await settled();
  b.waiting[0].resolve({ run: { target: 'a.example.com', status: 'running' }, live: true });
  await settled();
  assert.equal(b.nodes['#run-title'].textContent, 'b.example.com');
  assert.equal(b.nodes['#btn-stop'].disabled, true, 'Stop would act on b, which does not run');
  b.open('a');
  b.open('b');
  b.waiting.filter((w) => w.url === '/runs/a').at(-1).reject(new Error('run a is gone'));
  await settled();
  assert.equal(b.errors.length, 0);
});

test('auto refresh waits for the answer before it asks again', async () => {
  const b = board();
  b.open('a');
  for (let i = 0; i < 5; i++) b.auto();
  assert.equal(b.waiting.length, 1);
  b.waiting[0].reject(new Error('offline'));
  await settled();
  b.auto();
  assert.equal(b.waiting.length, 2);
});

test('opening a run takes the one before off the board while it loads', () => {
  const nodes = {};
  const $ = (id) => (nodes[id] ||= { textContent: 'run a', innerHTML: 'run a', disabled: false, classList: { add() {}, remove() {} } });
  ['#run-title', '#run-meta', '#btn-start', '#btn-stop', '#btn-resume', '#op-banner', '#col-goal', '#col-intent', '#col-fact'].forEach($);
  const ctx = { $ };
  vm.runInNewContext("let activeRun = 'a', boardTab; const setChecksView = () => {}, showBoard = () => {}, show = () => {}, refreshRun = () => new Promise(() => {});"
    + cut('  async function openRun(', '  }') + '\nopenRun("b");', ctx);
  assert.equal(nodes['#run-title'].textContent, '\u2014');
  for (const id of ['#run-meta', '#col-goal', '#col-intent', '#col-fact']) assert.equal(nodes[id].innerHTML, '', id);
  assert.ok(nodes['#btn-start'].disabled && nodes['#btn-stop'].disabled, 'they would act on the run that is not shown yet');
});
