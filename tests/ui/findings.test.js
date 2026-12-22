const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const repoRoot = path.resolve(__dirname, '../..');

// Findings (merged with AI Triage): every string on this page came from a
// scanned target or from the model reading it. These tests feed hostile
// payloads and assert they stay inert text, and that data-* attributes (which
// drive CSS colour) only ever carry whitelisted values.

const EVIL = '<img src=x onerror=alert(1)>';
const HOSTILE = {
  id: 7,
  title: `${EVIL} Evil <b>bold</b>`,
  host: 'x.example',
  matched_at: 'https://x.example/"><script>alert(2)</script>',
  module: '"><svg onload=alert(3)>',
  template_id: EVIL,
  cve: EVIL,
  severity: '"><svg onload=alert(4)>',
  status: 'validated" onmouseover="alert(5)',
  program: EVIL,
  platform: EVIL,
  scan_id: 's1',
  report_md: '[x](javascript:alert(6))\n![b](https://evil.example/b.png)\n<script>alert(7)</script>',
  notes: EVIL,
  evidence: '{"k":"<img src=x onerror=alert(8)>"}',
  first_seen: 1700000000,
  last_seen: 1700000100,
  ai: {
    verdict: 'true_positive" onmouseover="alert(9)', confidence: 9999, severity: 'unknown', reason: EVIL,
    status: 'done', reportable: true, scope: 'in"><b>', scope_program: '<iframe src=//evil.example></iframe>',
    human_verdict: '', notify_note: EVIL, report_md: EVIL, provider: EVIL, model: EVIL,
  },
};

function makeEl(id) {
  return {
    id, innerHTML: '', textContent: '', value: '', hidden: false, dataset: {}, style: {},
    classList: { toggle() {}, add() {}, remove() {} },
    addEventListener() {}, querySelectorAll: () => [], querySelector: () => ({ focus() {}, textContent: '' }),
    remove() {}, appendChild() {}, focus() {}, setAttribute(k, v) { this[`attr:${k}`] = String(v); },
  };
}

function load(items, opts = {}) {
  const els = {};
  for (const id of ['fx-root', 'fx-results', 'fx-kpis', 'fx-status', 'fx-lastrun', 'fx-pager', 'fx-pager-top', 'fx-scan-chip', 'fx-search', 'fx-status-filter', 'fx-severity-filter', 'fx-module-filter', 'fx-program-filter', 'fx-program-list', 'fx-target-filter', 'fx-target-list', 'fx-platform-filter', 'fx-report-filter', 'fx-closed-toggle', 'fx-remind-toggle']) {
    els[id] = makeEl(id);
  }
  const created = [];
  const calls = { fetch: [], post: [], nav: [], toast: [], agent: [], patch: [], prompt: [] };
  const context = {
    console, Date, URLSearchParams, Promise, setTimeout: () => 0, clearTimeout() {},
    confirm: () => opts.confirm !== false,
    prompt: () => { throw new Error('native prompt() is suppressed in the app browser pane — use window.uiPrompt'); },
    location: { search: opts.search || '' },
    document: {
      getElementById: (id) => els[id] || null,
      createElement: () => { const e = makeEl(''); created.push(e); return e; },
      addEventListener() {}, removeEventListener() {}, activeElement: null, contains: () => false, body: { appendChild() {} },
    },
    window: {},
  };
  context.window = {
    state: { _me: { role: opts.role || 'admin' }, view: 'findings' },
    esc: (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])),
    apiFetch: async (p) => {
      calls.fetch.push(p);
      if (p.startsWith('/api/triage/status')) return { ai_available: true, provider: 'deepseek', model: 'deepseek-flash', auto: true, notify: true, used_today: 3, daily_limit: 200, pending: [], running: null, recent: [] };
      if (/^\/api\/findings\/\d+/.test(p)) return { finding: items[0] };
      return { findings: items, total: opts.total ?? items.length, facets: opts.facets || { total: 15, ai: { reportable: 4, needs_manual_review: 2, unreviewed: 9 }, stages: { not_reviewed: 9, reportable: 4, reported: 3, not_reportable: 7 }, remind_due: 5, status: { validated: 1, drafted: 2, submitted: 3 } } };
    },
    apiPost: async (p, body) => { calls.post.push([p, body]); return { ai: true, finding: items[0] }; },
    apiPatch: async (p, body) => { calls.patch.push([p, body]); if (opts.patchError) throw new Error(opts.patchError); return {}; },
    uiConfirm: async () => opts.confirm !== false,
    uiPrompt: async (msg, o) => { calls.prompt.push([msg, o]); return opts.promptAnswer === undefined ? null : opts.promptAnswer; },
    navigateTo: (v) => calls.nav.push(v),
    showToast: (...a) => calls.toast.push(a),
    copyToClipboard: async () => {},
    openAgentWith: (t) => calls.agent.push(t),
  };
  vm.createContext(context);
  const helpersRel = 'internal/api/ui/pages/ui-helpers.js';
  vm.runInContext(fs.readFileSync(path.join(repoRoot, helpersRel), 'utf8'), context, { filename: helpersRel });
  // ui-helpers also installs the real DOM dialogs; keep the scripted doubles so
  // a test never waits on a click that only a browser can make.
  context.window.uiConfirm = async () => opts.confirm !== false;
  context.window.uiPrompt = async (msg, o) => { calls.prompt.push([msg, o]); return opts.promptAnswer === undefined ? null : opts.promptAnswer; };
  const rel = 'internal/api/ui/pages/findings.js';
  vm.runInContext(fs.readFileSync(path.join(repoRoot, rel), 'utf8'), context, { filename: rel });
  return { win: context.window, els, created, calls, toasts: () => calls.toast };
}

function assertInert(html) {
  const svgIcons = html.match(/<svg\b[^>]*>[\s\S]*?<\/svg>/gi) || [];
  const iconOpen = /^<svg class="ui-icon ui-icon-[a-z-]+" data-icon="[a-z-]+" width="\d+" height="\d+" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">/;
  const iconBody = /^(?:\s*<(?:path|circle|rect|line|polyline|polygon|ellipse)\b[^>]*\/>\s*)*$/i;
  for (const icon of svgIcons) {
    assert.match(icon, iconOpen, 'only the shared decorative SVG icons are allowed');
    const opening = icon.match(iconOpen)[0];
    const body = icon.slice(opening.length, -'</svg>'.length);
    assert.match(body, iconBody, `SVG icon body contains unsafe markup: ${icon}`);
    assert.doesNotMatch(body, /\son[a-z]+\s*=/i, `event-handler attribute in: ${icon}`);
  }
  const withoutIcons = html.replace(/<svg\b[^>]*>[\s\S]*?<\/svg>/gi, '');
  assert.doesNotMatch(withoutIcons, /<(img|svg|iframe|script|object|embed|link)\b/i, 'injected element');
  for (const tag of html.match(/<[a-z][^>]*>/gi) || []) {
    const bare = tag.replace(/"[^"]*"/g, '""');
    assert.doesNotMatch(bare, /\son[a-z]+\s*=/i, `event-handler attribute in: ${tag}`);
    assert.doesNotMatch(bare, /javascript:/i, `javascript: URL in: ${tag}`);
  }
  for (const href of html.match(/href="[^"]*"/g) || []) {
    assert.doesNotMatch(href, /javascript:/i, href);
  }
}
const attrValues = (html, attr) => [...html.matchAll(new RegExp(`\\s${attr}="([^"]*)"`, 'g'))].map((m) => m[1]);

test('the inert-HTML canary rejects markup hidden inside an icon-shaped SVG', () => {
  const open = '<svg class="ui-icon ui-icon-user" data-icon="user" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">';
  assert.throws(() => assertInert(`${open}<script>alert(1)</script></svg>`), /unsafe markup/);
  assert.throws(() => assertInert(`${open}<path d="M0 0" onload="alert(1)"/></svg>`), /event-handler/);
});

test('table renders hostile finding fields as inert, visible text', async () => {
  const { win, els } = load([HOSTILE]);
  await win.loadFindingsPage();
  const html = els['fx-results'].innerHTML;
  assert.ok(html.includes('tri-row'), 'row rendered');
  assertInert(html);
  assert.ok(html.includes('&lt;img src=x onerror=alert(1)&gt;'), 'payload text stays visible, escaped');
});

test('data-* attributes only carry whitelisted values', async () => {
  const { win, els } = load([HOSTILE]);
  await win.loadFindingsPage();
  const html = els['fx-results'].innerHTML;
  const ok = (attr, allowed) => { for (const v of attrValues(html, attr)) assert.ok(allowed.includes(v), `${attr}="${v}"`); };
  ok('data-v', ['', 'true_positive', 'likely', 'needs_manual_review', 'needs_more_impact', 'false_positive', 'error']);
  ok('data-sev', ['', 'critical', 'high', 'medium', 'low', 'info']);
  ok('data-s', ['', 'in', 'out', 'paused', 'related', 'guess']);
  ok('data-st', ['discovered', 'validated', 'drafted', 'approved', 'submitted', 'resolved', 'dup', 'rejected', 'wontfix', 'fixed']);
  ok('data-mod', ['nuclei', 'zerodays', 'misconfig', 'dns-takeover', 'exposure', 'dalfox', 'sqlmap', 'depconf', 'buckets', 'firebase', 'mcp-server', 'backup', 'aem', 'manual', 'other']);
});

test('confidence is clamped to 0-100 before it reaches a style attribute', async () => {
  const { win, els } = load([{ ...HOSTILE, ai: { ...HOSTILE.ai, verdict: 'likely', confidence: 9999 } }]);
  await win.loadFindingsPage();
  const html = els['fx-results'].innerHTML;
  assert.ok(html.includes('--w:100%'));
  assert.doesNotMatch(html, /--w:9999/);
});

test('trafficFromEvidence pulls request/response/curl out of evidence JSON', () => {
  const { win } = load([HOSTILE]);
  const tf = win.FindingsPage.trafficFromEvidence;
  // The object is built inside the VM realm, so compare fields, not identity.
  const got = tf('{"request":"GET /x","response":"200 OK","curl":"curl x","body":"ignored"}');
  assert.equal(got.request, 'GET /x');
  assert.equal(got.response, '200 OK');
  assert.equal(got.curl, 'curl x');
  assert.ok(!('body' in got), 'non-traffic keys dropped');
  assert.equal(tf('{"body":"just a match, no traffic"}'), null, 'no traffic keys → null');
  assert.equal(tf('plain text evidence'), null, 'non-JSON → null');
  assert.equal(tf(''), null);
  assert.equal(tf('{"request":"   "}'), null, 'blank request is not traffic');
  assert.equal(tf('["a","b"]'), null, 'array → null');
});

test('drawer shows captured traffic as replayable panes, inert', async () => {
  const f = {
    ...HOSTILE,
    evidence: JSON.stringify({
      request: `GET /x HTTP/1.1\r\nHost: x.example\r\nX-Evil: ${EVIL}\r\n\r\n`,
      response: `HTTP/1.1 200 OK\r\n\r\n<img src=x onerror=alert(9)> secret-needle`,
      curl: `curl -i 'https://x.example/x' -H 'X-Evil: ${EVIL}'`,
    }),
  };
  const { win, created } = load([f]);
  await win.FindingsPage.openDetail(7);
  const html = created.find((e) => e.innerHTML.includes('tri-drawer')).innerHTML;
  assertInert(html);
  assert.ok(html.includes('Captured traffic'), 'section present');
  assert.ok(html.includes('data-act="copy-curl"') && html.includes('data-act="copy-req"') && html.includes('data-act="copy-resp"'), 'copy buttons present');
  assert.ok(html.includes('secret-needle'), 'response body shown');
  assert.ok(html.includes('GET /x HTTP/1.1'), 'request line shown');
});

test('drawer omits captured traffic when evidence carries none', async () => {
  const { win, created } = load([{ ...HOSTILE, evidence: '{"body":"just a matcher hit"}' }]);
  await win.FindingsPage.openDetail(7);
  const html = created.find((e) => e.innerHTML.includes('tri-drawer')).innerHTML;
  assert.ok(!html.includes('Captured traffic'), 'no traffic section');
  assert.ok(html.includes('Scanner evidence'), 'raw evidence blob still shown');
});

test('drawer shows evidence, AI reason and report as plain text', async () => {
  const { win, created } = load([HOSTILE]);
  await win.FindingsPage.openDetail(7);
  const overlay = created.find((e) => e.innerHTML.includes('tri-drawer'));
  assert.ok(overlay, 'drawer built');
  assertInert(overlay.innerHTML);
  assert.ok(overlay.innerHTML.includes('role="dialog"') && overlay.innerHTML.includes('aria-modal="true"'));
  assert.ok(overlay.innerHTML.includes('![b](https://evil.example/b.png)'), 'markdown stays literal');
  assert.ok(overlay.innerHTML.includes('data-act="report"'), 'report can be edited');
  // Finding id and scan id are copyable for talking to the agent.
  assert.match(overlay.innerHTML, /#7 <button type="button" class="tri-copy" data-copy="7" title="Copy finding id">/);
  assert.match(overlay.innerHTML, /data-copy="s1" title="Copy scan id"/);
});

test('a finding of a hunt opens its page there, and only that page', async () => {
  const drawer = async (notes, engine = true) => {
    const { win, created } = load([{ ...HOSTILE, notes }]);
    if (engine) win.HuntEnginePage = { open() {} };
    await win.FindingsPage.openDetail(7);
    return created.find((e) => e.innerHTML.includes('tri-drawer')).innerHTML;
  };
  const link = 'Found by AutoAR Hunt (task 1)\nOpen in AutoAR Hunt: /hunts/function/findings/detail/?id=3\n\nWhat it is';
  assert.match(await drawer(link), /data-act="hunt">Open in hunt</);
  assert.doesNotMatch(await drawer(link, false), /data-act="hunt"/, 'no engine pages here');
  for (const notes of ['', 'Open in AutoAR Hunt: https://evil.example/?id=3', 'Open in AutoAR Hunt: /hunts/system/x?id=3', 'see Open in AutoAR Hunt: /hunts/function/findings/detail/?id=3x']) {
    assert.doesNotMatch(await drawer(notes), /data-act="hunt"/, notes);
  }
});

test('a finding with no report offers Draft report; the AI draft is offered when present', async () => {
  const noReport = { ...HOSTILE, report_md: '', ai: { ...HOSTILE.ai, report_md: '' } };
  let { win, created } = load([noReport]);
  await win.FindingsPage.openDetail(7);
  let html = created.find((e) => e.innerHTML.includes('tri-drawer')).innerHTML;
  assert.match(html, /No report yet\..*Draft report/s);
  ({ win, created } = load([{ ...HOSTILE, report_md: '', ai: { ...HOSTILE.ai, report_md: '## AI draft' } }]));
  await win.FindingsPage.openDetail(7);
  html = created.find((e) => e.innerHTML.includes('tri-drawer')).innerHTML;
  assert.ok(html.includes("AI review's draft") && html.includes('Use & edit'));
});

test('the label bar shows the four counts plus All, and Due as its own chip', async () => {
  const { win, els } = load([]);
  await win.loadFindingsPage();
  const k = els['fx-kpis'].innerHTML;
  const count = (key) => {
    const m = k.match(new RegExp(`data-fx-stage="${key}"[^>]*>[^<]*<span class="n">([\\d,]+)</span>`));
    return m && m[1];
  };
  assert.equal(count('not_reviewed'), '9');
  assert.equal(count('reportable'), '4');
  assert.equal(count('reported'), '3');
  assert.equal(count('not_reportable'), '7');
  assert.equal(count(''), '15', 'the All chip shows the total');
  // 9+4+3+7 = 23 chips' worth of findings over a total of 15 is fine here (the
  // stub facets are arbitrary) — what matters is that only four label chips
  // render, and nothing from the old vocabulary.
  assert.equal((k.match(/data-fx-stage="/g) || []).length, 5, 'All + exactly four labels');
  for (const dead of ['needs_review', 'true_positive', 'false_positive', 'needs_impact', 'data-fx-stage="due"', 'data-fx-stage="later"']) {
    assert.ok(!k.includes(dead), `${dead} still in the bar`);
  }
  // The reminder is a separate axis, so it gets its own chip, not a label.
  assert.match(k, /data-fx-due[^>]*><svg class="ui-icon ui-icon-alarm" data-icon="alarm"[^>]*>.*?<\/svg> Due<span class="n">5<\/span>/, 'due count comes from facets.remind_due');
  assert.ok(els['fx-status'].innerHTML.includes('AI budget <b>3</b> / 200'));
});

test('Due stacks on top of the selected label instead of replacing it', async () => {
  const { win, calls } = load([]);
  Object.assign(win.FindingsPage.state, { stage: 'reportable', remind: 'due' });
  await win.loadFindingsPage();
  const last = calls.fetch.filter((p) => p.startsWith('/api/findings?')).pop();
  assert.match(last, /stage=reportable/, 'the label filter survives');
  assert.match(last, /remind=due/, 'and the due filter rides alongside it');
});

test('AI review is offered on unreviewed rows only; members share it', async () => {
  const unreviewed = { ...HOSTILE, id: 8, ai: null };
  let { win, els } = load([HOSTILE, unreviewed]);
  await win.loadFindingsPage();
  assert.equal((els['fx-results'].innerHTML.match(/data-fx-review=/g) || []).length, 1);
  // Findings are shared: a member reviews and selects rows too.
  ({ win, els } = load([unreviewed], { role: 'member' }));
  await win.loadFindingsPage();
  assert.match(els['fx-results'].innerHTML, /data-fx-review=/);
  assert.match(els['fx-results'].innerHTML, /data-fx-check=/);
});

test('each row offers a per-row delete, members too', async () => {
  let { win, els } = load([HOSTILE, { ...HOSTILE, id: 8 }]);
  await win.loadFindingsPage();
  const html = els['fx-results'].innerHTML;
  assert.deepEqual(attrValues(html, 'data-fx-del').sort(), ['7', '8']);
  ({ win, els } = load([HOSTILE], { role: 'member' }));
  await win.loadFindingsPage();
  assert.match(els['fx-results'].innerHTML, /data-fx-del="7"/);
});

test('deleting one row posts a single id and reloads', async () => {
  const { win, els, calls } = load([{ ...HOSTILE, id: 7 }]);
  await win.loadFindingsPage();
  const before = calls.fetch.length;
  const ok = await win.FindingsPage.deleteOne(7);
  assert.equal(ok, true);
  const last = calls.post.at(-1);
  assert.equal(last[0], '/api/findings/bulk-delete');
  assert.deepEqual([...last[1].ids], [7]);
  assert.ok(calls.fetch.length > before, 'list reloaded after delete');
  assert.ok(calls.toast.some((t) => t[1] === 'Deleted'));
});

test('declining the delete confirm posts nothing', async () => {
  const { win, calls } = load([{ ...HOSTILE, id: 7 }], { confirm: false });
  const ok = await win.FindingsPage.deleteOne(7);
  assert.equal(ok, false);
  assert.doesNotMatch(JSON.stringify(calls.post), /bulk-delete/);
});

test('filters become query parameters', async () => {
  const { win, calls } = load([]);
  Object.assign(win.FindingsPage.state, { ai: 'reportable', status: 'validated', severity: 'high', module: 'zerodays', q: 'jira', scanId: 's9' });
  await win.loadFindingsPage();
  const url = calls.fetch.find((p) => p.startsWith('/api/findings?'));
  for (const part of ['ai=reportable', 'status=validated', 'severity=high', 'module=zerodays', 'q=jira', 'scan_id=s9', 'facets=1']) {
    assert.ok(url.includes(part), `${part} in ${url}`);
  }
});

test('Send to Findings (scan page) queues an import with AI review, then shows that scan', async () => {
  const { win, calls } = load([]);
  await win.triageScan('scan-123');
  assert.deepEqual(JSON.parse(JSON.stringify(calls.post)), [['/api/findings/import-scan', { scan_id: 'scan-123', include_info: false, ai: true }]]);
  assert.deepEqual(calls.nav, ['findings']);
  assert.equal(win.FindingsPage.state.scanId, 'scan-123');
});

test('declining the confirm imports nothing', async () => {
  const { win, calls } = load([], { confirm: false });
  await win.triageScan('scan-123');
  assert.equal(calls.post.length, 0);
});

test('an empty scan view explains why and offers the info-level import', async () => {
  const { win, els } = load([]);
  win.FindingsPage.state.scanId = 's9';
  await win.loadFindingsPage();
  const html = els['fx-results'].innerHTML;
  assert.match(html, /No findings from this scan/);
  assert.ok(html.includes('data-fx-import-info'));
});

test('auto-review and Discord are both toggle buttons for admins', async () => {
  const { win, els } = load([]);
  await win.loadFindingsPage();
  const st = els['fx-status'].innerHTML;
  assert.match(st, /<button type="button" class="tri-chip fx-toggle" data-state="ok" data-fx-auto="1" aria-pressed="true"/);
  assert.match(st, /Auto-review <b>on<\/b>/);
  // The Discord chip is a real toggle (not a read-only pill) wired to notify.
  assert.match(st, /<button type="button" class="tri-chip fx-toggle" data-state="ok" data-fx-notify="1" aria-pressed="true"/);
  assert.match(st, /Discord <b>on<\/b>/);
});

test('agent validation chips are whitelisted and hostile text stays inert', async () => {
  const items = [
    { ...HOSTILE, id: 21, validation: { status: 'done', verdict: 'true_positive" onmouseover="alert(1)', confidence: 999, summary: EVIL } },
    { ...HOSTILE, id: 22, validation: { status: 'done', verdict: 'likely', confidence: 70, summary: EVIL } },
    { ...HOSTILE, id: 23, validation: { status: 'running' } },
    { ...HOSTILE, id: 24, validation: { status: 'error', error: EVIL } },
  ];
  const { win, els } = load(items);
  await win.loadFindingsPage();
  const html = els['fx-results'].innerHTML;
  assertInert(html);
  for (const v of attrValues(html, 'data-av')) assert.ok(['', 'true_positive', 'likely', 'needs_manual_review', 'false_positive', 'error', 'busy'].includes(v), `data-av="${v}"`);
  assert.match(html, /Agent likely · 70%/);
  assert.match(html, /Agent \? · 100%/, 'unknown verdict shows ?, confidence clamped');
  assert.match(html, /Agent validating…/);
});

test('the drawer shows the agent evidence as text and offers validation', async () => {
  const f = { ...HOSTILE, validation: { status: 'done', verdict: 'true_positive', confidence: 90, reportable: true, steps: 5,
    session_id: 'validate-f7-1', summary: EVIL, evidence: `curl -i …\n${EVIL}`, reproduction: EVIL, next_steps: EVIL } };
  const { win, created } = load([f]);
  await win.FindingsPage.openDetail(7);
  const overlay = created.find((e) => e.innerHTML.includes('tri-drawer'));
  assertInert(overlay.innerHTML);
  assert.ok(overlay.innerHTML.includes('Agent validation'));
  assert.ok(overlay.innerHTML.includes('data-act="validate"') && overlay.innerHTML.includes('Re-validate'));
  assert.ok(overlay.innerHTML.includes('validate-f7-1'));
});

test('every finding gets exactly one of the four labels; a reminder is not a label', async () => {
  const base = { ...HOSTILE, title: 'x', module: 'nuclei', severity: 'high', status: 'discovered' };
  const now = Math.floor(Date.now() / 1000);
  const items = [
    { ...base, id: 31, status: 'submitted', ai: null },                                                   // filed
    { ...base, id: 32, status: 'approved', ai: { verdict: 'needs_manual_review', confidence: 50, status: 'done' } }, // confirmed by the operator
    { ...base, id: 33, status: 'rejected', ai: null },                                                    // rejected = not reportable
    { ...base, id: 34, status: 'discovered', ai: { verdict: 'likely', confidence: 70, status: 'done' } }, // likely folds into reportable
    { ...base, id: 35, status: 'discovered', remind_at: now - 10, ai: { verdict: 'needs_manual_review', status: 'done' } }, // due reminder keeps the label
    { ...base, id: 36, status: 'discovered', remind_at: now + 86400, ai: { verdict: 'true_positive', reportable: true, status: 'done' } }, // deferred stays reportable
    { ...base, id: 37, status: 'discovered', ai: { human_verdict: 'needs_more_impact', verdict: 'true_positive', reportable: true, status: 'done' } }, // too weak to file
    { ...base, id: 38, status: 'dup', ai: null },                                                         // you only learn it's a dup by filing it
    { ...base, id: 39, status: 'discovered', ai: null },                                                  // nobody looked
  ];
  const { win, els } = load(items);
  await win.loadFindingsPage();
  const html = els['fx-results'].innerHTML;
  // Admin rows render the stage pill as a clickable button (click-to-set);
  // the drawer and non-admins use a span. Match either form.
  const pills = [...html.matchAll(/<(?:span|button)[^>]*class="tri-pill[^"]*"[^>]*data-stage="([^"]*)"[^>]*>([^<]*)<\/(?:span|button)>/g)].map((m) => `${m[1]}:${m[2]}`);
  assert.deepEqual(pills.slice(0, 9), [
    'reported:Reported · you',
    'reportable:Reportable · you',
    'not_reportable:Not reportable · you',
    'reportable:Reportable',
    'not_reviewed:Not reviewed',      // the reminder badge says "revisit", the label still says unjudged
    'reportable:Reportable',          // deferred, but still worth filing
    'not_reportable:Not reportable · you',
    'reported:Reported · you',
    'not_reviewed:Not reviewed',
  ]);
  // Four labels and no more: nothing from the old nine-stage vocabulary leaks.
  const seen = new Set(pills.map((p) => p.split(':')[0]));
  for (const k of seen) assert.ok(['not_reviewed', 'reportable', 'reported', 'not_reportable'].includes(k), `unexpected label ${k}`);
  for (const dead of ['needs_review', 'true_positive', 'false_positive', 'needs_impact', 'data-stage="due"', 'data-stage="later"']) {
    assert.ok(!html.includes(dead), `${dead} still rendered`);
  }
  // The reminder still shows as its own badge, next to the label.
  assert.match(html, /fx-remind/, 'reminder badge survives');
});

test('program chip says how the program was found, and only a catalog match reads as scope', async () => {
  const base = { status: 'discovered', severity: 'high', module: 'nuclei', title: 't', host: 'h.example.com' };
  const items = [
    { ...base, id: 1, platform: 'h1', program: 'alibaba', program_match: 'related', host: '888kiss.aliexpress.com' },
    { ...base, id: 2, platform: 'bc', program: 'originenergy', program_match: 'guess' },
    { ...base, id: 3, platform: 'h1', program: 'acme', program_match: 'in' },
    { ...base, id: 4, platform: 'h1', program: 'acme', program_match: 'out' },
    { ...base, id: 5, platform: 'ywh', program: 'mine', program_match: '' },
    { ...base, id: 6, platform: 'h1', program: 'x', program_match: 'in" onmouseover="alert(1)' },
    { ...base, id: 7 },
    // An AI scope verdict wins over the catalog match.
    { ...base, id: 8, platform: 'h1', program: 'acme', program_match: 'guess', ai: { scope: 'in', scope_program: 'h1 acme', verdict: 'likely', status: 'done' } },
  ];
  const { win, els } = load(items);
  await win.loadFindingsPage();
  const html = els['fx-results'].innerHTML;
  assertInert(html);
  const chips = [...html.matchAll(/<span class="tri-scope" data-s="([^"]*)" title="([^"]*)"><span>([^<]*)<\/span>/g)].map((m) => ({ s: m[1], title: m[2], text: m[3] }));
  const byText = (t) => chips.find((c) => c.text === t);
  assert.equal(byText('h1 alibaba · root').s, 'related');
  assert.match(byText('h1 alibaba · root').title, /root domain, not this host/);
  assert.equal(byText('bc originenergy?').s, 'guess');
  assert.match(byText('bc originenergy?').title, /named like its root domain/);
  assert.ok(chips.some((c) => c.text === 'h1 acme' && c.s === 'in'));
  assert.ok(chips.some((c) => c.text === 'Out of scope · h1 acme' && c.s === 'out'));
  assert.ok(chips.some((c) => c.text === 'ywh mine' && c.s === ''), 'a hand-set program stays neutral');
  assert.ok(chips.some((c) => c.text === 'h1 x' && c.s === ''), 'unknown match values fall back to neutral');
  assert.ok(chips.some((c) => c.text === 'Scope unverified'));
  assert.ok(!chips.some((c) => (c.s === 'related' || c.s === 'guess') && /in scope/i.test(c.text)));
});

test('the program chip links to the program page; only http(s) URLs become links', async () => {
  const base = { status: 'discovered', severity: 'high', module: 'nuclei', title: 't' };
  const items = [
    { ...base, id: 1, platform: 'h1', program: 'sea', program_match: 'related', program_url: 'https://hackerone.com/sea', program_accounts: ['0x88', 'Samii'] },
    { ...base, id: 2, platform: 'h1', program: 'x', program_url: 'javascript:alert(1)' },
    { ...base, id: 3, platform: 'it', program: 'y' },
    { ...base, id: 4, platform: 'bc', program: 'z', program_url: 'https://bugcrowd.com/engagements/z', program_accounts: ['a', 'b', 'c', 'd', 'e'] },
  ];
  const { win, els } = load(items);
  await win.loadFindingsPage();
  const html = els['fx-results'].innerHTML;
  assertInert(html);
  assert.match(html, /<span class="tri-scope" data-s="related" title="[^"]*Open https:\/\/hackerone.com\/sea"><a class="fx-proglink" href="https:\/\/hackerone.com\/sea" target="_blank" rel="noopener noreferrer">h1 sea · root<\/a><\/span><button type="button" class="fx-acct" data-fx-acct="h1" data-fx-acct-handle="sea" title="Accounts that can see this program: 0x88, Samii[^"]*"><svg class="ui-icon ui-icon-user" data-icon="user"[^>]*>.*?<\/svg> 0x88, Samii<\/button>/);
  assert.match(html, /<span class="tri-scope" data-s="" title="h1 x"><span>h1 x<\/span><\/span>/);
  assert.match(html, /<span class="tri-scope" data-s="" title="it y"><span>it y<\/span><\/span>/);
  // Only the first 3 labels are shown, with a +N overflow.
  assert.match(html, /<svg class="ui-icon ui-icon-user" data-icon="user"[^>]*>.*?<\/svg> a, b, c \+2<\/button>/);
  // A known program with no synced visibility shows the sync hint, not a real
  // accounts line.
  assert.match(html, /h1 x<\/span><\/span><button type="button" class="fx-acct fx-acct-hint"[^>]*><svg class="ui-icon ui-icon-user" data-icon="user"[^>]*>.*?<\/svg> \?<\/button>/);
  assert.ok(!html.includes('javascript:'));
});

test('the scope cell hints to sync when the program is known but visibility is empty', async () => {
  const base = { status: 'discovered', severity: 'high', module: 'nuclei', title: 't', host: 'h.example.com' };
  const { win, els } = load([
    { ...base, id: 1, platform: 'ywh', program: 'gfk-bug-bounty', program_match: 'related' }, // known program, no accounts → hint
    { ...base, id: 2, platform: 'h1', program: 'sea', program_accounts: ['0x88'] },            // has accounts → real line, no hint
    { ...base, id: 3 },                                                                         // no program → neither
  ]);
  await win.loadFindingsPage();
  const html = els['fx-results'].innerHTML;
  const hints = [...html.matchAll(/fx-acct-hint/g)].length;
  assert.equal(hints, 1, 'exactly the known-but-empty program gets a hint');
  assert.match(html, /class="fx-acct" data-fx-acct="h1" data-fx-acct-handle="sea" title="Accounts that can see this program: 0x88[^"]*"><svg class="ui-icon ui-icon-user" data-icon="user"[^>]*>.*?<\/svg> 0x88<\/button>/);
  // The finding with no program at all shows neither a hint nor an accounts line.
  assert.ok(!/Scope unverified<\/span><\/span><(span|button)[^>]*class="fx-acct/.test(html));
});

test('submitFinding: previews, confirms, files via API, reports the URL', async () => {
  const { win, calls } = load([{ id: 7, title: 't', status: 'drafted' }]);
  await win.loadFindingsPage();
  win.apiFetch = async (p) => { calls.fetch.push(p); return { finding_id: 7, platform: 'h1', program: 'alibaba', via: 'api', account: 'Samii', title: 'Exposed .env', body: '## r', can_submit: true }; };
  win.apiPost = async (p, b) => { calls.post.push([p, b]); return { submitted: true, url: 'https://hackerone.com/reports/42', status: 'submitted' }; };
  let confirmMsg = '';
  win.uiConfirm = async (m) => { confirmMsg = m; return true; };
  const ok = await win.FindingsPage.submitFinding(7);
  assert.equal(ok, true);
  assert.match(confirmMsg, /File this report to H1/);
  assert.match(confirmMsg, /Account: Samii/);
  assert.match(confirmMsg, /can.t be undone/);
  const sent = calls.post.pop();
  assert.equal(sent[0], '/api/findings/7/submit');
  assert.equal(sent[1].account_label, 'Samii');
});

test('submitFinding: cancelling the confirm files nothing', async () => {
  const { win, calls } = load([{ id: 7, title: 't', status: 'drafted' }]);
  await win.loadFindingsPage();
  win.apiFetch = async () => ({ platform: 'h1', program: 'a', via: 'api', account: 'x', title: 't', body: 'b', can_submit: true });
  win.uiConfirm = async () => false;
  assert.equal(await win.FindingsPage.submitFinding(7), false);
  assert.equal(calls.post.length, 0);
});

test('submitFinding: a blocker (no report) never POSTs', async () => {
  const { win, calls } = load([{ id: 7, title: 't', status: 'discovered' }]);
  await win.loadFindingsPage();
  win.apiFetch = async () => ({ platform: 'h1', program: 'a', blocker: 'no report yet — draft the report first' });
  win.uiConfirm = async () => true;
  assert.equal(await win.FindingsPage.submitFinding(7), false);
  assert.equal(calls.post.length, 0);
});

test('submitFinding: a manual platform copies the report and does not POST', async () => {
  const { win, calls } = load([{ id: 8, title: 't', status: 'drafted' }]);
  await win.loadFindingsPage();
  let copied = '', opened = '';
  win.apiFetch = async () => ({ platform: 'bc', program: 'epam', via: 'manual', body: 'REPORT BODY', url: 'https://bugcrowd.com/engagements/epam-mbb-og' });
  win.copyToClipboard = async (t) => { copied = t; };
  win.open = (u) => { opened = u; };
  win.uiConfirm = async () => true;
  assert.equal(await win.FindingsPage.submitFinding(8), false);
  assert.equal(copied, 'REPORT BODY');
  assert.equal(opened, 'https://bugcrowd.com/engagements/epam-mbb-og');
  assert.equal(calls.post.length, 0);
});

test('submitFinding: picks an account when several can see the program', async () => {
  const { win, calls } = load([{ id: 9, title: 't', status: 'drafted' }], { promptAnswer: 'Samii' });
  await win.loadFindingsPage();
  win.apiFetch = async () => ({ platform: 'h1', program: 'a', via: 'api', account: '', account_options: ['0x88', 'Samii'], title: 't', body: 'b', can_submit: false });
  win.apiPost = async (p, b) => { calls.post.push([p, b]); return { submitted: true, url: 'u' }; };
  win.uiConfirm = async () => true;
  assert.equal(await win.FindingsPage.submitFinding(9), true);
  const sent = calls.post.pop();
  assert.equal(sent[0], '/api/findings/9/submit');
  assert.equal(sent[1].account_label, 'Samii');
});

test('reminders: an addable tag (set shows countdown, unset offers "Remind"), plus picker, bulk, and filter', async () => {
  const now = Math.floor(Date.now() / 1000);
  const items = [
    { id: 1, title: 'soon', status: 'drafted', remind_at: now + 30 * 86400 },
    { id: 2, title: 'overdue', status: 'drafted', remind_at: now - 3600 },
    { id: 3, title: 'none', status: 'drafted' },
  ];
  const { win, els, calls } = load(items);
  await win.loadFindingsPage();
  const html = els['fx-results'].innerHTML;
  assertInert(html);
  // A set reminder is a clickable tag showing the countdown / "due"; both carry
  // the edit hook so you change or clear from the row — no drawer.
  assert.match(html, /<button type="button" class="fx-remind" data-fx-remindedit="1" title="Reminder:[^"]*"><svg class="ui-icon ui-icon-alarm" data-icon="alarm"[^>]*>.*?<\/svg> 30d<\/button>/);
  assert.match(html, /<button type="button" class="fx-remind due" data-fx-remindedit="2" title="Reminder:[^"]*"><svg class="ui-icon ui-icon-alarm" data-icon="alarm"[^>]*>.*?<\/svg> due<\/button>/);
  // An unset finding offers the Remind add-chip (admin), so a reminder is a
  // tag you add, not something buried in the drawer.
  assert.match(html, /<button type="button" class="fx-remind fx-remind-add" data-fx-remindedit="3" title="[^"]*"><svg class="ui-icon ui-icon-alarm" data-icon="alarm"[^>]*>.*?<\/svg> Remind<\/button>/);
  // The picker (remindSelect) offers the "after a week" default the user asked
  // for plus longer options, and Clear only once a reminder is set. (editRemind
  // swaps it into the row on click — a real-DOM path, exercised in-browser.)
  assert.match(win.FindingsPage.remindSelect({ id: 3 }), /<option value="7">1 week<\/option>[\s\S]*<option value="90">90 days<\/option>/);
  assert.ok(!win.FindingsPage.remindSelect({ id: 3 }).includes('Clear reminder'), 'unset finding has no Clear option');
  assert.ok(win.FindingsPage.remindSelect({ id: 1, remind_at: now + 86400 }).includes('Clear reminder'), 'a set reminder can be cleared from the picker');
  // The control POSTs the chosen days; clearing posts 0.
  win.apiPost = async (p, b) => { calls.post.push([p, b]); return { remind_at: now + 7 * 86400 }; };
  assert.equal(await win.FindingsPage.remind(1, 60), true);
  let sent = calls.post.pop();
  assert.equal(sent[0], '/api/findings/1/remind');
  assert.equal(sent[1].days, 60);
  assert.equal(await win.FindingsPage.remind(1, 0), true);
  assert.equal(calls.post.pop()[1].days, 0);
  // Bulk: remind every selected finding at once.
  win.FindingsPage.state.selected = new Set([1, 2]);
  await win.FindingsPage.bulkRemind('7');
  const bulk = calls.post.filter((c) => c[0].endsWith('/remind'));
  assert.deepEqual(bulk.map((c) => c[0]).sort(), ['/api/findings/1/remind', '/api/findings/2/remind']);
  assert.ok(bulk.every((c) => c[1].days === 7), 'each bulk reminder posts the chosen days');
  // The "due" filter adds remind=due to the query.
  win.FindingsPage.state.remind = 'due';
  await win.loadFindingsPage();
  const last = calls.fetch.filter((p) => p.startsWith('/api/findings?')).pop();
  assert.ok(last.includes('remind=due'), last);
});

test('pager: numbered pages, page size, and the offset sent to the API', async () => {
  const items = Array.from({ length: 50 }, (_, i) => ({ id: i + 1, title: 't' + i, status: 'discovered', severity: 'low', module: 'nuclei' }));
  const { win, els, calls } = load(items, { total: 1234 });
  await win.loadFindingsPage();
  const top = els['fx-pager-top'].innerHTML;
  assert.equal(top, els['fx-pager'].innerHTML, 'the same pager sits above and below the table');
  assert.match(top, /1–50 of 1234/);
  assert.match(top, /data-fx-goto="1" aria-current="page" disabled>1</);
  assert.match(top, /data-fx-goto="25"[^>]*>25</, 'last page is offered');
  assert.match(top, /<option value="50" selected>50<\/option>/);
  assert.ok(calls.fetch.some((p) => p.includes('limit=50') && p.includes('offset=0')));
  await win.FindingsPage.goToPage(4);
  assert.ok(calls.fetch.some((p) => p.includes('offset=150')), calls.fetch.join(' '));
  await win.FindingsPage.goToPage(99);
  assert.ok(calls.fetch.some((p) => p.includes('offset=1200')), 'clamped to the last page');
});

test('program / platform / report-link filters come from the facets and reach the API', async () => {
  const facets = { total: 9, ai: {}, status: {}, platforms: { h1: 7, bc: 2 }, no_program: 4, reported: 3,
    programs: [{ platform: 'h1', program: 'alibaba', count: 6 }, { platform: 'bc', program: EVIL, count: 1 }] };
  const { win, els, calls } = load([{ id: 1, title: 't', status: 'discovered' }], { facets });
  await win.loadFindingsPage();
  const prog = els['fx-program-list'].innerHTML;
  assertInert(prog);
  assert.match(prog, /<option value="No program" label="4 findings"><\/option>/);
  assert.match(prog, /<option value="h1 alibaba" label="6 findings"><\/option>/);
  assert.match(els['fx-platform-filter'].innerHTML, /<option value="h1">HackerOne \(7\)<\/option>/);
  assert.match(els['fx-report-filter'].innerHTML, /Has report link \(3\)/);
  Object.assign(win.FindingsPage.state, { platform: 'h1', program: 'alibaba', report: '1' });
  await win.loadFindingsPage();
  const last = calls.fetch.filter((p) => p.startsWith('/api/findings?')).pop();
  assert.ok(last.includes('program=alibaba') && last.includes('platform=h1') && last.includes('report=1'), last);
});

test('the program filter is a search box: whole names apply as you type, Enter takes a unique partial match', async () => {
  const facets = { total: 12, ai: {}, status: {}, platforms: { h1: 9, ywh: 2, bc: 1 }, no_program: 4,
    programs: [{ platform: 'h1', program: 'alibaba', count: 6 }, { platform: 'ywh', program: 'alibaba', count: 2 },
      { platform: 'h1', program: 'sea', count: 3 }, { platform: 'bc', program: EVIL, count: 1 }] };
  const { win, els, calls } = load([{ id: 1, title: 't', status: 'discovered' }], { facets });
  await win.loadFindingsPage();
  const st = win.FindingsPage.state;
  const input = els['fx-program-filter'];
  const apply = (v, final) => { input.value = v; return win.FindingsPage.applyProgramSearch(input, final); };
  assertInert(els['fx-program-list'].innerHTML);
  assert.equal(input.value, '');
  // Part of a name: nothing while typing; Enter needs a single match.
  assert.equal(apply('ali', false), false);
  assert.equal(apply('ali', true), false);
  assert.equal(input['attr:aria-invalid'], 'true');
  assert.match(input.title, /2 programs match/);
  assert.equal(st.program, '');
  // A whole name (any case) applies while typing, with its platform.
  assert.equal(apply('H1 Alibaba', false), true);
  assert.deepEqual([st.platform, st.program, input.value, input['attr:aria-invalid']], ['h1', 'alibaba', 'h1 alibaba', 'false']);
  assert.equal(apply('se', true), true);
  assert.deepEqual([st.platform, st.program, input.value], ['h1', 'sea', 'h1 sea']);
  await win.loadFindingsPage();
  const last = calls.fetch.filter((p) => p.startsWith('/api/findings?')).pop();
  assert.ok(last.includes('program=sea') && last.includes('platform=h1'), last);
  assert.equal(input.value, 'h1 sea', 'the box shows the active program after a reload');
  // No match keeps the current filter.
  assert.equal(apply('zzz', true), false);
  assert.match(input.title, /No program matches/);
  assert.equal(st.program, 'sea');
  assert.equal(apply('no program', false), true);
  assert.deepEqual([st.platform, st.program], ['', '__none__']);
  // Clearing the box shows every program and drops the platform it picked.
  apply('h1 sea', false);
  assert.equal(apply('', false), true);
  assert.deepEqual([st.platform, st.program], ['', '']);
  // A platform picked by hand stays when the program is cleared.
  Object.assign(st, { platform: 'ywh', platformFromProgram: false });
  assert.equal(apply('', false), false);
  assert.equal(st.platform, 'ywh');
});

test('report links: http(s) is a link, anything else is text; adding one uses the in-page dialog', async () => {
  const items = [
    { id: 1, title: 'a', status: 'submitted', report_ref: 'https://hackerone.com/reports/2401337' },
    { id: 2, title: 'b', status: 'submitted', report_ref: 'javascript:alert(1)' },
    { id: 3, title: 'c', status: 'submitted', report_ref: 'H1#99' },
    { id: 4, title: 'd', status: 'discovered' },
  ];
  const { win, els, calls } = load(items, { promptAnswer: ' https://bugcrowd.com/submissions/x ' });
  await win.loadFindingsPage();
  const html = els['fx-results'].innerHTML;
  assertInert(html);
  assert.match(html, /<a class="fx-reflink" href="https:\/\/hackerone.com\/reports\/2401337" target="_blank" rel="noopener noreferrer"/);
  assert.match(html, /<span class="fx-reflink" title="Report">javascript:alert\(1\)<\/span>/);
  assert.match(html, /<span class="fx-reflink" title="Report">H1#99<\/span>/);
  assert.match(html, /data-fx-reflink="4"[^>]*>Add link</);
  assert.match(html, /data-fx-reflink="1"[^>]*>Edit link</);
  assert.equal(await win.FindingsPage.editReportLink(4, ''), 'https://bugcrowd.com/submissions/x');
  assert.equal(JSON.stringify(calls.patch.pop()), JSON.stringify(['/api/findings/4', { report_ref: 'https://bugcrowd.com/submissions/x' }]));
  // Marking Submitted asks for the link in the page (native prompt() throws here).
  assert.equal(await win.FindingsPage.setStatus(4, 'submitted'), true);
  assert.equal(JSON.stringify(calls.patch.pop()), JSON.stringify(['/api/findings/4', { status: 'submitted', report_ref: 'https://bugcrowd.com/submissions/x' }]));
  assert.ok(calls.prompt.length >= 2);
});

test('cancelling the report-link dialog changes nothing', async () => {
  const { win, calls } = load([{ id: 4, title: 'd', status: 'discovered' }]);
  await win.loadFindingsPage();
  assert.equal(await win.FindingsPage.editReportLink(4, ''), null);
  assert.equal(await win.FindingsPage.setStatus(4, 'submitted'), false);
  assert.equal(calls.patch.length, 0);
});

test('closed findings are hidden by default; the toggle shows how many and brings them back', async () => {
  const facets = { total: 4, ai: {}, status: {}, closed: 2110 };
  let { win, els, calls } = load([{ id: 1, title: 't', status: 'discovered' }], { facets });
  await win.loadFindingsPage();
  const first = calls.fetch.filter((p) => p.startsWith('/api/findings?')).pop();
  assert.ok(first.includes('closed=0'), first);
  const tog = els['fx-closed-toggle'];
  assert.equal(tog.hidden, false);
  assert.match(tog.innerHTML, /Show closed <b>2,110<\/b>/);
  win.FindingsPage.state.showClosed = true;
  await win.loadFindingsPage();
  const second = calls.fetch.filter((p) => p.startsWith('/api/findings?')).pop();
  assert.ok(!second.includes('closed='), second);
  assert.match(tog.innerHTML, /Hide closed/);
  // Filtering by a closed status shows them whatever the toggle says.
  Object.assign(win.FindingsPage.state, { showClosed: false, status: 'rejected' });
  await win.loadFindingsPage();
  assert.equal(tog.disabled, true);
  ({ win, els } = load([{ id: 1, title: 't', status: 'discovered' }], { facets: { total: 1, ai: {}, status: {}, closed: 0 } }));
  await win.loadFindingsPage();
  assert.equal(els['fx-closed-toggle'].hidden, true, 'nothing closed: no toggle');
});

test('comments render as inert, escaped text, each with a delete', () => {
  const { win } = load([HOSTILE]);
  const list = [{ id: 1, author: EVIL, body: `${EVIL} retested, still vuln`, created_at: 1700000000 }];
  const html = win.FindingsPage.renderComments(list);
  assertInert(html);
  assert.ok(html.includes('&lt;img src=x onerror=alert(1)&gt;'), 'hostile comment body stays escaped text');
  assert.ok(html.includes('data-act="comment-del"'), 'a per-comment delete');
  assert.equal(win.FindingsPage.renderComments([]), '<p class="tri-why fx-muted">No comments yet.</p>');
});

test('drawer has a Comments section; members comment, submit, delete and agent-validate', async () => {
  let res = load([HOSTILE]);
  await res.win.FindingsPage.openDetail(7);
  let html = res.created.find((e) => e.innerHTML.includes('tri-drawer')).innerHTML;
  assert.ok(html.includes('<h3>Comments</h3>'), 'comments section present');
  assertInert(html);
  assert.ok(html.includes('data-act="comment-add"'), 'admin gets the add box');
  res = load([HOSTILE], { role: 'member' });
  await res.win.FindingsPage.openDetail(7);
  html = res.created.find((e) => e.innerHTML.includes('tri-drawer')).innerHTML;
  assert.ok(html.includes('<h3>Comments</h3>'), 'members see the thread');
  assert.ok(html.includes('data-act="comment-add"'), 'members comment too');
  assert.ok(html.includes('data-act="review"') && html.includes('data-act="notify"'), 'members AI-review and send to Discord');
  for (const act of ['submit', 'validate', 'delete']) {
    assert.ok(html.includes(`data-act="${act}"`), `members lack ${act}`);
  }
});

test('the Stage column is the control: the row pill is a click-to-set button, no separate stage column', async () => {
  const { win, els } = load([{ id: 1, title: 't', status: 'discovered', severity: 'high', module: 'nuclei' }]);
  await win.loadFindingsPage();
  const html = els['fx-results'].innerHTML;
  assert.ok(html.includes('data-fx-stageedit="1"'), 'the pill is a click-to-set control');
  assert.ok(html.includes('tri-pill-btn'), 'pill rendered as a button');
  assert.ok(!html.includes('data-fx-setstage'), 'the standalone Set stage column is gone from the table');
  assert.ok(!html.includes('<th>Set stage</th>'), 'no Set stage header');
  // Findings are shared: a member labels and deletes them too.
  const m = load([{ id: 1, title: 't', status: 'discovered' }], { role: 'member' });
  await m.win.loadFindingsPage();
  const mhtml = m.els['fx-results'].innerHTML;
  assert.ok(mhtml.includes('data-fx-stageedit="1"'), 'members set the label');
  assert.ok(mhtml.includes('data-fx-del='), 'members delete too');
});

test('a comment count shows as an icon badge on the row', async () => {
  let { win, els } = load([{ id: 1, title: 't', status: 'discovered', comment_count: 3 }]);
  await win.loadFindingsPage();
  assert.match(els['fx-results'].innerHTML, /class="fx-cmt"[^>]*>\s*<svg class="ui-icon ui-icon-comment" data-icon="comment"[^>]*>.*?<\/svg> 3</);
  ({ win, els } = load([{ id: 1, title: 't', status: 'discovered', comment_count: 0 }]));
  await win.loadFindingsPage();
  assert.ok(!els['fx-results'].innerHTML.includes('fx-cmt'), 'no badge when there are no comments');
});

test('the drawer uses the one label control — no leftover verdict pill or Mark TP/FP/Clear buttons', async () => {
  const { win, created } = load([HOSTILE]);
  await win.FindingsPage.openDetail(7);
  const html = created.find((e) => e.innerHTML.includes('tri-drawer')).innerHTML;
  // The 4-label select is the sole verdict control; the old verdict mutators are gone.
  assert.ok(html.includes('data-fx-setstage'), 'the label select is there');
  assert.ok(html.includes('class="fx-dlabel"'), 'the select is captioned "Label"');
  for (const act of ['tp', 'fp', 'clear', 'impact']) {
    assert.ok(!html.includes(`data-act="${act}"`), `no leftover data-act="${act}" button`);
  }
  assert.ok(!/·\s*you<\/span>/.test(html.replace(/data-stage="[^"]*"/g, '')), 'no old "· you" verdict pill competing with the label');
  const opts = [...html.matchAll(/<option value="([a-z_]+)"/g)].map((m) => m[1]);
  const labels = opts.filter((o) => ['not_reviewed', 'reportable', 'reported', 'not_reportable', 'needs_impact', 'needs_review', 'true_positive', 'false_positive', 'due', 'later'].includes(o));
  assert.deepEqual([...new Set(labels)], ['not_reviewed', 'reportable', 'reported', 'not_reportable'], 'only the four labels are settable');
});

test('the drawer shows the AI\u2019s own call as separate "AI:" metadata, not a second verdict', async () => {
  const now = Math.floor(Date.now() / 1000);
  // Untouched finding whose only verdict is the model's — shows as AI metadata.
  const { win, created } = load([{ id: 9, title: 'ai only', status: 'discovered', ai: { verdict: 'true_positive', confidence: 92, status: 'done' } }]);
  await win.FindingsPage.openDetail(9);
  const html = created.find((e) => e.innerHTML.includes('tri-drawer')).innerHTML;
  assert.match(html, /class="fx-agent" data-av="true_positive"[^>]*>AI: [^<]*92%/);
  // A finding the operator labelled shows NO "AI:" pill (the label is theirs).
  const r2 = load([{ id: 10, title: 'human', status: 'validated', ai: { verdict: 'true_positive', human_verdict: 'true_positive' } }]);
  await r2.win.FindingsPage.openDetail(10);
  const h2 = r2.created.find((e) => e.innerHTML.includes('tri-drawer')).innerHTML;
  assert.ok(!h2.includes('>AI: '), 'no AI pill when the operator set the label');
});

// ── Bulk delete ──────────────────────────────────────────────────────────
// Two shapes: an explicit id set (the checkboxes) and the whole filtered set
// ("delete all N matching", which reaches rows that aren't on screen). The
// second one must send the SAME filter the list is showing.

test('bulk delete by ids posts the selection', async () => {
  const items = [{ id: 1, title: 'a', status: 'discovered' }, { id: 2, title: 'b', status: 'discovered' }];
  const { win, calls } = load(items);
  await win.loadFindingsPage();
  win.FindingsPage.state.selected.add(1);
  win.FindingsPage.state.selected.add(2);
  win.FindingsPage.render();
  await win.FindingsPage.bulkDelete();
  const [url, body] = calls.post.filter(([p]) => p === '/api/findings/bulk-delete').pop();
  assert.equal(url, '/api/findings/bulk-delete');
  // JSON round-trip: the body is built inside the vm realm, so its prototype
  // isn't this realm's Object and a deep-equal on it alone fails.
  assert.deepEqual(JSON.parse(JSON.stringify(body)), { ids: [1, 2] });
});

test('"delete all matching" sends the live filter, not the page of ids', async () => {
  const { win, calls } = load([{ id: 1, title: 'a', status: 'discovered' }], { total: 412 });
  Object.assign(win.FindingsPage.state, { stage: 'not_reportable', severity: 'info', module: 'nuclei' });
  await win.loadFindingsPage();
  await win.FindingsPage.deleteFiltered();
  const [, body] = calls.post.filter(([p]) => p === '/api/findings/bulk-delete').pop();
  assert.deepEqual(JSON.parse(JSON.stringify(body)), { filter: { stage: 'not_reportable', severity: 'info', module: 'nuclei', closed: '0' } });
  assert.ok(!('ids' in body), 'never mixes ids into a filter delete');
});

test('"delete all matching" refuses to run with no filter at all', async () => {
  const { win, calls, toasts } = load([{ id: 1, title: 'a', status: 'discovered' }], { total: 9 });
  await win.loadFindingsPage();
  await win.FindingsPage.deleteFiltered();
  assert.equal(calls.post.filter(([p]) => p === '/api/findings/bulk-delete').length, 0, 'nothing posted');
  assert.match(JSON.stringify(toasts()), /narrow it/i, 'and it says why');
});

test('the bulk bar offers the filtered delete only when the filter holds more than the selection', async () => {
  let { win, els } = load([{ id: 1, title: 'a', status: 'discovered' }], { total: 1 });
  await win.loadFindingsPage();
  win.FindingsPage.state.selected.add(1);
  win.FindingsPage.render();
  assert.ok(!els['fx-results'].innerHTML.includes('data-fx-delfiltered'), 'selection already covers the filter');
  ({ win, els } = load([{ id: 1, title: 'a', status: 'discovered' }], { total: 412 }));
  await win.loadFindingsPage();
  win.FindingsPage.state.selected.add(1);
  win.FindingsPage.render();
  assert.match(els['fx-results'].innerHTML, /data-fx-delfiltered[^>]*>Delete all 412 matching/, 'offers the wider delete with its count');
});

test('the manual evidence note is labelled "Evidence" in the drawer, matching the Add dialog', async () => {
  const { win, created } = load([HOSTILE]);
  await win.FindingsPage.openDetail(7);
  const html = created.find((e) => e.innerHTML.includes('tri-drawer')).innerHTML;
  assert.ok(html.includes('<h3>Evidence</h3>'), 'notes section relabelled to Evidence');
  assert.ok(!html.includes('<h3>Notes</h3>'), 'old Notes label gone');
});

// ── Target filter ────────────────────────────────────────────────────────
// Scoping the list to one hunted domain: the datalist is built from the
// facets and its entries are target names read off scanned hosts, so they
// are untrusted text like every other field on this page.

test('the target filter reaches the API as ?target= and the datalist is built from the facets', async () => {
  const facets = {
    total: 3, ai: {}, stages: {}, status: {},
    targets: [{ target: 'example.com', count: 12 }, { target: 'other.org', count: 3 }],
  };
  const { win, els, calls } = load([HOSTILE], { facets });
  await win.loadFindingsPage();

  // No target set: the parameter is left off entirely.
  const first = calls.fetch.find((p) => p.startsWith('/api/findings?'));
  assert.ok(first, 'findings were loaded');
  assert.doesNotMatch(first, /[?&]target=/, 'an empty target must not be sent');

  // The datalist offers every target the facets reported, with its count.
  const list = els['fx-target-list'].innerHTML;
  assert.match(list, /<option value="example\.com" label="12 findings">/);
  assert.match(list, /<option value="other\.org" label="3 findings">/);

  // Picking one filters the list. focusTarget sets the state and navigates;
  // the reload is the Findings tab loading, which the harness stands in for.
  win.FindingsPage.focusTarget('example.com');
  assert.ok(calls.nav.includes('findings'), 'focusTarget opens the Findings tab');
  await win.loadFindingsPage();
  const after = calls.fetch.filter((p) => p.startsWith('/api/findings?')).pop();
  assert.match(after, /[?&]target=example\.com(&|$)/);
});

test('focusTarget drops the other filters so the target is what you see', async () => {
  const { win, calls } = load([HOSTILE]);
  await win.loadFindingsPage();
  Object.assign(win.FindingsPage.state, { scanId: 's1', program: 'acme', platform: 'h1', severity: 'low', q: 'junk', stage: 'reported' });
  win.FindingsPage.focusTarget('example.com');
  await win.loadFindingsPage();
  const url = calls.fetch.filter((p) => p.startsWith('/api/findings?')).pop();
  assert.match(url, /[?&]target=example\.com(&|$)/);
  for (const stale of ['scan_id=', 'program=', 'platform=', 'severity=', 'q=', 'stage=']) {
    assert.ok(!url.includes(stale), `${stale} survived focusTarget: ${url}`);
  }
});

test('a hostile target name stays inert in the datalist', async () => {
  const facets = {
    total: 1, ai: {}, stages: {}, status: {},
    targets: [{ target: '"><img src=x onerror=alert(1)>', count: 1 }],
  };
  const { win, els } = load([HOSTILE], { facets });
  await win.loadFindingsPage();
  assertInert(els['fx-target-list'].innerHTML);
});

test('collab: row chips, drawer split and the Collabs view stay inert and add up', async () => {
  const evil = { ...HOSTILE, id: 9, collab: { platform_status: '"><b>', bounty: 1000, currency: 'X"><b>', collaborators: [{ name: EVIL, split: 30 }, { name: 'bob', split: 20 }] } };
  const { win, els } = load([evil]);
  await win.loadFindingsPage();
  const row = els['fx-results'].innerHTML;
  assertInert(row);
  assert.match(row, /fx-bounty/);
  assert.match(row, /2 collaborators/);
  assert.doesNotMatch(row, /fx-pst"/, 'an unknown platform status shows no chip');
  const tones = (html) => [...html.matchAll(/class="(?:fx-pst|eg-schip[^"]*)" data-s="([^"]*)"/g)].map((m) => m[1]);
  for (const v of tones(row)) assert.ok(['not_started', 'in_progress', 'on_hold', 'closed', 'done', 'none'].includes(v), `data-s=${v}`);

  const P = win.FindingsPage;
  const sh = P.sharesOf({ bounty: 1000, collaborators: [{ name: 'a', split: 30 }, { name: 'b', split: 20 }] });
  assert.deepEqual([sh.mine, sh.mineAmount, sh.people[0].amount, sh.people[1].amount], [50, 500, 300, 200]);
  assert.equal(P.money(1234.5, 'nope'), '$1,234.50');

  const sec = P.collabSectionHTML({ ...evil, collab: { ...evil.collab, platform_status: 'paid', currency: 'EUR' } }, evil.collab.collaborators);
  assertInert(sec);
  assert.match(sec, /data-fx-cfield="platform_status"/);
  assert.match(sec, /data-fx-cfield="bounty"/);
  assert.match(sec, /data-fx-cname/);
  assert.match(sec, /data-fx-csplit/);
  assert.match(sec, />You<\/td><td>50%<\/td>/);
  assert.match(sec, /€500/);
  assert.match(sec, /value="paid" selected/);
  assert.deepEqual(tones(sec), ['done']);
  assert.match(P.collabSectionHTML({ collab: {} }, [{ name: 'a', split: 70 }, { name: 'b', split: 40 }]), /110%, more than 100%/);

  const view = P.collabsHTML({ findings: [evil], people: [{ name: 'You', findings: 1, paid: 1, earned: { USD: 500 } }, { name: EVIL, findings: 1, paid: 1, earned: { USD: 300 } }] });
  assertInert(view);
  assert.match(view, /fx-person me/);
  assert.match(view, /\$500/);
  assert.match(view, /data-fx-pstatus="9"/);
  assert.match(view, /data-fx-open="9"/);
  assert.match(P.collabsHTML({ findings: [] }), /No shared findings yet/);

  assert.match(els['fx-kpis'].innerHTML, /data-fx-collabs/);
  const src = fs.readFileSync(path.join(repoRoot, 'internal/api/ui/pages/findings.js'), 'utf8');
  assert.match(src, /\/api\/findings\/\$\{num\(id\)\}\/collab/);
  assert.match(src, /'\/api\/findings\/collabs'/);
});

test('collab: filter chips narrow the Collabs table by collaborator', async () => {
  const { win } = load([]);
  const P = win.FindingsPage;
  const mk = (id, title, name, split) => ({ id, title, platform: 'h1', program: 'acme', collab: { platform_status: 'triaged', bounty: 100, currency: 'USD', collaborators: [{ name, split }] } });
  const data = {
    findings: [mk(11, 'Alpha finding', 'alice', 40), mk(12, 'Bravo finding', 'bob', 25)],
    people: [{ name: 'You', findings: 2, paid: 0, earned: {} }, { name: 'alice', findings: 1, paid: 0, earned: {} }, { name: 'bob', findings: 1, paid: 0, earned: {} }],
  };

  // Unfiltered: chip bar has All + one chip per collaborator (not "You"), both rows shown.
  P.state.collabFilter = '';
  let view = P.collabsHTML(data);
  assertInert(view);
  assert.match(view, /class="fx-cfilter"/);
  assert.match(view, /data-fx-cfilter=""[^>]*>All/);
  assert.match(view, /data-fx-cfilter="alice"/);
  assert.match(view, /data-fx-cfilter="bob"/);
  assert.doesNotMatch(view, /data-fx-cfilter="You"/, '"You" is never a filter chip');
  assert.match(view, /Alpha finding/);
  assert.match(view, /Bravo finding/);

  // Filter to alice: only her finding shows, and her chip is active.
  P.state.collabFilter = 'alice';
  view = P.collabsHTML(data);
  assert.match(view, /Alpha finding/);
  assert.doesNotMatch(view, /Bravo finding/);
  assert.match(view, /class="fx-cchip active" data-fx-cfilter="alice"/);

  // A stale filter (nobody by that name) falls back to showing everything.
  P.state.collabFilter = 'nobody';
  view = P.collabsHTML(data);
  assert.match(view, /Alpha finding/);
  assert.match(view, /Bravo finding/);
  assert.match(view, /class="fx-cchip active" data-fx-cfilter=""/);
  P.state.collabFilter = '';
});
