const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const repoRoot = path.resolve(__dirname, '../..');
const EVIL = '<img src=x onerror=alert(1)>';

// A form field as the window reads and fills it.
const el = (extra) => ({ value: '', style: {}, hidden: false, dataset: {}, addEventListener() {}, focus() {}, ...extra });

function load(fields = {}, mode = null) {
  const sent = [];
  const toasts = [];
  const modal = el({ querySelector: () => null });
  const known = {
    'wiz-body': el({ innerHTML: '', querySelectorAll: () => [] }), 'wiz-launch': el(), 'wiz-back': el(), 'launch-wizard-modal': modal,
    'scan-schedules': el({ innerHTML: '' }), ...fields,
  };
  const when = el({ dataset: { zone: 'Africa/Cairo' } });
  const document = {
    getElementById: (id) => known[id] || null,
    querySelector: (q) => (q === '.ss-when' ? when : q.includes('ss-mode') && mode ? { value: mode } : null),
    querySelectorAll: (q) => (q.includes('#wiz-body') ? Object.entries(known).filter(([id]) => id.startsWith('wiz-') && !['wiz-body', 'wiz-launch', 'wiz-back'].includes(id)).map(([id, e]) => Object.assign(e, { id })) : []),
    addEventListener() {},
  };
  const reply = (method) => async (url, body) => { sent.push([method, url, JSON.parse(JSON.stringify(body ?? null))]); return { scan_id: 'scan-1', next_run_at: 1798250400 }; };
  const window = {
    esc: (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])),
    scanTypeLabel: (t) => ({ ports: ' Ports', nuclei: ' Nuclei' }[t] || t),
    apiPost: reply('POST'), apiPatch: reply('PATCH'), apiFetch: async () => ({ schedules: [] }),
    showToast: (...a) => toasts.push(a), state: { view: 'scans' },
    ScanMeta: { launchMetaFields: () => '', readLaunchMeta: () => ({ name: 'Nightly', description: '', private: false }) },
  };
  const context = { console, document, window, Date, Math, Number, String, JSON, Object, Array, Set, Intl, Promise, setTimeout: () => 0 };
  vm.createContext(context);
  for (const rel of ['scan-schedules.js', 'launch-wizard.js']) {
    vm.runInContext(fs.readFileSync(path.join(repoRoot, 'internal/api/ui/pages', rel), 'utf8'), context, { filename: rel });
  }
  return { w: window, sent, toasts, known };
}

const schedule = (over) => ({
  id: 1, name: '', description: '', kind: 'route', starts_at: '2026-12-26T03:00', timezone: 'UTC', repeat: 'daily', next_run_at: 1798250400,
  state: 'on', scan_type: 'ports', target: 'example.com', when: 'every day at 03:00', last_run_at: 0, last_scans: [], last_note: '', last_failed: false, ...over,
});
const whenFields = { 'ss-date': el({ value: '2026-12-26' }), 'ss-time': el({ value: '03:00' }), 'ss-repeat': el({ value: 'daily' }), 'ss-fields': el() };

test('a scheduled scan row is inert text and links each scan of the last run', () => {
  const { w } = load();
  const html = w.ScanSchedules.rowHTML(schedule({ name: EVIL, target: EVIL, last_note: EVIL, last_run_at: 1798164000, last_scans: ['scan-a', 'scan-b'] }));
  assert.doesNotMatch(html, /<img/i);
  assert.match(html, /href="\/scans\/scan-a"/);
  assert.match(html, /href="\/scans\/scan-b"/);
  assert.match(html, /Every day at 03:00/);
});

test('a scheduled hunt links to its hunts and is edited in the New hunt form', async () => {
  const { w, sent } = load();
  const hunt = schedule({ id: 8, kind: 'hunt', scan_type: 'hunt', name: 'Weekly', target: 'Acme · everything in scope', last_run_at: 1798164000, last_scans: ['12'] });
  const html = w.ScanSchedules.rowHTML(hunt);
  assert.match(html, /href="\/hunts\/function\/tasks\/detail\/\?id=12" data-ss-hunt="12"/);
  assert.doesNotMatch(html, /\/scans\//);
  assert.match(html, /AutoAi run · Acme · everything in scope/);
  assert.doesNotMatch(w.ScanSchedules.rowHTML({ ...hunt, last_failed: true, last_note: 'paused' }), /<a /, 'the kept run is an older one');
  const opened = [];
  w.HuntEnginePage = { open: (p) => opened.push(p) };
  w.openLaunchWizard = () => opened.push('wizard');
  await w.ScanSchedules.act('edit', hunt);
  await w.ScanSchedules.act('edit', schedule({}));
  assert.deepEqual(opened, ['/function/tasks/?schedule=8', 'wizard']);
  let asked = '';
  w.uiConfirm = async (text) => { asked = text; return false; };
  await w.ScanSchedules.act('delete', hunt);
  assert.match(asked, /The AutoAi runs it started stay/);
  await w.ScanSchedules.act('pause', hunt);
  assert.deepEqual(sent, [['PATCH', '/api/scan-schedules/8', { enabled: false }]]);
});

test('ended schedules are out of the way, a failed one stays in sight', () => {
  const { w, known } = load();
  w.ScanSchedules.set([schedule({ name: 'Live one' }), schedule({ id: 2, name: 'Done one', state: 'ended' }), schedule({ id: 3, name: 'Broken one', state: 'ended', last_failed: true, last_note: 'no live hosts' })]);
  w.ScanSchedules.render();
  const html = known['scan-schedules'].innerHTML;
  assert.match(html, /Live one/);
  assert.match(html, /Broken one/);
  assert.match(html, /is-bad/);
  assert.doesNotMatch(html, /Done one/);
  assert.match(html, /Show ended \(1\)/);
  w.ScanSchedules.set([]);
  w.ScanSchedules.render();
  assert.equal(known['scan-schedules'].innerHTML, '', 'nothing on the page without schedules');
});

test('next run reads as today, tomorrow or a date', () => {
  const { w } = load();
  const now = new Date(2026, 11, 25, 1, 0);
  const at = (d, h) => new Date(2026, 11, d, h, 0).getTime() / 1000;
  assert.equal(w.ScanSchedules.shortDate(at(25, 3), now), 'today 03:00');
  assert.equal(w.ScanSchedules.shortDate(at(26, 3), now), 'tomorrow 03:00');
  assert.match(w.ScanSchedules.shortDate(at(28, 3), now), /^Mon,? 28 Dec, 03:00$/);
});

test('Launch sends the scan at once, Schedule saves the same request with its time', async () => {
  const form = () => ({ 'wiz-template': el({ value: 'http/cves/2026/CVE-2026-10001.yaml' }), 'wiz-nuclei-targeted': el({ type: 'checkbox', checked: false }) });
  const now = load(form(), 'now');
  now.w.openLaunchWizard('nuclei');
  await now.w.wizardLaunch();
  assert.deepEqual(now.sent, [['POST', '/api/subdomains/nuclei/run', { template: 'http/cves/2026/CVE-2026-10001.yaml', name: 'Nightly', targeted: false }]]);

  const later = load({ ...form(), ...whenFields }, 'later');
  later.w.openLaunchWizard('nuclei');
  await later.w.wizardLaunch();
  const [method, url, body] = later.sent[0];
  assert.equal(`${method} ${url}`, 'POST /api/scan-schedules');
  assert.equal(body.endpoint, '/api/subdomains/nuclei/run');
  assert.equal(body.payload.template, 'http/cves/2026/CVE-2026-10001.yaml');
  assert.deepEqual([body.name, body.at, body.timezone, body.repeat], ['Nightly', '2026-12-26T03:00', 'Africa/Cairo', 'daily']);
  assert.equal(body.form.type, 'nuclei');
  assert.equal(body.form.values['wiz-template'], 'http/cves/2026/CVE-2026-10001.yaml');
});

test('a template scan runs on every host by default and can have its own webhook', async () => {
  const hook = 'https://example.com/hook/1/abc';
  const { w, sent, known } = load({ 'wiz-template': el({ value: 'x.yaml' }), 'wiz-nuclei-targeted': el({ type: 'checkbox', checked: false }), 'wiz-webhook': el({ value: ` ${hook} ` }), ...whenFields }, 'later');
  w.openLaunchWizard('nuclei');
  const html = known['wiz-body'].innerHTML;
  assert.match(html, /<input type="checkbox" id="wiz-nuclei-targeted"\s*\/>/, 'not ticked');
  assert.match(html, /id="wiz-webhook"/);
  await w.wizardLaunch();
  assert.equal(sent[0][2].payload.webhook, hook);
  assert.equal(JSON.stringify(sent[0][2].form).includes('webhook'), false, 'the form that is kept does not hold it');

  const masked = 'https://example.com/[redacted]';
  const fields = { 'wiz-template': el(), 'wiz-nuclei-targeted': el({ type: 'checkbox' }), 'wiz-webhook': el(), ...whenFields };
  const a = load(fields);
  a.w.openLaunchWizard(null, { schedule: schedule({ id: 9, form: { type: 'nuclei', values: { 'wiz-template': 'x.yaml' } }, body: { template: 'x.yaml', webhook: masked } }) });
  assert.equal(fields['wiz-webhook'].value, masked);
  await a.w.wizardLaunch();
  assert.equal(a.sent[0][2].payload.webhook, masked, 'the server puts the stored one back');
});

test('CVE templates can only be scheduled, from the radar or a list', async () => {
  const fields = { 'wiz-cves': el({ value: 'cve-2026-10001, CVE-2026-10002' }), 'wiz-minage': el({ value: '30' }), 'wiz-perrun': el({ value: '5' }), ...whenFields };
  const { w, sent, known, toasts } = load(fields);
  w.openLaunchWizard('cves');
  assert.equal(known['wiz-launch'].textContent, 'Schedule');
  await w.wizardLaunch();
  assert.deepEqual(sent[0][2].payload, { cves: ['CVE-2026-10001', 'CVE-2026-10002'], min_age_days: 30, per_run: 5 });
  assert.equal(sent[0][2].endpoint, 'cves');
  fields['wiz-cves'].value = 'log4shell';
  await w.wizardLaunch();
  assert.equal(sent.length, 1);
  assert.match(toasts.at(-1)[2], /CVE-2026-12345/);
});

test('editing refills the form; a schedule made by an agent keeps its scan', async () => {
  const fields = { 'wiz-template': el(), 'wiz-nuclei-targeted': el({ type: 'checkbox', checked: true }), ...whenFields };
  const a = load(fields);
  a.w.openLaunchWizard(null, { schedule: schedule({ id: 7, form: { type: 'nuclei', values: { 'wiz-template': 'x.yaml', 'wiz-nuclei-targeted': false } } }) });
  assert.equal(fields['wiz-template'].value, 'x.yaml');
  assert.equal(fields['wiz-nuclei-targeted'].checked, false);
  assert.equal(a.known['wiz-launch'].textContent, 'Save');
  await a.w.wizardLaunch();
  assert.equal(`${a.sent[0][0]} ${a.sent[0][1]}`, 'PATCH /api/scan-schedules/7');

  const b = load({ ...whenFields });
  b.w.openLaunchWizard(null, { schedule: schedule({ id: 8, kind: 'type', target: EVIL }) });
  assert.doesNotMatch(b.known['wiz-body'].innerHTML, /<img/i);
  await b.w.wizardLaunch();
  assert.equal(b.sent[0][2].endpoint, undefined, 'its scan is left as it is');
  assert.equal(b.sent[0][2].at, '2026-12-26T03:00');
});
