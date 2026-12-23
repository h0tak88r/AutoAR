const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const repoRoot = path.resolve(__dirname, '../..');
const read = (rel) => fs.readFileSync(path.join(repoRoot, rel), 'utf8');
const EVIL = '<img src=x onerror=alert(1)>';
const NOW = 1_800_000_000;

function el(extra = {}) {
  const handlers = {};
  return {
    innerHTML: '', textContent: '', value: '', checked: false, className: '', style: {},
    classList: { toggle() {}, add() {}, remove() {} },
    setAttribute() {}, getAttribute() { return null; },
    addEventListener(type, fn) { handlers[type] = fn; },
    handlers,
    ...extra,
  };
}

// Loads monitor.js in a VM with a stub DOM. routes maps an API path to its
// JSON answer; every POST and DELETE is recorded.
function load(routes, opts = {}) {
  const els = {
    'monitor-ports-container': el(),
    'monitor-ports-chip': el(),
    'monitor-ports-target-input': el({ value: '' }),
    'monitor-ports-interval': el({ value: '43200' }),
    'monitor-ports-top': el({ value: '100' }),
    'monitor-ports-subs': el({ checked: true }),
    'monitor-ports-autostart': el({ checked: true }),
    'view-monitor': el(),
  };
  const calls = { fetch: [], post: [], del: [], toast: [], confirm: [] };
  const context = {
    console, Date, Map, Math, Number, Object, Promise, Set, String, encodeURIComponent, setTimeout: (fn) => fn(),
    document: {
      getElementById: (id) => els[id] || null,
      querySelectorAll: () => [],
      addEventListener() {},
    },
    localStorage: { getItem: () => null, setItem() {} },
    window: {},
  };
  context.window = {
    state: { view: 'elsewhere', _me: { role: opts.role || 'admin' } },
    esc: (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])),
    fmtDate: (v) => String(v ?? ''),
    fmtInterval: (s) => `${Math.round(Number(s) / 3600)}h`,
    emptyState: (icon, title, desc) => `<div class="empty-state">${context.window.esc(title)} ${context.window.esc(desc)}</div>`,
    apiFetch: async (p) => {
      calls.fetch.push(p);
      if (!(p in routes)) throw new Error(`unexpected GET ${p}`);
      const v = routes[p];
      if (v instanceof Error) throw v;
      return JSON.parse(JSON.stringify(v));
    },
    // Bodies are copied out of the VM realm so deepEqual compares plain objects.
    apiPost: async (p, b) => { calls.post.push([p, JSON.parse(JSON.stringify(b))]); return opts.postReply || { ok: true }; },
    apiDelete: async (p) => { calls.del.push(p); return { ok: true }; },
    showToast: (...a) => calls.toast.push(a),
    uiConfirm: async (msg) => { calls.confirm.push(msg); return opts.confirm !== false; },
  };
  vm.createContext(context);
  const rel = 'internal/api/ui/pages/monitor.js';
  vm.runInContext(read(rel), context, { filename: rel });
  return { win: context.window, els, calls };
}

function assertInert(html) {
  assert.doesNotMatch(html, /<(img|iframe|script)\b/i, 'injected element');
  for (const tag of html.match(/<[a-z][^>]*>/gi) || []) {
    assert.doesNotMatch(tag.replace(/"[^"]*"/g, '""'), /\son[a-z]+\s*=/i, tag);
  }
}

const TARGET = {
  id: 7, target: 'example.com', kind: 'domain', include_subdomains: true, top_ports: '100',
  interval_seconds: 43200, is_running: true, runs: 3, created_at: NOW - 86400,
  last_run_at: NOW - 3600, next_run_at: NOW + 39600, last_duration_sec: 95,
  hosts_total: 812, hosts_scanned: 500, host_cap_hit: true, last_opened: 1, last_closed: 1,
  open_ports: 3, hosts_with_ports: 2, scanning: false, queued: false, host_cap: 500, now: NOW,
};

const PORTS = {
  open_ports: 3,
  closed_ports: 1,
  hosts: [
    {
      host: 'api.example.com', first_seen: NOW - 86400, last_seen: NOW - 3600, new: 1,
      ports: [
        { port: 22, protocol: 'tcp', service: 'ssh', first_seen: NOW - 86400, last_seen: NOW - 3600, new: false },
        { port: 8443, protocol: 'tcp', service: 'https-alt', first_seen: NOW - 3600, last_seen: NOW - 3600, new: true },
      ],
      closed: [{ port: 8080, protocol: 'tcp', service: 'http-proxy', first_seen: NOW - 86400, last_seen: NOW - 50000, closed_at: NOW - 3600, new: false }],
    },
    {
      host: `x${EVIL}.example.com`, first_seen: NOW - 86400, last_seen: NOW - 3600, new: 0,
      ports: [{ port: 443, protocol: 'tcp', service: `https${EVIL}`, first_seen: NOW - 86400, last_seen: NOW - 3600, new: false }],
      closed: [],
    },
  ],
};

function routesFor(targets, ports = {}) {
  const r = {
    '/api/monitor/targets': { targets: [] },
    '/api/monitor/subdomain-targets': { targets: [] },
    '/api/monitor/hunter-targets': { targets: [] },
    '/api/monitor/changes': { changes: [] },
    '/api/monitor/port-targets': { targets },
  };
  for (const [id, v] of Object.entries(ports)) r[`/api/monitor/port-targets/${id}/ports`] = v;
  return r;
}

test('the index page carries the port monitor card with its form', () => {
  const html = read('internal/api/ui/index.html');
  for (const id of ['monitor-ports-container', 'monitor-ports-chip', 'monitor-ports-target-input',
    'monitor-ports-interval', 'monitor-ports-top', 'monitor-ports-subs', 'monitor-ports-autostart']) {
    assert.match(html, new RegExp(`id="${id}"`), id);
  }
  const select = html.match(/<select[^>]*id="monitor-ports-interval"[\s\S]*?<\/select>/)[0];
  assert.deepEqual([...select.matchAll(/value="(\d+)"/g)].map((m) => m[1]), ['21600', '43200', '86400']);
  assert.match(select, /value="43200" selected/, '12 hours is the default');
  assert.match(html, /window\.MonitorPage\.quickAddPortMonitor\(\)/);
  assert.match(html, /window\.MonitorPage\.scanAllPorts\(\)">Scan all live hosts now</);
});

test('all live hosts are scanned after the question for a name', async () => {
  const { win, calls } = load({});
  const went = [];
  win.navigateTo = (view) => went.push(view);
  win.uiPrompt = async (text) => { calls.confirm.push(text); return null; };
  await win.MonitorPage.scanAllPorts();
  assert.deepEqual([calls.confirm, calls.post], [['Scan name (optional)'], []]);
  win.uiPrompt = async () => 'weekly';
  await win.MonitorPage.scanAllPorts();
  assert.deepEqual([calls.post, went, calls.toast[0].slice(0, 2)], [[['/api/ports/run', { name: 'weekly' }]], ['scans'], ['success', 'Port scan started']]);
  win.apiPost = async () => { throw new Error('busy'); };
  await win.MonitorPage.scanAllPorts();
  assert.deepEqual(calls.toast[1], ['error', 'Could not start the port scan', 'busy']);
});

test('a target shows its summary, host chips, new and closed ports, and the host cap', async () => {
  const { win, els, calls } = load(routesFor([TARGET], { 7: PORTS }));
  await win.MonitorPage.loadMonitor();
  win.MonitorPage.renderPortMonitor();
  const html = els['monitor-ports-container'].innerHTML;
  assertInert(html);
  assert.ok(calls.fetch.includes('/api/monitor/port-targets/7/ports'), 'hosts fetched for the expanded target');

  assert.match(html, /class="pm-name">example\.<wbr>com</);
  assert.match(html, /Hosts<\/span><span class="pm-stat-value">500</);
  assert.match(html, /2 with open ports/);
  assert.match(html, /Open ports<\/span><span class="pm-stat-value">3</);
  assert.match(html, /\+1 opened/);
  assert.match(html, /-1 closed/);
  assert.match(html, /Last run<\/span><span class="pm-stat-value">1h ago</);
  assert.match(html, /took 2m · top 100 ports/);
  assert.match(html, /Next run<\/span><span class="pm-stat-value">in 11h</);
  assert.match(html, /every 12h/);
  assert.match(html, /Host cap reached: scanned 500 of 812 hosts/);

  // Chips: port plus the usual service; the new one highlighted.
  assert.match(html, /<span class="pm-chip" [^>]*>22<span class="pm-svc">ssh<\/span><\/span>/);
  assert.match(html, /<span class="pm-chip pm-chip-new" [^>]*>8443<span class="pm-svc">https-alt<\/span><span class="pm-new-tag">new<\/span><\/span>/);
  assert.match(html, /class="pm-row-new"/);
  // Closed since the last run: summary line and a struck-through chip on the host.
  assert.match(html, /Closed since the last run \(1\):/);
  assert.match(html, /api\.example\.com:8080/);
  assert.match(html, /<span class="pm-chip pm-chip-closed" [^>]*>8080<span class="pm-svc">http-proxy<\/span><\/span>/);
  // Actions.
  for (const a of ['scan', 'pause', 'delete', 'toggle']) assert.match(html, new RegExp(`data-pm-action="${a}" data-pm-id="7"`), a);
  assert.doesNotMatch(html, /data-pm-action="resume"/);
  assert.equal(els['monitor-ports-chip'].textContent, '1/1 running');
});

test('a paused target before its first run explains the silent baseline', async () => {
  const fresh = { ...TARGET, id: 8, is_running: false, runs: 0, last_run_at: 0, hosts_scanned: 0, host_cap_hit: false, open_ports: 0, hosts_with_ports: 0, last_opened: 0, last_closed: 0 };
  const { win, els, calls } = load(routesFor([fresh]));
  await win.MonitorPage.loadMonitor();
  win.MonitorPage.renderPortMonitor();
  const html = els['monitor-ports-container'].innerHTML;
  assert.ok(!calls.fetch.some((p) => p.endsWith('/ports')), 'no host fetch before the first run');
  assert.match(html, /baseline pending/);
  assert.match(html, /The first one records the baseline; alerts start from the second\./);
  assert.match(html, /Next run<\/span><span class="pm-stat-value">paused</);
  assert.match(html, /data-pm-action="resume" data-pm-id="8"/);
  assert.doesNotMatch(html, /Host cap reached/);
});

test('a running scan disables Scan now and a failed run is explained', async () => {
  const busy = { ...TARGET, scanning: true, last_error: `timeout ${EVIL}`, last_error_at: NOW - 60 };
  const { win, els } = load(routesFor([busy], { 7: PORTS }));
  await win.MonitorPage.loadMonitor();
  win.MonitorPage.renderPortMonitor();
  const html = els['monitor-ports-container'].innerHTML;
  assertInert(html);
  assert.match(html, /data-pm-action="scan" data-pm-id="7" disabled>Scanning/);
  assert.match(html, /class="badge badge-running pm-scanning">scanning</);
  assert.match(html, /Last run failed 1m ago: timeout &lt;img/);
  assert.match(html, /Ports are unchanged/);
});

test('no targets shows an empty state, and a failed list says so', async () => {
  let { win, els } = load(routesFor([]));
  await win.MonitorPage.loadMonitor();
  win.MonitorPage.renderPortMonitor();
  assert.match(els['monitor-ports-container'].innerHTML, /No port monitors yet/);

  const r = routesFor([]);
  r['/api/monitor/port-targets'] = new Error('forbidden');
  ({ win, els } = load(r));
  await win.MonitorPage.loadMonitor();
  win.MonitorPage.renderPortMonitor();
  assert.match(els['monitor-ports-container'].innerHTML, /Could not load port monitors forbidden/);
});

test('hosts are fetched again only after a new run', async () => {
  const routes = routesFor([TARGET], { 7: PORTS });
  const { win, calls } = load(routes);
  await win.MonitorPage.loadMonitor();
  await win.MonitorPage.loadMonitor();
  const hostFetches = () => calls.fetch.filter((p) => p.endsWith('/7/ports')).length;
  assert.equal(hostFetches(), 1, 'a poll without a new run reuses the hosts');
  routes['/api/monitor/port-targets'] = { targets: [{ ...TARGET, runs: 4, last_run_at: NOW }] };
  await win.MonitorPage.loadMonitor();
  assert.equal(hostFetches(), 2, 'a new run refreshes them');
});

test('Add monitor posts the form with a 12 hour default and clears the field', async () => {
  const { win, els, calls } = load(routesFor([]), { postReply: { ok: true, created: true, target: { target: 'example.com' } } });
  els['monitor-ports-target-input'].value = '  example.com ';
  await win.MonitorPage.quickAddPortMonitor();
  assert.deepEqual(calls.post[0], ['/api/monitor/port-targets', {
    target: 'example.com', interval_seconds: 43200, top_ports: '100', include_subdomains: true, start: true,
  }]);
  assert.equal(els['monitor-ports-target-input'].value, '');
  assert.equal(calls.toast[0][0], 'success');

  els['monitor-ports-target-input'].value = '192.0.2.10';
  els['monitor-ports-interval'].value = '21600';
  els['monitor-ports-top'].value = '1000';
  els['monitor-ports-subs'].checked = false;
  els['monitor-ports-autostart'].checked = false;
  await win.MonitorPage.quickAddPortMonitor();
  assert.deepEqual(calls.post[1][1], { target: '192.0.2.10', interval_seconds: 21600, top_ports: '1000', include_subdomains: false, start: false });
});

test('an empty target is refused without a request', async () => {
  const { win, calls } = load(routesFor([]));
  await win.MonitorPage.quickAddPortMonitor();
  assert.equal(calls.post.length, 0);
  assert.equal(calls.toast[0][0], 'error');
});

test('the row buttons call the right endpoints', async () => {
  const { win, els, calls } = load(routesFor([TARGET], { 7: PORTS }), { postReply: { ok: true, queued: true, message: 'Scan queued.' } });
  await win.MonitorPage.loadMonitor();
  win.MonitorPage.renderPortMonitor();
  const click = (action, id = '7') => els['view-monitor'].handlers.click({
    target: { closest: () => ({ getAttribute: (k) => (k === 'data-pm-id' ? id : action) }) },
  });
  click('scan');
  click('pause');
  click('resume');
  click('scan', '7) or 1=1');
  await new Promise((r) => setTimeout(r, 0));
  assert.deepEqual(calls.post.map((p) => p[0]), [
    '/api/monitor/port-targets/7/scan',
    '/api/monitor/port-targets/7/pause',
    '/api/monitor/port-targets/7/resume',
  ]);
  click('delete');
  await new Promise((r) => setTimeout(r, 0));
  assert.match(calls.confirm[0], /Stop monitoring the ports of example\.com\?/);
  assert.deepEqual(calls.del, ['/api/monitor/port-targets/7']);
});

test('Delete does nothing when the confirm is cancelled', async () => {
  const { win, calls } = load(routesFor([TARGET], { 7: PORTS }), { confirm: false });
  await win.MonitorPage.loadMonitor();
  await win.MonitorPage.deletePortMonitor(7);
  assert.equal(calls.del.length, 0);
});

test('members get the same port monitor controls', async () => {
  const { win, els } = load(routesFor([TARGET], { 7: PORTS }), { role: 'member' });
  await win.MonitorPage.loadMonitor();
  win.MonitorPage.renderPortMonitor();
  const html = els['monitor-ports-container'].innerHTML;
  for (const a of ['scan', 'pause', 'delete']) assert.match(html, new RegExp(`data-pm-action="${a}"`), a);
});

test('collapsing a target hides its hosts and stops fetching them', async () => {
  const routes = routesFor([TARGET], { 7: PORTS });
  const { win, els, calls } = load(routes);
  await win.MonitorPage.loadMonitor();
  await win.MonitorPage.togglePortMonitorHosts(7);
  const html = els['monitor-ports-container'].innerHTML;
  assert.match(html, /aria-expanded="false"/);
  assert.doesNotMatch(html, /pm-chip/);
  routes['/api/monitor/port-targets'] = { targets: [{ ...TARGET, runs: 9 }] };
  await win.MonitorPage.loadMonitor();
  assert.equal(calls.fetch.filter((p) => p.endsWith('/ports')).length, 1);
});

test('port changes read well in the change history', () => {
  const helpers = read('internal/api/ui/pages/ui-helpers.js');
  assert.match(helpers, /port_opened: 'Port Opened'/);
  assert.match(helpers, /port_closed: 'Port Closed'/);
  const css = read('internal/api/ui/styles.css');
  assert.match(css, /\.change-dot\.port_opened \{/);
  assert.match(css, /\.change-dot\.port_closed \{/);
});

test('port monitor styles use theme variables only', () => {
  const css = read('internal/api/ui/styles.css');
  const start = css.indexOf('/* ── Port Monitor (Monitor page)');
  assert.ok(start > 0, 'port monitor block present');
  const block = css.slice(start);
  assert.doesNotMatch(block, /#[0-9a-f]{3,8}\b/i, 'no hard-coded hex colors');
  assert.doesNotMatch(block, /\brgba?\(/i, 'no hard-coded rgb colors');
});

test('signing out clears the port monitor state', () => {
  const boot = read('internal/api/ui/pages/dashboard-bootstrap.js');
  assert.match(boot, /state\.portMonitorTargets = \[\]/);
  assert.match(boot, /'monitor-ports-container'/);
});
