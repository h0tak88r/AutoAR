const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const repoRoot = path.resolve(__dirname, '../..');
const EVIL = '<img src=x onerror=alert(1)>';

function load(data, filters = {}) {
  const els = {
    'ports-rows': { innerHTML: '' },
    'ports-count': { textContent: '' },
    'ports-note': { textContent: '' },
    'ports-host-filter': { value: filters.host || '' },
    'ports-port-filter': { value: filters.port || '' },
  };
  const fetched = [];
  const context = {
    console, Date, Map, Math, Number, String, URLSearchParams,
    document: { getElementById: (id) => els[id] || null },
    window: {},
  };
  context.window = {
    esc: (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])),
    apiFetch: async (p) => { fetched.push(p); return data; },
  };
  vm.createContext(context);
  const rel = 'internal/api/ui/pages/ports.js';
  vm.runInContext(fs.readFileSync(path.join(repoRoot, rel), 'utf8'), context, { filename: rel });
  return { win: context.window, els, fetched };
}

const now = Math.floor(Date.now() / 1000);
const DATA = {
  total: 5000,
  ports: [
    { host: 'a.example.com', port: 8443, protocol: 'tcp', service: 'https-alt', first_seen: now - 7200, last_seen: now - 60 },
    { host: `b${EVIL}.example.com`, port: 22, protocol: 'tcp', service: `ssh${EVIL}`, first_seen: now - 86400, last_seen: now - 120 },
    { host: 'a.example.com', port: 22, protocol: 'tcp', service: 'ssh', first_seen: now - 86400 * 3, last_seen: now - 300 },
    { host: 'a.example.com', port: 161, protocol: 'udp', first_seen: now - 86400, last_seen: now - 300 },
  ],
};

test('Port Surface shows one row per host with its ports as chips', async () => {
  const { win, els, fetched } = load(DATA);
  await win.loadPortsSurface();
  const html = els['ports-rows'].innerHTML;
  assert.doesNotMatch(html, /<img\b/i, 'hostile text stays inert');
  const rows = html.split('<tr>').slice(1);
  assert.equal(rows.length, 2, 'two hosts');
  assert.match(rows[0], /a\.example\.com/, 'the host with most ports first');
  const ports = [...rows[0].matchAll(/class="pm-chip"[^>]*>(\d+)/g)].map((m) => m[1]);
  assert.deepEqual(ports, ['22', '161', '8443'], 'ports ascending');
  assert.match(rows[0], />161\/udp</, 'non-TCP protocol shown');
  assert.match(rows[0], /<span class="pm-svc">https-alt<\/span>/);
  assert.match(rows[0], /3d ago/, 'host first seen is its oldest port');
  assert.match(rows[0], /1m ago/, 'host last seen is its newest port');
  assert.equal(els['ports-count'].textContent, '5000');
  assert.match(els['ports-note'].textContent, /Showing the 4 most recently seen ports, on 2 host\(s\)/);
  assert.match(fetched[0], /limit=1000/);
});

test('Port Surface filters are passed through', async () => {
  const { win, fetched } = load({ total: 0, ports: [] }, { host: 'example.com', port: '22' });
  await win.loadPortsSurface();
  assert.match(fetched[0], /host=example\.com/);
  assert.match(fetched[0], /port=22/);
});

test('Port Surface links to the Port Monitor', () => {
  const html = fs.readFileSync(path.join(repoRoot, 'internal/api/ui/index.html'), 'utf8');
  assert.match(html, /onclick="window\.openPortMonitor\(\)"/);
  const { win } = load({ total: 0, ports: [] });
  assert.equal(typeof win.openPortMonitor, 'function');
});
