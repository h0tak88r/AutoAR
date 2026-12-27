const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const pages = path.resolve(__dirname, '../../internal/api/ui/pages');
const read = (name) => fs.readFileSync(path.join(pages, name), 'utf8');
const el = (extra) => ({ value: '', style: {}, hidden: false, dataset: {}, addEventListener() {}, focus() {}, ...extra });

function wizard(fields) {
  const sent = [];
  const toasts = [];
  const known = {
    'wiz-body': el({ innerHTML: '', querySelectorAll: () => [] }), 'wiz-launch': el(), 'wiz-back': el(),
    'launch-wizard-modal': el({ querySelector: () => null }), ...fields,
  };
  const document = {
    getElementById: (id) => known[id] || null,
    querySelector: () => null,
    querySelectorAll: () => [],
    addEventListener() {},
  };
  const window = {
    apiPost: async (url, body) => { sent.push([url, JSON.parse(JSON.stringify(body))]); return { scan_id: 'scan-1' }; },
    showToast: (...a) => toasts.push(a),
  };
  vm.runInNewContext(read('launch-wizard.js'), { window, document, console, setTimeout: () => 0 });
  return { window, sent, toasts, known };
}

function registry() {
  const window = {};
  vm.runInNewContext(read('module-registry.js'), { window, console });
  return window.ModuleRegistry;
}

test('New scan starts a swagger scan with several addresses and its own webhook', async () => {
  const { window, sent, known } = wizard({
    'wiz-urls': el({ value: ' https://example.com/path/swagger.json\n\nhttps://example.com/docs/index.html ' }),
    'wiz-changes': el({ type: 'checkbox', checked: false }),
    'wiz-webhook': el({ value: 'https://example.com/hook/1/abc' }),
  });
  window.openLaunchWizard('swagger');
  const html = known['wiz-body'].innerHTML;
  assert.match(html, /<textarea id="wiz-urls"/);
  assert.match(html, /<input type="checkbox" id="wiz-changes"\s*\/>/, 'not ticked');
  assert.match(html, /id="wiz-webhook"/);
  await window.wizardLaunch();
  assert.deepEqual(sent, [['/scan/swagger', {
    urls: ['https://example.com/path/swagger.json', 'https://example.com/docs/index.html'], webhook: 'https://example.com/hook/1/abc',
  }]]);

  known['wiz-changes'].checked = true;
  await window.wizardLaunch();
  assert.equal(sent[1][1].changes, true);
});

test('a swagger scan needs an address', async () => {
  const { window, sent, toasts } = wizard({ 'wiz-urls': el({ value: '  ' }) });
  window.openLaunchWizard('swagger');
  await window.wizardLaunch();
  assert.equal(sent.length, 0);
  assert.match(toasts[0][2], /address/);
});

test('open endpoints and tested endpoints have a table each', () => {
  const reg = registry();
  const raw = { method: 'GET', url: 'https://api.example.com/v1/users', path: '/v1/users', status: 200, len: 812, content_type: 'application/json',
    reason: 'Documented as needing a login, answers without one', sample: '[{"id":1}]', curl: "curl -sk 'https://api.example.com/v1/users'", document: 'https://api.example.com/swagger.json', open: true };
  const cells = reg.extract('swagger', { severity: 'medium', target: raw.url, raw }, {});
  assert.deepEqual({ ...cells.endpoint }, { primary: 'GET api.example.com/v1/users', secondary: raw.reason });
  assert.equal(cells.sev.label, 'MED');
  assert.equal(cells.status, '200');
  const detail = Object.fromEntries(reg.detail('swagger', { raw }).map((f) => [f.label, f.value]));
  assert.equal(detail.Curl, raw.curl);
  assert.equal(detail.Answer, 'HTTP 200 application/json, 812 bytes');

  const cellsOf = (more) => reg.extract('swagger-endpoints', { raw: { ...raw, open: false, ...more } }, {});
  const result = (more) => cellsOf(more).endpoint.secondary;
  assert.equal(result({ open: true }), 'open without a login');
  assert.equal(result({ status: 401, auth_error: true }), 'asks for a login');
  assert.equal(result({ note: 'a web page' }), 'a web page');
  assert.equal(result({ status: 404 }), '');
  assert.equal(cellsOf({ status: 0, len: 0 }).status, '-', 'not sent');
  assert.equal(reg.extract('swagger', { target: '', finding: 'No findings found', raw: {} }, {}).endpoint.primary, '-');
});

test('the page of the scan names both tables, hits first', () => {
  const detail = read('scan-detail.js');
  assert.match(detail, /swagger: ' Open without login'/);
  assert.match(detail, /'swagger-endpoints': ' All endpoints'/);
  assert.match(detail, /pinnedKinds = \['assets', 'swagger'\]/);
  assert.match(read('scan-common.js'), /if \(n\.startsWith\('swagger'\)\) return 'swagger';/);
  assert.match(read('scans-page.js'), /swagger: ' Swagger'/);
});
