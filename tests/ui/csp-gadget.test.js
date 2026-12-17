const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const pages = path.resolve(__dirname, '../../internal/api/ui/pages');
const read = (name) => fs.readFileSync(path.join(pages, name), 'utf8');

function loadRegistry() {
  const window = {};
  vm.runInNewContext(read('module-registry.js'), { window, console });
  return window.ModuleRegistry;
}

const row = {
  target: 'https://app.example.com/',
  finding: 'CSP gadget chain candidate (top): mermaid, jquery-ujs',
  severity: 'info',
  raw: {
    host: 'app.example.com',
    matched_at: 'https://app.example.com/',
    tier: 'top',
    score: 95,
    signals: ['mermaid', 'jquery-ujs', 'jsonp-verified:marketo-getknownlead@info.example.com'],
    csp_origin: 'header',
    csp_line: "script-src 'self' https://*.example.com",
    script_path: 'verified JSONP https://info.example.com/index.php/form/getKnownLead?callback=autoarProbe123',
    mermaid: ['script https://cdn.example.net/npm/mermaid@11/dist/mermaid.min.js'],
    click_libs: { 'jquery-ujs': ['js https://app.example.com/assets/app.js: jquery-ujs has already been loaded'] },
    gadgets: [{
      label: 'marketo-getknownlead@info.example.com',
      allowed_by: 'https://*.example.com',
      check: { url: 'https://info.example.com/index.php/form/getKnownLead?callback=autoarProbe123', status: 200, content_type: 'application/javascript', reflected: true, verified: true, snippet: 'autoarProbe123({})' },
    }],
    hunt_hint: 'Candidate only, not a finding.',
    gadget_list_version: '2026.12.1',
  },
};

test('csp-gadget rows get their own registry view with the evidence in the detail panel', () => {
  const reg = loadRegistry();
  const cols = Array.from(reg.columns('csp-gadget'), (c) => c.label); // the registry runs in another realm
  assert.deepEqual(cols, ['HOST', 'TIER', 'SCORE', 'SIGNALS']);
  assert.equal(reg.get('mod:csp-gadget'), reg.get('csp-gadget'));

  const cells = reg.extract('csp-gadget', row, {});
  assert.equal(cells.target.label, 'app.example.com');
  assert.equal(cells.tier.label, 'top');
  assert.equal(cells.score, '95');
  assert.match(cells.signals, /jsonp-verified/);

  const detail = Object.fromEntries(reg.detail('csp-gadget', row).map((f) => [f.label, f.value]));
  assert.equal(detail['CSP script directive (header)'], "script-src 'self' https://*.example.com");
  assert.match(detail['Gadget probes'], /\[VERIFIED\] allowed by https:\/\/\*\.example\.com/);
  assert.match(detail['Gadget probes'], /HTTP 200 application\/javascript/);
  assert.match(detail['Gadget probes'], /autoarProbe123\(\{\}\)/);
  assert.match(detail['Click-to-script'], /jquery-ujs/);
  assert.match(detail.Note, /not a finding/);
});

test('scan wizard launches the csp-gadget scan for a domain or every live host', () => {
  const src = read('launch-wizard.js');
  assert.match(src, /\{ id: 'csp-gadget', cat: 'Vulnerabilities'/);
  assert.match(src, /endpoint = '\/scan\/csp-gadget';/);
  assert.match(src, /payload = \{ all: true \};/);
  assert.match(src, /'csp-gadget': \(\) => input\('wiz-domain'/);
});

test('scan detail names the csp-gadget tab and module', () => {
  assert.match(read('scan-detail.js'), /'csp-gadget': ' CSP Gadget Chain'/);
  const common = read('scan-common.js');
  assert.match(common, /if \(n\.startsWith\('csp-gadget'\)\) return 'csp-gadget';/);
  assert.match(common, /'csp-gadget': \{ icon: '', name: 'CSP Gadget Chain'/);
});
