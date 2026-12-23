// Settings → Platforms & Keys: the verdicts on the subfinder keys arrive after the page
// was drawn. They are put into it as it stands, so what was typed meanwhile stays.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const uiDir = path.resolve(__dirname, '../../internal/api/ui/pages');
const source = fs.readFileSync(path.join(uiDir, 'settings.js'), 'utf8');
const escapeSource = fs.readFileSync(path.join(uiDir, 'html-escape.js'), 'utf8');

test('the health of the keys is filled in without drawing Settings again', async () => {
  let draws = 0;
  const container = { set innerHTML(_) { draws += 1; }, dataset: {}, querySelectorAll: () => [], addEventListener() {} };
  const badge = { dataset: { keyHealth: 'SECURITYTRAILS' }, innerHTML: '' };
  const other = { dataset: { keyHealth: 'BEVIGIL' }, innerHTML: '' };
  const check = { dataset: { keyCheck: 'SECURITYTRAILS' }, innerHTML: '' };
  const panel = { innerHTML: '' };
  const window = {
    state: { view: 'settings', config: {}, _me: { role: 'admin' } },
    showToast() {},
    apiFetch: async () => ({
      providers: [{
        source: 'securitytrails', envs: ['SECURITYTRAILS'], health: 'failing', detail: 'answers 401',
        check: { keys: [{ key: 'ab…yz', status: 'rejected', detail: '<b>401</b>' }] },
      }],
    }),
  };
  const document = {
    getElementById: (id) => ({ 'settings-container': container, 'provider-health': panel }[id] || null),
    querySelectorAll: (sel) => ({ '[data-key-health]': [badge, other], '[data-key-check]': [check] }[sel] || []),
  };
  const ctx = { window, document, console, setTimeout, clearTimeout };
  vm.runInNewContext(escapeSource, ctx);
  window.esc = window.HtmlEscapePage.esc;
  vm.runInNewContext(source, ctx);

  await window.SettingsPage.loadProviderHealth();
  assert.equal(draws, 0);
  assert.match(badge.innerHTML, /failing/);
  assert.equal(other.innerHTML, '');
  assert.match(check.innerHTML, /rejected/);
  assert.ok(!check.innerHTML.includes('<b>401'));
  assert.match(panel.innerHTML, /securitytrails/);
});
