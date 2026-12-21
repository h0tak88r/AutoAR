// Blind XSS page: members read payloads and reports but get no write controls,
// and the captured fields (attacker- or victim-controlled) are escaped.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const src = fs.readFileSync(path.resolve(__dirname, '../../internal/api/ui/pages/blind-xss.js'), 'utf8');

async function renderPage(role, reportDetail) {
  const view = { innerHTML: '', querySelector: () => null, querySelectorAll: () => [] };
  const detail = { style: {}, innerHTML: '' };
  const payloads = [{ id: 'p1', name: 'support form', fire_count: 2, paused: false }];
  const reports = [{ id: 'r1', payload_id: 'p1', uri: 'https://app.example.com/x" onmouseover="alert(1)', created_at: 1765760400 }];
  const escFn = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const window = {
    state: { _me: { role, username: role } },
    isAdminUser: () => role === 'admin',
    esc: escFn,
    apiFetch: async (url) => {
      if (url.startsWith('/api/bxss/payloads')) return payloads;
      if (url.startsWith('/api/bxss/reports/')) return reportDetail;
      return { reports, total: reports.length };
    },
    showToast() {},
  };
  const document = {
    getElementById: (id) => (id === 'view-blind-xss' ? view : id === 'bxss-report-detail' ? detail : null),
  };
  vm.runInNewContext(src, { window, document, location: { origin: 'https://asm.example.com' }, console, setTimeout, esc: escFn });
  await window.loadBlindXSSPage();
  return view.innerHTML;
}

test('members get the payload and report write controls too', async () => {
  const member = await renderPage('member');
  for (const cls of ['id="bxss-new-payload"', 'bxss-edit', 'bxss-toggle', 'bxss-delete-payload', 'bxss-delete-report']) {
    assert.ok(member.includes(cls), `member lacks ${cls}`);
  }
  assert.ok(member.includes('bxss-copy-script'), 'members still copy the payload tags');
  const admin = await renderPage('admin');
  for (const cls of ['id="bxss-new-payload"', 'bxss-edit', 'bxss-toggle', 'bxss-delete-payload', 'bxss-delete-report']) {
    assert.ok(admin.includes(cls), `admin lacks ${cls}`);
  }
});

test('captured fields cannot break out of an attribute', async () => {
  const html = await renderPage('member');
  assert.ok(!html.includes('" onmouseover="alert(1)'), 'a quote in the captured URI must be escaped');
  assert.ok(html.includes('&quot; onmouseover=&quot;alert(1)'));
});
