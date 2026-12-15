const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const repoRoot = path.resolve(__dirname, '../..');

function load() {
  const context = { console, window: {}, document: {}, URL, Blob: class {}, navigator: {} };
  vm.createContext(context);
  const rel = 'internal/api/ui/pages/scan-template.js';
  vm.runInContext(fs.readFileSync(path.join(repoRoot, rel), 'utf8'), context, { filename: rel });
  return context.window.ScanTemplate;
}

test('only nuclei runs that recorded a template get the card', () => {
  const T = load();
  assert.equal(T.hasTemplate({ command: 'inprocess:nuclei target=all template=/app/new-results/global-subdomains/templates/s.yaml' }), true);
  assert.equal(T.hasTemplate({ Command: 'inprocess:nuclei target=race-pass template=/x targeted=true hosts=3' }), true);
  assert.equal(T.hasTemplate({ command: 'subfinder -d example.com' }), false);
  assert.equal(T.hasTemplate(null), false);
});

test('template YAML and names are escaped, severity is allowlisted', () => {
  const T = load();
  const html = T.cardHTML({
    ref: '/tmp/<b>.yaml',
    files: [{ file: 'a.yaml', id: 'x"><img src=x onerror=1>', name: '<script>1</script>', severity: 'high" onclick="x', size: 2048, yaml: 'id: x\nmatchers: </code><script>alert(1)</script>' }],
  });
  assert.ok(!html.includes('<script>'), 'no raw script');
  assert.ok(!html.includes('<img'), 'no raw img');
  assert.ok(!html.includes('severity-high"'), 'a hostile severity is dropped');
  assert.ok(html.includes('&lt;/code&gt;&lt;script&gt;'), 'yaml is escaped');
  assert.ok(html.includes(' open>'), 'a single file opens');
});

test('a missing template says why', () => {
  const T = load();
  const html = T.cardHTML({ ref: '/gone.yaml', files: [], note: 'the template file is no longer on disk' });
  assert.ok(html.includes('not found'));
  assert.ok(html.includes('no longer on disk'));
  assert.equal(T.fmtSize(512), '512 B');
  assert.equal(T.fmtSize(4609), '4.5 KB');
});
