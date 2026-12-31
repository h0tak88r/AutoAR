const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../..');
const readme = fs.readFileSync(path.join(root, 'README.md'), 'utf8');

test('README shows the dashboard, Security Lab, and all mobile auditors', () => {
  for (const image of [
    'image.png',
    'docs/screenshots/security-lab-dorks.png',
    'docs/screenshots/apk-auditor.png',
    'docs/screenshots/ipa-auditor.png',
    'docs/screenshots/adb-auditor.png',
  ]) {
    assert.ok(readme.includes(image), `${image} is referenced`);
    assert.ok(fs.existsSync(path.join(root, image)), `${image} exists`);
  }
});

test('README covers the current public application and collapsible reference sections', () => {
  for (const feature of ['How AutoAR works', '### Assets', 'Money Management', 'AutoAR Agent', 'CVE Radar', 'MCP Integration']) {
    assert.ok(readme.includes(feature), `${feature} is documented`);
  }
  assert.ok((readme.match(/<details>/g) || []).length >= 6, 'long reference sections are collapsible');
  assert.equal((readme.match(/<details>/g) || []).length, (readme.match(/<\/details>/g) || []).length);
});

test('README contains no private-edition markers or encoded emoji icons', () => {
  assert.doesNotMatch(readme, /AutoAR-private|public:strip-(?:start|end)/);
  assert.doesNotMatch(readme, /&#(?:128|129|9881)\d*;|&#x1F[0-9A-F]+;/i);
});

test('README local Markdown and HTML asset links resolve', () => {
  const links = [];
  for (const match of readme.matchAll(/!?\[[^\]]*\]\(([^)]+)\)/g)) links.push(match[1]);
  for (const match of readme.matchAll(/<img\b[^>]*\bsrc="([^"]+)"/g)) links.push(match[1]);
  const missing = links
    .map((link) => link.trim().split(/\s+/)[0])
    .filter((link) => !/^(?:https?:|mailto:|#)/.test(link))
    .map((link) => link.split('#')[0])
    .filter(Boolean)
    .filter((link) => !fs.existsSync(path.join(root, link)));
  assert.deepEqual(missing, [], `Missing README targets: ${missing.join(', ')}`);
});

test('the hunt engine gets every switch that env.example and its guide name', () => {
  const read = (file) => fs.readFileSync(path.join(root, file), 'utf8');
  const compose = read('docker-compose.yml');
  const named = [...read('env.example').matchAll(/^# ((?:ARTEX|OTEL)_[A-Z0-9_]+)=/gm)].map((m) => m[1]);
  const guide = read('docs/HUNT_ENGINE.md');
  // The first lets an https:// proxy with a certificate of its own be used, the others change what is on by default.
  for (const name of ['ARTEX_GLOBAL_EGRESS_PROXY_INSECURE_TLS', 'ARTEX_BUDGET_CACHE_FACTOR', 'ARTEX_TARGET_BACKOFF',
    'ARTEX_NOT_FOUND_STORM', 'ARTEX_MIN_PLAN_HEARTBEAT_S']) assert.ok(named.includes(name) && guide.includes(name), name);
  const lost = named.filter((name) => name !== 'ARTEX_JEPA_IMAGE' && !new RegExp(`^ +- ${name}(=|$)`, 'm').test(compose));
  assert.deepEqual(lost, [], 'set in .env, but the container never sees it');
});
