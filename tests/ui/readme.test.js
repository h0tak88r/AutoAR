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
  for (const feature of ['Asset Inventory', 'Money Management', 'AI Agent', 'CVE Radar', 'MCP Integration']) {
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
