const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');

const src = fs.readFileSync(path.resolve(__dirname, '../../internal/api/ui/pages/r2.js'), 'utf8');

test('R2 downloads use signed links, never the public bucket URL', () => {
  assert.ok(!src.includes('f.public_url'), 'no link to the public bucket URL');
  assert.ok(src.includes('data-r2-dl-key'), 'download button carries the object key');
  assert.ok(src.includes('/api/r2/link?key=${encodeURIComponent(key)}'), 'asks the API for a signed link');
});
