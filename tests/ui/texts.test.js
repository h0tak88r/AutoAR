// The texts people read on the pages and in error messages: plain sentences, no long dashes.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const api = path.join(__dirname, '../../internal/api');
const lines = (file) => fs.readFileSync(file, 'utf8').split('\n').map((text, i) => ({ text: text.trim(), at: `${path.basename(file)}:${i + 1}` }));
const files = (dir, end) => fs.readdirSync(dir).filter((f) => f.endsWith(end) && !f.endsWith('_test.go')).flatMap((f) => lines(path.join(dir, f)));
const dashed = (list) => list.filter((l) => !/^(\/\/|\*|\/\*)/.test(l.text) && / — /.test(l.text.replace(/\s\/\/ .*$/, ''))).map((l) => l.at);

test('texts of the pages have no long dashes', () => {
  // a lone dash in an empty cell is fine
  const seen = dashed(files(path.join(api, 'ui/pages'), '.js').filter((l) => /['"`>]/.test(l.text) && !/\/\*.* — .*\*\//.test(l.text)));
  assert.deepEqual(seen, []);
});

test('error messages have no long dashes', () => {
  assert.deepEqual(dashed(files(api, '.go').filter((l) => /"error":|huntRefuse\(|errBadRequest\(/.test(l.text))), []);
});
