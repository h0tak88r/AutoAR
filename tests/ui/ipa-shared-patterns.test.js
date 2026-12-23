const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const dir = path.join(__dirname, '../../internal/api/ui/ipaauditor');

// The IPA auditor reads the secret patterns of the APK auditor out of its source.
test('the IPA auditor finds the secret patterns of the APK auditor', async () => {
  const source = fs.readFileSync(path.join(dir, 'ipa-analyzer.js'), 'utf8');
  const from = source.indexOf('function decodeApxRegexSource');
  const to = source.indexOf('function escapeRegex');
  const context = vm.createContext({
    APX_FINDING_RULES_CACHE: null,
    log: () => {},
    fetch: async (url) => ({ ok: true, text: async () => fs.readFileSync(path.join(dir, url), 'utf8') }),
  });
  vm.runInContext(source.slice(from, to), context);
  const rules = await context.loadApxRegexFindingRules();
  const inSource = fs.readFileSync(path.join(dir, '../apkauditor/src/core/engine.js'), 'utf8').match(/\{id:'apx_/g).length;
  assert.ok(rules.length > 150 && rules.length >= inSource - 5, `${rules.length} of ${inSource} patterns`);
});
