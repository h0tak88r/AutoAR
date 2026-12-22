const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const root = path.resolve(__dirname, '../..');
const thirdParty = /^artex\/|^internal\/api\/ui\/(?:apk|ipa)auditor\/lib\/|^internal\/api\/ui\/vendor\//;
// Extended_Pictographic covers emoji-style text symbols as well as colour
// emoji. Emoji_Presentation and Regional_Indicator catch the remaining pictographs.
// Copyright/trademark signs are legal text, not decorative emoji.
const emoji = /(?:\p{Extended_Pictographic}|\p{Emoji_Presentation}|\p{Regional_Indicator}|\uFE0F|\u200D)/u;
const legalSymbols = /[©®™]/g;

test('tracked first-party source contains no emoji', () => {
  const files = execFileSync('git', ['ls-files', '-z', '--cached', '--others', '--exclude-standard'], { cwd: root, encoding: 'utf8' })
    .split('\0')
    .filter((file) => file && !thirdParty.test(file));
  const violations = [];
  for (const file of files) {
    let text;
    try {
      text = fs.readFileSync(path.join(root, file), 'utf8');
    } catch (error) {
      if (error.code === 'ERR_INVALID_ARG_VALUE' || error.code === 'EISDIR' || error.code === 'ENOENT') continue;
      throw error;
    }
    if (text.includes('\0')) continue;
    text.split(/\r?\n/).forEach((line, index) => {
      const checked = line.replace(legalSymbols, '');
      if (emoji.test(checked)) {
        const found = Array.from(checked.matchAll(new RegExp(emoji, 'gu')))
          .map((match) => `U+${match[0].codePointAt(0).toString(16).toUpperCase()}`)
          .join(',');
        violations.push(`${file}:${index + 1} (${found})`);
      }
    });
  }
  assert.deepEqual(violations, [], `Emoji remain in tracked source:\n${violations.join('\n')}`);
});
