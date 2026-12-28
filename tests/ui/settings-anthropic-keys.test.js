const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const src = fs.readFileSync(path.join(__dirname, '../../internal/api/ui/pages/settings.js'), 'utf8');

test('anthropic-keys tab icon exists in TAB_ICONS', () => {
  assert.ok(src.includes("'anthropic-keys':"), 'TAB_ICONS should have anthropic-keys');
});

test('anthropicKeysSection markup has the add-form and list container', () => {
  assert.ok(src.includes("addForm('anthropic-key-form'"), 'form id');
  assert.ok(src.includes('id="anthropic-keys-list"'), 'list container');
  assert.ok(src.includes("id: 'ak-label'"), 'label input');
  assert.ok(src.includes("id: 'ak-key'"), 'key input');
});

test('nav shows Anthropic Keys for both admin and member', () => {
  assert.ok(src.includes("navBtn('anthropic-keys'"), 'nav button');
});

test('member view includes anthropicKeysSection', () => {
  assert.ok(src.includes('anthropicKeysSection()'), 'member view should include the section');
  assert.ok(src.includes('loadAnthropicKeys()'), 'member view should call loadAnthropicKeys');
});

test('saveAnthropicKey is exposed on SettingsPage', () => {
  const obj = src.match(/window\.SettingsPage\s*=\s*\{([\s\S]*?)\};/);
  assert.ok(obj, 'SettingsPage object');
  assert.ok(obj[1].includes('saveAnthropicKey'), 'saveAnthropicKey in SettingsPage');
});

test('toggleAnthropicKey is exposed on SettingsPage', () => {
  const obj = src.match(/window\.SettingsPage\s*=\s*\{([\s\S]*?)\};/);
  assert.ok(obj[1].includes('toggleAnthropicKey'), 'toggleAnthropicKey in SettingsPage');
});

test('deleteAnthropicKey is exposed on SettingsPage', () => {
  const obj = src.match(/window\.SettingsPage\s*=\s*\{([\s\S]*?)\};/);
  assert.ok(obj[1].includes('deleteAnthropicKey'), 'deleteAnthropicKey in SettingsPage');
});

test('key input is type=password in the form', () => {
  assert.match(src, /id: 'ak-key'[^}]*secret: true/, 'key field should be password type');
});
