// Settings, Notifications: the Discord bot and the channel of each kind of message.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const uiDir = path.resolve(__dirname, '../../internal/api/ui/pages');
const kind = (id, more = {}) => ({ id, name: id.toUpperCase(), about: `About ${id}.`, channel: '', webhook_set: false, muted: false, via: '', of: '', ...more });
const settings = (more = {}) => ({ bot_set: true, mute_all: false, default: { channel: '', webhook_set: true },
  categories: [kind('findings', { channel: '11', via: 'channel', of: 'findings' }), kind('monitoring', { webhook_set: true, via: 'webhook', of: 'monitoring' }),
    kind('cves', { via: 'webhook', of: 'monitoring' }), kind('scans', { via: 'webhook', of: 'default' })], ...more });
const bot = { name: 'Scout <b>', invite: 'https://discord.com/oauth2/authorize?client_id=1', servers: 1, channels: [{ id: '11', name: 'bugs', server: 'Hunting' }, { id: '12', name: 'cve<i>', server: 'Hunting' }] };

async function open(now, channels = bot) {
  const listeners = {}, toasts = [], posts = [], closed = [], fields = {};
  const host = { dataset: {}, innerHTML: '', addEventListener: (type, fn) => { listeners[type] = fn; } };
  const window = {
    esc: (v) => String(v ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;'),
    uiIcon: () => '', showToast: (...a) => toasts.push(a), confirm: () => true,
    apiFetch: async (route) => { if (!route.endsWith('/channels')) return now; if (channels instanceof Error) throw channels; return channels; },
    apiPost: async (route, body) => { posts.push([route, body]); if (window.fail) throw new Error('refused'); return route.endsWith('/test') ? { ok: true, of: 'monitoring', muted: true } : now; },
    SettingsPage: { parts: {
      row: ({ key, name, chips = '', about = '', act = '', end = '', edit = '' }) => `<row ${key}>${name}[${chips}]${about}${act}${end}<edit>${edit}</edit></row>`,
      field: ({ id, value = '' }) => `<input id="${id}" value="${value}">`, fields: (...f) => f.join(''), actions: (...f) => f.join(''), chip: (text) => `(${text})`,
      draw: (el, html) => { el.innerHTML = html; }, saved: (id) => closed.push(id),
    } },
  };
  const document = { getElementById: (id) => (id === 'discord-settings' ? host : fields[id] !== undefined && host.innerHTML.includes(`id="${id}"`) ? { value: fields[id] } : null) };
  vm.runInNewContext(fs.readFileSync(path.join(uiDir, 'discord-settings.js'), 'utf8'), { window, document });
  await window.DiscordSettings.load();
  const row = (key) => (host.innerHTML.split(`<row ${key}>`)[1] || '').split('</row>')[0];
  const press = (act, id = '') => listeners.click({ target: { closest: () => ({ dataset: { discord: act, id } }) } });
  const change = (dataset, more) => { listeners.change({ target: { dataset, ...more } }); return new Promise(setImmediate); };
  return { window, row, press, change, posts, toasts, closed, fields };
}

test('each kind shows its channel, or where its messages go instead', async () => {
  const x = await open(settings());
  assert.match(x.row('discord-findings'), /<option value="11" selected>#bugs<\/option>/);
  assert.match(x.row('discord-monitoring'), /<option value="" selected>Webhook</);
  assert.match(x.row('discord-cves'), /<option value="" selected>Like MONITORING</);
  assert.match(x.row('discord-scans'), /<option value="" selected>Default</);
  assert.match(x.row('discord-default'), /<option value="" selected>Webhook</);
  assert.ok(!x.row('discord-default').includes('data-discord-switch'), 'the default has no switch of its own');
  // Names come from Discord.
  assert.match(x.row('discord-scans'), /#cve&lt;i&gt;/);
  assert.match(x.row('discord-bot'), /\(Scout &lt;b&gt;\)/);
});

test('a channel, a switch and a webhook are saved', async () => {
  const x = await open(settings());
  await x.change({ discordChannel: 'cves' }, { value: '12' });
  await x.change({ discordSwitch: 'scans' }, { checked: false });
  await x.change({ discordSwitch: 'all' }, { checked: true });
  await x.press('save', 'cves'); // nothing typed
  x.fields['discord-cves-webhook'] = ' https://example.com/hook/x ';
  await x.press('save', 'cves');
  await x.press('unhook', 'monitoring');
  x.fields['discord-bot-token'] = 'aaa.bbb.ccc';
  await x.press('connect');
  assert.deepEqual(JSON.parse(JSON.stringify(x.posts)), [
    { category: 'cves', channel: '12' }, { category: 'scans', muted: true }, { category: 'all', muted: false },
    { category: 'cves', webhook: 'https://example.com/hook/x' }, { category: 'monitoring', webhook: '' }, { bot_token: 'aaa.bbb.ccc' },
  ].map((body) => ['/api/settings/discord', body]));
  assert.deepEqual(x.closed, ['discord-cves-webhook', 'discord-monitoring-webhook', 'discord-bot-token']);
});

test('what was refused stays open and is told', async () => {
  const x = await open(settings());
  x.window.fail = true;
  x.fields['discord-bot-token'] = 'aaa.bbb.ccc';
  await x.press('connect');
  assert.deepEqual(x.closed, []);
  assert.deepEqual(x.toasts.at(-1), ['error', 'Not saved', 'refused']);
  await x.press('test', 'cves');
  assert.equal(x.toasts.at(-1)[0], 'error');
  x.window.fail = false;
  await x.press('test', 'cves');
  assert.equal(x.toasts.at(-1)[2], 'CVES: look in Discord in the channel of MONITORING. It is muted, so only tests arrive.');
});

test('without a bot, and with one that Discord refuses, webhooks and IDs still work', async () => {
  let x = await open(settings({ bot_set: false }));
  assert.ok(!x.row('discord-findings').includes('<select'));
  assert.match(x.row('discord-bot'), /Not connected/);
  assert.match(x.row('discord-monitoring'), /\(Webhook\)/);
  x = await open(settings(), new Error('Discord does not accept the bot token'));
  assert.match(x.row('discord-bot'), /\(Error\).*does not accept the bot token/);
  assert.match(x.row('discord-findings'), /id="discord-findings-channel" value="11"/);
  x.fields['discord-findings-channel'] = '';
  await x.press('save', 'findings');
  assert.deepEqual(JSON.parse(JSON.stringify(x.posts)), [['/api/settings/discord', { category: 'findings', channel: '' }]]);
});

test('a bot on no server leads to its invite, a channel it lost is named', async () => {
  const x = await open(settings(), { ...bot, servers: 0, channels: [] });
  assert.match(x.row('discord-bot'), /on no server yet.*Add to a server/);
  assert.match(x.row('discord-findings'), /<option value="11" selected>Unknown channel</);
});
