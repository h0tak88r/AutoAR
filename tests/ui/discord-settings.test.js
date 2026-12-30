// Settings, Notifications: the Discord bot and the channel of each kind of message.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const uiDir = path.resolve(__dirname, '../../internal/api/ui/pages');
const sub = (id, parent, more = {}) => kind(id, { sub: true, parent, ...more });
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
      row: ({ key, name, chips = '', about = '', act = '', end = '', edit = '', below = '' }) => `<row ${key}>${name}[${chips}]${about}${act}${end}<edit>${edit}</edit></row>${below}`,
      field: ({ id, value = '' }) => `<input id="${id}" value="${value}">`, fields: (...f) => f.join(''), actions: (...f) => f.join(''), chip: (text) => `(${text})`,
      draw: (el, html) => { el.innerHTML = html; }, saved: (id) => closed.push(id),
    } },
  };
  const boxes = {}; // the kinds of a row, as they were drawn last or opened since
  const document = { getElementById: (id) => {
    if (id === 'discord-settings') return host;
    if (!host.innerHTML.includes(`id="${id}"`)) return null;
    return id.startsWith('discord-kinds-') ? (boxes[id] ||= {}) : fields[id] !== undefined ? { value: fields[id] } : null;
  } };
  vm.runInNewContext(fs.readFileSync(path.join(uiDir, 'discord-settings.js'), 'utf8'), { window, document });
  await window.DiscordSettings.load();
  const row = (key) => (host.innerHTML.split(`<row ${key}>`)[1] || '').split('</row>')[0];
  const press = (act, id = '') => listeners.click({ target: { closest: () => ({ dataset: { discord: act, id } }) } });
  const change = (dataset, more) => { listeners.change({ target: { dataset, ...more } }); return new Promise(setImmediate); };
  // more clicks the button that shows the kinds of a row, and says what it then says of itself.
  const more = (id) => {
    const said = {};
    listeners.click({ target: { closest: () => ({ dataset: { discordKinds: id }, setAttribute: (k, v) => { said[k] = v; } }) } });
    return [said['aria-expanded'], boxes[`discord-kinds-${id}`].hidden];
  };
  const drawn = (id) => /aria-expanded="(\w+)"/.exec(row(`discord-${id}`))[1] + (new RegExp(`id="discord-kinds-${id}"[^>]*? hidden>`).test(host.innerHTML) ? ' closed' : ' open');
  return { window, host, row, press, change, more, drawn, posts, toasts, closed, fields };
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

// Two rows with kinds: three of the programs, two of the findings.
const withKinds = (more = {}) => settings({ categories: [
  kind('findings', { channel: '11', via: 'channel', of: 'findings' }), sub('findings_new', 'findings', { via: 'channel', of: 'findings' }), sub('findings_sent', 'findings', { via: 'channel', of: 'findings' }),
  kind('new_scopes', { name: 'Programs and scope', via: 'webhook', of: 'default' }), sub('scope_new', 'new_scopes', { channel: '12', via: 'channel', of: 'scope_new' }),
  sub('scope_updated', 'new_scopes', { webhook_set: true, via: 'webhook', of: 'scope_updated' }), sub('programs_new', 'new_scopes', { muted: true, via: 'webhook', of: 'default' }),
  kind('scans', { via: 'webhook', of: 'default' })], ...more });

test('the kinds of a row are below it, closed, and go where it goes', async () => {
  const x = await open(withKinds());
  assert.equal(x.drawn('new_scopes'), 'false closed');
  assert.match(x.row('discord-new_scopes'), /<button [^>]*aria-controls="discord-kinds-new_scopes"[^>]*>3 kinds</);
  // They stand in the box of their row, in its order.
  const box = x.host.innerHTML.split('id="discord-kinds-new_scopes"')[1].split('</div>')[0];
  assert.deepEqual([...box.matchAll(/<row discord-(\w+)>/g)].map((m) => m[1]), ['scope_new', 'scope_updated', 'programs_new']);
  assert.equal(x.host.innerHTML.split('<row discord-scope_new>').length, 2, 'once on the page');
  assert.ok(!x.row('discord-scans').includes('data-discord-kinds'), 'a row without kinds has no button');
  // Each has all that a row has.
  assert.match(x.row('discord-scope_new'), /<option value="12" selected>.*data-discord="test" data-id="scope_new".*data-discord-switch="scope_new" checked.*id="discord-scope_new-webhook"/s);
  assert.match(x.row('discord-scope_new'), /<option value="" >Same as Programs and scope</);
  assert.match(x.row('discord-scope_updated'), /<option value="" selected>Webhook</);
  assert.match(x.row('discord-programs_new'), /<option value="" selected>Same as Programs and scope</);
  assert.match(x.row('discord-findings_new'), /<option value="" selected>Same as FINDINGS</);
});

test('a closed row tells what its kinds do on their own', async () => {
  let x = await open(withKinds());
  assert.match(x.row('discord-new_scopes'), /\(2 own channels\)\(1 muted\)/);
  assert.ok(!/own channel|muted\)/.test(x.row('discord-findings')));
  // The channels of a bot that is gone are not in use. All are silent: no kind is special.
  x = await open(withKinds({ bot_set: false, mute_all: true }));
  assert.match(x.row('discord-new_scopes'), /\(1 own channel\)/);
  assert.ok(!x.row('discord-new_scopes').includes('1 muted'));
  assert.match(x.row('discord-programs_new'), /\(Same as Programs and scope\)/);
  const muted = withKinds();
  Object.assign(muted.categories.find((c) => c.id === 'new_scopes'), { muted: true });
  x = await open(muted);
  assert.match(x.row('discord-new_scopes'), /\(2 still on\)/);
});

test('an opened row stays open after a change, until it is closed', async () => {
  const x = await open(withKinds());
  assert.deepEqual(x.more('new_scopes'), ['true', false]);
  await x.change({ discordChannel: 'scope_updated' }, { value: '11' });
  assert.equal(x.drawn('new_scopes'), 'true open');
  assert.equal(x.drawn('findings'), 'false closed');
  assert.deepEqual(JSON.parse(JSON.stringify(x.posts)), [['/api/settings/discord', { category: 'scope_updated', channel: '11' }]]);
  assert.deepEqual(x.more('new_scopes'), ['false', true]);
  await x.change({ discordSwitch: 'scope_new' }, { checked: false });
  assert.equal(x.drawn('new_scopes'), 'false closed');
  // The next user starts with all of them closed.
  x.more('findings');
  x.window.DiscordSettings.clear();
  await x.window.DiscordSettings.load();
  assert.equal(x.drawn('findings'), 'false closed');
});
