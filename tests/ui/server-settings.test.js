// Settings: what AutoAR does by itself, and what every hunt may use.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const values = require('./server-settings-values.js');

const file = path.resolve(__dirname, '../../internal/api/ui/pages/server-settings.js');

async function open(answer) {
  const listeners = {}, toasts = [], posts = [], closed = [], typed = {};
  const host = (id) => ({ id, dataset: {}, innerHTML: '', addEventListener: (type, fn) => { (listeners[type] ||= {})[id] = fn; } });
  const hosts = { 'run-settings': host('run-settings'), 'hunt-settings': host('hunt-settings'), 'menu-settings': host('menu-settings') };
  const html = () => Object.values(hosts).map((h) => h.innerHTML).join('');
  const window = {
    esc: (v) => String(v ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;'),
    shows: 0, showMenuPicture() { window.shows++; },
    showToast: (...a) => toasts.push(a), apiFetch: async () => { if (answer instanceof Error) throw answer; return answer; },
    apiPost: async (route, body) => { posts.push([route, JSON.parse(JSON.stringify(body))]); if (window.fail) throw new Error(window.fail); return {}; },
    SettingsPage: { parts: {
      row: ({ key, name, chips = '', about = '', end = '', edit = '' }) => `<row ${key}>${name}[${chips}]${about}|${end}<edit>${edit}</edit></row>`,
      field: ({ id, value = '', hint = '' }) => `<input id="${id}" value="${window.esc(value)}" placeholder="${window.esc(hint)}">`, checkBox: (id, label, on) => `<input type="checkbox" id="${id}" ${on ? 'checked' : ''}>${label}`,
      fields: (...f) => f.join(''), actions: (...f) => f.join(''), chip: (text) => `(${text})`, card: (x) => x, group: (title, x) => `<h2>${title}</h2>${x}`, note: (x) => `<p>${x}</p>`,
      draw: (el, x) => { el.innerHTML = x; }, saved: (id) => closed.push(id),
    } },
  };
  // A field as the page draws it, with what the test types into it.
  const field = (id) => {
    const drawn = html().match(new RegExp(`<(input|select)[^>]*id="${id}"[^>]*>`));
    if (!drawn) return null;
    const chosen = drawn[1] === 'select' ? html().split(drawn[0])[1].split('</select>')[0].match(/value="([^"]*)" selected/)?.[1] ?? '' : (drawn[0].match(/value="([^"]*)"/) || [])[1];
    return { value: chosen, checked: drawn[0].includes('checked'), ...typed[id] };
  };
  vm.runInNewContext(fs.readFileSync(file, 'utf8'), { window, document: { getElementById: (id) => hosts[id] || field(id) } });
  await window.ServerSettings.load();
  const settle = () => new Promise(setImmediate);
  return {
    window, html, posts, toasts, closed, typed,
    row: (key) => (html().split(`<row srv-${key}>`)[1] || '').split('</row>')[0],
    save: async (key) => { await listeners.click['run-settings']({ target: { closest: () => ({ dataset: { srv: key } }) } }); },
    flip: async (name, checked) => { listeners.change['run-settings']({ target: { dataset: { srvSwitch: name }, checked } }); await settle(); await settle(); },
  };
}

test('each row says what holds now and where that comes from', async () => {
  const x = await open(values({ RACE_PASS: ['off', 'server', 'off'], CVE_RADAR_INTERVAL_MINUTES: '15', H1_SCOPE_WATCH: ['off', 'server', 'off'], PROGRAM_MONITOR_PLATFORMS: 'h1,ywh' },
    { lacks: { PROGRAM_MONITOR: 'a Discord channel', H1_SCOPE_WATCH: 'nothing' } }));
  assert.match(x.row('radar'), /every 15 minutes\.\|<input [^>]*data-srv-switch="CVE_RADAR" checked>/);
  assert.match(x.row('race'), /title="From the server’s file \.env" data-srv-switch="RACE_PASS" >/);
  assert.match(x.row('programs'), /\(Needs a Discord channel\).*on h1, ywh\./);
  assert.match(x.row('disclosures'), /every 1h\. Private programs\.\|.*data-srv-switch="DISCLOSURE_WATCH" checked>/);
  assert.match(x.row('disclosures'), /<option value="" selected>Default \(private programs\)<\/option>.*<option value="reported" >/);
  // Those that AutoAR reads only at its start have no switch.
  assert.match(x.row('h1'), /\(Off\).*Set on the server\.\|<edit><\/edit>/);
  assert.match(x.row('templates'), /\(On\).*every 30 minutes\. Set on the server\.\|<edit>/);
  // A saved value stands in its field, another one behind an empty field.
  assert.match(x.row('radar'), /id="srv-CVE_RADAR_INTERVAL_MINUTES" value="15" placeholder="5"/);
  assert.match(x.row('radar'), /id="srv-CVE_RADAR_CRITICAL_MIN" value="" placeholder="9"/);
  assert.match(x.row('autorun'), /<option value="" selected>Default \(medium\)<\/option>/);
  assert.doesNotMatch(x.html(), /REVIEW_QUEUE|CVE_SCAN_APPROVAL/);
});

test('switches are saved at once, and one that was refused goes back', async () => {
  const x = await open(values());
  await x.flip('POCDAY', false);
  await x.flip('rescan', true);
  await x.flip('digest', true);
  await x.flip('autopilot', true);
  assert.deepEqual(x.posts, [['/api/settings', { values: { POCDAY: 'off' } }], ['/api/rescan-digest/config', { rescan_enabled: true }], ['/api/rescan-digest/config', { digest_enabled: true }],
    ['/api/scope-autopilot/config', { enabled: true }]]);
  x.window.fail = 'the database is away';
  await x.flip('RACE_PASS', false);
  assert.deepEqual(x.toasts.at(-1), ['error', 'Not saved', 'the database is away']);
  assert.match(x.row('race'), /data-srv-switch="RACE_PASS" checked>/);
});

test('an editor sends only what changed, and stays open when that is refused', async () => {
  const x = await open(values({ CVE_RADAR_HIGH_MIN: '6' }));
  await x.save('radar');
  assert.deepEqual([x.posts, x.toasts.at(-1)[1]], [[], 'No change']);
  Object.assign(x.typed, { 'srv-CVE_RADAR_HIGH_MIN': { value: '' }, 'srv-CVE_RADAR_EXTRA_KEYWORDS': { value: ' acme ' } });
  await x.save('radar');
  assert.deepEqual(x.posts.pop(), ['/api/settings', { values: { CVE_RADAR_HIGH_MIN: '', CVE_RADAR_EXTRA_KEYWORDS: 'acme' } }]);
  Object.assign(x.typed, { 'srv-NUCLEI_TEMPLATE_AUTORUN_MIN_SEVERITY': { value: 'high' }, 'srv-NUCLEI_TEMPLATE_AUTORUN_DRAFTS': { checked: true } });
  await x.save('autorun');
  assert.deepEqual(x.posts.pop(), ['/api/settings', { values: { NUCLEI_TEMPLATE_AUTORUN_MIN_SEVERITY: 'high', NUCLEI_TEMPLATE_AUTORUN_DRAFTS: 'on' } }]);
  assert.deepEqual(x.closed, ['srv-CVE_RADAR_INTERVAL_MINUTES', 'srv-NUCLEI_TEMPLATE_AUTORUN_MIN_SEVERITY']);
  x.window.fail = 'POCDAY_HOST_CAP: a whole number from 1 to 20000';
  x.typed['srv-POCDAY_HOST_CAP'] = { value: '0' };
  await x.save('pocday');
  assert.deepEqual(x.toasts.at(-1), ['error', 'Not saved', 'a whole number from 1 to 20000']);
  assert.equal(x.closed.length, 2);
});

test('the re-scan and the digest are changed, unless the server holds them off', async () => {
  let x = await open(values());
  assert.match(x.row('rescan'), /every 168 hours and when a new asset appears\./);
  Object.assign(x.typed, { 'srv-rescan-hours': { value: '24' }, 'srv-rescan-new': { checked: false }, 'srv-rescan-type': { value: 'recon' }, 'srv-digest-hours': { value: '' } });
  await x.save('rescan');
  assert.deepEqual(x.posts.pop(), ['/api/rescan-digest/config', { rescan_interval_hours: 24, rescan_max_concurrent: 2, rescan_scan_type: 'recon', rescan_on_new_assets: false }]);
  await x.save('digest');
  assert.deepEqual([x.posts, x.toasts.at(-1)], [[], ['error', 'Not saved', 'Type a whole number.']]);
  x = await open(values({ RESCAN_DIGEST: ['off', 'server', 'off'], SCOPE_AUTOPILOT: ['off', 'server', 'off'] }));
  for (const key of ['rescan', 'digest', 'autopilot']) assert.match(x.row(key), /\(Off\).*Set on the server\.\|<edit>/, key);
});

test('hunts show their hosts, limits and AutoAR’s address, and what is missing', async () => {
  let x = await open(values({}, { public: { address: '', why_not: 'AutoAR does not know its public address.' } }));
  assert.match(x.row('hosts'), /\(None\)/);
  assert.match(x.row('hosts'), /Every AutoAi run can then reach these hosts and their sub-domains, also outside its scope/);
  assert.match(x.row('task'), /No limit/);
  assert.match(x.row('public'), /\(Missing\)\]<span class="is-bad">Callback addresses do not work until AutoAR knows it\.<\/span>/);
  assert.match(x.row('browsers'), /6 browsers at once, 6 GB of memory\. Set on the server\.\|<edit><\/edit>/);
  x = await open(values({ AUTOAR_HUNT_ALLOW_HOSTS: 'crt.sh,<b>.example.com', ARTEX_TASK_BUDGET_TOKENS: '2000000', ARTEX_TASK_BUDGET_COST: ['2.50', 'server', '2.50'], ARTEX_INTENT_BUDGET_TURNS: '1' }));
  assert.match(x.row('hosts'), /\(2 hosts\)\]Every AutoAi run can reach crt\.sh, &lt;b&gt;\.example\.com, whatever its scope says\./);
  assert.match(x.row('task'), /2,000,000 tokens, 2\.5 EUR/);
  assert.match(x.row('check'), /\]1 call\|/);
  x.typed['srv-AUTOAR_HUNT_ALLOW_HOSTS'] = { value: '' };
  await x.save('hosts');
  assert.deepEqual(x.posts, [['/api/settings', { values: { AUTOAR_HUNT_ALLOW_HOSTS: '' } }]]);
  // A browser reads "5 million" in a field for numbers as empty: the limit must stay.
  x.typed['srv-ARTEX_TASK_BUDGET_TOKENS'] = { value: '', validity: { badInput: true } };
  await x.save('task');
  assert.deepEqual([x.posts.length, x.toasts.at(-1)], [1, ['error', 'Not saved', 'Type a whole number.']]);
});

test('a page that cannot read them says so', async () => {
  const x = await open(new Error('<offline>'));
  assert.equal((x.html().match(/&lt;offline&gt;/g) || []).length, 3);
});

test('the picture of the menu is a link, and the menu shows a change at once', async () => {
  const x = await open(values({ MENU_PICTURE: 'https://example.com/cat.gif' }));
  assert.match(x.row('menu'), /id="srv-MENU_PICTURE" value="https:\/\/example\.com\/cat\.gif"/);
  x.typed['srv-MENU_PICTURE'] = { value: ' https://example.com/view/dog ' };
  await x.save('menu');
  assert.deepEqual(x.posts, [['/api/settings', { values: { MENU_PICTURE: 'https://example.com/view/dog' } }]]);
  assert.deepEqual([x.window.shows, x.toasts.at(-1)[2]], [1, 'The menu shows it.']);
  x.typed['srv-MENU_PICTURE'] = { value: '' };
  await x.save('menu');
  assert.deepEqual(x.posts.at(-1)[1], { values: { MENU_PICTURE: '' } });
  x.typed['srv-MENU_PICTURE'] = { value: 'https://example.com/page' };
  x.window.fail = 'MENU_PICTURE: there is no picture at this link';
  await x.save('menu');
  assert.deepEqual(x.toasts.at(-1), ['error', 'Not saved', 'there is no picture at this link']);
});
