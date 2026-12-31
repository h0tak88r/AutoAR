// The page behind the link that hunt_runs action=browser_code gives. The code stands after the #,
// which a browser sends to nobody. The page takes it out of the address at once and keeps it in
// its title: that is all of a page that the extension's popup sees without more permissions.
//
// When the person lets agents use the extension, it answers here (bridge.js), and the page has
// what the popup has: connect, record, keep signed in, lend the browser, disconnect.
const $ = (id) => document.getElementById(id);
const plain = document.title;
let timer;
let offer = null; // the code and its name, while the code works

function none(why) {
  clearTimeout(timer);
  offer = null;
  document.title = plain;
  $('ready').hidden = true;
  $('none').hidden = answered;
  $('none').textContent = why;
}

function read() {
  const given = new URLSearchParams(location.hash.slice(1));
  if (location.hash) history.replaceState(null, '', location.pathname);
  const code = (given.get('browser-link') ?? '').trim().toUpperCase();
  if (!/^[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(code)) {
    return none('There is no code here. Open the whole link that you were given, or ask for a new one.');
  }
  const until = new Date(Number(given.get('until')) * 1000);
  const left = until - Date.now();
  if (!(left > 0)) return none('This code has run out. Ask for a new link.');
  const name = (given.get('name') ?? '').replace(/\s+/g, ' ').trim().slice(0, 40) || 'attacker';
  clearTimeout(timer);
  timer = setTimeout(() => none('This code has run out. Ask for a new link.'), Math.min(left, 3_600_000));
  offer = { code, name };
  document.title = `${plain} ${code} ${name}`;
  $('code').textContent = code;
  $('name').textContent = name;
  $('until').textContent = until.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  $('ready').hidden = false;
  $('none').hidden = true;
}

// ── For an agent ─────────────────────────────────────────────────────────────

const STATES = { planned: 'It has not started yet.', running: 'It is running.', paused: 'It is paused.', over: 'It is over.' };
let answered = false; // the extension speaks to this page
let asked = 0;
let waits = 0; // the question of a button, until its answer
let used = 0; // the question that spent the code
let drawn = '';

function ask(type, more) {
  asked += 1;
  postMessage({ to: 'extension', n: asked, ask: { type, ...more } }, location.origin);
  return asked;
}

function press(type, more) {
  if (waits) return undefined;
  waits = ask(type, more);
  lock();
  return waits;
}

const lock = () => {
  for (const button of document.querySelectorAll('button')) button.disabled = waits > 0;
};

function button(label, about, onClick) {
  const b = document.createElement('button');
  b.textContent = label;
  b.setAttribute('aria-label', about);
  b.addEventListener('click', onClick);
  return b;
}

function row(title, hint, action, bad = false) {
  const li = document.createElement('li');
  const about = document.createElement('div');
  const name = document.createElement('b');
  const more = document.createElement('p');
  name.textContent = title;
  more.className = bad ? 'hint bad' : 'hint';
  more.textContent = hint;
  about.append(name, more);
  li.append(about, action);
  return li;
}

function site(host, kept) {
  if (!kept) return row(host, 'Not kept signed in', button('Keep signed in', `Keep ${host} signed in`, () => press('keep', { host })));
  const { cookies, authorization, sent, gone, error } = kept;
  const has = `Kept signed in: ${cookies} ${cookies === 1 ? 'cookie' : 'cookies'}${authorization ? ', Authorization' : ''}`;
  const hint = error || (gone ? 'The cookies of the sign-in are gone. Sign in again.' : sent ? has : 'Sending…');
  return row(host, hint, button('Remove', `Remove the sign-in of ${host}`, () => press('remove', { host })), Boolean(error || gone));
}

function show(state) {
  answered = Boolean(state);
  $('connect').hidden = !answered;
  $('by-hand').hidden = answered;
  $('status').hidden = !answered;
  $('linked').hidden = !state?.link;
  $('none').hidden = answered || Boolean(offer);
  const { link, sites = [], tabs = [], recording = {}, driven } = state ?? {};
  const problem = state?.error || state?.notice || '';
  $('problem').hidden = !problem;
  $('problem').textContent = problem;
  if (!answered) return;
  $('connect').textContent = link ? `Leave ${link.hunt.name} and connect` : 'Connect';
  $('status').textContent = link
    ? `This browser is linked to ${link.hunt.name} as ${link.name}. ${STATES[link.hunt.state] ?? ''}`.trim()
    : offer ? 'This browser is not linked to an AutoAi run yet. Press Connect.' : 'This browser is not linked to a run. Ask for a new link.';
  if (!link) return;
  const on = recording.tabId !== null;
  const sent = `${recording.ingested} ${recording.ingested === 1 ? 'request' : 'requests'} sent`;
  const where = recording.tabId === state.here ? 'this tab' : tabs.find((t) => t.id === recording.tabId)?.host || recording.host || 'another tab';
  $('recording').textContent = recording.error || (on ? `Recording ${where}: ${sent}.` : recording.ingested ? `The recording has ended: ${sent}.` : 'No tab is being recorded.');
  $('recording').className = recording.error ? 'bad' : '';
  $('stop').hidden = !on;
  $('record').hidden = $('record-hint').hidden = on;
  $('driven').textContent = !driven.on
    ? driven.error || 'Off. When it is on, the agents of the AutoAi run open tabs of their own here, on hosts in scope only, with the sign-ins of this Chrome profile. Use a profile made for testing.'
    : driven.error || (driven.waits.length
      ? `Waits for a person: ${driven.waits.map((w) => `${w.check} on ${w.host}`).join(', ')}. The AutoAi run’s agents do not solve it.`
      : `On: ${driven.tabs} ${driven.tabs === 1 ? 'tab' : 'tabs'} open, ${driven.steps} ${driven.steps === 1 ? 'step' : 'steps'} done.`);
  $('driven').className = driven.error || driven.waits.length ? 'bad' : '';
  $('lend').hidden = driven.on;
  $('take-back').hidden = !driven.on;
  // The rows stay as they are until something changes, so that no button goes away under a click.
  const now = JSON.stringify([tabs, on, sites.map((s) => [s.host, s.cookies, s.authorization, s.sent > 0, s.gone, s.error])]);
  if (now === drawn) return;
  drawn = now;
  $('tabs').replaceChildren(...(on ? [] : tabs.map((t) => row(t.host, t.title, button('Record', `Record the tab ${t.host}: ${t.title}`, () => press('record', { tabId: t.id }))))));
  const hosts = [...new Set([...sites.map((s) => s.host), ...tabs.map((t) => t.host)])];
  $('sites').replaceChildren(...(hosts.length ? hosts.map((h) => site(h, sites.find((s) => s.host === h))) : [nothing()]));
}

function nothing() {
  const li = document.createElement('li');
  li.className = 'hint';
  li.textContent = 'Open a page of the target in another tab, and it shows here.';
  return li;
}

$('connect').addEventListener('click', () => { if (offer) used = press('connect', offer) ?? used; });
$('record').addEventListener('click', () => press('record', { tabId: here }));
$('stop').addEventListener('click', () => press('stop'));
$('lend').addEventListener('click', () => press('lend'));
$('take-back').addEventListener('click', () => press('take back'));
$('disconnect').addEventListener('click', () => press('disconnect'));

let here = null; // the number of this tab
let poll;
addEventListener('message', ({ source, origin, data }) => {
  if (source !== window || origin !== location.origin || data?.to !== 'page') return;
  if (data.hello) return void ask('refresh'); // the person has just let agents in
  const { n, state } = data;
  poll ??= setInterval(() => ask('state'), 1500);
  here = state?.here ?? null;
  if (n === waits) {
    waits = 0;
    if (n === used && state?.link && !state.error) none('');
  }
  show(state);
  lock();
});

read();
addEventListener('hashchange', () => { if (location.hash) read(); }); // the next link, in the same tab
ask('refresh');
