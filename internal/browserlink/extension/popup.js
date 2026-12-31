import { press } from './press.js';
import { EVERYWHERE, originOf } from './scope.js';
import { here, offered } from './tab.js';

const $ = (id) => document.getElementById(id);
const STATES = { planned: 'Not started', running: 'Running', paused: 'Paused', over: 'Over' };
const AGENTS_OFF = 'An agent that works in this browser can then connect it, record tabs, keep sites signed in and lend it to the AutoAi run. Chrome asks you once, for all sites.';
const AGENTS_ON = 'It does so on AutoAR’s page Browser Link, and only for hosts in the AutoAi run’s scope.';
let tab; // the one the popup stands on
let state;
let listed; // the rows as they are, so that a poll does not take the focus from them
let filled; // the code taken from the tab, once: what the person types then stays

// The page can still be loading when the popup opens, or go on while it is open.
async function ask(type, more) {
  tab = await here(chrome);
  show(await chrome.runtime.sendMessage({ type, url: tab?.url, ...more }));
}

function ago(time) {
  const minutes = Math.floor((Date.now() - time) / 60_000);
  if (minutes < 1) return 'just now';
  if (minutes < 60) return `${minutes} min ago`;
  return new Date(time).toLocaleString(undefined, { dateStyle: 'short', timeStyle: 'short' });
}

function text(id, value, bad = false) {
  $(id).textContent = value;
  $(id).classList.toggle('bad', bad);
}

function show(next) {
  state = next;
  const { link, sites, recording, driven } = state;
  // AutoAR puts its address into the zip that it hands out.
  const unknown = !state.server && 'This copy does not know your AutoAR. Download it from the AutoAi run’s page.';
  const notice = state.error || state.notice || unknown;
  $('notice').hidden = !notice;
  $('notice').textContent = notice || '';
  $('connect').hidden = Boolean(link);
  $('linked').hidden = !link;
  if (link) {
    $('code').value = ''; // it works only once
    complete();
    text('hunt', link.hunt.name);
    text('hunt-state', STATES[link.hunt.state] ?? '');
    $('hunt-state').hidden = !STATES[link.hunt.state];
    text('account', link.name);
    showTab(state.tab, sites, recording);
    showDriven(driven);
  } else fill(offered(tab, state.server));
  $('agents').checked = state.agents;
  $('agents').disabled = !state.server;
  text('agents-hint', state.agents ? AGENTS_ON : AGENTS_OFF);
  $('kept').hidden = !sites.length;
  const now = JSON.stringify([sites, sites.map((s) => ago(s.sent))]);
  if (now !== listed) $('sites').replaceChildren(...sites.map(row));
  listed = now;
}

// fill takes the code from the page that an agent's link opened. Only the person connects.
function fill(offer) {
  if (!offer || offer.code === filled) return;
  filled = offer.code;
  $('code').value = offer.code;
  $('name').value = offer.name;
  complete();
  $('connect-button').focus();
}

function showTab({ host, own, origin }, sites, recording) {
  const kept = sites.some((s) => s.host === host && !s.leaving);
  text('tab-host', host || 'This tab');
  $('keep').checked = kept;
  $('keep').disabled = !kept && !origin;
  if (own) text('keep-hint', 'This is AutoAR itself.');
  else if (!host) text('keep-hint', 'Go to a page of the target first.');
  else if (!origin) text('keep-hint', 'This site is outside the AutoAi run’s scope.');
  else text('keep-hint', 'The AutoAi run’s agents use this sign-in.');

  const on = recording.tabId !== null;
  const here = recording.tabId === tab?.id;
  text('record-label', on && !here ? `Recording ${recording.host || 'another tab'}` : on ? 'Recording this tab' : 'Record this tab');
  text('record', on ? 'Stop' : 'Record');
  $('record').disabled = !on && (own || !host);
  const sent = recording.ingested;
  if (recording.error) text('record-hint', recording.error, true);
  else if (on || sent) text('record-hint', `${sent} ${sent === 1 ? 'request' : 'requests'} sent`);
  else text('record-hint', 'Only hosts in scope go to Traffic.');
}

function showDriven({ on, error, tabs, steps, waits, all }) {
  $('lend').checked = on;
  $('reveal').hidden = !on || !tabs;
  const count = `${tabs} ${tabs === 1 ? 'tab' : 'tabs'} open, ${steps} ${steps === 1 ? 'step' : 'steps'} done.`;
  if (error) text('lend-hint', error, true);
  else if (waits.length) text('lend-hint', `Waits for you: ${waits.map((w) => `${w.check} on ${w.host}`).join(', ')}. Press Show and solve it there.`, true);
  else if (on && !all) text('lend-hint', 'Switch this off and on again once. Chrome then asks for all sites: without them a page with a password manager stays closed to the AutoAi run.', true);
  else if (on) text('lend-hint', steps ? count : 'Waiting for its agents. A CAPTCHA is yours to solve.');
  else text('lend-hint', 'Its agents get a window of their own here and work in it, on hosts in scope, with the sign-ins of this Chrome profile. Chrome asks you once, for all sites. Use a profile made for testing.');
}

function row({ host, cookies, authorization, sent, gone, error, leaving }) {
  const li = document.createElement('li');
  const about = document.createElement('div');
  const name = document.createElement('b');
  const hint = document.createElement('p');
  const button = document.createElement('button');
  name.textContent = host;
  hint.className = error || gone ? 'hint bad' : 'hint';
  const what = [`${cookies} ${cookies === 1 ? 'cookie' : 'cookies'}`, authorization && 'Authorization', ago(sent)];
  if (error) hint.textContent = leaving ? `${error} Not removed there yet.` : error;
  else if (gone) hint.textContent = 'The cookies of the sign-in are gone. Sign in again.';
  else hint.textContent = sent ? what.filter(Boolean).join(' · ') : 'Sending…';
  button.className = 'quiet';
  button.textContent = 'Remove';
  button.setAttribute('aria-label', `Remove ${host}`);
  button.addEventListener('click', () => ask('remove', { host }));
  about.append(name, hint);
  li.append(about, button);
  return li;
}

const letters = () => $('code').value.replace(/[^a-z0-9]/gi, '');
const complete = () => {
  $('connect-button').disabled = !state?.server || letters().length !== 8 || !$('name').value.trim();
};
$('code').addEventListener('input', complete);
$('name').addEventListener('input', complete);

$('connect').addEventListener('submit', async (event) => {
  event.preventDefault();
  $('connect-button').disabled = true;
  await press(chrome, { type: 'connect', code: letters(), name: $('name').value }, [`${state.server}/*`]);
  await ask('state');
  complete();
});

$('keep').addEventListener('change', async (event) => {
  const { host, origin } = state.tab;
  if (!event.target.checked) return ask('remove', { host });
  await press(chrome, { type: 'keep', host }, [origin]);
  await ask('state');
});

$('agents').addEventListener('change', async (event) => {
  if (event.target.checked) {
    await press(chrome, { type: 'agents' }, [EVERYWHERE]);
    return ask('state');
  }
  if (!state.driven.on) await giveBack();
  await ask('agents off');
});

// giveBack returns all sites to Chrome, which takes back each single one too then. What the link
// itself needs comes back in the same click.
async function giveBack() {
  const { link, sites, server } = state;
  await chrome.permissions.remove({ origins: [EVERYWHERE] });
  if (link) await chrome.permissions.request({ origins: [`${server}/*`, ...new Set(sites.map((s) => originOf(s.pattern)))] }).catch(() => {});
}

$('record').addEventListener('click', () => ask(state.recording.tabId === null ? 'record' : 'stop', { tabId: tab.id }));
$('lend').addEventListener('change', async (event) => {
  if (event.target.checked) {
    await press(chrome, { type: 'lend' }, [EVERYWHERE]);
    return ask('state');
  }
  await ask('take back');
  if (!state.agents) await giveBack();
});
$('reveal').addEventListener('click', () => ask('reveal'));
$('disconnect').addEventListener('click', () => ask('disconnect'));

await ask('state');
complete();
if (!state.link && !filled) $('code').focus();
await ask('refresh');
setInterval(() => ask('state'), 1500);
