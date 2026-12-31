// The service worker: hands Chrome's events to the link, the recorder and the drive, and does what
// the popup asks, or AutoAR's page for an agent. Chrome stops it when it is idle and starts it for
// the next event, so every listener is added at once.

import { createAgents } from './agents.js';
import { createDrive } from './drive.js';
import { createLink } from './link.js';
import { createRecorder } from './recorder.js';
import { EVERYWHERE, hostOf, originOf } from './scope.js';

const link = createLink(chrome, (...args) => fetch(...args), {
  onEnd: () => {
    recorder.end();
    void drive.end().then(giveBack);
  },
  onChange: () => badge(),
});
const traffic = {
  post: (exchanges) => link.call('POST', '/traffic', { exchanges }),
  // AutoAR itself is never recorded: its requests carry the person's own sign-in.
  takes: (url) => link.covers(hostOf(url)) !== '' && !link.isOwn(url),
};
const recorder = createRecorder(chrome, { ...traffic, onChange: () => badge() });
const drive = createDrive(chrome, {
  ...traffic,
  scope: link,
  next: async () => {
    await link.ready;
    const answer = await link.call('POST', '/drive', {});
    // A host that was opened for the hunt since the last look.
    if (answer.step?.url && !link.covers(hostOf(answer.step.url))) await link.refresh().catch(() => {});
    return answer;
  },
  done: (result) => link.call('POST', '/drive/done', result),
  over: () => link.call('DELETE', '/drive'),
  records: (tabId) => recorder.snapshot().tabId === tabId,
  name: () => link.snapshot().link?.hunt.name ?? 'hunt',
  onChange: () => badge(),
});
const agents = createAgents(chrome, link);

// giveBack returns all sites to Chrome when nobody needs them any more.
async function giveBack() {
  if (!(await agents.on())) await chrome.permissions.remove({ origins: [EVERYWHERE] });
}

function badge() {
  const { notice, sites } = link.snapshot();
  const recording = recorder.snapshot().tabId !== null;
  const driven = drive.snapshot();
  const trouble = notice || driven.error || driven.waits.length || sites.some((s) => s.error || s.gone);
  chrome.action.setBadgeText({ text: recording ? 'REC' : trouble ? '!' : driven.on ? 'AI' : '' });
  chrome.action.setBadgeBackgroundColor({ color: recording ? '#dc2626' : '#b45309' });
}

// What a click is for, noted before Chrome asks for a permission: its question can close the
// popup, and then the granted permission is what sets it off.
let plan = null;
let error = ''; // of the last click, until the next one

async function attempt(work) {
  error = '';
  try {
    await link.ready;
    await work();
  } catch (e) {
    error = e.message;
  }
}

function go({ action, origins }) {
  plan ??= { action, origins }; // Chrome may have stopped the worker during the question
  plan.done ??= attempt(() => granted[action.type](action));
  return plan.done;
}

async function record(tabId, url) {
  if (drive.owns(tabId)) throw new Error('This is a tab of the AutoAi run. What it sends is in the run’s Traffic already.');
  await recorder.start(tabId, url);
}

const granted = {
  connect: ({ code, name }) => link.connect(code, name),
  keep: ({ host }) => link.keep(host),
  agents: () => agents.set(true),
  lend,
};

function lend() {
  if (!link.snapshot().link) throw new Error('This browser is not linked to an AutoAi run.');
  return drive.start();
}

const does = {
  plan: ({ action, origins }) => {
    plan = { action, origins };
  },
  go,
  refuse: () => {
    plan = null;
    error = 'It works only with the permission that Chrome asks for.';
  },
  remove: ({ host }) => attempt(() => link.remove(host)),
  record: ({ tabId, url }) => attempt(() => record(tabId, url)),
  stop: () => attempt(() => recorder.stop()),
  lend: () => attempt(lend),
  'take back': () => attempt(() => drive.stop()),
  reveal: () => attempt(() => drive.reveal()),
  disconnect: () => attempt(() => link.disconnect()),
  refresh: () => link.refresh().catch(() => {}),
  'agents off': () => attempt(() => agents.set(false)),
  state: () => {},
};

// What AutoAR's page may ask for an agent. Chrome has given its permission with the switch.
const doesForAgents = {
  connect: ({ code, name }) => attempt(async () => {
    if (link.snapshot().link) await link.disconnect();
    await link.connect(String(code), String(name));
  }),
  keep: ({ host }) => attempt(() => link.keep(String(host))),
  record: ({ tabId }, own) => attempt(async () => {
    const tab = (await agents.tabs()).find((t) => t.id === tabId);
    if (!tab && tabId !== own) throw new Error('This tab is closed, or it left the AutoAi run’s scope.');
    await record(tabId, tab ? `https://${tab.host}/` : '');
  }),
  remove: does.remove,
  stop: does.stop,
  lend: does.lend,
  'take back': does['take back'],
  disconnect: does.disconnect,
  refresh: does.refresh,
  state: does.state,
};

async function state(url) {
  await Promise.all([link.ready, recorder.ready, drive.ready]);
  const host = hostOf(url);
  const own = link.isOwn(url);
  const pattern = own ? '' : link.covers(host);
  const { link: linked, ...rest } = link.snapshot();
  return {
    ...rest,
    link: linked && { name: linked.name, hunt: linked.hunt },
    error,
    recording: recorder.snapshot(),
    driven: { ...drive.snapshot(), all: await chrome.permissions.contains({ origins: [EVERYWHERE] }) },
    agents: await agents.on(),
    tab: { host, own, origin: pattern && originOf(pattern) },
  };
}

// answerTo is the answer to a message of the popup, or of AutoAR's page while it may ask.
async function answerTo(message, sender) {
  if (sender.url?.startsWith(chrome.runtime.getURL(''))) {
    await does[message.type](message);
    return state(message.url);
  }
  if (!(await agents.speaks(sender)) || !Object.hasOwn(doesForAgents, message?.type)) return null;
  await doesForAgents[message.type](message, sender.tab.id);
  return { ...(await state(sender.url)), here: sender.tab.id, tabs: await agents.tabs() };
}

chrome.runtime.onMessage.addListener((message, sender, answer) => {
  answerTo(message, sender).then(answer);
  return true; // the answer comes later
});

chrome.permissions.onAdded.addListener(async () => {
  watchRequests();
  if (plan && !plan.done && (await chrome.permissions.contains({ origins: plan.origins }))) await go(plan);
});

// Chrome refuses this listener while the extension may see no host at all, so it is added again
// with every permission.
function watchRequests() {
  const { onBeforeSendHeaders } = chrome.webRequest;
  onBeforeSendHeaders.removeListener(link.onRequest);
  onBeforeSendHeaders.addListener(
    link.onRequest,
    { urls: ['http://*/*', 'https://*/*'], types: ['main_frame', 'sub_frame', 'xmlhttprequest'] },
    ['requestHeaders', 'extraHeaders'], // without the second one Chrome leaves Cookie out
  );
}
watchRequests();

chrome.cookies.onChanged.addListener(link.onCookie);
chrome.tabs.onCreated.addListener(drive.onOpened);
chrome.tabs.onRemoved.addListener(drive.onClosed);
chrome.notifications.onClicked.addListener(drive.onNotice);
chrome.alarms.onAlarm.addListener(link.onAlarm);
for (const part of [recorder, drive]) {
  chrome.debugger.onEvent.addListener(part.onEvent);
  chrome.debugger.onDetach.addListener(part.onDetach);
}
chrome.runtime.onStartup.addListener(() => link.onAlarm({ name: 'refresh' }));
