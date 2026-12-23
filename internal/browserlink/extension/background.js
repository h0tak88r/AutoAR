// The service worker: hands Chrome's events to the link and to the recorder, and does what the
// popup asks. Chrome stops it when it is idle and starts it for the next event, so every
// listener is added at once.

import { createLink } from './link.js';
import { createRecorder } from './recorder.js';
import { hostOf, originOf } from './scope.js';

const link = createLink(chrome, (...args) => fetch(...args), { onEnd: () => recorder.end(), onChange: badge });
const recorder = createRecorder(chrome, {
  post: (exchanges) => link.call('POST', '/traffic', { exchanges }),
  // AutoAR itself is never recorded: its requests carry the person's own sign-in.
  takes: (url) => link.covers(hostOf(url)) !== '' && !link.isOwn(url),
  onChange: badge,
});

function badge() {
  const { notice, sites } = link.snapshot();
  const recording = recorder.snapshot().tabId !== null;
  const trouble = notice || sites.some((s) => s.error || s.gone);
  chrome.action.setBadgeText({ text: recording ? 'REC' : trouble ? '!' : '' });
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
  plan.done ??= attempt(() => (action.type === 'connect' ? link.connect(action.code, action.name) : link.keep(action.host)));
  return plan.done;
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
  record: ({ tabId, url }) => attempt(() => recorder.start(tabId, url)),
  stop: () => attempt(() => recorder.stop()),
  disconnect: () => attempt(() => link.disconnect()),
  refresh: () => link.refresh().catch(() => {}),
  state: () => {},
};

async function state(url) {
  await Promise.all([link.ready, recorder.ready]);
  const host = hostOf(url);
  const own = link.isOwn(url);
  const pattern = own ? '' : link.covers(host);
  const { link: linked, ...rest } = link.snapshot();
  return {
    ...rest,
    link: linked && { name: linked.name, hunt: linked.hunt },
    error,
    recording: recorder.snapshot(),
    tab: { host, own, origin: pattern && originOf(pattern) },
  };
}

chrome.runtime.onMessage.addListener((message, _sender, answer) => {
  (async () => {
    await does[message.type](message);
    answer(await state(message.url));
  })();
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
chrome.alarms.onAlarm.addListener(link.onAlarm);
chrome.debugger.onEvent.addListener(recorder.onEvent);
chrome.debugger.onDetach.addListener(recorder.onDetach);
chrome.runtime.onStartup.addListener(() => link.onAlarm({ name: 'refresh' }));
