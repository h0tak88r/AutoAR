// Lends this browser to the hunt: its agents open tabs of their own here, in a window of the
// hunt, and work in them (driver.js), on hosts in scope only. They can go on in a tab that the
// person has open on such a host. It asks AutoAR for their steps for as long as the person's
// switch is on. The sign-ins are those of this Chrome profile, so it should be one that is made
// for testing.

import { ALL_SITES, LOST, createDriver } from './driver.js';
import { createRecorder } from './recorder.js';
import { EVERYWHERE, hostOf } from './scope.js';

const AGAIN = 5_000; // while AutoAR cannot be reached
const MOST_TABS = 8;
const MOST_LISTED = 40;
const STEP = 30_000; // the longest a step may take
const WORK = 24_000; // of it for waiting, so that there is an answer in time
const TRIES = 4; // of a step in whose middle Chrome sends the debugger away
const BLANK = 'about:blank';
const REST = 20_000; // then Chrome's debugger leaves the tab, until the next step
const LAST = 3_000; // to read the last answers when the browser is taken back
const WAKE = 0.5; // minutes; Chrome can stop the worker all the same
const NOTICE = 'waits-'; // of a tab that waits for the person: with its id, the name of the notification

// next asks AutoAR for a step, done gives it the result, over tells it that the switch is off.
// post and takes are those of the recorder: what a tab sends is worth having in Traffic. records
// tells whether the person records a tab, name is what the hunt's tabs are called.
export function createDrive(chrome, { scope, next, done, over, post, takes, records, name, onChange }) {
  const none = { on: false, error: '' };
  const nothing = () => ({ steps: 0, window: 0, group: 0, tabs: {}, at: {} });
  let kept = none; // on the disk, so that it goes on after Chrome was closed
  // Until Chrome is closed. tabs: tabId -> { work, host, used, checks, told, theirs, menu }, where told is
  // the check that the person got a notification for and theirs says that the person opened it.
  // at: work -> the tab it is in.
  let seen = nothing();
  let turn = 0;
  let opening = Promise.resolve(); // one tab after the other, so that there is one window
  const popped = new Set(); // tabs that a page has opened, until the agent is told
  const hands = new Map(); // tabId -> { driver, recorder, left, timer } while the debugger is there
  const leaving = new Map(); // tabId -> the end of that
  const lanes = new Map(); // work -> its last step

  const save = async () => {
    onChange();
    await Promise.all([chrome.storage.local.set({ drive: kept }), chrome.storage.session.set({ driven: seen })]);
  };

  const ready = (async () => {
    ({ drive: kept } = await chrome.storage.local.get({ drive: none }));
    ({ driven: seen } = await chrome.storage.session.get({ driven: seen }));
    if (!kept.on) return;
    // Chrome stopped the worker: its debugger may still be at the tabs.
    await Promise.all(tabIds().map((tabId) => chrome.debugger.detach({ tabId }).catch(() => {})));
    await begin();
  })();

  async function begin() {
    await chrome.alarms.create('drive', { periodInMinutes: WAKE });
    void loop();
  }

  async function start() {
    await ready;
    if (kept.on) return;
    kept = { on: true, error: '' };
    seen = nothing();
    await save();
    await begin();
  }

  async function loop() {
    const mine = ++turn;
    while (mine === turn) {
      try {
        const { step } = await next();
        if (mine !== turn) return;
        if (kept.error) kept.error = '';
        if (step) line(step);
      } catch (e) {
        if (mine !== turn) return;
        if (!e.again) return void stop(e.message);
        kept.error = e.message;
        await save();
        await new Promise((go) => setTimeout(go, AGAIN));
      }
      if (mine === turn) await save(); // a call to Chrome also keeps the worker from being stopped
    }
  }

  // line does the steps of one work one after the other, and those of others beside them.
  function line(step) {
    const mine = turn;
    const work = String(step.work); // as the names in seen.at are
    const last = (lanes.get(work) ?? Promise.resolve()).then(async () => {
      let timer;
      const late = new Promise((_, fail) => {
        timer = setTimeout(() => {
          fail(new Error(`The page did not answer within ${STEP / 1000} seconds.`));
          step.late = true;
          if (seen.at[work]) void drop(seen.at[work]);
        }, STEP);
      });
      const result = await Promise.race([take(step), late]).catch((e) => ({ error: e.message }));
      clearTimeout(timer);
      if (mine !== turn) return;
      seen.steps += 1;
      await save();
      await done({ id: step.id, ...result }).catch(() => {}); // the agent hears that no answer came
    });
    lanes.set(work, last);
    void last.finally(() => lanes.get(work) === last && lanes.delete(work));
  }

  async function take(step) {
    const work = String(step.work);
    for (const tabId of tabIds()) if (!(await chrome.tabs.get(tabId).catch(() => null))) forget(tabId);
    if (step.do === 'tabs') return list(work);
    if (step.do === 'switch') {
      const error = await change(work, step.tab);
      if (error) return { error };
    }
    const at = seen.at[work];
    if (step.do === 'close') {
      if (at) await close(at);
      return {};
    }
    // The person's own tab stays on its page.
    if (step.do === 'goto' && (!at || step.new_tab || seen.tabs[at].theirs)) await open(work);
    const tabId = seen.at[work];
    if (!tabId) return { error: 'You have no tab open in this browser. Open a page with goto.' };

    const tab = seen.tabs[tabId];
    const before = tab.checks.length;
    const { host = '', ...result } = await steps(tabId, step.do === 'switch' || step.do === 'show' ? { ...step, do: 'look' } : step);
    Object.assign(tab, { host, used: Date.now(), checks: result.page?.checks ?? [] });
    // What needs the person comes to the front of the hunt's window, once.
    if (host && (step.do === 'show' || (tab.checks.length && !before))) await show(tabId).catch(() => {});
    if (host) await notify(tabId, tab);
    const more = tabIds().filter((id) => seen.tabs[id].work === work && popped.delete(id)).length > 0;
    const shown = !tab.theirs && (step.do === 'show' || tab.checks.length > 0);
    return { host, ...result, ...(shown && { shown: title() }), ...(more && (await list(work).catch(() => ({})))) };
  }

  // steps does a step in a tab. When Chrome sends the debugger away in its middle, as it does for
  // a frame of another extension, it goes on: with the step, or with what came of it.
  async function steps(tabId, step) {
    const until = Date.now() + WORK;
    const dialogs = [];
    for (let now = step, tries = 1; ; tries++) {
      let hand;
      try {
        hand = await hold(tabId, now.do === 'goto');
      } catch (e) {
        if (LOST.test(e.message) && !step.late && kept.on && tries < TRIES) continue; // sent away while it came
        if (now !== step) e.message = `The step was done. ${e.message}`;
        throw e;
      }
      clearTimeout(hand.timer);
      const result = await hand.driver.run(now, until);
      dialogs.push(...(result.dialogs ?? []));
      if (dialogs.length) result.dialogs = dialogs;
      const lost = hands.get(tabId) !== hand || LOST.test(result.error);
      if (!lost) hand.timer = setTimeout(() => letGo(tabId), REST);
      if (!lost || step.late || !kept.on || tries === TRIES) return result;
      await letGo(tabId);
      if (hand.driver.reached()) now = { ...step, do: 'look' };
    }
  }

  const tabIds = () => Object.keys(seen.tabs).map(Number);

  // notify tells the person outside of Chrome that a tab waits for them, once for each check, and
  // takes that back when the check is gone.
  async function notify(tabId, tab) {
    const [check = ''] = tab.checks;
    if (check === (tab.told ?? '')) return;
    tab.told = check;
    if (!check) return hush(tabId);
    await chrome.notifications.create(NOTICE + tabId, {
      type: 'basic',
      iconUrl: 'icons/128.png',
      title: 'AutoAR needs you',
      message: `${check} on ${tab.host}. Click here to open the tab, and solve it there.`,
      contextMessage: name(),
      requireInteraction: true, // it can take the person hours to come back
    }).catch(() => {});
  }

  const hush = (tabId) => chrome.notifications.clear(NOTICE + tabId).catch(() => {});

  // onNotice is a click on it.
  async function onNotice(id) {
    if (!id.startsWith(NOTICE)) return;
    const tabId = Number(id.slice(NOTICE.length));
    await Promise.all([hush(tabId), show(tabId, true).catch(() => {})]); // the tab may be closed
  }

  // forget leaves the work in the one of its other tabs that it used last.
  function forget(tabId) {
    const { work, told } = seen.tabs[tabId];
    if (told) void hush(tabId);
    delete seen.tabs[tabId];
    if (seen.at[work] !== tabId) return;
    const [last] = tabIds().filter((id) => seen.tabs[id].work === work).sort((a, b) => seen.tabs[b].used - seen.tabs[a].used);
    if (last) seen.at[work] = last;
    else delete seen.at[work];
  }

  // list are the tabs that a work can go to: its own, and those of the person that nobody uses.
  // Of its own tabs outside the scope it hears only how many there are.
  async function list(work) {
    if (!(await chrome.permissions.contains({ origins: [EVERYWHERE] }))) throw new Error(ALL_SITES);
    const open = await chrome.tabs.query({});
    const own = ({ id }) => seen.tabs[id]?.work === work;
    const inScope = ({ url }) => scope.covers(hostOf(url)) !== '' && !scope.isOwn(url);
    const tabs = open.filter((t) => inScope(t) && (own(t) || !seen.tabs[t.id])).slice(0, MOST_LISTED);
    return {
      tabs: tabs.map(({ id, url, title: named }) => ({
        tab: id, url: url.slice(0, 300), title: (named ?? '').slice(0, 120), yours: own({ id }) && !seen.tabs[id].theirs, here: seen.at[work] === id,
      })),
      outside: open.filter((t) => own(t) && !inScope(t)).length,
    };
  }

  async function change(work, tabId) {
    const { tabs } = await list(work);
    if (!tabs.some((t) => t.tab === tabId)) return 'There is no such tab for you in scope. The step tabs lists them.';
    if (records(tabId)) return 'The person records this tab. Use another one.';
    seen.tabs[tabId] ??= { work, host: '', used: Date.now(), checks: [], theirs: true };
    seen.at[work] = tabId;
    return '';
  }

  function open(work) {
    const made = opening.then(() => openNow(work));
    opening = made.catch(() => {});
    return made;
  }

  // openNow makes a tab for a work, in the place of the one that was not used for the longest
  // time. One with a CAPTCHA stays: it waits for the person.
  async function openNow(work) {
    const own = Object.entries(seen.tabs).filter(([, t]) => !t.theirs);
    if (own.length >= MOST_TABS) {
      const [oldest] = own.filter(([, t]) => !t.checks.length && (t.work === work || !lanes.has(t.work))).sort(([, a], [, b]) => a.used - b.used);
      if (!oldest) throw new Error(`All ${MOST_TABS} tabs of this browser are in use. Try again later.`);
      await close(Number(oldest[0]));
    }
    let made = seen.window && (await chrome.tabs.create({ windowId: seen.window, url: BLANK, active: false }).catch(() => null));
    if (!made) { // the first one, or the person closed the window
      const { id, tabs } = await chrome.windows.create({ url: BLANK, focused: false });
      Object.assign(seen, { window: id, group: 0 });
      [made] = tabs;
    }
    seen.tabs[made.id] = { work, host: '', used: Date.now(), checks: [], theirs: false };
    seen.at[work] = made.id;
    await group(made.id);
  }

  const title = () => `AutoAR: ${name()}`.slice(0, 60);

  // group puts a tab to the others under the hunt's name, so that the person knows them.
  async function group(tabIds) {
    const put = (where) => chrome.tabs.group({ tabIds, ...where });
    const fresh = { createProperties: { windowId: seen.window } };
    try {
      seen.group = seen.group ? await put({ groupId: seen.group }).catch(() => put(fresh)) : await put(fresh);
      await chrome.tabGroups.update(seen.group, { title: title(), color: 'orange' });
    } catch {
      seen.group = 0; // a browser without groups
    }
  }

  // show brings a tab to the front of its window, and with focus the window too.
  async function show(tabId, focus = false) {
    const { windowId } = await chrome.tabs.update(tabId, { active: true });
    await chrome.windows.update(windowId, focus ? { focused: true } : { drawAttention: true });
  }

  // reveal is the person's button: the tab that waits for them, or the one that was used last.
  async function reveal() {
    const [last] = Object.entries(seen.tabs).sort(([, a], [, b]) => b.checks.length - a.checks.length || b.used - a.used);
    if (last) await show(Number(last[0]), true);
  }

  // A page of the hunt opened a tab: it is the work's too.
  async function onOpened({ id, openerTabId }) {
    await ready;
    const from = seen.tabs[openerTabId];
    if (!kept.on || !from || seen.tabs[id]) return;
    seen.tabs[id] = { work: from.work, host: '', used: Date.now(), checks: [], theirs: false };
    popped.add(id);
    await save();
  }

  async function onClosed(tabId) {
    await ready;
    if (!seen.tabs[tabId]) return;
    forget(tabId);
    await save();
  }

  async function close(tabId) {
    const { theirs } = seen.tabs[tabId];
    forget(tabId);
    await letGo(tabId);
    if (!theirs) await chrome.tabs.remove(tabId).catch(() => {});
  }

  // hold brings Chrome's debugger to a tab, for the driver and a recorder of its own. leaves says
  // that the step goes to another page: from one that Chrome keeps closed the way is a blank one.
  async function hold(tabId, leaves) {
    if (hands.has(tabId)) return hands.get(tabId);
    await leaving.get(tabId);
    const driver = createDriver(chrome, tabId, scope);
    await driver.attach(!seen.tabs[tabId]?.menu).catch(async (e) => {
      if (!e.closed || !leaves) throw e;
      await chrome.tabs.update(tabId, { url: BLANK });
      await blank(tabId);
      await driver.attach(false);
    });
    const nothing = async () => {};
    let gone;
    const left = new Promise((done) => { gone = done; });
    const recorder = createRecorder(
      {
        // The recorder lets go of the tab when it has read the last answers, before it sends them.
        debugger: { attach: nothing, detach: (tab) => chrome.debugger.detach(tab).finally(gone), sendCommand: (...args) => chrome.debugger.sendCommand(...args) },
        storage: { session: { get: async (all) => all, set: nothing } },
      },
      { post, takes, onChange: nothing },
    );
    await recorder.start(tabId, '');
    const hand = { driver, recorder, left };
    hands.set(tabId, hand);
    return hand;
  }

  // blank waits until the tab has left its page: Chrome answers before that.
  async function blank(tabId) {
    const isBlank = async () => (await chrome.debugger.getTargets()).some((page) => page.tabId === tabId && page.url === BLANK);
    for (let tries = 0; tries < 30 && !(await isBlank()); tries++) await new Promise((go) => setTimeout(go, 100));
  }

  function letGo(tabId) {
    const hand = hands.get(tabId);
    if (!hand) return leaving.get(tabId);
    hands.delete(tabId);
    clearTimeout(hand.timer);
    leaving.set(tabId, hand.left.then(() => { leaving.delete(tabId); }));
    void hand.recorder.stop();
    return leaving.get(tabId);
  }

  // drop is letGo for a tab that may not answer.
  function drop(tabId) {
    void letGo(tabId);
    return chrome.debugger.detach({ tabId }).catch(() => {});
  }

  async function finish(error) {
    const tabs = tabIds();
    for (const tabId of tabs) if (seen.tabs[tabId].told) void hush(tabId);
    turn += 1;
    kept = { on: false, error };
    Object.assign(seen, { tabs: {}, at: {} }); // they stay open, for the person
    await save();
    await Promise.race([Promise.all([...hands.keys()].map(letGo)), new Promise((go) => setTimeout(go, LAST))]);
    await Promise.all(tabs.map(drop));
    await chrome.alarms.clear('drive');
  }

  async function stop(error = '') {
    await ready;
    if (!kept.on) return;
    await finish(error);
    await over().catch(() => {}); // AutoAR notices by itself when nobody asks any more
  }

  // end is stop when the link is gone.
  async function end() {
    await ready;
    await finish('');
  }

  function onEvent(source, method, params) {
    const hand = hands.get(source.tabId);
    hand?.driver.onEvent(source, method, params);
    void hand?.recorder.onEvent(source, method, params);
  }

  // The person closed the tab, or Chrome's bar about the debugger: that is a no for all of them.
  async function onDetach({ tabId }, reason) {
    if (!hands.has(tabId) && !(tabId in seen.tabs)) return;
    if (reason === 'canceled_by_user') return stop();
    if (seen.tabs[tabId]) seen.tabs[tabId].menu = true; // of another extension, most likely
    await letGo(tabId);
  }

  const snapshot = () => {
    const tabs = Object.values(seen.tabs);
    const waits = tabs.filter((t) => t.checks.length).map(({ host, checks }) => ({ host, check: checks[0] }));
    return { ...kept, steps: seen.steps, tabs: tabs.length, waits };
  };

  const owns = (tabId) => tabId in seen.tabs;

  return { ready, start, stop, end, reveal, onOpened, onClosed, onNotice, onEvent, onDetach, owns, snapshot };
}
