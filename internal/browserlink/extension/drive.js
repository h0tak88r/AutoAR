// Lends this browser to the hunt: its agents open tabs of their own here, one each, and work in
// them (driver.js), on hosts in scope only. It asks AutoAR for their steps for as long as the
// person's switch is on. The sign-ins are those of this Chrome profile, so it should be one that
// is made for testing.

import { createDriver } from './driver.js';
import { createRecorder } from './recorder.js';

const AGAIN = 5_000; // while AutoAR cannot be reached
const MOST_TABS = 8;
const STEP = 30_000; // the longest a step may take
const REST = 20_000; // then Chrome's debugger leaves the tab, until the next step
const LAST = 3_000; // to read the last answers when the browser is taken back
const WAKE = 0.5; // minutes; Chrome can stop the worker all the same

// next asks AutoAR for a step, done gives it the result, over tells it that the switch is off.
// post and takes are those of the recorder: what a tab sends is worth having in Traffic.
export function createDrive(chrome, { scope, next, done, over, post, takes, onChange }) {
  const none = { on: false, error: '' };
  let kept = none; // on the disk, so that it goes on after Chrome was closed
  let seen = { steps: 0, tabs: {} }; // work -> { tabId, host, used, checks }, until Chrome is closed
  let turn = 0;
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
    await Promise.all(Object.values(seen.tabs).map(({ tabId }) => chrome.debugger.detach({ tabId }).catch(() => {})));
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
    seen = { steps: 0, tabs: {} };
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
    const work = String(step.work); // as the names in seen.tabs are
    const last = (lanes.get(work) ?? Promise.resolve()).then(async () => {
      let timer;
      const late = new Promise((_, fail) => {
        timer = setTimeout(() => {
          fail(new Error(`The page did not answer within ${STEP / 1000} seconds.`));
          if (seen.tabs[work]) void drop(seen.tabs[work].tabId);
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
    let tab = seen.tabs[step.work];
    if (tab && !(await chrome.tabs.get(tab.tabId).catch(() => null))) {
      delete seen.tabs[step.work];
      tab = undefined;
    }
    if (step.do === 'close') {
      if (tab) await close(step.work);
      return {};
    }
    if (!tab && step.do !== 'goto') return { error: 'You have no tab open in this browser. Open a page with goto.' };
    tab ??= await open(step.work);
    const hand = await hold(tab.tabId);
    clearTimeout(hand.timer);
    try {
      const { host = '', ...result } = await hand.driver.run(step);
      Object.assign(tab, { host, used: Date.now(), checks: result.page?.checks ?? [] });
      return { host, ...result };
    } finally {
      hand.timer = setTimeout(() => letGo(tab.tabId), REST);
    }
  }

  // open makes a tab for a work, in the place of the one that was not used for the longest time.
  // One with a CAPTCHA stays: it waits for the person.
  async function open(work) {
    const all = Object.entries(seen.tabs);
    if (all.length >= MOST_TABS) {
      const [oldest] = all.filter(([w, t]) => !t.checks.length && !lanes.has(w)).sort(([, a], [, b]) => a.used - b.used);
      if (!oldest) throw new Error(`All ${MOST_TABS} tabs of this browser are in use. Try again later.`);
      await close(oldest[0]);
    }
    const url = 'about:blank';
    const made = await chrome.tabs.create({ url, active: false })
      .catch(async () => (await chrome.windows.create({ url, focused: false })).tabs[0]); // no window was open
    seen.tabs[work] = { tabId: made.id, host: '', used: Date.now(), checks: [] };
    return seen.tabs[work];
  }

  async function close(work) {
    const { tabId } = seen.tabs[work];
    delete seen.tabs[work];
    await letGo(tabId);
    await chrome.tabs.remove(tabId).catch(() => {});
  }

  // hold brings Chrome's debugger to a tab, for the driver and a recorder of its own.
  async function hold(tabId) {
    if (hands.has(tabId)) return hands.get(tabId);
    await leaving.get(tabId);
    const driver = createDriver(chrome, tabId, scope);
    await driver.attach();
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
    const tabs = Object.values(seen.tabs);
    turn += 1;
    kept = { on: false, error };
    seen.tabs = {}; // they stay open, for the person
    await save();
    await Promise.race([Promise.all([...hands.keys()].map(letGo)), new Promise((go) => setTimeout(go, LAST))]);
    await Promise.all(tabs.map((t) => drop(t.tabId)));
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
    if (!hands.has(tabId)) return;
    if (reason === 'canceled_by_user') return stop();
    await letGo(tabId);
  }

  const snapshot = () => {
    const tabs = Object.values(seen.tabs);
    const waits = tabs.filter((t) => t.checks.length).map(({ host, checks }) => ({ host, check: checks[0] }));
    return { ...kept, steps: seen.steps, tabs: tabs.length, waits };
  };

  const owns = (tabId) => Object.values(seen.tabs).some((t) => t.tabId === tabId);

  return { ready, start, stop, end, onEvent, onDetach, owns, snapshot };
}
