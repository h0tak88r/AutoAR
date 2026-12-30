// Works in one tab for an agent of the hunt: reads the page, clicks, types, goes to a page. It
// uses Chrome's debugger, as the recorder does, with real mouse and key events.
//
// A CAPTCHA or another check for people stays the person's: its fields and buttons are not
// listed, a click or key that would land in a frame is refused, and every answer names the check
// that is on the page.

import { hostOf } from './scope.js';

const LIMITS = { read: [12_000, 300], step: [3_000, 120] }; // letters and elements in an answer
const MOST_PICTURE = 2_500_000; // letters of a screenshot
const LOAD = 10_000; // the longest it waits for a page
const SOON = 500; // what a click sets off starts within this time

// These run in the tab, in a world of the extension's own, so the page does not see them. The
// elements of the last look stay there, and an agent names one by its number.
const inPage = {
  look: (maxText, maxElements) => {
    const WIDGETS = '.g-recaptcha,.h-captcha,.cf-turnstile,#px-captcha,#challenge-stage,awswaf-captcha,[class^=geetest_]';
    const CHECKS = [
      ['reCAPTCHA', 'iframe[src*="/recaptcha/"]', '[name=g-recaptcha-response]'],
      ['hCaptcha', 'iframe[src*="hcaptcha.com"],.h-captcha', '[name=h-captcha-response]'],
      ['Cloudflare', 'iframe[src*="challenges.cloudflare.com"],.cf-turnstile,#challenge-stage', '[name=cf-turnstile-response]'],
      ['PerimeterX', '#px-captcha'],
      ['DataDome', 'iframe[src*="captcha-delivery.com"]'],
      ['Arkose', 'iframe[src*="arkoselabs.com"],iframe[src*="funcaptcha.com"]', '[name=fc-token]'],
      ['GeeTest', '[class^=geetest_]'],
      ['AWS WAF', 'awswaf-captcha'],
      ['a CAPTCHA picture', 'img[src*=captcha i],img[id*=captcha i]'],
    ];
    const roots = [document];
    for (const root of roots) for (const el of root.querySelectorAll('*')) if (el.shadowRoot) roots.push(el.shadowRoot);
    const all = (selector) => roots.flatMap((root) => [...root.querySelectorAll(selector)]);
    const visible = (el) => {
      const { width, height } = el.getBoundingClientRect();
      const { visibility, display } = getComputedStyle(el);
      return width > 1 && height > 1 && visibility !== 'hidden' && display !== 'none';
    };
    const line = (text) => String(text ?? '').replace(/\s+/g, ' ').trim().slice(0, 120);
    const kindOf = (el) => {
      if (el.matches('a[href]')) return 'link';
      if (el.matches('select')) return 'choice';
      if (el.matches('input[type=checkbox],input[type=radio],input[type=file]')) return el.type;
      if (el.matches('textarea,[contenteditable=""],[contenteditable=true],input:not([type=submit],[type=button],[type=reset],[type=image])')) return 'field';
      return 'button';
    };
    const names = (el) => [el.getAttribute('aria-label'), el.labels?.[0]?.innerText, el.placeholder, el.matches('select') ? '' : el.innerText, el.title, el.alt, el.matches('input[type=submit],input[type=button]') ? el.value : '', el.name, el.id];
    const checks = CHECKS.filter(([, shown, answer]) => all(shown).some((el) => visible(el) && !el.closest('.grecaptcha-badge')) && !(answer && all(answer).some((el) => el.value)));

    const found = all('a[href],button,input:not([type=hidden]),textarea,select,summary,[contenteditable=""],[contenteditable=true],[onclick],[role=button],[role=link],[role=tab],[role=menuitem],[role=option],[role=checkbox],[role=combobox]')
      .filter((el) => visible(el) && !el.closest(WIDGETS) && !el.matches('input[name*=captcha i],input[id*=captcha i]'))
      .slice(0, maxElements);
    globalThis.autoarElements = found;
    const text = (document.body?.innerText ?? '').replace(/[ \t]+/g, ' ').replace(/\s*\n\s*/g, '\n').trim();
    return {
      url: location.href,
      title: line(document.title),
      text: text.slice(0, maxText),
      more: text.length > maxText,
      checks: checks.map(([name]) => name),
      elements: found.map((el, ref) => ({
        ref,
        kind: kindOf(el),
        name: names(el).map(line).find(Boolean) ?? '',
        type: kindOf(el) === 'field' ? el.type : undefined,
        value: el.type === 'password' ? (el.value ? '(filled in)' : undefined) : ['field', 'choice'].includes(kindOf(el)) ? line(el.matches('select') ? el.selectedOptions[0]?.text : el.value) || undefined : undefined,
        options: el.matches('select') ? [...el.options].slice(0, 30).map((o) => line(o.text)) : undefined,
        on: ['checkbox', 'radio'].includes(kindOf(el)) ? el.checked : undefined,
        off: el.disabled || undefined,
        href: kindOf(el) === 'link' ? el.href.slice(0, 300) : undefined,
      })),
    };
  },

  // aim brings an element into view and says where to click.
  aim: (ref) => {
    const el = globalThis.autoarElements?.[ref];
    if (!el?.isConnected) return 'none';
    el.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' });
    const { left, top, width, height } = el.getBoundingClientRect();
    if (width <= 1 || height <= 1) return 'none';
    const at = { x: left + width / 2, y: top + height / 2 };
    if (document.elementFromPoint(at.x, at.y)?.tagName === 'IFRAME') return 'frame';
    const opens = el.closest('a[target],form[target]'); // only this tab is the hunt's
    if (opens) opens.target = '_self';
    return at;
  },

  // take makes a field ready to be typed in, or sets the ones nobody types in.
  take: (ref, text) => {
    const el = globalThis.autoarElements?.[ref];
    if (!el?.isConnected) return 'none';
    if (el.type === 'file') return 'file';
    if (el.disabled || el.readOnly) return 'fixed';
    const set = (value) => {
      el.value = value;
      for (const type of ['input', 'change']) el.dispatchEvent(new Event(type, { bubbles: true }));
      return 'set';
    };
    if (el.matches('select')) {
      const option = [...el.options].find((o) => o.text.trim() === text.trim() || o.value === text);
      return option ? set(option.value) : 'choice';
    }
    if (['date', 'time', 'datetime-local', 'month', 'week', 'color', 'range'].includes(el.type)) return set(text);
    if (!el.isContentEditable && !el.matches('textarea,input:not([type=checkbox],[type=radio],[type=submit],[type=button],[type=reset],[type=image])')) return 'fixed';
    el.scrollIntoView({ block: 'center', behavior: 'instant' });
    el.focus();
    if (el.isContentEditable) getSelection().selectAllChildren(el);
    else el.select();
    return 'type';
  },

  inFrame: () => document.activeElement?.tagName === 'IFRAME',
};

const KEYS = {
  Enter: { code: 'Enter', windowsVirtualKeyCode: 13, text: '\r' },
  Tab: { code: 'Tab', windowsVirtualKeyCode: 9 },
  Escape: { code: 'Escape', windowsVirtualKeyCode: 27 },
  Backspace: { code: 'Backspace', windowsVirtualKeyCode: 8 },
  ArrowDown: { code: 'ArrowDown', windowsVirtualKeyCode: 40 },
  ArrowUp: { code: 'ArrowUp', windowsVirtualKeyCode: 38 },
};
const NO_ELEMENT = 'There is no such element on the page now. Read the page again for the numbers.';
const IN_FRAME = 'A frame of another page lies there, as a CAPTCHA does. Only the person can use it.';
const REFUSED = {
  none: NO_ELEMENT,
  frame: IN_FRAME,
  file: 'Only the person can choose a file.',
  fixed: 'This element cannot be typed in.',
  choice: 'This choice has no such option. Its options are in the answer of read.',
};

const wait = (ms) => new Promise((done) => setTimeout(done, ms));

// covers tells whether a host is in the hunt's scope, isOwn whether an address is AutoAR's.
export function createDriver(chrome, tabId, { covers, isOwn }) {
  let frame = '';
  let loading = false;
  let busy = false;
  let accept = false; // what the page asks with confirm() or prompt() in this step
  let dialog = null; // that is open
  let said = []; // by the page's dialogs since the last answer

  const send = (method, params = {}) => chrome.debugger.sendCommand({ tabId }, method, params);

  async function inTab(f, ...args) {
    const { executionContextId } = await send('Page.createIsolatedWorld', { frameId: frame, worldName: 'AutoAR Browser Link' });
    const expression = `(${f})(...${JSON.stringify(args)})`;
    const { result, exceptionDetails } = await send('Runtime.evaluate', { expression, contextId: executionContextId, returnByValue: true });
    if (exceptionDetails) throw new Error('The page could not be read. Try again.');
    return result.value;
  }

  // whereNow is the tab's host, or '' when it is on a page that the hunt has no business with.
  async function whereNow() {
    const { frameTree } = await send('Page.getFrameTree');
    frame = frameTree.frame.id;
    return allowed(frameTree.frame.url) ? hostOf(frameTree.frame.url) : '';
  }
  const allowed = (url) => covers(hostOf(url)) !== '' && !isOwn(url);

  async function attach() {
    try {
      await chrome.debugger.attach({ tabId }, '1.3');
    } catch (e) {
      await send('Page.getFrameTree').catch(() => { throw e; }); // from before Chrome stopped the worker
    }
    await send('Page.enable');
    await send('Emulation.setFocusEmulationEnabled', { enabled: true }); // a tab in the back works like one in front
  }

  function onEvent(source, method, params) {
    if (source.tabId !== tabId) return;
    if (method === 'Page.frameStartedLoading' && params.frameId === frame) loading = true;
    if (method === 'Page.frameStoppedLoading' && params.frameId === frame) loading = false;
    if (method === 'Page.javascriptDialogClosed') dialog = null;
    if (method === 'Page.javascriptDialogOpening') {
      dialog = params;
      if (busy) void answerDialog(); // the page stands still until then
    }
  }

  // answerDialog closes the page's alert, and its question as the step says. Outside of a step
  // a dialog is the person's.
  async function answerDialog() {
    const { type, message } = dialog;
    dialog = null;
    said.push({ type, message: message.slice(0, 500) });
    await send('Page.handleJavaScriptDialog', { accept: accept || type === 'alert' || type === 'beforeunload' }).catch(() => {});
  }

  async function settle() {
    await wait(SOON);
    for (const end = Date.now() + LOAD; loading && Date.now() < end; ) await wait(100);
  }

  // run does one step and answers with the page as it is then.
  async function run(step) {
    busy = true;
    accept = step.accept === true;
    try {
      if (dialog) await answerDialog();
      return { ...(await work(step)), ...(said.length && { dialogs: said.splice(0) }) };
    } catch (e) {
      return { error: e.message };
    } finally {
      busy = false;
    }
  }

  async function work(step) {
    const host = await whereNow();
    if (step.do !== 'goto') {
      if (!host) return { error: 'The tab is on a page outside the hunt’s scope now. Open one in scope with goto, or leave it to the person.' };
      if (step.on && step.on !== host) return { host, error: `The tab is on ${host} now. Read the page first.` };
    }
    const done = await act(step);
    if (done?.error) return { host, ...done };
    // Where it is now, and the page of that place: it can go on in between.
    const now = await whereNow();
    const page = now && (await inTab(inPage.look, ...(step.do === 'read' ? LIMITS.read : LIMITS.step)));
    if (!now || !allowed(page.url)) return { error: 'The step was done. The tab is on a page outside the hunt’s scope now: only the person can use that one. goto opens one in scope.' };
    return { host: hostOf(page.url), ...done, page };
  }

  async function act({ do: what, url, ref, text = '', key, down }) {
    switch (what) {
      case 'read':
        return {};
      case 'goto': {
        if (!allowed(url)) return { error: `${hostOf(url) || 'This address'} is outside the hunt’s scope.` };
        const { errorText } = await send('Page.navigate', { url });
        if (errorText) return { error: `Chrome could not open it: ${errorText}` };
        return settle();
      }
      case 'back': {
        const { currentIndex, entries } = await send('Page.getNavigationHistory');
        if (!allowed(entries[currentIndex - 1]?.url ?? '')) return { error: 'There is no page in scope to go back to.' };
        await send('Page.navigateToHistoryEntry', { entryId: entries[currentIndex - 1].id });
        return settle();
      }
      case 'reload':
        await send('Page.reload');
        return settle();
      case 'scroll':
        await send('Input.dispatchMouseEvent', { type: 'mouseWheel', x: 200, y: 200, deltaX: 0, deltaY: down === false ? -700 : 700 });
        return wait(SOON);
      case 'screenshot': {
        const { data } = await send('Page.captureScreenshot', { format: 'jpeg', quality: 75 });
        return data.length > MOST_PICTURE ? { error: 'The picture is too large.' } : { screenshot: data };
      }
      case 'key':
        if (!Object.hasOwn(KEYS, key)) return { error: `The keys are ${Object.keys(KEYS).join(', ')}.` };
        if (await inTab(inPage.inFrame)) return { error: IN_FRAME };
        await press(key);
        return settle();
      case 'fill': {
        const how = await inTab(inPage.take, ref, text);
        if (REFUSED[how]) return { error: REFUSED[how] };
        if (how === 'type') await (text ? send('Input.insertText', { text }) : press('Backspace'));
        return wait(100);
      }
      case 'click': {
        const at = await inTab(inPage.aim, ref);
        if (REFUSED[at]) return { error: REFUSED[at] };
        const mouse = { ...at, button: 'left', clickCount: 1 };
        await send('Input.dispatchMouseEvent', { ...at, type: 'mouseMoved' });
        await send('Input.dispatchMouseEvent', { ...mouse, type: 'mousePressed', buttons: 1 });
        await send('Input.dispatchMouseEvent', { ...mouse, type: 'mouseReleased' });
        return settle();
      }
      default:
        return { error: 'This version of the extension does not know this step.' };
    }
  }

  async function press(key) {
    await send('Input.dispatchKeyEvent', { type: 'keyDown', key, ...KEYS[key] });
    await send('Input.dispatchKeyEvent', { type: 'keyUp', key, ...KEYS[key], text: undefined });
  }

  return { attach, onEvent, run };
}
