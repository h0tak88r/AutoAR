// The hunt engine inside the dashboard. AutoAR serves the engine's own pages
// under /hunt; this page shows them in a frame at /hunts/<the engine's path>,
// owns the Hunt group in the sidebar, and keeps address, title and menu in step
// with the frame.
//
// History: the browser counts a frame's own navigations as steps of the tab. So
// for those this page only replaces its address. For a menu click it is the
// other way round: this page adds the step, and the engine moves without one.
(() => {
  const MOUNT = '/hunt';
  const BASE = '/hunts';
  const HOME = '/function/tasks/';
  const OLD_RUNS = '/ui/hunt/';
  const ENABLED_KEY = 'autoar.hunt.enabled'; // last known answer, so the menu does not jump on load
  const POLL_MS = 30000;
  const STATUS_TIMEOUT_MS = 15000;
  const LOAD_TIMEOUT_MS = 30000;
  const NAVIGATE_TIMEOUT_MS = 4000;

  let frame = null;
  let framePath = ''; // where the loaded frame is; empty until it is up
  let frameTitle = '';
  let loadTimer = null;
  let navTimer = null;
  let status = null;
  let statusAt = 0;
  let statusRequest = null;
  let pollTimer = null;
  let session = 0; // a new sign-in ignores answers meant for the previous one
  let opening = 0;
  let failed = false;
  let wired = false;
  let baseTitle = '';
  let menuEnabled = null;

  const $ = (id) => document.getElementById(id);
  const active = () => window.state.view === 'hunt-engine';

  // safePath returns an engine path that stays inside /hunt, or ''. The engine's
  // API is not a page.
  function safePath(p) {
    if (typeof p !== 'string' || p.length > 4096 || !/^\/(?![/\\])/.test(p)) return '';
    let u;
    try { u = new URL(p, location.origin); } catch { return ''; }
    if (u.origin !== location.origin || u.pathname.startsWith('//')) return '';
    if (/^\/(?:api|hunt)(?:\/|$)/.test(u.pathname)) return '';
    return u.pathname + u.search + u.hash;
  }

  // pathFromURL reads the engine path out of the address bar.
  function pathFromURL() {
    const p = String(location.pathname || '');
    if (!p.startsWith(`${BASE}/`) || p === `${BASE}/`) return HOME;
    return safePath(p.slice(BASE.length) + (location.search || '') + (location.hash || '')) || HOME;
  }

  function currentURL() { return BASE + (framePath || HOME); }

  function samePath(a, b) {
    const norm = (p) => p.replace(/^([^?#]*?)\/*(?=[?#]|$)/, '$1/');
    return norm(a) === norm(b);
  }

  // ── Menu ───────────────────────────────────────────────────────────────────

  const items = () => Array.from(document.querySelectorAll('#hunt-subnav [data-hunt-path]'));

  function itemFor(path) {
    return items().find((el) => path.startsWith(el.dataset.huntPath)) || null;
  }

  function highlight(path) {
    const on = path ? itemFor(`${path.split(/[?#]/)[0].replace(/\/*$/, '')}/`) : null;
    items().forEach((el) => {
      el.classList.toggle('active', el === on);
      if (el === on) el.setAttribute('aria-current', 'page');
      else el.removeAttribute('aria-current');
    });
    $('nav-group-hunt')?.classList.toggle('has-active-child', !!path);
    return on;
  }

  function setBadge(id, n) {
    const el = $(id);
    if (!el) return;
    el.hidden = !(n > 0);
    el.textContent = n > 99 ? '99+' : String(n || '');
    el.title = n > 0 ? `${n} waiting for approval` : '';
  }

  function applyMenu(enabled, s) {
    const show = (el, on) => { if (el) el.style.display = on ? '' : 'none'; };
    show($('nav-hunt-section'), enabled);
    show($('nav-huntruns-ext'), !enabled);
    const me = window.state._me;
    const isAdmin = !!(me && me.role === 'admin');
    document.querySelectorAll('#hunt-subnav [data-hunt-admin]').forEach((el) => show(el, isAdmin));
    show($('nav-hunt-old'), enabled && Number(s?.old_runs) > 0);
    const pending = enabled ? Number(s?.pending_approvals) || 0 : 0;
    setBadge('hunt-approvals-badge', pending);
    setBadge('hunt-head-badge', pending);
    const models = $('hunt-models');
    if (models) {
      models.textContent = (enabled && s?.models) || '';
      models.hidden = !models.textContent;
    }
    // A pinned Hunt Runs copy follows the original.
    if (enabled !== menuEnabled && window.SidebarCustomize) window.SidebarCustomize.renderPinned();
    menuEnabled = enabled;
  }

  function wireMenu() {
    if (wired) return;
    wired = true;
    const bind = (el, fn) => {
      if (!el) return;
      el.setAttribute('tabindex', '0');
      el.addEventListener('click', fn);
      el.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); el.click(); }
      });
    };
    items().forEach((el) => bind(el, () => open(el.dataset.huntPath)));
    bind($('nav-hunt-old'), () => { window.location.href = OLD_RUNS; });
    window.addEventListener('message', onMessage);
  }

  // ── Status ─────────────────────────────────────────────────────────────────

  // loadStatus resolves to the engine's status, or null when AutoAR gave none.
  function loadStatus() {
    if (statusRequest) return statusRequest;
    const mine = session;
    let timer;
    const timeout = new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error('timeout')), STATUS_TIMEOUT_MS);
    });
    const request = Promise.race([window.apiFetch('/api/hunt/engine/status'), timeout])
      .catch((e) => (e && e.status === 404 ? { enabled: false } : null))
      .then((s) => {
        clearTimeout(timer);
        if (statusRequest === request) statusRequest = null;
        if (mine !== session || !s) return null;
        status = s;
        statusAt = Date.now();
        try { localStorage.setItem(ENABLED_KEY, s.enabled ? '1' : ''); } catch { /* ignore */ }
        applyMenu(!!s.enabled, s);
        if (failed && active() && s.enabled && s.reachable) show();
        return s;
      });
    statusRequest = request;
    return request;
  }

  function init() {
    if (!baseTitle) baseTitle = document.title;
    wireMenu();
    let known = false;
    try { known = localStorage.getItem(ENABLED_KEY) === '1'; } catch { /* ignore */ }
    applyMenu(status ? !!status.enabled : known, status);
    loadStatus();
    if (!pollTimer) pollTimer = setInterval(() => { if (!document.hidden) loadStatus(); }, POLL_MS);
  }

  // ── Frame ──────────────────────────────────────────────────────────────────

  function showState(title, text, actions) {
    const el = $('hunt-state');
    if (!el) return;
    const esc = window.esc;
    el.innerHTML = `<div class="hunt-state-title">${esc(title)}</div>${text ? `<div class="hunt-state-text">${esc(text)}</div>` : ''}${actions
      ? `<div class="hunt-state-actions"><button type="button" class="btn btn-primary" data-hunt-retry>Try again</button><a class="btn btn-ghost" href="${OLD_RUNS}">Old hunt runs</a></div>` : ''}`;
    el.hidden = false;
    el.querySelector('[data-hunt-retry]')?.addEventListener('click', () => { status = null; start(); });
  }

  function hideState() {
    failed = false;
    const el = $('hunt-state');
    if (el) el.hidden = true;
  }

  function dropFrame() {
    clearTimeout(loadTimer);
    clearTimeout(navTimer);
    if (frame) frame.remove();
    frame = null;
    framePath = '';
    frameTitle = '';
  }

  function fail(title, text) {
    dropFrame();
    failed = true;
    showState(title, text, true);
  }

  // load opens path in the frame with a full page load, without a history entry.
  function load(path) {
    const host = $('view-hunt-engine');
    if (!host) return;
    clearTimeout(loadTimer);
    clearTimeout(navTimer);
    framePath = '';
    if (!frame) {
      frame = document.createElement('iframe');
      frame.id = 'hunt-engine-frame';
      frame.title = 'Hunt engine';
      frame.setAttribute('allow', 'clipboard-read; clipboard-write; fullscreen');
      host.appendChild(frame);
      frame.addEventListener('load', onLoad);
    }
    failed = false;
    showState('Opening the hunt engine...', '', false);
    loadTimer = setTimeout(() => fail('The hunt engine is not answering', 'Its page took too long to load.'), LOAD_TIMEOUT_MS);
    frame.contentWindow.location.replace(MOUNT + path);
  }

  function onLoad() {
    if (!frame) return;
    let doc = null;
    let at = null;
    try { doc = frame.contentDocument; at = frame.contentWindow.location; } catch { /* a browser error page */ }
    if (!doc || !at) { fail('The hunt engine is not answering', 'Its page could not be loaded.'); return; }
    if (at.href === 'about:blank') return;
    clearTimeout(loadTimer);
    const err = doc.querySelector('meta[name="autoar-hunt-error"]');
    if (err) { fail('The hunt engine is not running', err.getAttribute('content')); return; }
    // A link out of the engine belongs to the whole tab, not to the frame.
    if (!at.pathname.startsWith(`${MOUNT}/`)) { window.location.href = at.href; return; }
    moved(at.pathname.slice(MOUNT.length) + at.search + at.hash, frameTitle || doc.title);
    const theme = document.documentElement.getAttribute('data-theme') || 'graphite';
    frame.contentWindow.postMessage({ type: 'autoar-theme', theme }, location.origin);
  }

  function onMessage(e) {
    if (!frame || e.origin !== location.origin || e.source !== frame.contentWindow) return;
    if (!e.data || e.data.type !== 'autoar-hunt:route') return;
    moved(e.data.path, e.data.title);
  }

  // moved records where the frame is now, and shows it.
  function moved(rawPath, title) {
    const path = safePath(rawPath);
    if (!path) return;
    clearTimeout(loadTimer);
    clearTimeout(navTimer);
    framePath = path;
    frameTitle = typeof title === 'string' ? title.trim().slice(0, 120) : '';
    if (!active()) return;
    hideState();
    const url = BASE + path;
    if (location.pathname + location.search + location.hash !== url) history.replaceState({ view: 'hunt-engine' }, '', url);
    paint(path);
    if (Date.now() - statusAt > 10000) loadStatus(); // approvals change as pages are used
  }

  function paint(path) {
    const item = highlight(path);
    // A page of the menu is called what the menu calls it: "Hunts", not "Tasks".
    const own = item && samePath(path.split(/[?#]/)[0], item.dataset.huntPath);
    const title = (!own && framePath && samePath(path, framePath) && frameTitle) || item?.dataset.label || 'Hunt';
    const bar = $('topbar-title');
    if (bar) bar.textContent = title;
    document.title = `${title} - AutoAR`;
  }

  // navigate moves the loaded frame without reloading it. The engine adds no
  // history entry for it; the tab already has one.
  function navigate(path) {
    clearTimeout(navTimer);
    navTimer = setTimeout(() => { if (active()) load(path); }, NAVIGATE_TIMEOUT_MS);
    frame.contentWindow.postMessage({ type: 'autoar-hunt:navigate', path }, location.origin);
  }

  // show makes the frame match the address bar. The router calls it.
  function show() {
    const path = pathFromURL();
    if (location.pathname === BASE || location.pathname === `${BASE}/`) {
      history.replaceState({ view: 'hunt-engine' }, '', BASE + path);
    }
    paint(path);
    const head = $('nav-group-hunt');
    if (head) { head.classList.add('expanded'); head.setAttribute('aria-expanded', 'true'); }
    if (!frame || !framePath) { start(); return; }
    hideState();
    if (samePath(path, framePath)) clearTimeout(navTimer);
    else navigate(path);
  }

  async function start() {
    const mine = ++opening;
    failed = false;
    if (!frame) showState('Opening the hunt engine...', '', false);
    const fresh = status && status.reachable && Date.now() - statusAt < POLL_MS;
    const s = fresh ? status : await loadStatus();
    if (mine !== opening || !active()) return;
    if (!s) fail('The hunt engine could not be checked', 'AutoAR did not answer. Check your connection and try again.');
    else if (!s.enabled) fail('The hunt engine is not set up', s.error || 'No hunt engine is configured on this server.');
    else if (!s.reachable) fail('The hunt engine is not running', s.error || 'It did not answer.');
    else load(pathFromURL());
  }

  // open is a menu click.
  function open(target) {
    const path = safePath(target) || HOME;
    const url = BASE + path;
    if (location.pathname + location.search + location.hash !== url) history.pushState({ view: 'hunt-engine' }, '', url);
    window.navigateTo('hunt-engine', { noHistory: true });
  }

  function reload() {
    if (frame && framePath) load(framePath);
    else { status = null; start(); }
  }

  // leave runs when another view opens. The frame stays loaded behind it.
  function leave() {
    clearTimeout(navTimer);
    highlight('');
    if (baseTitle) document.title = baseTitle;
  }

  // The next user of this tab must not see this one's hunts.
  function clearSessionState() {
    session++;
    opening++;
    clearInterval(pollTimer);
    pollTimer = null;
    status = null;
    statusAt = 0;
    statusRequest = null;
    dropFrame();
    hideState();
    leave();
    applyMenu(false, null);
  }

  window.HuntEnginePage = { init, show, open, reload, leave, clearSessionState, currentURL, safePath, loadStatus };
})();
