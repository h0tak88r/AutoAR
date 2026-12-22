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
  const POLL_MS = 30000;
  const STATUS_TIMEOUT_MS = 15000;
  const LOAD_TIMEOUT_MS = 30000;
  const NAVIGATE_TIMEOUT_MS = 4000;
  const UNFOLD_MS = 300; // a group of the menu is open by then (styles.css)
  // In short what docs/HUNT_ENGINE.md says under "Turn it on".
  const SETUP = `<ol><li>Create a database for it.</li>
    <li>Set <code>AUTOAR_HUNT_URL</code>, <code>AUTOAR_HUNT_SECRET</code> and <code>AUTOAR_HUNT_DATABASE_URL</code> in <code>.env</code>.</li>
    <li>Run <code>docker compose --profile hunt up -d --build</code>.</li></ol>
    <a href="https://github.com/h0tak88r/AutoAR/blob/HEAD/docs/HUNT_ENGINE.md" target="_blank" rel="noopener noreferrer">Each step with its commands</a>`;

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
  const isAdmin = () => window.state._me?.role === 'admin';

  // itemFor returns the entry with the longest path that path is in: the approvals
  // are at /system/intercept/, the rules below it.
  function itemFor(path) {
    return items().filter((el) => path.startsWith(el.dataset.huntPath))
      .sort((a, b) => b.dataset.huntPath.length - a.dataset.huntPath.length)[0] || null;
  }

  // unfold opens a group of the menu for the page in it. Only what a person opens
  // or closes is remembered (shell-wiring.js).
  function unfold(head) {
    if (!head) return;
    head.classList.add('expanded');
    head.setAttribute('aria-expanded', 'true');
  }

  // pages are the entries this person may open, for AutoAR's search.
  function pages() {
    return items().filter((el) => isAdmin() || el.dataset.huntAdmin === undefined)
      .map((el) => ({ url: BASE + el.dataset.huntPath, title: el.dataset.label, group: el.parentElement.getAttribute('aria-label') }));
  }

  function highlight(path) {
    const on = path ? itemFor(`${path.split(/[?#]/)[0].replace(/\/*$/, '')}/`) : null;
    if (on && !on.classList.contains('active')) {
      unfold(on.parentElement.previousElementSibling);
      setTimeout(() => on.scrollIntoView({ block: 'nearest' }), UNFOLD_MS);
    }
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
    const admin = isAdmin();
    document.querySelectorAll('#hunt-subnav [data-hunt-admin]').forEach((el) => { el.style.display = admin ? '' : 'none'; });
    const pending = enabled ? Number(s?.pending_approvals) || 0 : 0;
    ['hunt-approvals-badge', 'hunt-guardrails-badge', 'hunt-head-badge'].forEach((id) => setBadge(id, pending));
    const models = $('hunt-models');
    if (models) {
      models.textContent = (enabled && s?.models) || '';
      models.hidden = !models.textContent;
    }
  }

  function wireMenu() {
    if (wired) return;
    wired = true;
    items().forEach((el) => {
      el.setAttribute('tabindex', '0');
      el.addEventListener('click', () => open(el.dataset.huntPath));
      el.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); el.click(); }
      });
    });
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
    applyMenu(!!status?.enabled, status);
    loadStatus();
    if (!pollTimer) pollTimer = setInterval(() => { if (!document.hidden) loadStatus(); }, POLL_MS);
  }

  // ── Frame ──────────────────────────────────────────────────────────────────

  function showState(title, html, actions) {
    const el = $('hunt-state');
    if (!el) return;
    el.innerHTML = `<div class="hunt-state-title">${window.esc(title)}</div>${html ? `<div class="hunt-state-text">${html}</div>` : ''}${actions
      ? '<div class="hunt-state-actions"><button type="button" class="btn btn-primary" data-hunt-retry>Try again</button></div>' : ''}`;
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

  // fail shows why there is no page: text as it is, then html of our own.
  function fail(title, text, html = '') {
    dropFrame();
    failed = true;
    showState(title, window.esc(text) + html, true);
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
      frame.title = 'Hunt';
      frame.setAttribute('allow', 'clipboard-read; clipboard-write; fullscreen');
      host.appendChild(frame);
      frame.addEventListener('load', onLoad);
    }
    failed = false;
    showState('Opening Hunt...', '', false);
    loadTimer = setTimeout(() => fail('Hunt is not answering', 'Its page took too long to load.'), LOAD_TIMEOUT_MS);
    frame.contentWindow.location.replace(MOUNT + path);
  }

  function onLoad() {
    if (!frame) return;
    let doc = null;
    let at = null;
    try { doc = frame.contentDocument; at = frame.contentWindow.location; } catch { /* a browser error page */ }
    if (!doc || !at) { fail('Hunt is not answering', 'Its page could not be loaded.'); return; }
    if (at.href === 'about:blank') return;
    clearTimeout(loadTimer);
    const err = doc.querySelector('meta[name="autoar-hunt-error"]');
    if (err) { fail('Hunt is not running', err.getAttribute('content')); return; }
    // A link out of the engine belongs to the whole tab, not to the frame.
    if (!at.pathname.startsWith(`${MOUNT}/`)) { window.location.href = at.href; return; }
    moved(at.pathname.slice(MOUNT.length) + at.search + at.hash, frameTitle || doc.title);
    const theme = document.documentElement.getAttribute('data-theme') || 'graphite';
    frame.contentWindow.postMessage({ type: 'autoar-theme', theme }, location.origin);
    shareKeysAndClicks(frame.contentWindow);
  }

  // shareKeysAndClicks lets Ctrl+K open AutoAR's search from inside the frame too, and
  // a click in the frame close an open menu of AutoAR.
  function shareKeysAndClicks(win) {
    win.addEventListener('keydown', (e) => {
      if (e.defaultPrevented || !(e.ctrlKey || e.metaKey) || e.key !== 'k') return;
      e.preventDefault();
      window.globalSearchOpen();
    });
    win.addEventListener('click', () => frame?.dispatchEvent(new MouseEvent('click', { bubbles: true })), true);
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
    // /hunts alone, and links to pages that Hunt has replaced.
    if (!location.pathname.startsWith(`${BASE}/`) || location.pathname === `${BASE}/`) {
      history.replaceState({ view: 'hunt-engine' }, '', BASE + path);
    }
    paint(path);
    unfold($('nav-group-hunt'));
    if (!frame || !framePath) { start(); return; }
    hideState();
    if (samePath(path, framePath)) clearTimeout(navTimer);
    else navigate(path);
  }

  async function start() {
    const mine = ++opening;
    failed = false;
    if (!frame) showState('Opening Hunt...', '', false);
    const fresh = status && status.reachable && Date.now() - statusAt < POLL_MS;
    const s = fresh ? status : await loadStatus();
    if (mine !== opening || !active()) return;
    if (!s) fail('Hunt could not be checked', 'AutoAR did not answer. Check your connection and try again.');
    else if (!s.enabled && s.error) fail('Hunt is not set up correctly', s.error);
    else if (!s.enabled) fail('Hunt is not set up', "Hunts run in a second container on AutoAR's server.", SETUP);
    else if (!s.reachable) fail('Hunt is not running', s.error || 'It did not answer.');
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

  window.HuntEnginePage = { init, show, open, pages, reload, leave, clearSessionState, currentURL, safePath, loadStatus };
})();
