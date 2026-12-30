// The hunt engine inside the dashboard. AutoAR serves the engine's own pages
// under /hunt; this page shows them in a frame at /hunts/<the engine's path>,
// owns the AutoAi group in the sidebar and the tabs above the frame, and keeps
// address, title, menu and tabs in step with the frame.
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
  // Every page of the engine and its place in AutoAR. An area is an entry of the AutoAi menu, which opens its first page, or
  // belongs to a page of AutoAR's own (view), which links to it. Its pages are tabs above the frame. They have the engine's
  // names; one that AutoAR has a page of the same name for says that it is the hunts'.
  const AREAS = [
    { name: 'AutoAi runs', pages: [['/function/tasks/', 'AutoAi runs']] },
    { name: 'Approvals', pages: [['/system/intercept/', 'Approval Records'], ['/system/intercept/rules/', 'Interception Rules'], ['/system/intercept/assets/', 'Asset Interception']] },
    { name: 'Evidence', pages: [['/function/traffic/', 'Traffic'], ['/function/browser/', 'Browser'], ['/function/commands/', 'Tool Execution'], ['/function/llm-records/', 'LLM Recording'], ['/function/workspace/', 'Workspace']] },
    { name: 'Agents', pages: [['/system/agents/', 'Agent'], ['/system/skills/', 'Skill'], ['/system/tools/', 'Tools'], ['/system/mcp/', 'MCP', 'admin']] },
    { name: 'Overview', view: 'overview', pages: [['/dashboard/', 'AutoAi dashboard']] },
    { name: 'AI Agent', view: 'ai-agent', pages: [['/chat/', 'AutoAi chat']] },
    { name: 'Findings', view: 'findings', pages: [['/function/findings/', 'AutoAi hunt results']] },
    // Asset Sync imports from another scanner, ScopeSentry: only its address opens it.
    { name: 'Assets', view: 'assets', pages: [['/function/assets/', 'AutoAi assets'], ['/function/sync/', 'Asset Sync', 'unlisted']] },
    { name: 'Settings', view: 'settings', pages: [['/system/llm/', 'LLM'], ['/system/notify/', 'Notifications'], ['/system/chat-bridge/', 'Chat bot'], ['/system/logs/', 'Logs'], ['/system/settings/', 'System Settings']] },
  ];
  const PAGES = AREAS.flatMap((area) => area.pages.map(([path, title, only]) => ({ path, title, only, area })));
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
  const listed = (page) => !page.only || (page.only === 'admin' && isAdmin());

  // pageOf returns the page with the longest path that path is in: the approvals
  // are at /system/intercept/, the rules below it.
  function pageOf(path) {
    const at = `${path.split(/[?#]/)[0].replace(/\/*$/, '')}/`;
    return PAGES.filter((page) => at.startsWith(page.path)).sort((a, b) => b.path.length - a.path.length)[0] || null;
  }

  // unfold opens the AutoAi group for the page in it. Only what a person opens or closes
  // is remembered (shell-wiring.js).
  function unfold() {
    const head = $('nav-group-hunt');
    if (!head) return;
    head.classList.add('expanded');
    head.setAttribute('aria-expanded', 'true');
  }

  // pages are the ones this person may open, for AutoAR's search and Settings.
  function pages() {
    return PAGES.filter(listed).map((page) => ({ url: BASE + page.path, title: page.title, group: page.area.name }));
  }

  // The entry of the menu that is lit for the frame, or for AutoAR's own page in the group.
  let lit = null;

  function highlight(page) {
    const area = page?.area;
    if (!area) light(null);
    else if (area.view) light($(`nav-${area.view}`));
    else light(items().find((el) => el.dataset.huntPath === area.pages[0][0]), true);
  }

  // light lights the entry on. inGroup says that it is one of the AutoAi group, which opens for it.
  function light(on, inGroup = false) {
    if (on !== lit) {
      lit?.classList.remove('active');
      lit?.removeAttribute('aria-current');
      lit = on;
      if (on) {
        if (inGroup) unfold();
        setTimeout(() => on.scrollIntoView({ block: 'nearest' }), UNFOLD_MS);
      }
    }
    lit?.classList.add('active');
    lit?.setAttribute('aria-current', 'page');
    $('nav-group-hunt')?.classList.toggle('has-active-child', inGroup);
  }

  // fill writes the links of a box when they have changed, and leaves the focus on the same one.
  const filled = new WeakMap();
  function fill(el, html) {
    if (filled.get(el) === html) return;
    filled.set(el, html);
    const at = el.contains(document.activeElement) && document.activeElement.getAttribute('href');
    el.innerHTML = html;
    if (at) [...el.querySelectorAll('a')].find((a) => a.getAttribute('href') === at)?.focus();
  }

  // paintTabs draws the pages of the area above the frame, and the way back to the page
  // of AutoAR it belongs to.
  function paintTabs(page) {
    const el = $('hunt-tabs');
    if (!el) return;
    const { view, name } = page?.area || {};
    const tabs = PAGES.filter((p) => p.area === page?.area && (p === page || listed(p)));
    const tab = (href, text, attrs) => `<a class="eg-vtab${attrs.includes('aria-current') ? ' on' : ''}" href="${href}" ${attrs}>${text}</a>`;
    const html = (view ? tab(window.pathForView(view), `<span aria-hidden="true">‹</span> ${name}`, `data-hunt-back="${view}"`) : '')
      + tabs.map((p) => tab(BASE + p.path, p.title, `data-hunt-link${p === page ? ' aria-current="page"' : ''}`)).join('');
    el.hidden = !view && tabs.length < 2;
    fill(el, html);
  }

  function setBadge(id, n, title) {
    const el = $(id);
    if (!el) return;
    el.hidden = !(n > 0);
    el.textContent = n > 99 ? '99+' : String(n || '');
    el.title = n > 0 ? title : '';
  }

  // The folded head counts both kinds that wait below it.
  function paintBadges(pending, quick) {
    const approvals = `${pending} waiting for approval`;
    const quickHunts = `${quick} quick ${quick === 1 ? 'hunt waits' : 'hunts wait'} for your decision`;
    setBadge('hunt-approvals-badge', pending, approvals);
    setBadge('quick-hunts-badge', quick, quickHunts);
    setBadge('hunt-head-badge', pending + quick, [pending && approvals, quick && quickHunts].filter(Boolean).join(', '));
  }

  // quickWaiting is the count of the Quick hunts page, which knows it before the next status does.
  function quickWaiting(n) {
    if (!status?.enabled) return;
    status.quick_waiting = n;
    paintBadges(Number(status.pending_approvals) || 0, n);
  }

  function applyMenu(enabled, s) {
    const count = (n) => (enabled && Number(n)) || 0;
    const pending = count(s?.pending_approvals);
    paintBadges(pending, count(s?.quick_waiting));
    const card = $('stat-card-hunts'); // on the Overview
    if (card) {
      card.style.display = enabled ? '' : 'none';
      $('stat-hunts').textContent = s?.reachable ? count(s.running) : '—';
      fill($('stat-hunts-footer'), s?.reachable
        ? `Paused: ${count(s.paused)}${pending ? ` · <a class="fx-by" href="${BASE}/system/intercept/" data-hunt-link>${pending} waiting for approval</a>` : ''} · <a class="fx-by" href="${BASE}/dashboard/" data-hunt-link>AutoAi dashboard</a>` : 'Not running');
    }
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
    // The tabs, and the links to a page of the engine on AutoAR's own pages.
    document.addEventListener('click', (e) => {
      const a = e.target.closest?.('a[data-hunt-link], a[data-hunt-back]');
      if (!a || e.defaultPrevented || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return; // else the browser opens it somewhere else
      e.preventDefault();
      if (a.dataset.huntBack === 'settings') window.state._settingsTab = 'hunts';
      if (a.dataset.huntBack) window.navigateTo(a.dataset.huntBack);
      else open(a.getAttribute('href').slice(BASE.length));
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
    const host = $('hunt-body');
    if (!host) return;
    clearTimeout(loadTimer);
    clearTimeout(navTimer);
    framePath = '';
    if (!frame) {
      frame = document.createElement('iframe');
      frame.id = 'hunt-engine-frame';
      frame.setAttribute('aria-label', 'AutoAi'); // a title would hang over the page as a tooltip
      frame.setAttribute('allow', 'clipboard-read; clipboard-write; fullscreen');
      host.appendChild(frame);
      frame.addEventListener('load', onLoad);
    }
    failed = false;
    showState('Opening AutoAi...', '', false);
    loadTimer = setTimeout(() => fail('AutoAi is not answering', 'Its page took too long to load.'), LOAD_TIMEOUT_MS);
    frame.contentWindow.location.replace(MOUNT + path);
  }

  function onLoad() {
    if (!frame) return;
    let doc = null;
    let at = null;
    try { doc = frame.contentDocument; at = frame.contentWindow.location; } catch { /* a browser error page */ }
    if (!doc || !at) { fail('AutoAi is not answering', 'Its page could not be loaded.'); return; }
    if (at.href === 'about:blank') return;
    clearTimeout(loadTimer);
    const err = doc.querySelector('meta[name="autoar-hunt-error"]');
    if (err) { fail('AutoAi is not running', err.getAttribute('content')); return; }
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
    const page = pageOf(path);
    highlight(page);
    paintTabs(page);
    // A page is called what its tab calls it: "AutoAi runs", not "Tasks".
    const own = page && samePath(path.split(/[?#]/)[0], page.path);
    const title = (!own && framePath && samePath(path, framePath) && frameTitle) || page?.title || 'AutoAi';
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
    if (!pageOf(path)?.area.view) unfold();
    if (!frame || !framePath) { start(); return; }
    hideState();
    if (samePath(path, framePath)) clearTimeout(navTimer);
    else navigate(path);
  }

  async function start() {
    const mine = ++opening;
    failed = false;
    if (!frame) showState('Opening AutoAi...', '', false);
    const fresh = status && status.reachable && Date.now() - statusAt < POLL_MS;
    const s = fresh ? status : await loadStatus();
    if (mine !== opening || !active()) return;
    if (!s) fail('AutoAi could not be checked', 'AutoAR did not answer. Check your connection and try again.');
    else if (!s.enabled && s.error) fail('AutoAi is not set up correctly', s.error);
    else if (!s.enabled) fail('AutoAi is not set up', "Hunts run in a second container on AutoAR's server.", SETUP);
    else if (!s.reachable) fail('AutoAi is not running', s.error || 'It did not answer.');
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
    if (window.state.view === 'quick-hunts') light($('nav-quick-hunts'), true);
    else highlight(null);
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

  window.HuntEnginePage = { init, show, open, pages, reload, leave, clearSessionState, currentURL, safePath, loadStatus, quickWaiting };
})();
