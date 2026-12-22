(() => {
 // Show/hide the admin-only navigation for the signed-in identity. Runs on every
 // dashboard start (each login), so an admin signing in after a viewer gets the
 // full nav back. An unknown identity is treated as a viewer (UX only — the
 // server enforces roles). Inline display wins over the .nav-item CSS, which a
 // bare `hidden` attribute does not.
 // Member-restricted views: Settings, Money Management and the keys that targets
// leaked, which are stored secrets like the platform logins. Members see every
// other page and use every feature on it — scans (they stop, edit and delete
// any), Findings, triage, Programs, Platforms, assets, CVE Radar, Monitor, R2,
// Report Templates, Tasks, Coverage, Blind XSS (captured cookies and storage
// masked) and the AI agent. An admin's private scans, and everything that
// came from them, never reach a member. Settings is hidden from members
// entirely; stored keys and platform logins stay the admin's.
const MEMBER_HIDDEN_VIEWS = ['money', 'settings', 'leaked-keys'];
window.MEMBER_HIDDEN_VIEWS = MEMBER_HIDDEN_VIEWS;

// isAdminUser: true for admins and for open (no-auth) mode, where _me is not
// loaded. Pages use it only for what stays the admin's: Settings, Money
// Management and the stored secrets (platform logins, program credentials,
// API keys), plus the Private switch on scans.
window.isAdminUser = () => {
 const me = window.state && window.state._me;
 return !me || me.role === 'admin';
};

// canControlScan: may the signed-in user stop, pause, resume, rescan, edit or
// delete this scan? Everyone may, on every scan they can see (a member never
// sees the admin's private scans).
window.canControlScan = (s) => !!s;

function applyRoleNav(me) {
 const isAdmin = !!(me && me.role === 'admin');
 const show = (el, on) => { if (el) el.style.display = on ? '' : 'none'; };
 // Every page but MEMBER_HIDDEN_VIEWS is open to members. Reset
 // every role-controlled item on each login, so a member signing in after an
 // admin (or the other way round) gets the right nav in place. Settings is
 // admin-only (hidden from members via MEMBER_HIDDEN_VIEWS below).
 ['nav-monitor', 'nav-r2', 'nav-report-templates', 'sidebar-metrics',
 'nav-group-system', 'nav-section-workspace', 'nav-programs', 'discovered-assets-panel'].forEach((id) => show(document.getElementById(id), true));
 // Re-show the views an earlier build hid from members, then hide the
 // member-hidden ones for a non-admin.
 ['targets', 'cve-radar', 'ports', 'triage', 'tasks', 'coverage', 'blind-xss'].forEach((v) => show(document.getElementById('nav-' + v), true));
 MEMBER_HIDDEN_VIEWS.forEach((v) => show(document.getElementById('nav-' + v), isAdmin));
 // Pinned entries are copies, drawn before the role was known.
 if (window.SidebarCustomize) window.SidebarCustomize.renderPinned();

 // Static controls that an earlier build hid from members: every one of
 // them is the team's now.
 ['retry-cnames-btn', 'import-subs-btn', 'plookup-sync-btn',
 'report-templates-import-btn', 'report-templates-add-btn', 'report-template-save-btn'].forEach((id) => show(document.getElementById(id), true));
 }

 // Drop everything the previous session loaded that a different user must not
 // see: cached credentials/inventory, rendered Settings/Monitor DOM, timers.
 function clearSessionState(state) {
 if (state._metricsTimer) { clearInterval(state._metricsTimer); state._metricsTimer = null; }
 if (state.pollTimer) { clearTimeout(state.pollTimer); state.pollTimer = null; }
 state.pollGen = (state.pollGen || 0) + 1; // stop any in-flight poll chain
 state._accounts = null;
 state._users = null;
 state._me = null;
 state._bootMe = null;
 state._settingsTab = null;
 state._monitorSuggestCache = null;
 state.monitorTargets = [];
 state.subMonitorTargets = [];
 state.hunterMonitorTargets = [];
 state.monitorChanges = [];
 state.portMonitorTargets = [];
 state.portMonitorUi = null;
 ['settings-container', 'monitor-url-container', 'monitor-sub-container', 'monitor-hunter-container', 'monitor-ports-container', 'monitor-ai-suggest-results']
 .forEach((id) => { const el = document.getElementById(id); if (el) el.innerHTML = ''; });
 if (window.ProgramAssetsPage && typeof window.ProgramAssetsPage.clearSessionState === 'function') {
 window.ProgramAssetsPage.clearSessionState();
 }
 if (window.HuntEnginePage) window.HuntEnginePage.clearSessionState();
 if (window.AnnouncementsPage) window.AnnouncementsPage.clearSessionState();
 if (window.LeakedKeysPage) window.LeakedKeysPage.clearSessionState();
 // Keep only the public config; the full payload is re-fetched after sign-in.
 if (state.config) {
 state.config = { version: state.config.version, auth_enabled: state.config.auth_enabled, auth_provider: state.config.auth_provider, public: true };
 }
 }

 async function startDashboard() {
 const state = window.state;
 if (state._dashboardStarted) return;
 window.hideAuthGate();

 // Before sign-in /api/config only returns a reduced public payload; load the
 // full one now that a session token exists. The full config, the stats and
 // the identity are independent, and on a distant server each request costs
 // a full round trip, so all three start now and are awaited where needed.
 const configReady = (state.config && state.config.public)
 ? window.loadConfig().catch(() => { /* keep the public payload */ })
 : Promise.resolve();
 const statsReady = window.loadStats();
 // boot() already fetched the identity while checking the stored session;
 // use it once, then forget it so another sign-in fetches its own.
 const bootMe = state._bootMe;
 state._bootMe = null;
 const meReady = bootMe ? Promise.resolve(bootMe) : window.apiFetch('/api/auth/me').catch(() => null);
 await configReady;

 const so = document.getElementById('sign-out-btn');
 if (so) {
 so.style.display = state.config?.auth_enabled ? 'block' : 'none';
 so.onclick = async () => {
 // Best-effort server-side revocation (ends this user's sessions), then
 // clear client state.
 try {
 const tok = state._authAccessToken || window.localTokenGet();
 if (tok) {
 await fetch(`${window.API}/api/auth/logout`, {
 method: 'POST',
 headers: { Authorization: `Bearer ${tok}` },
 });
 }
 } catch (_) { /* ignore network errors on logout */ }
 window.localTokenClear();
 if (typeof window.clearAuditorTokenCookies === 'function') window.clearAuditorTokenCookies();
 clearSessionState(state);
 state._authAccessToken = null;
 state._dashboardStarted = false;
 window.showAuthGate();
 window.wireAuthForm();
 };
 }

 window.wireShellOnce();
 if (window.SidebarCustomize) window.SidebarCustomize.init();
 const backBtn = document.getElementById('scan-detail-back');
 if (backBtn && !backBtn.dataset.wired) {
 backBtn.dataset.wired = '1';
 backBtn.addEventListener('click', () => window.navigateTo('scans'));
 }

 // Set dynamic version and wire sidebar collapse toggle
 const versionEl = document.getElementById('logo-version');
 if (versionEl && state.config?.version) {
 versionEl.textContent = `v${state.config.version}`;
 const sourceVersion = document.getElementById('source-version');
 if (sourceVersion) sourceVersion.textContent = `v${state.config.version} · `;
 }
 const collapseBtn = document.getElementById('sidebar-collapse-btn');
 const sidebarEl = document.getElementById('app-sidebar');
 if (collapseBtn && sidebarEl && !collapseBtn.dataset.wired) {
 collapseBtn.dataset.wired = '1';
 // Load saved state
 if (localStorage.getItem('autoar.sidebar.collapsed') === 'true') {
 sidebarEl.classList.add('collapsed');
 }
 collapseBtn.addEventListener('click', () => {
 sidebarEl.classList.toggle('collapsed');
 localStorage.setItem('autoar.sidebar.collapsed', sidebarEl.classList.contains('collapsed'));
 });
 }

 if (!window.__autoarPopstate) {
 window.__autoarPopstate = true;
 window.addEventListener('popstate', () => {
 const sid = window.pathScanId();
 if (sid) {
 window.openScanResultsPage(sid, { noHistory: true });
 } else {
 // Restore the view for the current URL (back/forward between sections)
 // without pushing a new history entry.
 window.navigateTo((window.viewForPath && window.viewForPath(location.pathname)) || 'overview', { noHistory: true });
 }
 });
 }
 await statsReady;
 // Load the current user's role up front so we can gate admin-only surfaces
 // (Monitor / R2 Browser / Report Templates; Settings shows only Users to
 // non-admins) before the first view renders (avoids a flash of the
 // restricted nav). If /api/auth/me fails the identity is unknown viewer.
 const me = await meReady;
 window.state._me = me || { username: '', role: 'member', is_admin: false, auth_enforced: true };
 applyRoleNav(window.state._me);
 if (window.HuntEnginePage) window.HuntEnginePage.init();
 // The sidebar system metrics are shown to every signed-in user.
 window.startMetricsPolling();
 // Offer to continue from a backup when this instance is empty and one exists.
 if (window.state._me.role === 'admin' && window.BackupUI) window.BackupUI.checkBanner();
 // In-app notification bell (admin-only; hides itself for others).
 if (window.NotificationsPage) window.NotificationsPage.init();
 const deepScan = window.pathScanId();
 if (deepScan) {
 await window.openScanResultsPage(deepScan, { replace: true });
 } else {
 // Honor a per-view deep link on hard load (e.g. /settings, /monitor).
 window.navigateTo((window.viewForPath && window.viewForPath(location.pathname)) || 'overview', { fromAddress: true });
 }
 // A 401 while starting (handleAuthError) already cleared the token and showed
 // the login form — stay "not started" so the next sign-in runs this again.
 state._dashboardStarted = !state.config?.auth_enabled || !!(state._authAccessToken || window.localTokenGet());
 }

 // Checks a stored session token by asking who it belongs to. The identity is
 // needed right after anyway, so the check doubles as that request.
 // status 0 means the request never got an answer (network error).
 async function probeSession(token) {
 try {
 const res = await fetch(`${window.API}/api/auth/me`, {
 headers: { Authorization: `Bearer ${token}` },
 });
 if (!res.ok) return { status: res.status, me: null };
 return { status: res.status, me: await res.json() };
 } catch {
 return { status: 0, me: null };
 }
 }

 async function boot() {
 window.updateClock();
 setInterval(window.updateClock, 1000);

 // The session check needs only the stored token, not the config, so it runs
 // alongside the config request instead of one round trip after it.
 const stored = window.localTokenGet();
 const sessionCheck = stored ? probeSession(stored) : null;
 await window.loadConfig();
 const state = window.state;

 if (state.config?.auth_enabled) {
 if (stored) {
 state._authAccessToken = stored;
 const probe = await sessionCheck;
 if (probe.status === 401) {
 window.localTokenClear();
 state._authAccessToken = null;
 window.showAuthGate();
 window.wireAuthForm();
 return;
 }
 // On a network error carry on and fail gracefully on data requests.
 if (probe.me) state._bootMe = probe.me;
 } else {
 window.showAuthGate();
 window.wireAuthForm();
 return;
 }
 }

 await startDashboard();
 }

 window.DashboardBootstrapPage = {
 startDashboard,
 boot,
 probeSession,
 clearSessionState,
 applyRoleNav,
 };
})();
