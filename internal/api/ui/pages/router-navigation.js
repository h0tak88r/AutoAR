(() => {
 function navigateTo(view, opts) {
 opts = opts || {};
 // A link can name one finding (/findings/12): the page reads the address, so
 // it stays while the dashboard starts. The menu entry leads to the list.
 if (view === 'findings' && !window.state._dashboardStarted && window.viewForPath(location.pathname) === view) opts = { noHistory: true };
 const state = window.state;
 // Admin-only views (MEMBER_HIDDEN_VIEWS: Settings, Money, Leaked keys): keep
 // non-admins out even via a programmatic navigate or a deep link (the backend
 // also 403s the endpoints — this is the UX half). An unknown identity counts
 // as a member. Settings is admin-only; members are redirected to overview.
 const isAdmin = !!(state._me && state._me.role === 'admin');
 const memberHidden = window.MEMBER_HIDDEN_VIEWS || ['money', 'settings', 'leaked-keys'];
 if (memberHidden.includes(view) && !isAdmin) {
 if (typeof window.showToast === 'function') window.showToast('error', 'Admins only', 'That section is restricted to administrators.');
 view = 'overview';
 }
 state.view = view;
 if (view !== 'scan-detail') {
 state.scanDetailId = null;
 document.getElementById('view-scan-detail')?.classList.remove('active');
 // Sync the browser URL to this view so it's bookmarkable and back/forward
 // works. popstate-driven navigation passes noHistory to avoid re-pushing.
 if (!opts.noHistory) {
 const target = window.pathForView ? window.pathForView(view) : '/ui';
 // Inside /hunts the frame's own history moves the address, not this.
 const here = view === 'hunt-engine' && window.viewForPath(location.pathname) === view;
 // /leaked-keys?id=2 shows one key; the menu entry opens them all.
 const oneKey = view === 'leaked-keys' && !!location.search && !opts.fromAddress;
 if (!here && (location.pathname !== target || oneKey)) {
 try { history.pushState({ view }, '', target); } catch (e) { /* ignore */ }
 }
 }
 }

 if (['apkauditor', 'ipaauditor', 'adbauditor', 'securitylab'].includes(view)) {
 const tok = state._authAccessToken || window.localTokenGet();
 if (typeof window.setAuditorTokenCookies === 'function') window.setAuditorTokenCookies(tok);
 const modeMap = { apkauditor: 'android', ipaauditor: 'ios', adbauditor: 'adb' };
 const auditorPathMap = {
 apkauditor: '/ui/apkauditor/?mode=android',
 ipaauditor: '/ui/ipaauditor/?mode=ios',
 adbauditor: '/ui/adbauditor/?mode=adb',
 };
 const frame = document.getElementById(`${view}-frame`);
 if (view === 'securitylab') {
 // Deep-link a specific tool when chosen from the sidebar submenu.
 const slTab = state._securityLabTab;
 state._securityLabTab = null;
 if (frame && !frame.getAttribute('data-loaded')) {
 frame.setAttribute('data-loaded', '1');
 setTimeout(() => {
 try { frame.src = '/ui/securitylab/' + (slTab ? '#' + slTab : ''); }
 catch (e) { console.warn('[router] securitylab iframe init failed', e); }
 }, 30);
 } else if (frame && slTab) {
 // Already loaded — switch tab in place, no reload.
 try { frame.contentWindow.postMessage({ type: 'securitylab-tab', tab: slTab }, '*'); }
 catch (e) { /* ignore cross-frame edge cases */ }
 }
 } else if (frame && !frame.getAttribute('data-loaded')) {
 frame.setAttribute('data-loaded', '1');
 setTimeout(() => {
 try { frame.src = auditorPathMap[view] || `/ui/apkauditor/?mode=${modeMap[view]}`; }
 catch (e) {
 // Keep SPA navigation alive even if iframe init fails in a browser/extension edge case.
 console.warn('[router] auditor iframe init failed', e);
 }
 }, 30);
 }
 }

 if (view !== 'hunt-engine' && window.HuntEnginePage) window.HuntEnginePage.leave();
 if (view !== 'leaked-keys' && window.LeakedKeysPage) window.LeakedKeysPage.leave();

 // Reset group-head "contains the active view" markers; recomputed in the loop below.
 document.querySelectorAll('.nav-group-head').forEach((h) => h.classList.remove('has-active-child'));

 // Security Lab tool tabs (data-sltab) aren't views — clear their highlight whenever
 // we leave the Security Lab view, so its dropdown never shows two active items
 // (e.g. Keyhacks active + a stale tool still highlighted).
 if (view !== 'securitylab') {
 document.querySelectorAll('#securitylab-subnav .nav-subitem[data-sltab].active').forEach((x) => x.classList.remove('active'));
 }

 (window.VIEWS || []).forEach((v) => {
 const el = document.getElementById(`view-${v}`);
 const nav = document.getElementById(`nav-${v}`);
 if (el) {
 const isActive = v === view;
 el.classList.toggle('active', isActive);
 if (['apkauditor', 'ipaauditor', 'adbauditor', 'securitylab'].includes(v)) {
 el.style.display = isActive ? 'flex' : 'none';
 }
 }
 if (nav) {
 const navActive = v === view;
 nav.classList.toggle('active', navActive);
 // If the active view lives inside a collapsible group (Mobile / Asset Management),
 // expand that group so the highlighted item is visible.
 if (navActive && nav.classList.contains('nav-subitem')) {
 const head = nav.closest('.nav-group')?.querySelector('.nav-group-head');
 if (head) {
 head.classList.add('expanded');
 head.setAttribute('aria-expanded', 'true');
 head.classList.add('has-active-child'); // surfaces active state when collapsed
 }
 }
 }
 });

 document.getElementById('topbar-title').textContent = window.viewTitle(view);
 state.selectedDomain = null;
 if (!['apkauditor', 'ipaauditor', 'adbauditor', 'securitylab'].includes(view)) window.refreshCurrentView();
 window.startPolling();
 }

 window.RouterNavigationPage = { navigateTo };
})();
