(() => {
 function navigateTo(view, opts) {
 opts = opts || {};
 // A link can name one finding (/findings/12), a tab of Assets, a tool of Security Lab or a
 // part of Settings: the page reads the address, so it stays while the dashboard starts.
 // The menu entry leads to the page itself.
 if (['findings', 'assets', 'securitylab', 'settings'].includes(view) && !window.state._dashboardStarted && window.viewForPath(location.pathname) === view) opts = { noHistory: true };
 const state = window.state;
 // Admin-only views (MEMBER_HIDDEN_VIEWS: Money Management): keep non-admins out
 // even via a programmatic navigate or a deep link (the backend also 403s the
 // endpoints — this is the UX half). An unknown identity counts as a member.
 const isAdmin = !!(state._me && state._me.role === 'admin');
 const memberHidden = window.MEMBER_HIDDEN_VIEWS || ['money'];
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
 if (!here && location.pathname !== target) {
 try { history.pushState({ view }, '', target); } catch (e) { /* ignore */ }
 }
 }
 }

 if (['apkauditor', 'ipaauditor', 'adbauditor'].includes(view)) {
 const tok = state._authAccessToken || window.localTokenGet();
 if (typeof window.setAuditorTokenCookies === 'function') window.setAuditorTokenCookies(tok);
 const modeMap = { apkauditor: 'android', ipaauditor: 'ios', adbauditor: 'adb' };
 const auditorPathMap = {
 apkauditor: '/ui/apkauditor/?mode=android',
 ipaauditor: '/ui/ipaauditor/?mode=ios',
 adbauditor: '/ui/adbauditor/?mode=adb',
 };
 const frame = document.getElementById(`${view}-frame`);
 if (frame && !frame.getAttribute('data-loaded')) {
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

 // Reset group-head "contains the active view" markers; recomputed in the loop below.
 document.querySelectorAll('.nav-group-head').forEach((h) => h.classList.remove('has-active-child'));

 (window.VIEWS || []).forEach((v) => {
 const el = document.getElementById(`view-${v}`);
 const nav = document.getElementById(`nav-${v}`);
 if (el) {
 const isActive = v === view;
 el.classList.toggle('active', isActive);
 if (['apkauditor', 'ipaauditor', 'adbauditor'].includes(v)) {
 el.style.display = isActive ? 'flex' : 'none';
 }
 }
 if (nav) {
 const navActive = v === view;
 nav.classList.toggle('active', navActive);
 // If the active view lives inside a collapsible group (Mobile, Hunt),
 // expand that group so the highlighted item is visible. Hunt has groups inside.
 if (navActive && nav.classList.contains('nav-subitem')) {
 for (const head of [nav.closest('.nav-group')?.querySelector('.nav-group-head'), nav.parentElement?.previousElementSibling]) {
 if (!head) continue;
 head.classList.add('expanded');
 head.setAttribute('aria-expanded', 'true');
 head.classList.add('has-active-child'); // surfaces active state when collapsed
 }
 setTimeout(() => nav.scrollIntoView({ block: 'nearest' }), 300); // its group is open by then (styles.css)
 }
 }
 });

 document.getElementById('topbar-title').textContent = window.viewTitle(view);
 if (!['apkauditor', 'ipaauditor', 'adbauditor'].includes(view)) window.refreshCurrentView();
 window.startPolling();
 }

 window.RouterNavigationPage = { navigateTo };
})();
