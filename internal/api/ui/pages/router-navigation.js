(() => {
 function navigateTo(view, opts) {
 opts = opts || {};
 // A link can name one finding (/findings/12), a tab of Assets, a tool of Security Lab or
 // Mobile or a part of Settings: the page reads the address, so it stays while the dashboard starts.
 // The menu entry leads to the page itself.
 if (['findings', 'assets', 'securitylab', 'mobile', 'settings'].includes(view) && !window.state._dashboardStarted && window.viewForPath(location.pathname) === view) opts = { noHistory: true };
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
 // A saved link with a page's old address becomes the new one and keeps what it names (?e=…).
 const old = !window.state._dashboardStarted && window.viewForPath(location.pathname) === view;
 try {
 if (old) history.replaceState({ view }, '', target + location.search);
 else history.pushState({ view }, '', target);
 } catch (e) { /* ignore */ }
 }
 }
 }

 if (view !== 'hunt-engine' && window.HuntEnginePage) window.HuntEnginePage.leave();

 // Reset group-head "contains the active view" markers; recomputed in the loop below.
 document.querySelectorAll('.nav-group-head').forEach((h) => h.classList.remove('has-active-child'));

 (window.VIEWS || []).forEach((v) => {
 const el = document.getElementById(`view-${v}`);
 const nav = document.getElementById(`nav-${v}`);
 if (el) el.classList.toggle('active', v === view);
 if (nav) {
 const navActive = v === view;
 nav.classList.toggle('active', navActive);
 // A page of AutoAR's own below Hunt (Test accounts): unfold Hunt and the part it
 // is in, so that the highlighted item is visible.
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
 window.refreshCurrentView();
 window.startPolling();
 }

 window.RouterNavigationPage = { navigateTo };
})();
