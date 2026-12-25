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

 (window.VIEWS || []).forEach((v) => {
 const el = document.getElementById(`view-${v}`);
 const nav = document.getElementById(`nav-${v}`);
 if (el) el.classList.toggle('active', v === view);
 if (nav) nav.classList.toggle('active', v === view);
 });

 document.getElementById('topbar-title').textContent = window.viewTitle(view);
 window.refreshCurrentView();
 window.startPolling();
 }

 window.RouterNavigationPage = { navigateTo };
})();
