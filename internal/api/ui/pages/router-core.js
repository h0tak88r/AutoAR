(() => {
 function pathScanId() {
 const m = String(location.pathname || '').match(/^\/scans\/([^/]+)\/?$/);
 return m ? decodeURIComponent(m[1]) : null;
 }

 // Per-view deep-link paths: each SPA view gets its own bookmarkable URL so
 // sections have a real address with working back/forward. Views not listed
 // fall back to /ui (no distinct URL); scan-detail uses
 // /scans/:id via openScanResultsPage/pathScanId. The server serves the SPA for
 // each of these paths (see the per-view routes in api.go).
 const VIEW_PATHS = {
 overview: '/ui', scans: '/scans', 'ai-agent': '/ai-agent', monitor: '/monitor', assets: '/assets', securitylab: '/securitylab', mobile: '/mobile',
 'cve-radar': '/cve-radar', 'findings': '/findings', settings: '/settings', money: '/money', engagements: '/engagements', 'test-accounts': '/test-accounts', 'blind-xss': '/blind-xss',
 };
 // Pages that became a tab of another one, which reads the rest out of the address, and pages that are gone.
 const OLD_PATHS = {
 '/domains': 'assets', '/subdomains': 'assets', '/ports': 'assets', '/programs': 'assets', '/program-lookup': 'assets', '/targets': 'assets', '/announcements': 'assets', '/credentials': 'assets',
 '/tasks': 'engagements', '/coverage': 'engagements', '/keyhacks': 'securitylab', '/report-templates': 'settings', '/r2': 'scans', '/triage': 'findings',
 };
 // The hunt engine's pages are /hunts + the engine's own path (pages/hunt-engine.js).
 function pathForView(view) {
 if (view === 'hunt-engine') return window.HuntEnginePage ? window.HuntEnginePage.currentURL() : '/hunts';
 return VIEW_PATHS[view] || '/ui';
 }
 function viewForPath(pathname) {
 // Notifications, search and MCP answers link to /ui/<view>; it is the same page as /<view>.
 const p = String(pathname || '/').replace(/\/+$/, '').replace(/^\/ui(?=\/)/, '') || '/';
 if (p === '/' || p === '/ui') return 'overview';
 if (p === '/hunts' || p.startsWith('/hunts/')) return 'hunt-engine';
 if (['/hunt', '/hunt-runs', '/graph', '/leaked-keys'].includes(p)) return 'hunt-engine'; // pages that are gone: Hunt Runs (/ui/hunt, /ui/graph), Leaked keys
 if (OLD_PATHS[p]) return OLD_PATHS[p];
 if (p.startsWith('/securitylab/')) return 'securitylab'; // one of its tools
 if (p.startsWith('/mobile/')) return 'mobile'; // one of its auditors
 if (p.startsWith('/findings/')) return 'findings'; // one finding, opened
 for (const v in VIEW_PATHS) { if (VIEW_PATHS[v] === p) return v; }
 return null; // unknown path caller defaults to overview
 }
 window.pathForView = pathForView;
 window.viewForPath = viewForPath;

 async function openScanResultsPage(scanId, opts = {}) {
 const { replace = false, noHistory = false } = opts;
 const state = window.state;
 if (state.scanDetailId !== scanId) {
 state.scanDetailUI = { filesPage: 1, filesPerPage: 200, previewPage: 1, previewPerPage: 100, selectedFileName: null };
 window.clearScanDetailRefreshTimer();
 window._scanDetailKnownFiles = new Set();
 window._scanDetailRefreshId = scanId;
 }
 state.scanDetailId = scanId;
 state.view = 'scan-detail';
 if (window.HuntEnginePage) window.HuntEnginePage.leave();
 (window.VIEWS || []).forEach((v) => {
 document.getElementById(`view-${v}`)?.classList.remove('active');
 document.getElementById(`nav-${v}`)?.classList.remove('active');
 });
 document.getElementById('view-scan-detail')?.classList.add('active');
 document.getElementById('topbar-title').textContent = 'Scan results';
 if (!noHistory) {
 const path = `/scans/${encodeURIComponent(scanId)}`;
 if (location.pathname !== path) {
 if (replace) history.replaceState({ scanId }, '', path);
 else history.pushState({ scanId }, '', path);
 }
 }
 await window.renderScanDetailView(scanId);
 window.startPolling();
 }

 window.RouterCorePage = {
 pathScanId,
 openScanResultsPage,
 };
})();
