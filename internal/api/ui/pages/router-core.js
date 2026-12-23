(() => {
 function pathScanId() {
 const m = String(location.pathname || '').match(/^\/scans\/([^/]+)\/?$/);
 return m ? decodeURIComponent(m[1]) : null;
 }

 // Per-view deep-link paths: each SPA view gets its own bookmarkable URL so
 // sections have a real address with working back/forward. Views not listed
 // (the iframe auditors) fall back to /ui (no distinct URL); scan-detail uses
 // /scans/:id via openScanResultsPage/pathScanId. The server serves the SPA for
 // each of these paths (see the per-view routes in api.go).
 const VIEW_PATHS = {
 overview: '/ui', scans: '/scans', 'ai-agent': '/ai-agent', monitor: '/monitor', assets: '/assets',
 targets: '/targets', programs: '/programs',
 'cve-radar': '/cve-radar', 'findings': '/findings', keyhacks: '/keyhacks', r2: '/r2',
 settings: '/settings', 'report-templates': '/report-templates', money: '/money', tasks: '/tasks', coverage: '/coverage', 'test-accounts': '/test-accounts', 'blind-xss': '/blind-xss',
 announcements: '/announcements',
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
 if (['/domains', '/subdomains', '/ports'].includes(p)) return 'assets'; // the three pages are tabs of Assets, which reads the address
 if (p === '/triage') return 'findings'; // AI Triage merged into Findings
 if (p === '/credentials') return 'programs'; // Credentials merged into Programs (v4.88.0)
 if (p === '/program-lookup') { window.__programsOpenTab = 'lookup'; return 'programs'; } // Program Lookup merged into Programs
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
