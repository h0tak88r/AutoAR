(() => {
 const state = () => window.state;
 const byId = (id) => document.getElementById(id);

 async function loadStats() {
 await window.loadResource('stats', '/api/dashboard/stats', 'stats');
 window.renderStats();
 window.renderRecentChanges();
 const badge = byId('scans-badge');
 if (badge && state().stats) {
 badge.textContent = state().stats.active_scans;
 badge.classList.toggle('pulse', state().stats.active_scans > 0);
 }
 }

 async function loadScans() {
 await window.loadResource('scans', '/api/scans', 'scans');
 window.renderOverviewActiveScans();
 if (state().view === 'scans') window.renderScans();
 }

 window.DashboardDataPage = {
 loadStats,
 loadScans,
 };
})();
