(() => {
 function wireShellOnce() {
 if (window.state._shellWired) return;
 window.state._shellWired = true;

 // A fault in a page that nothing else reports would leave it on "Loading…" without a word.
 const faults = new Set();
 const fault = (why) => {
 if (!(why instanceof Error) || !/^(Type|Reference|Range)Error$/.test(why.name) || /fetch|network|load failed|abort/i.test(why.message) || faults.has(why.message)) return;
 faults.add(why.message);
 window.showToast('error', 'This page has a fault', why.message);
 };
 window.addEventListener('unhandledrejection', (e) => fault(e.reason));
 window.addEventListener('error', (e) => fault(e.error));

 // Sidebar items are <div>s, not buttons — make them keyboard-operable: focusable
 // and activated by Enter/Space, in addition to click.
 const bindActivate = (el, fn) => {
 if (!el) return;
 el.setAttribute('tabindex', '0');
 if (!el.getAttribute('role')) el.setAttribute('role', 'button');
 el.addEventListener('click', fn);
 el.addEventListener('keydown', (e) => {
 if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fn(); }
 });
 };

 (window.VIEWS || []).forEach((v) => {
 const el = document.getElementById(`nav-${v}`);
 if (el) {
 bindActivate(el, () => window.navigateTo(v));
 }
 });

 // Hunt and the parts inside it unfold: the head toggles its submenu, and that choice is remembered across
 // reloads. A group nobody touched starts as index.html has it.
 const GROUPS_KEY = 'autoar.sidebar.groups';
 let savedGroups = {};
 try { savedGroups = JSON.parse(localStorage.getItem(GROUPS_KEY) || '{}'); } catch (e) { /* ignore */ }
 const setExpanded = (head, on) => {
 head.classList.toggle('expanded', on);
 head.setAttribute('aria-expanded', on ? 'true' : 'false');
 };

 document.querySelectorAll('.nav-group-head').forEach((head) => {
 if (head.id in savedGroups) setExpanded(head, savedGroups[head.id]);
 bindActivate(head, () => {
 const sidebar = document.getElementById('app-sidebar');
 // In icon-only (collapsed) mode the submenu is hidden, so expand the sidebar
 // first — otherwise the grouped views would be unreachable. Then open the group.
 const collapsed = !!sidebar && sidebar.classList.contains('collapsed');
 if (collapsed) {
 sidebar.classList.remove('collapsed');
 try { localStorage.setItem('autoar.sidebar.collapsed', 'false'); } catch (e) { /* ignore */ }
 }
 savedGroups[head.id] = collapsed || !head.classList.contains('expanded');
 setExpanded(head, savedGroups[head.id]);
 try { localStorage.setItem(GROUPS_KEY, JSON.stringify(savedGroups)); } catch (e) { /* ignore */ }
 });
 });

 const refreshBtn = document.getElementById('refresh-btn');
 if (refreshBtn) refreshBtn.addEventListener('click', window.manualRefresh);

 // NOTE: the Quick Scan Launcher is rendered on demand by renderScans() (it does
 // not exist at boot), and renderScans() wires its own controls every time it
 // rebuilds the DOM. Wiring those elements here would attach to nothing at boot
 // and only duplicate handlers later, so it lives entirely in scans-page.js.

 const urlStrat = document.getElementById('monitor-url-strategy');
 if (urlStrat) urlStrat.addEventListener('change', window.syncMonitorUrlPatternVisibility);
 window.syncMonitorUrlPatternVisibility();

 const urlInput = document.getElementById('monitor-url-input');
 if (urlInput) {
 urlInput.addEventListener('keydown', (e) => {
 if (e.key === 'Enter') {
 e.preventDefault();
 window.quickAddUrlMonitor();
 }
 });
 }
 const subInput = document.getElementById('monitor-sub-domain-input');
 if (subInput) {
 subInput.addEventListener('keydown', (e) => {
 if (e.key === 'Enter') {
 e.preventDefault();
 window.quickAddSubdomainMonitor();
 }
 });
 }
 // Mobile sidebar hamburger
 const menuBtn = document.getElementById('mobile-menu-btn');
 const scrim = document.getElementById('sidebar-scrim');
 const sidebar = document.querySelector('.sidebar');
 if (menuBtn && sidebar) {
   const toggle = () => sidebar.classList.toggle('mobile-open');
   const close = () => sidebar.classList.remove('mobile-open');
   menuBtn.addEventListener('click', toggle);
   if (scrim) scrim.addEventListener('click', close);
   // A group head only opens its submenu, so the menu stays; its sub-items navigate.
   sidebar.querySelectorAll('.nav-item:not(.nav-group-head), .nav-subitem').forEach((el) => el.addEventListener('click', close));
 }
 }

 window.ShellWiringPage = { wireShellOnce };
})();
