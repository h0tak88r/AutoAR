// The dashboard's theme inside an auditor. The APK and IPA auditors are sandboxed into an origin
// of their own and cannot read what the dashboard has stored, so it comes in the frame's address
// and, on a change, in a message. Only the three known names are taken.
(() => {
  const THEMES = ['light', 'graphite', 'midnight'];
  const known = (theme) => THEMES.includes(theme);
  const apply = (theme) => { if (known(theme)) document.documentElement.setAttribute('data-theme', theme); };
  const asked = new URLSearchParams(location.search).get('theme');
  let saved = null;
  try { saved = localStorage.getItem('autoar_theme'); } catch (e) { /* sandboxed: no storage */ }
  apply([asked, saved, 'light'].find(known));
  window.addEventListener('message', (e) => {
    if (e.source === window.parent && e.data && e.data.type === 'autoar-theme') apply(e.data.theme);
  });
})();
