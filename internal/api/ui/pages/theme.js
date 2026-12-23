(() => {
 // Themes: light (the default), graphite (neutral black + brand blue, the
 // :root palette) and midnight (the old navy + cyan). The choice persists in
 // localStorage; index.html applies it before first paint to avoid a flash.
 const THEMES = ['graphite', 'midnight', 'light'];
 function apply(theme) {
 if (theme === 'light' || theme === 'midnight') document.documentElement.setAttribute('data-theme', theme);
 else document.documentElement.removeAttribute('data-theme'); // graphite default
 const btn = document.getElementById('theme-toggle-btn');
 if (btn) btn.textContent = theme.charAt(0).toUpperCase() + theme.slice(1);
 }
 // Security Lab and the auditors run in frames with their own copy of this logic.
 // The same-origin ones also pick the choice up from the storage event, which fires
 // in every other document of this origin; this message is the fallback for a browser
 // where localStorage is unavailable (private mode, blocked site data). A sandboxed
 // frame (the APK and IPA auditors) has no storage and an opaque origin, which only
 // '*' reaches; the message holds the name of the theme and nothing else.
 function tell(frame) {
 const to = frame.hasAttribute('sandbox') ? '*' : window.location.origin;
 try { frame.contentWindow.postMessage({ type: 'autoar-theme', theme: current() }, to); }
 catch (e) { /* not loaded yet */ }
 }
 function current() {
 const v = document.documentElement.getAttribute('data-theme');
 return v === 'light' || v === 'midnight' ? v : 'graphite';
 }
 window.currentTheme = current;
 window.tellFrameTheme = tell;
 window.toggleTheme = () => {
 const next = THEMES[(THEMES.indexOf(current()) + 1) % THEMES.length];
 try { localStorage.setItem('autoar_theme', next); } catch (e) { /* ignore */ }
 // Suppress every transition for the flip: without this all color
 // transitions fire at once and the switch smears. The override resolves
 // the new theme, flushes styles, then leaves after the next paint.
 const guard = document.createElement('style');
 guard.append(document.createTextNode('*,*::before,*::after{transition:none !important}'));
 document.head.append(guard);
 apply(next);
 document.querySelectorAll('iframe').forEach(tell);
 void document.body.offsetHeight; // force a synchronous style flush
 requestAnimationFrame(() => { requestAnimationFrame(() => guard.remove()); });
 };
 let saved = 'light';
 try { saved = localStorage.getItem('autoar_theme') || 'light'; } catch (e) { /* ignore */ }
 apply(saved);
})();
