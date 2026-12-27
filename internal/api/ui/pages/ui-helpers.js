(() => {
 function fmtDate(d) {
 if (!d) return '—';
 try {
 const dt = new Date(d);
 if (isNaN(dt)) return '—';
 return dt.toLocaleDateString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
 } catch (_) {
 return '—';
 }
 }

 function timeAgo(d) {
 if (!d) return '—';
 try {
 const diff = Date.now() - new Date(d).getTime();
 if (isNaN(diff)) return '—';
 if (diff < 60000) return 'just now';
 if (diff < 3600000) return `${Math.floor(diff / 60000)}m ago`;
 if (diff < 86400000) return `${Math.floor(diff / 3600000)}h ago`;
 return `${Math.floor(diff / 86400000)}d ago`;
 } catch (_) {
 return '—';
 }
 }

 function fmtInterval(secs) {
 if (!secs) return '—';
 if (secs < 60) return `${secs}s`;
 if (secs < 3600) return `${Math.floor(secs / 60)}m`;
 return `${Math.floor(secs / 3600)}h`;
 }

 // Inline line icons shared by pages. Decorative only: the text beside each
 // one carries the meaning, so the SVG is hidden from assistive tech. Same
 // 24x24 / currentColor / 2px stroke style as the toasts and empty states.
 const ICON_PATHS = {
 user: '<path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/>',
 key: '<circle cx="7.5" cy="15.5" r="4.5"/><path d="m10.7 12.3 8.3-8.3"/><path d="m16 5 3 3"/>',
 trash: '<path d="M3 6h18"/><path d="M8 6V4h8v2"/><path d="M19 6l-1 14H6L5 6"/><path d="M10 11v6M14 11v6"/>',
 alarm: '<circle cx="12" cy="13" r="8"/><path d="M12 9v4l2 2"/><path d="M5 3 2 6"/><path d="m22 6-3-3"/>',
 external: '<path d="M7 17 17 7"/><path d="M7 7h10v10"/>',
 zap: '<path d="M13 2 3 14h8l-1 8 10-12h-8l1-8Z"/>',
 money: '<rect x="2" y="6" width="20" height="12" rx="2"/><circle cx="12" cy="12" r="2"/><path d="M6 12h.01M18 12h.01"/>',
 gem: '<path d="M6 3h12l4 6-10 12L2 9Z"/><path d="M2 9h20"/><path d="m12 3 4 6-4 12-4-12Z"/>',
 mail: '<rect x="2" y="4" width="20" height="16" rx="2"/><path d="m2 7 10 6 10-6"/>',
 check: '<path d="m20 6-11 11-5-5"/>',
 close: '<path d="M18 6 6 18M6 6l12 12"/>',
 warning: '<path d="M12 3 2 21h20L12 3z"/><path d="M12 10v4M12 17.5v.01"/>',
 comment: '<path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/>',
 copy: '<rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
 grip: '<circle cx="9" cy="6" r="1"/><circle cx="9" cy="12" r="1"/><circle cx="9" cy="18" r="1"/><circle cx="15" cy="6" r="1"/><circle cx="15" cy="12" r="1"/><circle cx="15" cy="18" r="1"/>',
 panel: '<rect x="3" y="3" width="18" height="18" rx="2"/><path d="M15 3v18"/>',
 table: '<rect x="3" y="3" width="18" height="18" rx="2"/><path d="M3 9h18M3 15h18M9 3v18"/>',
 board: '<rect x="3" y="3" width="18" height="18" rx="2"/><path d="M8 7v7M12 7v4M16 7v9"/>',
 plus: '<path d="M12 5v14M5 12h14"/>',
 sliders: '<path d="M4 21v-7M4 10V3M12 21v-9M12 8V3M20 21v-5M20 12V3M1 14h6M9 8h6M17 16h6"/>',
 users: '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>',
 more: '<circle cx="5" cy="12" r="1.2"/><circle cx="12" cy="12" r="1.2"/><circle cx="19" cy="12" r="1.2"/>',
 building: '<path d="M6 22V4a2 2 0 0 1 2-2h8a2 2 0 0 1 2 2v18Z"/><path d="M6 12H4a2 2 0 0 0-2 2v6a2 2 0 0 0 2 2h2M18 9h2a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2h-2M10 6h4M10 10h4M10 14h4M10 18h4"/>',
 globe: '<circle cx="12" cy="12" r="10"/><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20M2 12h20"/>',
 network: '<rect x="16" y="16" width="6" height="6" rx="1"/><rect x="2" y="16" width="6" height="6" rx="1"/><rect x="9" y="2" width="6" height="6" rx="1"/><path d="M5 16v-3a1 1 0 0 1 1-1h12a1 1 0 0 1 1 1v3M12 12V8"/>',
 phone: '<rect x="5" y="2" width="14" height="20" rx="2"/><path d="M12 18h.01"/>',
 terminal: '<path d="m4 17 6-5-6-5"/><path d="M12 19h8"/>',
 plug: '<path d="M12 22v-5"/><path d="M9 8V2M15 8V2"/><path d="M18 8v5a6 6 0 0 1-12 0V8Z"/>',
 code: '<path d="m16 18 6-6-6-6"/><path d="m8 6-6 6 6 6"/>',
 bell: '<path d="M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9"/><path d="M10.3 21a1.94 1.94 0 0 0 3.4 0"/>',
 file: '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8Z"/><path d="M14 2v6h6M8 13h8M8 17h5"/>',
 server: '<rect x="2" y="3" width="20" height="8" rx="2"/><rect x="2" y="13" width="20" height="8" rx="2"/><path d="M6 7h.01M6 17h.01"/>',
 target: '<circle cx="12" cy="12" r="8"/><path d="M12 2v4M12 18v4M2 12h4M18 12h4"/>',
 download: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="m7 10 5 5 5-5"/><path d="M12 15V3"/>',
 link: '<path d="M10 13a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7l-1.7 1.7"/><path d="M14 11a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7l1.7-1.7"/>',
 };
 function uiIcon(name, size) {
 const d = ICON_PATHS[name];
 if (!d) return '';
 const s = Number(size) > 0 ? Number(size) : 14;
 return `<svg class="ui-icon ui-icon-${name}" data-icon="${name}" width="${s}" height="${s}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">${d}</svg>`;
 }

 function statusBadge(status) {
 const map = {
 running: 'badge-running',
 starting: 'badge-starting',
 paused: 'badge-starting',
 done: 'badge-done',
 completed: 'badge-done',
 failed: 'badge-failed',
 error: 'badge-failed',
 cancelled: 'badge-starting',
 };
 const cls = map[status] || 'badge-done';
 return `<span class="badge ${cls}">${window.esc(status)}</span>`;
 }

 function httpColor(code) {
 if (!code) return 'var(--text-muted)';
 if (code >= 200 && code < 300) return 'var(--accent-emerald)';
 if (code >= 300 && code < 400) return 'var(--accent-cyan)';
 if (code >= 400 && code < 500) return 'var(--accent-amber)';
 if (code >= 500) return 'var(--accent-red)';
 return 'var(--text-muted)';
 }

 function fileIcon(ext) {
 const map = {
 txt: '', log: '', json: '', zip: '', gz: '', html: '',
 pdf: '', png: '', jpg: '', jpeg: '', apk: '', ipa: '',
 db: '', sql: '', md: '',
 };
 return map[ext] || '';
 }

 function humanChangeType(t) {
 const map = {
 new_subdomain: 'New Subdomain',
 became_live: 'Host Came Online',
 became_dead: 'Host Went Down',
 content_changed: 'Content Changed',
 status_changed: 'Status Changed',
 new_js_endpoint: 'New JS Endpoint',
 new_program_asset: 'New Program Asset',
 port_opened: 'Port Opened',
 port_closed: 'Port Closed',
 };
 return map[t] || t;
 }

 // Line icons for empty states, in the same stroke style as the toasts. The
 // callers' icons were ASCII left over from an emoji strip — '...', '!',
 // '[!]' and a literal '0' on Programs — drawn at 40px, so a page with no
 // data led with a giant zero. Those placeholders now resolve to a glyph.
 const EMPTY_SVG = (d) => `<svg viewBox="0 0 24 24" width="30" height="30" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">${d}</svg>`;
 const EMPTY_ICONS = {
 none: EMPTY_SVG('<path d="M3 13h5l1.5 3h5L16 13h5"/><path d="M5 5h14l2 8v6H3v-6z"/>'),
 warn: EMPTY_SVG('<path d="M12 3 2 21h20L12 3z"/><path d="M12 10v4M12 17.5v.01"/>'),
 };
 const PLACEHOLDER_ICON = /^[.…!0[\]\-\s]*$/;
 function emptyGlyph(icon) {
 const s = String(icon == null ? '' : icon);
 if (!PLACEHOLDER_ICON.test(s)) return s; // a real glyph or markup the caller chose
 return s.includes('!') ? EMPTY_ICONS.warn : EMPTY_ICONS.none;
 }

 // action (optional): { label, onclick } where onclick is an inline-handler string,
 // e.g. emptyState('', 'No domains yet', 'Add one to get started', { label: 'Run a scan', onclick: "window.navigateTo('scans')" }).
 function emptyState(icon, title, desc, action) {
 const cta = action && action.label
 ? `<button class="btn btn-primary" style="margin-top:14px"${action.onclick ? ` onclick="${action.onclick}"` : ''}>${window.esc(action.label)}</button>`
 : '';
 return `<div class="empty-state">
 <div class="empty-icon">${emptyGlyph(icon)}</div>
 <div class="empty-title">${window.esc(title)}</div>
 <div class="empty-desc">${window.esc(desc)}</div>
 ${cta}
 </div>`;
 }

 function showToast(type, title, msg) {
 const container = document.getElementById('toast-container');
 // Line icons, not glyphs: the emoji strip left these as '' and every toast
 // fell through to a literal "[i]". Stroke follows the toast's type colour.
 const svg = (d) => `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">${d}</svg>`;
 const icons = {
 success: svg('<path d="M20 6 9 17l-5-5"/>'),
 error: svg('<circle cx="12" cy="12" r="9"/><path d="m15 9-6 6M9 9l6 6"/>'),
 warning: svg('<path d="M12 3 2 21h20L12 3z"/><path d="M12 10v4M12 17.5v.01"/>'),
 info: svg('<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 7.5v.01"/>'),
 };
 const el = document.createElement('div');
 // t-toast carries the transitions.dev toast motion (22); .is-open is toggled
 // below to run the open/close transition.
 el.className = `toast t-toast ${type}`;
 // Every toast has a close button. Success/info hide after 4s; errors and
 // warnings stay 15s (long enough to read, so a failure is not mistaken for
 // success) and never while the pointer is over them.
 const sticky = type === 'error' || type === 'warning';
 el.innerHTML = `<div class="toast-icon" aria-hidden="true">${icons[type] || icons.info}</div>
 <div class="toast-body">
 <div class="toast-title">${window.esc(title)}</div>
 ${msg ? `<div class="toast-msg">${window.esc(msg)}</div>` : ''}
 </div>
 <button class="toast-close" type="button" aria-label="Dismiss">×</button>`;
 container.appendChild(el);
 // Keep at most 4 on screen: the oldest goes first.
 while (container.children.length > 4) container.firstElementChild.remove();
 // Rise in on the next frame (so the resting → .is-open transition runs), and
 // slide out on dismiss by dropping .is-open before the element leaves the DOM.
 const raf = window.requestAnimationFrame || ((f) => setTimeout(f, 16));
 raf(() => el.classList.add('is-open'));
 const CLOSE_MS = 250; // matches --toast-close
 const dismiss = () => {
 if (!el.isConnected) return;
 el.classList.remove('is-open');
 setTimeout(() => el.remove(), CLOSE_MS);
 };
 el.querySelector('.toast-close').addEventListener('click', dismiss);
 let hovered = false;
 el.addEventListener('mouseenter', () => { hovered = true; });
 el.addEventListener('mouseleave', () => { hovered = false; });
 const ttl = sticky ? 15000 : 4000;
 const tryHide = () => { if (!el.isConnected) return; if (hovered) { setTimeout(tryHide, 1500); } else { dismiss(); } };
 setTimeout(tryHide, ttl);
 }

 // Escape closes the dialog in front, as its Cancel does. Not the template editor:
 // that would throw away what was typed.
 const DIALOGS = ['launch-wizard-modal', 'discover-modal', 'root-pipeline-modal', 'subdomain-import-modal', 'bxss-modal-overlay'];
 document.addEventListener('keydown', (e) => {
 if (e.key !== 'Escape' || e.defaultPrevented) return;
 const open = DIALOGS.map((id) => document.getElementById(id)).find((d) => d && d.style.display && d.style.display !== 'none');
 open?.querySelector('[onclick^="close"], #bxss-modal-cancel')?.click();
 });

 // uiConfirm replaces window.confirm(): an in-page dialog that resolves to
 // true/false. Native confirm() is suppressed in embedded browsers (the
 // desktop app's browser pane returns false at once, without a dialog), which
 // made every guarded action — bulk delete, scan deletion — do nothing
 // there. The first line of the message is the title, the rest the
 // body. Destructive actions (delete/remove/stop/rotate/clear/replace) start
 // focused on Cancel and show a red confirm button.
 function uiConfirm(message, opts = {}) {
 const text = String(message ?? '');
 const nl = text.indexOf('\n');
 const title = opts.title || (nl >= 0 ? text.slice(0, nl) : text);
 const body = opts.title ? text : (nl >= 0 ? text.slice(nl + 1).trim() : '');
 const danger = opts.danger ?? /\b(delete|remove|stop|rotate|clear|replace|wipe)\b/i.test(title);
 const okLabel = opts.confirmLabel || (danger ? (title.match(/^\s*(delete|remove|stop|rotate|clear|replace)/i) || ['', 'Confirm'])[1].replace(/^./, (c) => c.toUpperCase()) : 'Confirm');
 return new Promise((resolve) => {
 const opener = document.activeElement;
 const overlay = document.createElement('div');
 overlay.className = 'ui-confirm-overlay';
 overlay.innerHTML = `<div class="ui-confirm" role="alertdialog" aria-modal="true" aria-labelledby="ui-confirm-title" aria-describedby="ui-confirm-body">
 <h2 id="ui-confirm-title">${window.esc(title)}</h2>
 ${body ? `<p id="ui-confirm-body">${window.esc(body)}</p>` : ''}
 <div class="ui-confirm-actions">
 <button type="button" class="btn btn-secondary" data-ui-confirm="no">Cancel</button>
 <button type="button" class="btn ${danger ? 'btn-danger' : 'btn-primary'}" data-ui-confirm="yes">${window.esc(okLabel)}</button>
 </div>
 </div>`;
 const done = (v) => {
 document.removeEventListener('keydown', onKey, true);
 overlay.remove();
 if (opener && typeof opener.focus === 'function' && document.contains(opener)) opener.focus();
 resolve(v);
 };
 const onKey = (e) => {
 if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); done(false); return; }
 if (e.key === 'Enter' && !e.shiftKey) {
 const yes = overlay.querySelector('[data-ui-confirm="yes"]');
 if (document.activeElement === yes || !danger) { e.preventDefault(); e.stopPropagation(); done(true); }
 return;
 }
 if (e.key === 'Tab') {
 const btns = [...overlay.querySelectorAll('button')];
 const i = btns.indexOf(document.activeElement);
 e.preventDefault();
 btns[(i + (e.shiftKey ? btns.length - 1 : 1)) % btns.length].focus();
 }
 };
 overlay.addEventListener('click', (e) => {
 if (e.target === overlay) return done(false);
 const b = e.target.closest('[data-ui-confirm]');
 if (b) done(b.dataset.uiConfirm === 'yes');
 });
 document.addEventListener('keydown', onKey, true);
 document.body.appendChild(overlay);
 overlay.querySelector(danger ? '[data-ui-confirm="no"]' : '[data-ui-confirm="yes"]').focus();
 });
 }
 window.uiConfirm = uiConfirm;

 // uiPrompt is an in-page replacement for window.prompt() — which the desktop
 // app's browser pane also suppresses (returns null at once, so "Submitted"
 // with a report link silently cancelled). Resolves to the entered text, or
 // null when cancelled. opts: value, placeholder, label, okLabel, type
 // ("text" | "password" | "url"), help.
 function uiPrompt(message, opts = {}) {
 const text = String(message ?? '');
 const nl = text.indexOf('\n');
 const title = opts.title || (nl >= 0 ? text.slice(0, nl) : text);
 const body = opts.title ? text : (nl >= 0 ? text.slice(nl + 1).trim() : '');
 const type = ['password', 'url'].includes(opts.type) ? opts.type : 'text';
 return new Promise((resolve) => {
 const opener = document.activeElement;
 const overlay = document.createElement('div');
 overlay.className = 'ui-confirm-overlay';
 overlay.innerHTML = `<form class="ui-confirm" role="dialog" aria-modal="true" aria-labelledby="ui-prompt-title" novalidate>
 <h2 id="ui-prompt-title">${window.esc(title)}</h2>
 ${body ? `<p>${window.esc(body)}</p>` : ''}
 <label class="ui-prompt-field">${opts.label ? `<span>${window.esc(opts.label)}</span>` : ''}
 <input type="${type}" autocomplete="${type === 'password' ? 'new-password' : 'off'}" spellcheck="false" placeholder="${window.esc(opts.placeholder || '')}" />
 </label>
 ${opts.help ? `<p class="ui-prompt-help">${window.esc(opts.help)}</p>` : ''}
 <div class="ui-confirm-actions">
 <button type="button" class="btn btn-secondary" data-ui-prompt="no">Cancel</button>
 <button type="submit" class="btn btn-primary">${window.esc(opts.okLabel || 'Save')}</button>
 </div>
 </form>`;
 const input = overlay.querySelector('input');
 input.value = opts.value == null ? '' : String(opts.value);
 const done = (v) => {
 document.removeEventListener('keydown', onKey, true);
 overlay.remove();
 if (opener && typeof opener.focus === 'function' && document.contains(opener)) opener.focus();
 resolve(v);
 };
 const onKey = (e) => {
 if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); done(null); return; }
 if (e.key === 'Tab') {
 const els = [...overlay.querySelectorAll('input, button')];
 const i = els.indexOf(document.activeElement);
 e.preventDefault();
 els[(i + (e.shiftKey ? els.length - 1 : 1)) % els.length].focus();
 }
 };
 overlay.querySelector('form').addEventListener('submit', (e) => { e.preventDefault(); done(input.value); });
 overlay.addEventListener('click', (e) => {
 if (e.target === overlay || e.target.closest('[data-ui-prompt="no"]')) done(null);
 });
 document.addEventListener('keydown', onKey, true);
 document.body.appendChild(overlay);
 input.focus();
 if (input.select) input.select();
 });
 }
 window.uiPrompt = uiPrompt;

 function updateClock() {
 const el = document.getElementById('topbar-time');
 if (el) el.textContent = new Date().toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' });
 }

 window.uiIcon = uiIcon;
 window.UIHelpers = {
 fmtDate,
 timeAgo,
 fmtInterval,
 uiIcon,
 statusBadge,
 httpColor,
 fileIcon,
 humanChangeType,
 emptyState,
 emptyGlyph,
 showToast,
 updateClock,
 };
})();
