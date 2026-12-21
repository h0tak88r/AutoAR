(() => {
 const has = (o, k) => !!o && Object.prototype.hasOwnProperty.call(o, k);
 // Monitor is readable by every signed-in user, so /api/dashboard/stats
 // carries the monitor fields (monitor_targets, recent_changes) for members
 // too; each widget is still shown only when its field is present.
 function monitorFieldVisible(s, key) {
 return has(s, key);
 }

 // Inline display (not the hidden attribute): .stat-card sets display:flex,
 // which would override [hidden].
 function setHidden(id, hidden) {
 const el = document.getElementById(id);
 if (el) el.style.display = hidden ? 'none' : '';
 }

 // Counter update with the transitions.dev "number subtle change" motion (36):
 // only the digits that changed cross-fade, shifting up when the value rises
 // and down when it falls. Defensive — any trouble falls back to plain text, so
 // a counter can never be left blank.
 function animateCount(el, val) {
 const str = String(val);
 try {
 const prev = el.dataset.count;
 if (prev === str) return; // unchanged → leave the rendered digits as they are
 el.dataset.count = str;
 // Nothing to animate for the first paint or a non-numeric value ("—").
 if (prev === undefined || prev === '' || !/\d/.test(str) || !/\d/.test(prev)) {
 el.textContent = str;
 return;
 }
 const num = (s2) => parseFloat(String(s2).replace(/[^\d.-]/g, '')) || 0;
 const number = document.createElement('span');
 number.className = 't-subtle-number';
 number.style.setProperty('--subtle-dir', num(str) >= num(prev) ? '1' : '-1');
 number.setAttribute('aria-label', str);
 const sameLength = prev.length === str.length;
 [...str].forEach((ch, i) => {
 if (sameLength && prev[i] === ch) { number.append(ch); return; }
 const slot = document.createElement('span');
 slot.className = 't-subtle-slot';
 if (sameLength) {
 const old = document.createElement('span');
 old.className = 't-subtle-old';
 old.setAttribute('aria-hidden', 'true');
 old.textContent = prev[i];
 slot.appendChild(old);
 }
 const fresh = document.createElement('span');
 fresh.className = 't-subtle-new';
 fresh.textContent = ch;
 slot.appendChild(fresh);
 number.appendChild(slot);
 });
 el.replaceChildren(number);
 void number.offsetHeight; // force a reflow so the animation restarts
 number.classList.add('is-animating');
 } catch (_) {
 el.textContent = str;
 try { el.dataset.count = str; } catch (__) { /* ignore */ }
 }
 }

 function renderStats() {
 const s = window.state.stats;
 if (!s) return;
 const set = (id, val) => {
 const el = document.getElementById(id);
 if (el) animateCount(el, val);
 };
 set('stat-domains', s.domains ?? 0);
 set('stat-subdomains', s.subdomains ?? 0);
 set('stat-live', s.live_subdomains ?? 0);
 const showMonitors = monitorFieldVisible(s, 'monitor_targets');
 setHidden('stat-card-monitors', !showMonitors);
 if (showMonitors) set('stat-monitors', s.monitor_targets ?? 0);
 set('stat-active', s.active_scans ?? 0);
 set('stat-completed', s.completed_scans ?? 0);
 }

 function renderOverviewActiveScans() {
 const card = document.getElementById('overview-running-scans');
 const body = document.getElementById('overview-active-scans-body');
 if (!card || !body) return;
 const active = window.state.scans?.active_scans || [];
 if (!active.length) {
 card.style.display = 'none';
 return;
 }
 card.style.display = 'block';
 body.innerHTML = active.map((s) => window.scanItemHtml(s)).join('');
 }

 function updateMetricsUI(data) {
 const cpu = Math.round(data.cpu_percent || 0);
 const ram = Math.round(data.memory_percent || 0);

 const cpuEl = document.getElementById('metric-cpu');
 const cpuFill = document.getElementById('metric-cpu-fill');
 const ramEl = document.getElementById('metric-ram');
 const ramFill = document.getElementById('metric-ram-fill');

 if (cpuEl) cpuEl.textContent = `${cpu}%`;
 if (cpuFill) cpuFill.style.width = `${cpu}%`;
 if (ramEl) ramEl.textContent = `${ram}%`;
 if (ramFill) ramFill.style.width = `${ram}%`;
 }

 function startMetricsPolling() {
 if (window.state._metricsTimer) clearInterval(window.state._metricsTimer);
 const poll = async () => {
 try {
 const data = await window.apiFetch('/api/system/metrics');
 updateMetricsUI(data);
 } catch (e) {
 console.warn('[metrics] poll failed', e);
 }
 };
 poll();
 window.state._metricsTimer = setInterval(poll, 10000);
 }

 function changeItemHtml(c) {
 const ctype = c.ChangeType || c.change_type || '';
 const domain = c.Domain || c.domain || '';
 const detail = c.Detail || c.detail || '';
 const at = c.DetectedAt || c.detected_at || '';
 const iconMap = {
 new_subdomain: '',
 became_live: '',
 became_dead: '',
 content_changed: '',
 status_changed: '',
 new_js_endpoint: '',
 new_program_asset: '',
 };
 const preview = String(detail || '').slice(0, 200);
 return `<div class="change-item">
 <div class="change-dot ${window.esc(ctype)}"></div>
 <div class="change-body">
 <div class="change-title">${iconMap[ctype] || ''} ${window.esc(window.humanChangeType(ctype))}</div>
 <div class="change-detail">${window.esc(domain)}${preview ? ` — ${window.esc(preview)}` : ''}</div>
 </div>
 <div class="change-time">${window.timeAgo(at)}</div>
 </div>`;
 }

 function renderRecentChanges() {
 const el = document.getElementById('recent-changes-feed');
 if (!el) return;
 const s = window.state.stats;
 // Stats not loaded (yet / error) keeps the card with its placeholder; once
 // loaded, hide it when the server withheld the field.
 const show = s ? monitorFieldVisible(s, 'recent_changes') : true;
 setHidden('recent-changes-card', !show);
 if (!show) {
 el.innerHTML = '';
 return;
 }
 const changes = s?.recent_changes || [];
 if (!changes.length) {
 el.innerHTML = window.emptyState('', 'No recent changes', 'Monitor targets have not detected any changes yet.');
 return;
 }
 el.innerHTML = changes.map((c) => changeItemHtml(c)).join('');
 }

 window.OverviewPage = {
 renderStats,
 animateCount,
 renderOverviewActiveScans,
 startMetricsPolling,
 updateMetricsUI,
 renderRecentChanges,
 changeItemHtml,
 };
})();
