(() => {
 const esc = (...args) => (typeof window.esc === 'function' ? window.esc(...args) : String(args[0] ?? ''));
 const fmtDate = (...args) => (typeof window.fmtDate === 'function' ? window.fmtDate(...args) : String(args[0] ?? ''));
 const fmtInterval = (...args) => (typeof window.fmtInterval === 'function' ? window.fmtInterval(...args) : String(args[0] ?? ''));
 const timeAgo = (...args) => (typeof window.timeAgo === 'function' ? window.timeAgo(...args) : String(args[0] ?? ''));
 const humanChangeType = (...args) => (typeof window.humanChangeType === 'function' ? window.humanChangeType(...args) : String(args[0] ?? ''));

 async function loadMonitor() {
 const [targets, subTargets, hunterTargets, changes, portTargets] = await Promise.allSettled([
 window.apiFetch('/api/monitor/targets'),
 window.apiFetch('/api/monitor/subdomain-targets'),
 window.apiFetch('/api/monitor/hunter-targets'),
 window.apiFetch('/api/monitor/changes'),
 window.apiFetch('/api/monitor/port-targets'),
 ]);
 window.state.monitorTargets = targets.status === 'fulfilled' ? (targets.value.targets || []) : [];
 window.state.subMonitorTargets = subTargets.status === 'fulfilled' ? (subTargets.value.targets || []) : [];
 window.state.hunterMonitorTargets = hunterTargets.status === 'fulfilled' ? (hunterTargets.value.targets || []) : [];
 window.state.monitorChanges = changes.status === 'fulfilled' ? (changes.value.changes || []) : [];
 window.state.portMonitorTargets = portTargets.status === 'fulfilled' ? (portTargets.value.targets || []) : [];
 window.state.portMonitorError = portTargets.status === 'rejected' ? String(portTargets.reason?.message || 'request failed') : '';
 await loadPortMonitorHosts();
 if (window.state.view === 'monitor') renderMonitor();
 }

 // ── Port monitor ──────────────────────────────────────────────────────────
 // Per-target host/port tables are fetched for expanded targets only, and
 // again only when the target's last run changed (the page polls).
 function pmUi() {
 const st = window.state;
 if (!st.portMonitorUi) st.portMonitorUi = { collapsed: {}, showAll: {}, hosts: {} };
 return st.portMonitorUi;
 }

 const PM_HOSTS_SHOWN = 100;

 function pmCacheKey(t) {
 return `${t.runs || 0}:${t.last_run_at || 0}:${t.open_ports || 0}`;
 }

 async function loadPortMonitorHosts(force) {
 const ui = pmUi();
 const targets = window.state.portMonitorTargets || [];
 const live = new Set(targets.map((t) => String(t.id)));
 Object.keys(ui.hosts).forEach((id) => { if (!live.has(id)) delete ui.hosts[id]; });
 await Promise.allSettled(targets.map(async (t) => {
 const id = String(t.id);
 if (ui.collapsed[id] || !(t.runs > 0)) return;
 const key = pmCacheKey(t);
 const cached = ui.hosts[id];
 if (!force && cached && cached.key === key && !cached.error) return;
 try {
 const data = await window.apiFetch(`/api/monitor/port-targets/${encodeURIComponent(id)}/ports`);
 ui.hosts[id] = { key, hosts: data.hosts || [], closed: data.closed_ports || 0 };
 } catch (e) {
 ui.hosts[id] = { key, hosts: [], error: e.message || 'request failed' };
 }
 }));
 }

 async function quickAddPortMonitor() {
 const tEl = document.getElementById('monitor-ports-target-input');
 const intEl = document.getElementById('monitor-ports-interval');
 const topEl = document.getElementById('monitor-ports-top');
 const subsEl = document.getElementById('monitor-ports-subs');
 const stEl = document.getElementById('monitor-ports-autostart');
 if (!tEl) return;
 const target = tEl.value.trim();
 if (!target) {
 window.showToast('error', 'Target required', 'Enter a domain (example.com), a host or an IP.');
 return;
 }
 const interval_seconds = intEl ? (parseInt(intEl.value, 10) || 43200) : 43200;
 const top_ports = topEl ? (topEl.value || '100') : '100';
 const include_subdomains = subsEl ? subsEl.checked : true;
 const start = stEl ? stEl.checked : true;
 try {
 const res = await window.apiPost('/api/monitor/port-targets', { target, interval_seconds, top_ports, include_subdomains, start });
 const name = res && res.target ? res.target.target : target;
 if (res && res.created === false) {
 window.showToast('success', 'Port monitor updated', `${name} was already monitored; its settings are updated.`);
 } else {
 window.showToast('success', 'Port monitor added', start
 ? `${name}: the first scan starts shortly and records the baseline (no alerts for it).`
 : `${name} is saved paused; resume it to start scanning.`);
 }
 tEl.value = '';
 await loadMonitor();
 } catch (e) {
 window.showToast('error', 'Could not add port monitor', e.message);
 }
 }

 async function scanPortMonitor(id) {
 try {
 const res = await window.apiPost(`/api/monitor/port-targets/${encodeURIComponent(id)}/scan`, {});
 window.showToast('success', res && res.queued === false ? 'Already scanning' : 'Scan requested', (res && res.message) || '');
 await loadMonitor();
 } catch (e) {
 window.showToast('error', 'Scan failed', e.message);
 }
 }

 async function pausePortMonitor(id) {
 try {
 await window.apiPost(`/api/monitor/port-targets/${encodeURIComponent(id)}/pause`, {});
 window.showToast('success', 'Port monitor paused', 'Scheduled scans stop; Scan now still works.');
 await loadMonitor();
 } catch (e) {
 window.showToast('error', 'Pause failed', e.message);
 }
 }

 async function resumePortMonitor(id) {
 try {
 await window.apiPost(`/api/monitor/port-targets/${encodeURIComponent(id)}/resume`, {});
 window.showToast('success', 'Port monitor resumed', 'A run that came due while paused starts shortly.');
 await loadMonitor();
 } catch (e) {
 window.showToast('error', 'Resume failed', e.message);
 }
 }

 async function deletePortMonitor(id) {
 const t = (window.state.portMonitorTargets || []).find((x) => String(x.id) === String(id));
 const name = t ? t.target : 'this target';
 if (!await window.uiConfirm(`Stop monitoring the ports of ${name}? Its recorded ports are deleted; the change history stays.`)) return;
 try {
 await window.apiDelete(`/api/monitor/port-targets/${encodeURIComponent(id)}`);
 window.showToast('success', 'Port monitor removed', '');
 await loadMonitor();
 } catch (e) {
 window.showToast('error', 'Delete failed', e.message);
 }
 }

 async function togglePortMonitorHosts(id) {
 const ui = pmUi();
 const key = String(id);
 ui.collapsed[key] = !ui.collapsed[key];
 if (!ui.collapsed[key]) await loadPortMonitorHosts();
 renderPortMonitor();
 }

 function showAllPortMonitorHosts(id) {
 pmUi().showAll[String(id)] = true;
 renderPortMonitor();
 }

 let pmWired = false;
 function wirePortMonitorOnce() {
 if (pmWired || typeof document.getElementById !== 'function') return;
 const view = document.getElementById('view-monitor');
 if (!view || typeof view.addEventListener !== 'function') return;
 pmWired = true;
 view.addEventListener('click', (e) => {
 const btn = e.target && typeof e.target.closest === 'function' ? e.target.closest('[data-pm-action]') : null;
 if (!btn) return;
 const id = btn.getAttribute('data-pm-id');
 const action = btn.getAttribute('data-pm-action');
 if (!id || !/^\d+$/.test(id)) return;
 if (action === 'scan') scanPortMonitor(id);
 else if (action === 'pause') pausePortMonitor(id);
 else if (action === 'resume') resumePortMonitor(id);
 else if (action === 'delete') deletePortMonitor(id);
 else if (action === 'toggle') togglePortMonitorHosts(id);
 else if (action === 'show-all') showAllPortMonitorHosts(id);
 });
 view.addEventListener('keydown', (e) => {
 if (e.key === 'Enter' && e.target && e.target.id === 'monitor-ports-target-input') {
 e.preventDefault();
 quickAddPortMonitor();
 }
 });
 }

 // One port scan over every live host, now.
 async function scanAllPorts() {
 const name = await window.uiPrompt('Scan name (optional)', { okLabel: 'Start scan' });
 if (name === null) return;
 try {
 await window.apiPost('/api/ports/run', { name });
 window.showToast('success', 'Port scan started', 'What it finds is on the Assets page, under Open ports.');
 setTimeout(() => window.navigateTo('scans'), 1200);
 } catch (e) {
 window.showToast('error', 'Could not start the port scan', e.message);
 }
 }

 // Seconds since/until a unix time, as "3h ago" / "in 9h".
 function pmRel(ts, now) {
 if (!ts) return '—';
 const d = Math.round((now || Date.now() / 1000) - ts);
 const span = (s) => {
 s = Math.abs(s);
 if (s < 60) return `${s}s`;
 if (s < 3600) return `${Math.floor(s / 60)}m`;
 if (s < 86400) return `${Math.floor(s / 3600)}h`;
 return `${Math.floor(s / 86400)}d`;
 };
 if (d >= 0) return d < 60 ? 'just now' : `${span(d)} ago`;
 return `in ${span(d)}`;
 }

 function pmWhen(ts) {
 if (!ts) return '—';
 return fmtDate(new Date(ts * 1000).toISOString());
 }

 function pmDuration(s) {
 s = Number(s) || 0;
 if (s < 60) return `${s}s`;
 if (s < 3600) return `${Math.round(s / 60)}m`;
 return `${(s / 3600).toFixed(1)}h`;
 }

 function pmNum(n) {
 const v = Number(n) || 0;
 return typeof v.toLocaleString === 'function' ? v.toLocaleString('en-US') : String(v);
 }

 function pmKindLabel(t) {
 if (t.kind === 'ip') return 'IP';
 if (t.include_subdomains) return t.kind === 'domain' ? 'domain + live subdomains' : 'host + live subdomains';
 return 'single host';
 }

 // Escaped host name that wraps only after a dot, never inside a label.
 function pmHostName(h) {
 return esc(h).replace(/\./g, '.<wbr>');
 }

 function pmChip(p, closed) {
 const svc = p.service ? `<span class="pm-svc">${esc(p.service)}</span>` : '';
 if (closed) {
 const title = `Closed in the latest run (${pmWhen(p.closed_at)}); last open ${pmWhen(p.last_seen)}`;
 return `<span class="pm-chip pm-chip-closed" title="${esc(title)}">${esc(String(p.port))}${svc}</span>`;
 }
 const title = `${p.new ? 'Opened in the latest run. ' : ''}First seen ${pmWhen(p.first_seen)}, last seen ${pmWhen(p.last_seen)}${p.service ? ` · ${p.service} is the usual service on this port` : ''}`;
 const tag = p.new ? '<span class="pm-new-tag">new</span>' : '';
 return `<span class="pm-chip${p.new ? ' pm-chip-new' : ''}" title="${esc(title)}">${esc(String(p.port))}${svc}${tag}</span>`;
 }

 function pmHostsHtml(t) {
 const ui = pmUi();
 const id = String(t.id);
 if (ui.collapsed[id]) return '';
 if (!(t.runs > 0)) {
 return `<div class="pm-empty">${t.scanning
 ? 'The first scan is running. It records what is open now, and later scans report what changed.'
 : 'No completed scan yet. The first one records the baseline; alerts start from the second.'}</div>`;
 }
 const data = ui.hosts[id];
 if (!data) return '<div class="pm-empty">Loading hosts…</div>';
 if (data.error) return `<div class="pm-empty pm-empty-error">Could not load hosts: ${esc(data.error)}</div>`;
 const hosts = data.hosts || [];
 const closedAll = [];
 hosts.forEach((h) => (h.closed || []).forEach((p) => closedAll.push({ host: h.host, p })));
 let html = '';
 if (closedAll.length) {
 html += `<div class="pm-closed"><span class="pm-closed-label">Closed since the last run (${closedAll.length}):</span>${closedAll.slice(0, 40).map(({ host, p }) =>
 `<span class="pm-chip pm-chip-closed" title="${esc(`Closed ${pmWhen(p.closed_at)}`)}">${esc(host)}:${esc(String(p.port))}${p.service ? `<span class="pm-svc">${esc(p.service)}</span>` : ''}</span>`).join('')}${closedAll.length > 40 ? `<span class="pm-svc">+${closedAll.length - 40} more</span>` : ''}</div>`;
 }
 const openHosts = hosts.filter((h) => (h.ports || []).length || (h.closed || []).length);
 if (!openHosts.length) {
 return `${html}<div class="pm-empty">No open ports on the ${pmNum(t.hosts_scanned)} host(s) of the last run.</div>`;
 }
 const showAll = !!ui.showAll[id];
 const shown = showAll ? openHosts : openHosts.slice(0, PM_HOSTS_SHOWN);
 html += `<div class="pm-table-wrap"><table class="data-table pm-table">
 <thead><tr><th>Host</th><th>Open ports</th><th>First seen</th><th>Last seen</th></tr></thead>
 <tbody>${shown.map((h) => {
 const ports = h.ports || [];
 const closed = h.closed || [];
 return `<tr class="${h.new > 0 ? 'pm-row-new' : ''}">
 <td><span class="pm-host">${pmHostName(h.host)}</span>${h.new > 0 ? `<div class="pm-host-sub">${h.new} new</div>` : ''}</td>
 <td><div class="pm-chips">${ports.map((p) => pmChip(p, false)).join('')}${closed.map((p) => pmChip(p, true)).join('')}${!ports.length ? '<span class="pm-svc">no open ports now</span>' : ''}</div></td>
 <td class="pm-time" title="${esc(pmWhen(h.first_seen))}">${ports.length ? pmRel(h.first_seen, t.now) : '—'}</td>
 <td class="pm-time" title="${esc(pmWhen(h.last_seen))}">${ports.length ? pmRel(h.last_seen, t.now) : '—'}</td>
 </tr>`;
 }).join('')}</tbody>
 </table></div>`;
 if (!showAll && openHosts.length > shown.length) {
 html += `<div class="pm-more"><button type="button" class="btn btn-ghost pm-btn" data-pm-action="show-all" data-pm-id="${esc(id)}">Show all ${pmNum(openHosts.length)} hosts</button></div>`;
 }
 return html;
 }

 function pmTargetHtml(t) {
 const ui = pmUi();
 const id = String(t.id);
 const expanded = !ui.collapsed[id];
 const now = t.now || Math.floor(Date.now() / 1000);
 const status = t.is_running
 ? '<span class="badge badge-monitor-on">* running</span>'
 : '<span class="badge badge-monitor-off">paused</span>';
 const activity = t.scanning
 ? '<span class="badge badge-running pm-scanning">scanning</span>'
 : (t.queued ? '<span class="badge badge-starting">queued</span>' : '');
 const btn = (action, label, extra) => `<button type="button" class="btn btn-ghost pm-btn${extra || ''}" data-pm-action="${action}" data-pm-id="${esc(id)}">${label}</button>`;
 const pauseResume = t.is_running ? btn('pause', 'Pause') : btn('resume', 'Resume');
 const scanLabel = t.scanning ? 'Scanning…' : (t.queued ? 'Queued' : 'Scan now');
 const scanBtn = `<button type="button" class="btn btn-ghost pm-btn" data-pm-action="scan" data-pm-id="${esc(id)}"${t.scanning || t.queued ? ' disabled' : ''}>${scanLabel}</button>`;

 const baseline = !(t.runs > 0);
 const delta = [];
 if (!baseline && t.last_opened > 0) delta.push(`<span class="pm-delta-up">+${pmNum(t.last_opened)} opened</span>`);
 if (!baseline && t.last_closed > 0) delta.push(`<span class="pm-delta-down">-${pmNum(t.last_closed)} closed</span>`);
 const portsSub = baseline ? 'baseline pending' : (delta.length ? delta.join(' · ') : 'no change last run');
 let nextRun = pmRel(t.next_run_at, now);
 if (!t.is_running) nextRun = 'paused';
 else if (t.scanning) nextRun = 'now';
 else if (t.next_run_at && t.next_run_at <= now) nextRun = 'due now';
 const stat = (label, value, sub, title) => `<div class="pm-stat"${title ? ` title="${esc(title)}"` : ''}><span class="pm-stat-label">${label}</span><span class="pm-stat-value">${value}</span><span class="pm-stat-sub">${sub}</span></div>`;

 const notes = [];
 if (t.host_cap_hit) {
 notes.push(`<div class="pm-note pm-note-warn">Host cap reached: scanned ${pmNum(t.hosts_scanned)} of ${pmNum(t.hosts_total)} hosts (the target first, then the shortest names A to Z; the rest are not scanned).</div>`);
 }
 if (t.last_error) {
 notes.push(`<div class="pm-note pm-note-error">Last run failed ${esc(pmRel(t.last_error_at, now))}: ${esc(t.last_error)}. Ports are unchanged; retrying ${esc(pmRel(t.next_run_at, now))}.</div>`);
 }

 return `<div class="pm-target" data-pm-target="${esc(id)}">
 <div class="pm-head">
 <div class="pm-title">
 <button type="button" class="pm-expand" data-pm-action="toggle" data-pm-id="${esc(id)}" aria-expanded="${expanded ? 'true' : 'false'}" aria-label="${expanded ? 'Hide' : 'Show'} hosts of ${esc(t.target)}"><svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="9 18 15 12 9 6"/></svg></button>
 <span class="pm-name">${pmHostName(t.target)}</span>
 <span class="pm-kind">${esc(pmKindLabel(t))}</span>
 ${status}
 ${activity}
 </div>
 <div class="pm-actions">${scanBtn}${pauseResume}${btn('delete', 'Delete', ' pm-btn-danger')}</div>
 </div>
 <div class="pm-stats">
 ${stat('Hosts', pmNum(t.hosts_scanned), baseline ? 'not scanned yet' : `${pmNum(t.hosts_with_ports)} with open ports`, t.host_cap_hit ? `${t.hosts_total} candidate hosts, capped at ${t.host_cap}` : '')}
 ${stat('Open ports', baseline ? '—' : pmNum(t.open_ports), portsSub, baseline ? '' : 'Changes found by the last run')}
 ${stat('Last run', esc(pmRel(t.last_run_at, now)), t.last_run_at ? `took ${pmDuration(t.last_duration_sec)} · top ${esc(t.top_ports || '100')} ports` : `top ${esc(t.top_ports || '100')} ports`, pmWhen(t.last_run_at))}
 ${stat('Next run', esc(nextRun), `every ${esc(fmtInterval(t.interval_seconds))}`, t.is_running ? pmWhen(t.next_run_at) : '')}
 </div>
 ${notes.join('')}
 <div class="pm-hosts">${pmHostsHtml(t)}</div>
 </div>`;
 }

 function renderPortMonitor() {
 const box = document.getElementById('monitor-ports-container');
 if (!box) return;
 wirePortMonitorOnce();
 const targets = window.state.portMonitorTargets || [];
 const filtered = targets.filter((t) => monitorMatchesSearch(t.target || ''));
 { const c = targetsChip(targets); setAccChip('monitor-ports-chip', c.text, c.on); }
 if (!filtered.length) {
 if (targets.length) {
 box.innerHTML = '<div style="padding:16px;text-align:center;color:var(--text-muted);font-size:13px">No port monitors match the search</div>';
 } else {
 box.innerHTML = window.state.portMonitorError
 ? window.emptyState('!', 'Could not load port monitors', window.state.portMonitorError)
 : window.emptyState('', 'No port monitors yet', 'Add a domain, host or IP above to watch its open ports.');
 }
 return;
 }
 box.innerHTML = `<div class="pm-list">${filtered.map((t) => pmTargetHtml(t)).join('')}</div>`;
 }

 function syncMonitorUrlPatternVisibility() {
 const strat = document.getElementById('monitor-url-strategy');
 const wrap = document.getElementById('monitor-url-pattern-wrap');
 if (!strat || !wrap) return;
 wrap.style.display = strat.value === 'regex' ? 'block' : 'none';
 }

 async function quickAddUrlMonitor() {
 const urlEl = document.getElementById('monitor-url-input');
 const stratEl = document.getElementById('monitor-url-strategy');
 const patEl = document.getElementById('monitor-url-pattern');
 const startEl = document.getElementById('monitor-url-autostart');
 if (!urlEl) return;
 const rawUrl = urlEl.value.trim();
 if (!rawUrl) {
 window.showToast('error', 'URL required', 'Enter a page to watch for changes.');
 return;
 }
 const strategy = stratEl ? stratEl.value : 'hash';
 const pattern = patEl ? patEl.value.trim() : '';
 const start = startEl ? startEl.checked : true;
 try {
 await window.apiPost('/api/monitor/url-targets', {
 url: rawUrl,
 strategy,
 pattern: strategy === 'regex' ? pattern : '',
 start,
 });
 window.showToast('success', 'URL monitor added', start ? 'The URL worker is checking in the background.' : 'Saved; enable from CLI with monitor updates start if needed.');
 urlEl.value = '';
 await loadMonitor();
 window.loadStats();
 } catch (e) {
 window.showToast('error', 'Could not add URL monitor', e.message);
 }
 }

 async function quickAddSubdomainMonitor() {
 const dEl = document.getElementById('monitor-sub-domain-input');
 const intEl = document.getElementById('monitor-sub-interval');
 const thEl = document.getElementById('monitor-sub-threads');
 const cnEl = document.getElementById('monitor-sub-checknew');
 const jsEl = document.getElementById('monitor-sub-monitorjs');
 const stEl = document.getElementById('monitor-sub-autostart');
 if (!dEl) return;
 const domain = dEl.value.trim().toLowerCase();
 if (!domain) {
 window.showToast('error', 'Domain required', 'Enter a root domain (e.g. example.com).');
 return;
 }
 const interval_seconds = intEl ? Math.max(60, parseInt(intEl.value, 10) || 86400) : 86400;
 const threads = thEl ? Math.min(500, Math.max(1, parseInt(thEl.value, 10) || 100)) : 100;
 const check_new = cnEl ? cnEl.checked : true;
 const monitor_js = jsEl ? jsEl.checked : false;
 const start = stEl ? stEl.checked : true;
 try {
 await window.apiPost('/api/monitor/subdomain-targets', {
 domain,
 interval_seconds,
 threads,
 check_new,
 monitor_js,
 start,
 });
 window.showToast('success', 'Subdomain monitor added', start ? 'The subdomain monitor daemon will run on your interval.' : 'Saved; start from CLI when ready.');
 dEl.value = '';
 await loadMonitor();
 window.loadStats();
 } catch (e) {
 window.showToast('error', 'Could not add subdomain monitor', e.message);
 }
 }

 async function quickAddHunterMonitor() {
 const uEl = document.getElementById('monitor-hunter-username-input');
 const intEl = document.getElementById('monitor-hunter-interval');
 const stEl = document.getElementById('monitor-hunter-autostart');
 if (!uEl) return;
 const username = uEl.value.trim().replace(/^@/, '');
 if (!username) {
 window.showToast('error', 'Username required', 'Enter a HackerOne username (e.g. 0x88).');
 return;
 }
 const interval_seconds = intEl ? Math.max(60, parseInt(intEl.value, 10) || 3600) : 3600;
 const start = stEl ? stEl.checked : true;
 try {
 await window.apiPost('/api/monitor/hunter-targets', {
 username,
 interval_seconds,
 start,
 });
 window.showToast('success', 'Hunter monitor added', start ? 'Watching for new resolved reports and reputation gains.' : 'Saved; resume when ready.');
 uEl.value = '';
 await loadMonitor();
 window.loadStats();
 } catch (e) {
 window.showToast('error', 'Could not add hunter monitor', e.message);
 }
 }

 async function pauseHunterMonitor(id) {
 try {
 await window.apiPost(`/api/monitor/hunter-targets/${encodeURIComponent(id)}/pause`, {});
 window.showToast('success', 'Hunter monitor paused', '');
 await loadMonitor();
 window.loadStats();
 } catch (e) {
 window.showToast('error', 'Pause failed', e.message);
 }
 }

 async function resumeHunterMonitor(id) {
 try {
 await window.apiPost(`/api/monitor/hunter-targets/${encodeURIComponent(id)}/resume`, {});
 window.showToast('success', 'Hunter monitor resumed', '');
 await loadMonitor();
 window.loadStats();
 } catch (e) {
 window.showToast('error', 'Resume failed', e.message);
 }
 }

 async function deleteHunterMonitor(id) {
 if (!await window.uiConfirm('Remove this hunter monitor?')) return;
 try {
 await window.apiDelete(`/api/monitor/hunter-targets/${encodeURIComponent(id)}`);
 window.showToast('success', 'Monitor removed', '');
 await loadMonitor();
 window.loadStats();
 } catch (e) {
 window.showToast('error', 'Delete failed', e.message);
 }
 }

 async function runMonitorAISuggest() {
 const inp = document.getElementById('monitor-ai-domain');
 const btn = document.getElementById('monitor-ai-suggest-btn');
 const meta = document.getElementById('monitor-ai-suggest-meta');
 const box = document.getElementById('monitor-ai-suggest-results');
 if (!inp) return;
 const domain = inp.value.trim();
 if (!domain) {
 window.showToast('error', 'Domain required', 'e.g. example.com');
 return;
 }
 if (btn) btn.disabled = true;
 if (meta) {
 meta.style.display = 'block';
 meta.textContent = 'Probing common release/changelog paths (may take up to a minute)…';
 }
 if (box) {
 box.style.display = 'none';
 box.innerHTML = '';
 }
 try {
 const res = await window.apiPost('/api/monitor/suggest-from-domain', { domain });
 window.state._monitorSuggestCache = res;
 if (meta) {
 const mode = res.ai ? 'AI-ranked' : 'Heuristic ranking (add an AI provider key in Settings AI Providers for AI ranking)';
 meta.textContent = `${mode} · ${res.candidates_probed || 0} HTML pages found`;
 }
 renderMonitorAISuggestResults(res);
 } catch (e) {
 if (meta) meta.textContent = '';
 window.showToast('error', 'Suggest failed', e.message);
 } finally {
 if (btn) btn.disabled = false;
 }
 }

 function renderMonitorAISuggestResults(res) {
 const box = document.getElementById('monitor-ai-suggest-results');
 if (!box) return;
 const rows = res.suggestions || [];
 if (!rows.length) {
 box.style.display = 'block';
 box.innerHTML = '<div class="empty-state" style="padding:12px"><div class="empty-title">No pages found</div><div style="font-size:12px;color:var(--text-muted)">Try another domain or add a URL manually above.</div></div>';
 return;
 }
 let html = '<table class="data-table"><thead><tr><th style="width:36px"></th><th>URL</th><th>Score</th><th>Strategy</th><th>Reason</th></tr></thead><tbody>';
 rows.forEach((r, i) => {
 const url = r.URL || r.url || '';
 const strat = (r.Strategy || r.strategy || 'hash').toLowerCase();
 const score = r.Score ?? r.score ?? 0;
 const reason = r.Reason || r.reason || '';
 const title = r.Title || r.title || '';
 html += `<tr data-index="${i}">
 <td><input type="checkbox" class="monitor-suggest-cb" data-url="${esc(url)}" data-strategy="${esc(strat)}" checked /></td>
 <td><span style="font-size:12px;color:var(--accent-cyan)">${esc(url)}</span>${title ? `<div style="font-size:11px;color:var(--text-muted)">${esc(title)}</div>` : ''}</td>
 <td>${esc(String(score))}</td>
 <td><span class="scan-type">${esc(strat)}</span></td>
 <td style="font-size:11px;color:var(--text-muted)">${esc(reason).slice(0, 200)}</td>
 </tr>`;
 });
 html += '</tbody></table>';
 html += '<div style="margin-top:12px"><button type="button" class="btn btn-primary" onclick="window.MonitorPage.addSelectedMonitorSuggestions()">Add selected as monitors</button></div>';
 box.innerHTML = html;
 box.style.display = 'block';
 }

 async function addSelectedMonitorSuggestions() {
 const cbs = Array.from(document.querySelectorAll('.monitor-suggest-cb:checked'));
 if (!cbs.length) {
 window.showToast('error', 'None selected', 'Check at least one URL.');
 return;
 }
 let ok = 0;
 for (const cb of cbs) {
 const url = cb.getAttribute('data-url');
 const strategy = cb.getAttribute('data-strategy') || 'hash';
 try {
 await window.apiPost('/api/monitor/url-targets', {
 url,
 strategy,
 pattern: '',
 start: true,
 });
 ok++;
 } catch (e) {
 window.showToast('error', 'Add failed', `${url}: ${e.message}`);
 return;
 }
 }
 window.showToast('success', 'Monitors added', `${ok} URL monitor(s) started.`);
 const resBox = document.getElementById('monitor-ai-suggest-results');
 if (resBox) resBox.style.display = 'none';
 const meta = document.getElementById('monitor-ai-suggest-meta');
 if (meta) meta.style.display = 'none';
 await loadMonitor();
 window.loadStats();
 }

 async function pauseUrlMonitor(id) {
 try {
 await window.apiPost(`/api/monitor/url-targets/${encodeURIComponent(id)}/pause`, {});
 window.showToast('success', 'Monitor paused', 'URL checks are stopped for this target.');
 await loadMonitor();
 window.loadStats();
 } catch (e) {
 window.showToast('error', 'Pause failed', e.message);
 }
 }

 async function resumeUrlMonitor(id) {
 try {
 await window.apiPost(`/api/monitor/url-targets/${encodeURIComponent(id)}/resume`, {});
 window.showToast('success', 'Monitor resumed', 'The URL worker will pick this target up.');
 await loadMonitor();
 window.loadStats();
 } catch (e) {
 window.showToast('error', 'Resume failed', e.message);
 }
 }

 async function deleteUrlMonitor(id) {
 if (!await window.uiConfirm('Remove this URL monitor? It will be deleted from the database.')) return;
 try {
 await window.apiDelete(`/api/monitor/url-targets/${encodeURIComponent(id)}`);
 window.showToast('success', 'Monitor removed', '');
 await loadMonitor();
 window.loadStats();
 } catch (e) {
 window.showToast('error', 'Delete failed', e.message);
 }
 }

 async function pauseSubdomainMonitor(id) {
 try {
 await window.apiPost(`/api/monitor/subdomain-targets/${encodeURIComponent(id)}/pause`, {});
 window.showToast('success', 'Subdomain monitor paused', '');
 await loadMonitor();
 window.loadStats();
 } catch (e) {
 window.showToast('error', 'Pause failed', e.message);
 }
 }

 async function resumeSubdomainMonitor(id) {
 try {
 await window.apiPost(`/api/monitor/subdomain-targets/${encodeURIComponent(id)}/resume`, {});
 window.showToast('success', 'Subdomain monitor resumed', '');
 await loadMonitor();
 window.loadStats();
 } catch (e) {
 window.showToast('error', 'Resume failed', e.message);
 }
 }

 async function deleteSubdomainMonitor(id) {
 if (!await window.uiConfirm('Remove this subdomain monitor?')) return;
 try {
 await window.apiDelete(`/api/monitor/subdomain-targets/${encodeURIComponent(id)}`);
 window.showToast('success', 'Monitor removed', '');
 await loadMonitor();
 window.loadStats();
 } catch (e) {
 window.showToast('error', 'Delete failed', e.message);
 }
 }

 async function clearMonitorChangeHistory() {
 if (!await window.uiConfirm('Clear all monitor change history? URL monitor “Changes” counters reset to 0. This cannot be undone.')) return;
 try {
 await window.apiDelete('/api/monitor/changes');
 window.showToast('success', 'History cleared', '');
 await loadMonitor();
 window.loadStats();
 } catch (e) {
 window.showToast('error', 'Clear failed', e.message);
 }
 }

 function formatMonitorDetailPreview(detail) {
 if (!detail || typeof detail !== 'string') return '';
 try {
 const o = JSON.parse(detail);
 if (o.strategy === 'regex') {
 const om = String(o.old_match ?? '');
 const nm = String(o.new_match ?? '');
 return `regex: "${om.slice(0, 60)}${om.length > 60 ? '…' : ''}" "${nm.slice(0, 60)}${nm.length > 60 ? '…' : ''}"`;
 }
 if (o.old_hash && o.new_hash) {
 return `hash: ${String(o.old_hash).slice(0, 10)}… ${String(o.new_hash).slice(0, 10)}…`;
 }
 if (o.endpoint) {
 const src = o.source_js ? ` (in ${String(o.source_js).slice(0, 80)})` : '';
 return `${String(o.endpoint).slice(0, 120)}${src}`;
 }
 if (o.port && o.host) {
 const svc = o.service ? ` (${o.service})` : '';
 return `port ${o.port}${svc}${o.target && o.target !== o.host ? ` · monitor ${o.target}` : ''}`;
 }
 if (Array.isArray(o.assets)) {
 const head = o.assets.slice(0, 5).join(', ');
 const more = o.assets.length > 5 ? ` +${o.assets.length - 5} more` : '';
 const prog = o.name || o.program || '';
 return `${prog ? prog + ': ' : ''}${head}${more}`;
 }
 } catch (e) { /* use raw */ }
 return detail;
 }

 // ── Collapsible panels ────────────────────────────────────────────────────
 // Open/closed state is remembered per section so the page comes back the way
 // the user left it. Keys are the data-acc values in index.html.
 const ACC_KEY = 'autoar.monitor.acc';

 function accLoad() {
 try { return JSON.parse(localStorage.getItem(ACC_KEY) || '{}'); } catch (e) { return {}; }
 }
 function accSave(state) {
 try { localStorage.setItem(ACC_KEY, JSON.stringify(state)); } catch (e) { /* storage may be unavailable */ }
 }

 function setAccOpen(toggle, open) {
 const panel = document.getElementById(toggle.getAttribute('aria-controls'));
 if (!panel) return;
 toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
 panel.classList.toggle('open', open);
 const head = toggle.closest('.card-header');
 if (head) head.classList.toggle('collapsed', !open);
 }

 let accWired = false;
 function wireMonitorAccordionsOnce() {
 if (accWired) return;
 const view = document.getElementById('view-monitor');
 if (!view) return;
 accWired = true;

 const saved = accLoad();
 view.querySelectorAll('.acc-toggle[data-acc]').forEach((t) => {
 const key = t.getAttribute('data-acc');
 // Fall back to whatever the markup declares when nothing is stored yet.
 const open = Object.prototype.hasOwnProperty.call(saved, key)
 ? !!saved[key]
 : t.getAttribute('aria-expanded') === 'true';
 setAccOpen(t, open);
 });

 view.addEventListener('click', (e) => {
 const t = e.target.closest('.acc-toggle[data-acc]');
 if (!t || !view.contains(t)) return;
 const open = t.getAttribute('aria-expanded') !== 'true';
 setAccOpen(t, open);
 const state = accLoad();
 state[t.getAttribute('data-acc')] = open;
 accSave(state);
 });
 }

 function setAccChip(id, text, on) {
 const el = document.getElementById(id);
 if (!el) return;
 el.textContent = text;
 el.classList.toggle('on', !!on);
 }

 // Summary shown in the header so a collapsed panel still tells you the state.
 function targetsChip(list) {
 if (!list || !list.length) return { text: 'none', on: false };
 const running = list.filter(t => !!(t.IsRunning ?? t.is_running)).length;
 return { text: `${running}/${list.length} running`, on: running > 0 };
 }

 function monitorUi() {
 if (!window.state.monitorFilterUi) window.state.monitorFilterUi = { search: '', typeFilter: 'all' };
 return window.state.monitorFilterUi;
 }

 function renderMonitorToolbar() {
 const tb = document.getElementById('monitor-toolbar');
 if (!tb) return;
 const mUI = monitorUi();
 tb.innerHTML = `<div class="scans-toolbar">
 <div class="scans-toolbar-search">
 <span class="scans-toolbar-search-icon"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="display:block"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.35-4.35"/></svg></span>
 <input type="text" id="monitor-search-input" class="search-input" placeholder="Search targets…" value="${esc(mUI.search)}" autocomplete="off" />
 </div>
 <select id="monitor-type-filter" class="input scans-toolbar-select">
 <option value="all"${mUI.typeFilter === 'all' ? ' selected' : ''}>All Types</option>
 <option value="url"${mUI.typeFilter === 'url' ? ' selected' : ''}>URL</option>
 <option value="subdomain"${mUI.typeFilter === 'subdomain' ? ' selected' : ''}>Subdomain</option>
 <option value="port"${mUI.typeFilter === 'port' ? ' selected' : ''}>Port</option>
 <option value="hunter"${mUI.typeFilter === 'hunter' ? ' selected' : ''}>Hunter</option>
 <option value="changes"${mUI.typeFilter === 'changes' ? ' selected' : ''}>Changes</option>
 </select>
 </div>`;
 const searchIn = tb.querySelector('#monitor-search-input');
 if (searchIn) searchIn.oninput = (e) => {
 const pos = e.target.selectionStart;
 monitorUi().search = e.target.value;
 renderMonitor();
 const inp = document.getElementById('monitor-search-input');
 if (inp) { inp.focus(); inp.setSelectionRange(pos, pos); }
 };
 const typeSel = tb.querySelector('#monitor-type-filter');
 if (typeSel) typeSel.onchange = (e) => { monitorUi().typeFilter = e.target.value; renderMonitor(); };
 }

 function monitorMatchesSearch(text) {
 const q = monitorUi().search.toLowerCase();
 if (!q) return true;
 return (text || '').toLowerCase().includes(q);
 }

 function monitorSectionVisible(section) {
 const f = monitorUi().typeFilter;
 return f === 'all' || f === section;
 }

 function renderMonitor() {
 wireMonitorAccordionsOnce();
 renderMonitorToolbar();

 const urlContainer = document.getElementById('monitor-url-container');
 const subContainer = document.getElementById('monitor-sub-container');
 const hunterContainer = document.getElementById('monitor-hunter-container');
 const feedContainer = document.getElementById('monitor-changes-feed');
 if (!urlContainer || !subContainer || !hunterContainer || !feedContainer) return;

 // Show/hide accordion cards based on type filter.
 const sectionMap = { url: 'acc-panel-url', subdomain: 'acc-panel-sub', port: 'acc-panel-ports', hunter: 'acc-panel-hunter', changes: 'acc-panel-changes' };
 Object.entries(sectionMap).forEach(([key, panelId]) => {
 const panel = document.getElementById(panelId);
 if (panel) {
 const card = panel.closest('.card');
 if (card) card.style.display = monitorSectionVisible(key) ? '' : 'none';
 }
 });

 if (typeof document.querySelectorAll === 'function') {
 document.querySelectorAll('#view-monitor .monitor-quick-launch, #view-monitor .monitor-ai-suggest, #monitor-clear-history-btn')
 .forEach((el) => { el.style.display = ''; });
 }
 const rowActions = (pauseResume, del) => (`${pauseResume}\n ${del}`);

 const targets = window.state.monitorTargets;
 const filteredTargets = targets.filter((t) => monitorMatchesSearch(t.URL || t.url || ''));
 { const c = targetsChip(targets); setAccChip('monitor-url-chip', c.text, c.on); }
 if (!filteredTargets.length) {
 urlContainer.innerHTML = targets.length
 ? '<div style="padding:16px;text-align:center;color:var(--text-muted);font-size:13px">No URL monitors match the search</div>'
 : window.emptyState('', 'No URL monitors yet', 'Use Quick launch above, or CLI: autoar monitor updates add -u <url>');
 } else {
 urlContainer.innerHTML = `<table class="data-table">
 <thead><tr><th>URL</th><th>Strategy</th><th>Status</th><th>Changes</th><th>Last Run</th><th>Actions</th></tr></thead>
 <tbody>${filteredTargets.map((t) => {
 const id = t.ID ?? t.id;
 const running = !!(t.IsRunning || t.is_running);
 const pauseResume = running
 ? `<button type="button" class="btn btn-ghost" style="font-size:11px;padding:4px 10px" onclick="window.MonitorPage.pauseUrlMonitor(${id})">Pause</button>`
 : `<button type="button" class="btn btn-ghost" style="font-size:11px;padding:4px 10px" onclick="window.MonitorPage.resumeUrlMonitor(${id})">Resume</button>`;
 return `<tr>
 <td><span style="font-family:'JetBrains Mono',monospace;font-size:12px;color:var(--accent-cyan)">${esc(t.URL || t.url || '')}</span></td>
 <td><span class="scan-type">${esc(t.Strategy || t.strategy || 'hash')}</span></td>
 <td>${running
 ? `<span class="badge badge-monitor-on">* running</span>`
 : `<span class="badge badge-monitor-off">stopped</span>`}</td>
 <td style="font-size:12px;color:var(--text-muted)">${t.ChangeCount || t.change_count || 0}</td>
 <td style="font-size:11px;color:var(--text-muted)">${fmtDate(t.LastRunAt || t.last_run_at)}</td>
 <td style="white-space:nowrap">${rowActions(pauseResume, `<button type="button" class="btn btn-ghost" style="font-size:11px;padding:4px 10px;margin-left:4px;color:var(--danger,#f87171)" onclick="window.MonitorPage.deleteUrlMonitor(${id})">Delete</button>`)}</td>
 </tr>`;
 }).join('')}</tbody>
 </table>`;
 }

 const subTargets = window.state.subMonitorTargets;
 const filteredSubTargets = subTargets.filter((t) => monitorMatchesSearch(t.Domain || t.domain || ''));
 { const c = targetsChip(subTargets); setAccChip('monitor-sub-chip', c.text, c.on); }
 if (!filteredSubTargets.length) {
 subContainer.innerHTML = subTargets.length
 ? '<div style="padding:16px;text-align:center;color:var(--text-muted);font-size:13px">No subdomain monitors match the search</div>'
 : window.emptyState('', 'No subdomain monitors yet', 'Use Quick launch above, or CLI: autoar monitor subdomains manage add -d <domain>');
 } else {
 subContainer.innerHTML = `<table class="data-table">
 <thead><tr><th>Domain</th><th>Interval</th><th>Status</th><th>Last Run</th><th>Actions</th></tr></thead>
 <tbody>${filteredSubTargets.map((t) => {
 const id = t.ID ?? t.id;
 const running = !!(t.IsRunning || t.is_running);
 const pauseResume = running
 ? `<button type="button" class="btn btn-ghost" style="font-size:11px;padding:4px 10px" onclick="window.MonitorPage.pauseSubdomainMonitor(${id})">Pause</button>`
 : `<button type="button" class="btn btn-ghost" style="font-size:11px;padding:4px 10px" onclick="window.MonitorPage.resumeSubdomainMonitor(${id})">Resume</button>`;
 return `<tr>
 <td><span style="font-family:'JetBrains Mono',monospace;font-size:12px;color:var(--accent-purple)">${esc(t.Domain || t.domain || '')}</span></td>
 <td style="font-size:12px;color:var(--text-muted)">${fmtInterval(t.Interval || t.interval)}</td>
 <td>${running
 ? `<span class="badge badge-monitor-on">* running</span>`
 : `<span class="badge badge-monitor-off">stopped</span>`}</td>
 <td style="font-size:11px;color:var(--text-muted)">${fmtDate(t.LastRunAt || t.last_run_at)}</td>
 <td style="white-space:nowrap">${rowActions(pauseResume, `<button type="button" class="btn btn-ghost" style="font-size:11px;padding:4px 10px;margin-left:4px;color:var(--danger,#f87171)" onclick="window.MonitorPage.deleteSubdomainMonitor(${id})">Delete</button>`)}</td>
 </tr>`;
 }).join('')}</tbody>
 </table>`;
 }

 renderPortMonitor();

 const hunterTargets = window.state.hunterMonitorTargets;
 const filteredHunterTargets = hunterTargets.filter((t) => monitorMatchesSearch(t.Username || t.username || ''));
 { const c = targetsChip(hunterTargets); setAccChip('monitor-hunter-chip', c.text, c.on); }
 if (!filteredHunterTargets.length) {
 hunterContainer.innerHTML = hunterTargets.length
 ? '<div style="padding:16px;text-align:center;color:var(--text-muted);font-size:13px">No hunter monitors match the search</div>'
 : window.emptyState('', 'No hunters tracked yet', 'Add a HackerOne username above to get notified of new resolved reports or reputation gains.');
 } else {
 hunterContainer.innerHTML = `<table class="data-table">
 <thead><tr><th>Username</th><th>Reputation</th><th>Rank</th><th>Signal</th><th>Status</th><th>Last Checked</th><th>Actions</th></tr></thead>
 <tbody>${filteredHunterTargets.map((t) => {
 const id = t.ID ?? t.id;
 const username = t.Username || t.username || '';
 const reputation = t.LastReputation ?? t.last_reputation;
 const rank = t.LastRank ?? t.last_rank;
 const signal = t.LastSignal ?? t.last_signal;
 const running = !!(t.IsRunning ?? t.is_running);
 const pauseResume = running
 ? `<button type="button" class="btn btn-ghost" style="font-size:11px;padding:4px 10px" onclick="window.MonitorPage.pauseHunterMonitor(${id})">Pause</button>`
 : `<button type="button" class="btn btn-ghost" style="font-size:11px;padding:4px 10px" onclick="window.MonitorPage.resumeHunterMonitor(${id})">Resume</button>`;
 return `<tr>
 <td><a href="https://hackerone.com/${encodeURIComponent(username)}" target="_blank" rel="noopener" style="font-family:'JetBrains Mono',monospace;font-size:12px;color:var(--accent-cyan);text-decoration:none">@${esc(username)}</a></td>
 <td style="font-size:12px;color:var(--text-muted)">${reputation != null ? Math.round(reputation) : '—'}</td>
 <td style="font-size:12px;color:var(--text-muted)">${rank != null ? '#' + Math.round(rank) : '—'}</td>
 <td style="font-size:12px;color:var(--text-muted)">${signal != null ? signal : '—'}</td>
 <td>${running
 ? `<span class="badge badge-monitor-on">* running</span>`
 : `<span class="badge badge-monitor-off">stopped</span>`}</td>
 <td style="font-size:11px;color:var(--text-muted)">${fmtDate(t.LastRunAt || t.last_run_at)}</td>
 <td style="white-space:nowrap">${rowActions(pauseResume, `<button type="button" class="btn btn-ghost" style="font-size:11px;padding:4px 10px;margin-left:4px;color:var(--danger,#f87171)" onclick="window.MonitorPage.deleteHunterMonitor(${id})">Delete</button>`)}</td>
 </tr>`;
 }).join('')}</tbody>
 </table>`;
 }

 const changes = window.state.monitorChanges;
 const filteredChanges = changes.filter((c) => monitorMatchesSearch(c.Domain || c.domain || ''));
 setAccChip('monitor-changes-chip', changes.length ? `${changes.length} recent` : 'none', changes.length > 0);
 if (!filteredChanges.length) {
 feedContainer.innerHTML = changes.length
 ? '<div style="padding:16px;text-align:center;color:var(--text-muted);font-size:13px">No changes match the search</div>'
 : window.emptyState('', 'No changes recorded', 'Changes will appear here once monitors run.');
 } else {
 feedContainer.innerHTML = filteredChanges.map(c => changeItemHtml(c)).join('');
 }
 }

 function changeItemHtml(c) {
 const ctype = c.ChangeType || c.change_type || '';
 const domain = c.Domain || c.domain || '';
 const detail = c.Detail || c.detail || '';
 const at = c.DetectedAt || c.detected_at || '';
 const detailPreview = formatMonitorDetailPreview(detail);
 const iconMap = {
 new_subdomain: '', became_live: '', became_dead: '',
 content_changed: '', status_changed: '', new_js_endpoint: '', new_program_asset: '',
 port_opened: '', port_closed: '',
 };
 return `<div class="change-item">
 <div class="change-dot ${esc(ctype)}"></div>
 <div class="change-body">
 <div class="change-title">${iconMap[ctype] || ''} ${esc(humanChangeType(ctype))}</div>
 <div class="change-detail">${esc(domain)}${detailPreview ? `: ${esc(detailPreview).slice(0, 200)}` : ''}</div>
 </div>
 <div class="change-time">${timeAgo(at)}</div>
 </div>`;
 }

 window.MonitorPage = {
 loadMonitor,
 syncMonitorUrlPatternVisibility,
 quickAddUrlMonitor,
 quickAddSubdomainMonitor,
 runMonitorAISuggest,
 renderMonitorAISuggestResults,
 addSelectedMonitorSuggestions,
 pauseUrlMonitor,
 resumeUrlMonitor,
 deleteUrlMonitor,
 pauseSubdomainMonitor,
 resumeSubdomainMonitor,
 deleteSubdomainMonitor,
 quickAddHunterMonitor,
 pauseHunterMonitor,
 resumeHunterMonitor,
 deleteHunterMonitor,
 quickAddPortMonitor,
 scanAllPorts,
 scanPortMonitor,
 pausePortMonitor,
 resumePortMonitor,
 deletePortMonitor,
 togglePortMonitorHosts,
 renderPortMonitor,
 clearMonitorChangeHistory,
 renderMonitor,
 };
})();
