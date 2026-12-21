(() => {
 const esc = (v) =>
 window.esc ? window.esc(v) : String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

 const ROW_LIMIT = 1000;
 const PAGE_SIZES = [25, 50, 100];

 let portsState = { hosts: [], total: 0, page: 1, perPage: 50 };

 const ago = (ts) => {
 if (!ts) return '—';
 const d = Date.now() / 1000 - ts;
 if (d < 3600) return Math.max(1, Math.round(d / 60)) + 'm ago';
 if (d < 86400) return Math.round(d / 3600) + 'h ago';
 return Math.round(d / 86400) + 'd ago';
 };

 function groupByHost(rows) {
 const byHost = new Map();
 for (const p of rows) {
 let h = byHost.get(p.host);
 if (!h) {
 h = { host: p.host, ports: [], first_seen: p.first_seen || 0, last_seen: p.last_seen || 0 };
 byHost.set(p.host, h);
 }
 h.ports.push(p);
 if (p.first_seen && (!h.first_seen || p.first_seen < h.first_seen)) h.first_seen = p.first_seen;
 if ((p.last_seen || 0) > h.last_seen) h.last_seen = p.last_seen;
 }
 const hosts = [...byHost.values()];
 hosts.forEach((h) => h.ports.sort((a, b) => a.port - b.port));
 hosts.sort((a, b) => b.ports.length - a.ports.length || (a.host < b.host ? -1 : a.host > b.host ? 1 : 0));
 return hosts;
 }

 function chip(p) {
 const proto = p.protocol && p.protocol !== 'tcp' ? `/${esc(p.protocol)}` : '';
 const svc = p.service ? `<span class="pm-svc">${esc(p.service)}</span>` : '';
 const title = `First seen ${ago(p.first_seen)}, last seen ${ago(p.last_seen)}`;
 return `<span class="pm-chip" title="${esc(title)}">${esc(String(p.port))}${proto}${svc}</span>`;
 }

 function pagerHTML() {
 const { hosts, total, page, perPage } = portsState;
 const pages = Math.max(1, Math.ceil(hosts.length / perPage));
 const cur = Math.min(page, pages);
 const from = hosts.length ? (cur - 1) * perPage + 1 : 0;
 const to = Math.min(cur * perPage, hosts.length);
 const sizeSel = `<label class="fx-pagesize">Per page <select data-ports-pagesize aria-label="Hosts per page">${PAGE_SIZES.map((n) => `<option value="${n}"${n === perPage ? ' selected' : ''}>${n}</option>`).join('')}</select></label>`;
 if (pages <= 1) return `<span class="fx-pagecount">${hosts.length} host${hosts.length === 1 ? '' : 's'} (${total} port${total === 1 ? '' : 's'})</span>${sizeSel}`;
 const nums = [];
 for (let p = 1; p <= pages; p++) {
 if (p === 1 || p === pages || Math.abs(p - cur) <= 2) nums.push(p);
 else if (nums[nums.length - 1] !== '…') nums.push('…');
 }
 const btn = (p, label, extra = '') => `<button type="button" class="btn btn-ghost fx-pg" data-ports-goto="${p}"${extra}>${label}</button>`;
 return `<span class="fx-pagecount">${from}–${to} of ${hosts.length} hosts (${total} ports)</span>
 <nav class="fx-pages" aria-label="Ports pages">
 ${btn(cur - 1, '‹ Prev', cur <= 1 ? ' disabled' : '')}
 ${nums.map((p) => (p === '…' ? '<span class="fx-pg-gap">…</span>' : btn(p, String(p), p === cur ? ' aria-current="page" disabled' : ''))).join('')}
 ${btn(cur + 1, 'Next ›', cur >= pages ? ' disabled' : '')}
 </nav>${sizeSel}`;
 }

 function renderPage() {
 const box = document.getElementById('ports-rows');
 const pager = document.getElementById('ports-pager');
 if (!box) return;
 const { hosts, page, perPage } = portsState;
 const pages = Math.max(1, Math.ceil(hosts.length / perPage));
 portsState.page = Math.min(Math.max(1, page), pages);
 const start = (portsState.page - 1) * perPage;
 const slice = hosts.slice(start, start + perPage);
 if (!slice.length) {
 box.innerHTML = '<tr><td colspan="4" style="color:var(--text-muted)">No ports match.</td></tr>';
 } else {
 box.innerHTML = slice.map((h) => `<tr>
 <td style="font-family:'JetBrains Mono',monospace;font-size:12px;color:var(--accent-cyan);overflow-wrap:anywhere">${esc(h.host)}</td>
 <td><div class="pm-chips">${h.ports.map(chip).join('')}</div></td>
 <td style="font-size:12px;color:var(--text-secondary);white-space:nowrap">${ago(h.first_seen)}</td>
 <td style="font-size:12px;color:var(--text-secondary);white-space:nowrap">${ago(h.last_seen)}</td>
 </tr>`).join('');
 }
 if (pager) {
 pager.innerHTML = pagerHTML();
 pager.querySelectorAll('[data-ports-goto]').forEach((b) => {
 b.addEventListener('click', () => { portsState.page = Number(b.dataset.portsGoto); renderPage(); });
 });
 const sel = pager.querySelector('[data-ports-pagesize]');
 if (sel) sel.addEventListener('change', () => { portsState.perPage = Number(sel.value); portsState.page = 1; renderPage(); });
 }
 }

 async function loadPortsSurface() {
 const box = document.getElementById('ports-rows');
 if (!box) return;
 const host = (document.getElementById('ports-host-filter')?.value || '').trim();
 const port = (document.getElementById('ports-port-filter')?.value || '').trim();
 const params = new URLSearchParams({ limit: String(ROW_LIMIT) });
 if (host) params.set('host', host);
 if (port) params.set('port', port);
 let data;
 try {
 data = await window.apiFetch('/api/ports?' + params.toString());
 } catch (e) {
 box.innerHTML = `<tr><td colspan="4" style="color:var(--accent-red)">Load failed: ${esc(e.message)}</td></tr>`;
 return;
 }
 const rows = data.ports || [];
 const total = Number(data.total ?? 0);
 const hosts = groupByHost(rows);
 portsState.hosts = hosts;
 portsState.total = total;
 portsState.page = 1;
 const countEl = document.getElementById('ports-count');
 if (countEl) countEl.textContent = String(total);
 const noteEl = document.getElementById('ports-note');
 if (noteEl) {
 noteEl.textContent = total > rows.length
 ? `Showing the ${rows.length} most recently seen ports, on ${hosts.length} host(s). Filter by host or port to see the rest.`
 : (hosts.length ? `${hosts.length} host(s).` : '');
 }
 renderPage();
 }

 async function startPortSurfaceScan() {
 const name = await window.uiPrompt('Scan name (optional)', { okLabel: 'Start scan' });
 if (name === null) return;
 try {
 const data = await window.apiPost('/api/ports/run', { name });
 window.showToast('success', 'Started', data.message || 'Port-surface scan started');
 setTimeout(() => { document.getElementById('nav-scans')?.click(); }, 1200);
 } catch (e) {
 window.showToast('error', 'Error', e.message);
 }
 }

 function openPortMonitor() {
 document.getElementById('nav-monitor')?.click();
 setTimeout(() => {
 const input = document.getElementById('monitor-ports-target-input');
 if (!input) return;
 input.scrollIntoView({ block: 'center', behavior: 'smooth' });
 input.focus({ preventScroll: true });
 }, 300);
 }

 window.loadPortsSurface = loadPortsSurface;
 window.openPortMonitor = openPortMonitor;
 window.startPortSurfaceScan = startPortSurfaceScan;
})();
