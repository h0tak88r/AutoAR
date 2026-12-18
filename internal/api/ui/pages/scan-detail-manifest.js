// scan-detail-manifest.js — Execution pipeline card: one circle per phase
// (or per nuclei template pass), coloured by state, with how many results it
// produced so far. The scan's log stays in its own card (scan-log.js).
// Exposes: window.ScanDetailManifest
(() => {
 const esc = (s) => {
 if (typeof window.esc === 'function') return window.esc(s);
 return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'})[c]);
 };
 const apiFetch = (...args) => window.apiFetch(...args);

 function formatManifestDuration(ms) {
 const n = Number(ms || 0);
 if (!Number.isFinite(n) || n <= 0) return '—';
 const sec = Math.floor(n / 1000);
 const h = Math.floor(sec / 3600);
 const m = Math.floor((sec % 3600) / 60);
 const s = sec % 60;
 if (h > 0) return `${h}h ${m}m ${s}s`;
 if (m > 0) return `${m}m ${s}s`;
 return `${s}s`;
 }

 function manifestStatusBadge(status) {
 const st = String(status || '').toLowerCase();
 if (/completed|done|success/.test(st)) return 'badge-done';
 if (/running|starting|queued|active/.test(st)) return 'badge-running';
 if (/skipped|not_started/.test(st)) return 'badge-neutral';
 if (/pending/.test(st)) return 'badge-neutral';
 if (/paused|cancelling/.test(st)) return 'badge-starting';
 if (/failed|error|cancel/.test(st)) return 'badge-failed';
 if (/unknown/.test(st)) return 'badge-starting';
 return 'badge-neutral';
 }

 function manifestArtifactLabel(moduleEntry) {
 const files = Array.isArray(moduleEntry?.output_files) ? moduleEntry.output_files : [];
 const status = String(moduleEntry?.status || '').toLowerCase();
 if (files.length) return `${files.length} file${files.length === 1 ? '' : 's'}`;
 if (/completed|done|success/.test(status)) return '0 files (empty)';
 if (/skipped/.test(status)) return '0 files (skipped)';
 if (/failed|error|cancel/.test(status)) return '0 files (failed)';
 if (/running|starting|queued|active/.test(status)) return 'processing...';
 if (/unknown/.test(status)) return '—';
 return 'not run';
 }

 function manifestStartedLabel(moduleEntry) {
 const raw = moduleEntry?.started_at || moduleEntry?.start_time || '';
 if (!raw) return '—';
 const d = new Date(raw);
 if (Number.isNaN(d.getTime())) return '—';
 return d.toLocaleTimeString();
 }

 // The circle's state: done | running | paused | failed | skipped | pending.
 function pipeState(status) {
 const st = String(status || '').toLowerCase();
 if (/completed|done|success/.test(st)) return 'done';
 if (/paused|cancelling/.test(st)) return 'paused';
 if (/running|starting|queued|active/.test(st)) return 'running';
 if (/failed|error|cancel/.test(st)) return 'failed';
 if (/skipped|not_started/.test(st)) return 'skipped';
 return 'pending';
 }

 const ICONS = {
 done: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M3.5 8.5l3 3 6-7" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>',
 failed: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M4.5 4.5l7 7M11.5 4.5l-7 7" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>',
 skipped: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M4.5 8h7" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>',
 paused: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M6 4.5v7M10 4.5v7" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>',
 };

 const resultsLabel = (n) => `${n} result${n === 1 ? '' : 's'}`;

 // A short duration for a circle: 3h 10m, 50m, 5m 3s, 12s.
 function shortDuration(ms) {
 const sec = Math.floor(Number(ms || 0) / 1000);
 if (!Number.isFinite(sec) || sec <= 0) return '';
 const h = Math.floor(sec / 3600);
 const m = Math.floor((sec % 3600) / 60);
 if (h > 0) return m ? `${h}h ${m}m` : `${h}h`;
 if (m >= 10) return `${m}m`;
 if (m > 0) return sec % 60 ? `${m}m ${sec % 60}s` : `${m}m`;
 return `${sec}s`;
 }

 // One node per phase. A node: label, status, started time, duration in ms,
 // results so far (null when unknown) and its files (for the tooltip).
 function moduleNodes(modules, results) {
 const byModule = (results && results.by_module) || {};
 return modules.map((m) => {
 const key = m.phase_key || m.module || '';
 const known = Object.prototype.hasOwnProperty.call(byModule, key);
 return {
 label: m.module || m.name || 'unknown',
 status: m.status || 'pending',
 started: manifestStartedLabel(m),
 durationMs: Number(m.duration_ms || 0),
 results: known ? Number(byModule[key] || 0) : null,
 files: Array.isArray(m.output_files) ? m.output_files : [],
 fallback: manifestArtifactLabel(m),
 };
 });
 }

 // One node per nuclei template pass.
 function stepNodes(steps) {
 const now = Date.now() / 1000;
 return steps.map((s) => {
 const started = Number(s.started_at || 0);
 const finished = Number(s.finished_at || 0);
 let durationMs = 0;
 if (started && finished >= started) durationMs = (finished - started) * 1000;
 else if (started && pipeState(s.status) === 'running') durationMs = (now - started) * 1000;
 return {
 label: s.label || s.key || 'step',
 status: s.status || 'pending',
 started: started ? new Date(started * 1000).toLocaleTimeString() : '—',
 durationMs,
 results: Number(s.results || 0),
 files: s.source ? [s.source] : [],
 fallback: '',
 };
 });
 }

 function nodeHTML(n, i) {
 const state = pipeState(n.status);
 const dot = ICONS[state] || `<span class="pipe-num">${i + 1}</span>`;
 let meta = '';
 if (n.results !== null && n.results !== undefined) {
 if (n.results > 0 || state === 'done' || state === 'running') meta = resultsLabel(n.results);
 } else if (n.fallback && state !== 'pending') {
 meta = n.fallback;
 }
 const time = n.durationMs > 0 && state !== 'pending' && state !== 'skipped' ? shortDuration(n.durationMs) : '';
 const tip = [
 `${n.label}: ${n.status}`,
 n.started !== '—' ? `Started ${n.started}` : '',
 n.durationMs > 0 ? `Took ${formatManifestDuration(n.durationMs)}` : '',
 n.files.length ? `Files: ${n.files.join(', ')}` : '',
 ].filter(Boolean).join('\n');
 const hot = n.results > 0 ? ' pipe-hot' : '';
 return `<li class="pipe-node${hot}" data-state="${state}" title="${esc(tip)}">
 <span class="pipe-dot">${dot}</span>
 <span class="pipe-label">${esc(n.label)}</span>
 <span class="pipe-status">${esc(String(n.status).toLowerCase())}</span>
 <span class="pipe-meta">${esc(meta || ' ')}</span>
 <span class="pipe-time">${esc(time || ' ')}</span>
 </li>`;
 }

 function trackHTML(nodes, extraClass) {
 return `<ol class="pipe-track${extraClass ? ' ' + extraClass : ''}">${nodes.map(nodeHTML).join('')}</ol>`;
 }

 // The card body: a progress bar, the phases, and a nuclei scan's template
 // passes (as the main track for a nuclei scan, under the phases otherwise).
 function pipelineBody(manifest, extras) {
 const modules = Array.isArray(manifest?.modules) ? manifest.modules : [];
 const steps = Array.isArray(extras?.steps) ? extras.steps : [];
 const results = extras?.results || null;
 const main = steps.length && modules.length <= 1 ? stepNodes(steps) : moduleNodes(modules, results);
 const sub = steps.length && modules.length > 1 ? stepNodes(steps) : [];
 const finished = main.filter((n) => /done|failed|skipped/.test(pipeState(n.status))).length;
 const pct = main.length ? Math.round((finished / main.length) * 100) : 0;
 const unit = steps.length && modules.length <= 1 ? 'passes' : 'phases';
 const summary = `${main.filter((n) => pipeState(n.status) === 'done').length} of ${main.length} ${unit} done`
 + (results && Number(results.total) > 0 ? ` · ${resultsLabel(Number(results.total))}` : '');
 const body = `<div class="pipe-progress" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${pct}"><span style="width:${pct}%"></span></div>
 ${main.length ? trackHTML(main) : '<div class="pipe-empty">Waiting for the first phase to start…</div>'}
 ${sub.length ? `<div class="pipe-sub-title">Nuclei template passes</div>${trackHTML(sub, 'pipe-track-sub')}` : ''}`;
 return { body, summary };
 }

 function renderScanManifestCard(manifest, scan, extras) {
 const modules = Array.isArray(manifest?.modules) ? manifest.modules : [];
 const scanStatus = scan?.status || scan?.Status || '';
 const isActive = /running|starting|paused|cancelling/i.test(scanStatus);

 if (!modules.length && !isActive) return '';

 const { body, summary } = pipelineBody(manifest, extras);
 return `
 <div class="modern-card pipe-card" style="margin-bottom:20px">
 <div class="card-header" style="cursor:pointer" onclick="const b=this.nextElementSibling; b.style.display=b.style.display==='none'?'block':'none'">
 <div class="card-title"><span class="card-title-icon"></span>Execution Pipeline</div>
 <div class="pipe-summary" id="scan-manifest-summary">${esc(summary)}</div>
 </div>
 <div class="card-body pipe-body" id="scan-manifest-pipe" style="display:block">
 ${body}
 </div>
 </div>`;
 }

 // The circles wrap into rows; the first circle of a row has no line back
 // to the end of the row above.
 function markRowStarts(root) {
 if (!root || typeof root.querySelectorAll !== 'function') return;
 root.querySelectorAll('.pipe-track').forEach((track) => {
 let top = null;
 track.querySelectorAll('.pipe-node').forEach((node) => {
 node.classList.toggle('pipe-row-start', top !== null && node.offsetTop !== top);
 top = node.offsetTop;
 });
 });
 }

 // Lays out the card's rows now and again whenever its width changes.
 function wireManifestRowClicks(root) {
 if (!root || typeof root.querySelectorAll !== 'function') return;
 markRowStarts(root);
 if (root._pipeObserver || typeof ResizeObserver !== 'function') return;
 root._pipeObserver = new ResizeObserver(() => markRowStarts(root));
 root._pipeObserver.observe(root);
 }

 async function fetchScanManifest(scanId) {
 try {
 return await apiFetch(`/api/scans/${encodeURIComponent(scanId)}/manifest`);
 } catch (e) {
 return null;
 }
 }

 // Re-draws the card from a fresh manifest and returns the response, whose
 // results.last_id tells the scan page whether new results arrived.
 async function refreshScanManifestCard(scanId, scan) {
 const resp = await fetchScanManifest(scanId);
 if (!resp || !resp.manifest) return resp;
 const pipe = document.getElementById('scan-manifest-pipe');
 if (pipe) {
 const { body, summary } = pipelineBody(resp.manifest, resp);
 pipe.innerHTML = body;
 wireManifestRowClicks(pipe.closest('.pipe-card') || pipe);
 const sum = document.getElementById('scan-manifest-summary');
 if (sum) sum.textContent = summary;
 }
 return resp;
 }

 window.ScanDetailManifest = {
 formatManifestDuration,
 manifestStatusBadge,
 manifestArtifactLabel,
 manifestStartedLabel,
 pipeState,
 renderScanManifestCard,
 fetchScanManifest,
 refreshScanManifestCard,
 wireManifestRowClicks,
 };
})();
