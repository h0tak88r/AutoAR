(() => {
 // Findings are attacker-controlled; Excel/Sheets evaluate a cell starting with
 // = + - @ (or a leading tab/CR) as a formula, so prefix those with an apostrophe.
 function csvEscape(value) {
 let str = String(value ?? '');
 if (/^[=+\-@\t\r]/.test(str)) str = `'${str}`;
 return `"${str.replace(/"/g, '""')}"`;
 }

 async function exportScanResultsCSV(scanId) {
 try {
 window.showToast('info', 'Exporting CSV', `Preparing scan ${scanId} findings...`);
 const parsed = await window.apiFetch(`/api/scans/${encodeURIComponent(scanId)}/results/parsed?section=all&limit=10000`);
 const rows = Array.isArray(parsed?.rows) ? parsed.rows : [];
 if (!rows.length) {
 window.showToast('error', 'No data', 'No findings available to export for this scan.');
 return;
 }

 const headers = ['target', 'severity', 'finding', 'module', 'kind', 'category', 'file', 'source'];
 const csvLines = [
 headers.join(','),
 ...rows.map((r) => {
 const target = r.host || r.target || '';
 const severity = r.severity || '';
 const finding = r.title || r.finding || '';
 const module = r.module || '';
 const kind = r.kind || '';
 const category = r.category || '';
 const file = r.file || r.file_name || '';
 const source = r.source || '';
 return [
 csvEscape(target),
 csvEscape(severity),
 csvEscape(finding),
 csvEscape(module),
 csvEscape(kind),
 csvEscape(category),
 csvEscape(file),
 csvEscape(source),
 ].join(',');
 }),
 ];

 const blob = new Blob([csvLines.join('\n')], { type: 'text/csv;charset=utf-8;' });
 const url = URL.createObjectURL(blob);
 const a = document.createElement('a');
 const ts = new Date().toISOString().replace(/[:.]/g, '-');
 a.href = url;
 a.download = `scan-${scanId}-results-${ts}.csv`;
 document.body.appendChild(a);
 a.click();
 a.remove();
 URL.revokeObjectURL(url);
 window.showToast('success', 'CSV exported', `${rows.length} row(s) downloaded.`);
 } catch (e) {
 window.showToast('error', 'CSV export failed', e?.message || String(e));
 }
 }

 async function generateScanReport(scanId) {
 window.showToast('info', 'Generating Report', `Gathering data for scan ${scanId}`);
 try {
 const esc = window.HtmlEscapePage?.esc || ((s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])));
 const data = await window.apiFetch(`/api/scans/${encodeURIComponent(scanId)}/report`);
 const reportWindow = window.open('', '_blank');
 // scanId / target / file names are attacker-influenceable (scan targets,
 // remote-controlled result file names) — everything interpolated into the
 // document.write'd report MUST be escaped.
 const html = `
 <!DOCTYPE html>
 <html>
 <head>
 <title>AutoAR Scan Report - ${esc(scanId)}</title>
 <style>
 body { font-family: -apple-system, system-ui, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif; line-height: 1.6; color: #333; padding: 40px; max-width: 900px; margin: auto; }
 h1 { border-bottom: 2px solid #3291ff; padding-bottom: 10px; color: #0f172a; }
 .meta { background: #f8fafc; padding: 20px; border-radius: 8px; margin-bottom: 30px; }
 .finding-card { border: 1px solid #e2e8f0; border-radius: 8px; padding: 16px; margin-bottom: 16px; page-break-inside: avoid; }
 .severity-high { border-left: 5px solid #f97316; }
 .severity-critical { border-left: 5px solid #ef4444; }
 .badge { font-size: 11px; padding: 2px 8px; border-radius: 4px; font-weight: bold; }
 </style>
 </head>
 <body>
 <h1>Security Scan Report</h1>
 <div class="meta">
 <div><strong>Target:</strong> ${esc(data.scan_info?.target || 'N/A')}</div>
 <div><strong>Type:</strong> ${esc(data.scan_info?.scan_type || 'N/A')}</div>
 <div><strong>Status:</strong> ${esc(data.scan_info?.status || 'N/A')}</div>
 <div><strong>Generated:</strong> ${new Date().toLocaleString()}</div>
 </div>
 <h2>Summary of Findings</h2>
 <p>This scan identified ${data.files?.length || 0} result artifacts.</p>
 <div id="findings">
 ${data.files?.map((f) => `
 <div class="finding-card">
 <strong>${esc(f.file_name)}</strong> (${esc(f.module)})
 <div style="font-size: 13px; color: #64748b">Size: ${f.size_bytes} bytes</div>
 </div>
 `).join('')}
 </div>
 <script>window.print();</script>
 </body>
 </html>
 `;
 reportWindow.document.write(html);
 reportWindow.document.close();
 } catch (e) {
 window.showToast('error', 'Report Failed', e.message);
 }
 }

 let cnamesPollInterval = null;

 async function startCnamesProgressPolling() {
 if (cnamesPollInterval) clearInterval(cnamesPollInterval);

 const progressDiv = document.getElementById('cnames-progress');
 const progressText = document.getElementById('cnames-progress-text');
 if (progressDiv) progressDiv.style.display = 'flex';

 const poll = async () => {
 try {
 const data = await window.apiFetch('/api/subdomains/cnames/progress');
 if (progressText) {
 progressText.textContent = `${data.processed} / ${data.total} (${data.matches} matches)`;
 }
 if (!data.is_running) {
 clearInterval(cnamesPollInterval);
 cnamesPollInterval = null;
 setTimeout(() => {
 if (progressDiv) progressDiv.style.display = 'none';
 }, 5000);
 }
 } catch (_) {}
 };

 poll();
 cnamesPollInterval = setInterval(poll, 2000);
 }

 async function promptRetryCnames() {
 const matchString = await window.uiPrompt('Match string (optional)\nAlert on CNAMEs containing it (e.g. s3.amazonaws.com or phenomepeople); leave empty to just resolve all missing CNAMEs.', { placeholder: 's3.amazonaws.com', okLabel: 'Run' });
 if (matchString === null) return;
 try {
 const data = await window.apiPost('/api/subdomains/cnames/retry', { match_string: matchString });
 window.showToast('success', 'Started', data.message || 'CNAME resolution started in background');
 startCnamesProgressPolling();
 } catch (err) {
 window.showToast('error', 'Error', err.message);
 }
 }

 function promptRunGlobalNuclei() {
 if (window.state?.config?.tenant) {
 window.showToast('info', 'Unavailable', 'The global Nuclei sweep is disabled on this instance.');
 return;
 }
 document.getElementById('nuclei-template-input').value = '';
 // Private scans are the admin's (the server refuses the flag for members).
 const privRow = document.getElementById('nuclei-private-row');
 const priv = document.getElementById('nuclei-private');
 if (priv) priv.checked = false;
 if (privRow) privRow.style.display = (!window.isAdminUser || window.isAdminUser()) ? 'flex' : 'none';
 document.getElementById('nuclei-modal').style.display = 'flex';
 }

 // Hide operator-only controls on tenant instances (called from loadConfig once
 // the tenant flag is known). The button is static in the DOM, so hiding it once
 // persists across SPA view switches.
 function applyTenantUI() {
 const tenant = !!window.state?.config?.tenant;
 const btn = document.getElementById('run-nuclei-btn');
 if (btn) btn.style.display = tenant ? 'none' : '';
 }
 window.applyTenantUI = applyTenantUI;

 function closeNucleiModal() {
 document.getElementById('nuclei-modal').style.display = 'none';
 }

 async function submitNucleiModal() {
 const template = document.getElementById('nuclei-template-input').value.trim();
 if (!template) {
 window.showToast('error', 'Error', 'Template cannot be empty');
 return;
 }
 try {
 const name = (document.getElementById('nuclei-scan-name')?.value || '').trim();
 const targeted = !!document.getElementById('nuclei-targeted')?.checked;
 const priv = !!document.getElementById('nuclei-private')?.checked;
 const data = await window.apiPost('/api/subdomains/nuclei/run', { template, name, targeted });
 if (priv && data.scan_id && window.applyLaunchMeta) await window.applyLaunchMeta(data.scan_id, { private: true });
 window.showToast('success', 'Started', (data.message || 'Global Nuclei scan started') + (priv ? ' — private' : ''));
 closeNucleiModal();
 if (data.scan_id) {
 setTimeout(() => {
 document.getElementById('nav-scans')?.click();
 }, 1500);
 }
 } catch (err) {
 window.showToast('error', 'Error', err.message);
 }
 }

 function promptDiscoverAssets() {
 const r = document.getElementById('discover-root-input');
 const n = document.getElementById('discover-name-input');
 if (r) r.value = '';
 if (n) n.value = '';
 document.getElementById('discover-modal').style.display = 'flex';
 }

 function closeDiscoverModal() {
 document.getElementById('discover-modal').style.display = 'none';
 }

 async function submitDiscoverModal() {
 const root = (document.getElementById('discover-root-input')?.value || '').trim();
 const name = (document.getElementById('discover-name-input')?.value || '').trim();
 if (!root) {
 window.showToast('error', 'Error', 'Root domain is required');
 return;
 }
 try {
 const data = await window.apiPost('/api/subdomains/discover', { root, name });
 window.showToast('success', 'Started', data.message || 'Asset discovery started');
 closeDiscoverModal();
 setTimeout(() => { document.getElementById('nav-scans')?.click(); }, 1500);
 } catch (err) {
 window.showToast('error', 'Error', err.message);
 }
 }

 function promptImportSubdomains() {
 document.getElementById('subdomain-import-input').value = '';
 document.getElementById('subdomain-import-modal').style.display = 'flex';
 }

 function closeImportSubdomainsModal() {
 document.getElementById('subdomain-import-modal').style.display = 'none';
 }

 async function submitImportSubdomains() {
 const lines = document.getElementById('subdomain-import-input').value.trim();
 if (!lines) {
 window.showToast('error', 'Error', 'No subdomains provided');
 return;
 }
 try {
 const data = await window.apiPost('/api/subdomains/import', { lines });
 closeImportSubdomainsModal();
 if (data.imported > 0) {
 window.showToast('success', 'Imported', `${data.imported} subdomains across ${data.domains} domains` + (data.skipped ? ` (${data.skipped} skipped)` : ''));
 if (typeof window.loadSubdomains === 'function') {
 window.loadSubdomains(1, '');
 }
 } else {
 window.showToast('warning', 'Nothing imported', data.message || 'No valid domains found');
 }
 } catch (err) {
 window.showToast('error', 'Error', err.message);
 }
 }

 function promptRootPipeline() {
 document.getElementById('root-pipeline-modal').style.display = 'flex';
 }

 function closeRootPipelineModal() {
 document.getElementById('root-pipeline-modal').style.display = 'none';
 }

 async function submitRootPipeline() {
 const template = document.getElementById('pipeline-template-input').value.trim();
 const newOnly = document.getElementById('pipeline-new-only').checked;
 const threads = parseInt(document.getElementById('pipeline-threads').value, 10) || 30;
 const maxRoots = parseInt(document.getElementById('pipeline-max-roots').value, 10) || 0;
 try {
 const data = await window.apiPost('/api/pipeline/root-scan', {
 template,
 new_roots_only: newOnly,
 threads,
 max_roots: maxRoots,
 });
 closeRootPipelineModal();
 window.showToast('success', 'Started', data.message || 'Root pipeline started');
 if (typeof window.navigateTo === 'function') {
 setTimeout(() => window.navigateTo('scans'), 400);
 } else {
 setTimeout(() => document.getElementById('nav-scans')?.click(), 400);
 }
 } catch (err) {
 window.showToast('error', 'Error', err.message);
 }
 }

 window.OpsToolsPage = {
 exportScanResultsCSV,
 generateScanReport,
 promptRetryCnames,
 startCnamesProgressPolling,
 promptRunGlobalNuclei,
 promptDiscoverAssets,
 closeDiscoverModal,
 submitDiscoverModal,
 closeNucleiModal,
 submitNucleiModal,
 promptImportSubdomains,
 closeImportSubdomainsModal,
 submitImportSubdomains,
 promptRootPipeline,
 closeRootPipelineModal,
 submitRootPipeline,
 };

 window.promptRetryCnames = promptRetryCnames;
 window.promptRunGlobalNuclei = promptRunGlobalNuclei;
 window.closeNucleiModal = closeNucleiModal;
 window.submitNucleiModal = submitNucleiModal;
 window.promptImportSubdomains = promptImportSubdomains;
 window.closeImportSubdomainsModal = closeImportSubdomainsModal;
 window.submitImportSubdomains = submitImportSubdomains;
 window.promptRootPipeline = promptRootPipeline;
 window.closeRootPipelineModal = closeRootPipelineModal;
 window.submitRootPipeline = submitRootPipeline;

 // On load, reconnect to an in-progress CNAME job (e.g. started in another tab) with a
 // single probe — only then begin the 2s polling loop. Avoids an idle authenticated
 // request + flashing the progress bar on every dashboard load.
 async function resumeCnamesProgressIfRunning() {
 try {
 const data = await window.apiFetch('/api/subdomains/cnames/progress');
 if (data && data.is_running) startCnamesProgressPolling();
 } catch (_) {}
 }
 setTimeout(resumeCnamesProgressIfRunning, 1000);
})();
