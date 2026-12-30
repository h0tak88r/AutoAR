(() => {
 async function cancelScan(scanID) {
 if (!await window.uiConfirm('Stop this scan? The worker process will be killed.')) return;
 try {
 await window.apiPost(`/api/scans/${encodeURIComponent(scanID)}/cancel`, {});
 window.showToast('success', 'Scan stopped', '');
 window.loadStats();
 window.loadScans();
 } catch (e) {
 window.showToast('error', 'Could not stop scan', e.message);
 }
 }

 async function deleteScan(scanID, target = '') {
 const label = target ? ` for ${target}` : '';
 if (!await window.uiConfirm(`Delete this scan record${label} and its files?`)) return false;
 try {
 await window.apiDelete(`/api/scans/${encodeURIComponent(scanID)}`);
 window.showToast('success', 'Scan deleted', '');
 window.loadStats();
 window.loadScans();
 return true;
 } catch (e) {
 window.showToast('error', 'Delete failed', e.message);
 return false;
 }
 }

 async function rescanScan(scanID) {
 try {
 const result = await window.apiPost(`/api/scans/${encodeURIComponent(scanID)}/rescan`, {});
 window.showToast('success', ' Rescan started', `New scan queued (ID: ${result.new_scan_id || ''})`);
 window.loadScans();
 if (result.new_scan_id) {
 setTimeout(() => window.goToScanResultsPage(result.new_scan_id), 900);
 }
 } catch (e) {
 window.showToast('error', 'Rescan failed', e.message);
 }
 }

 // Resume a failed/timed-out domain_run/subdomain_run from its last completed
 // phase (reuses the same scan id; already-done phases are skipped server-side).
 async function resumeScan(scanID) {
 try {
 await window.apiPost(`/api/scans/${encodeURIComponent(scanID)}/resume-run`, {});
 window.showToast('success', 'Resuming scan', 'Continuing from the last completed phase.');
 window.loadScans();
 setTimeout(() => window.goToScanResultsPage(scanID), 900);
 } catch (e) {
 window.showToast('error', 'Resume failed', e.message);
 }
 }

 function toggleSelectAllRecentScans(master) {
 const on = master.checked;
 document.querySelectorAll('#recent-scans-table .scan-row-select').forEach((cb) => { cb.checked = on; });
 }

 // ── bulk deletes (run in the background on the server) ─────────────────
 // A clear-all of hundreds of scans takes minutes: the server answers at
 // once with a job and this polls its progress, then refreshes the list.
 let deleteJob = null;
 let deleteTimer = null;
 let deleteChecked = false;

 function deleteProgressText(job) {
 if (!job || !job.running) return '';
 return `Deleting scans… ${Number(job.done) || 0} / ${Number(job.total) || 0}`;
 }

 function isDeleteRunning() {
 return !!(deleteJob && deleteJob.running);
 }

 function paintDeleteProgress() {
 const el = document.getElementById('scan-delete-progress');
 if (el) el.textContent = deleteProgressText(deleteJob);
 document.querySelectorAll('[data-scan-bulk]').forEach((b) => { b.disabled = isDeleteRunning(); });
 }

 function deleteSummary(job) {
 let msg = `Removed ${Number(job.deleted) || 0} of ${Number(job.total) || 0} scan(s).`;
 if (job.skipped_active) msg += ` ${job.skipped_active} skipped (still active).`;
 if (job.failed) msg += ` ${job.failed} failed${job.error ? `: ${job.error}` : ''}.`;
 return msg;
 }

 async function pollDeleteJob() {
 deleteTimer = null;
 let res;
 try {
 res = await window.apiFetch('/api/scans/delete-job');
 } catch (e) {
 deleteTimer = setTimeout(pollDeleteJob, 4000);
 return;
 }
 const job = (res && res.job) || null;
 const wasRunning = isDeleteRunning();
 deleteJob = job;
 paintDeleteProgress();
 if (job && job.running) {
 deleteTimer = setTimeout(pollDeleteJob, 2000);
 return;
 }
 if (wasRunning && job) {
 window.showToast(job.failed ? 'error' : 'success', job.kind === 'clear_all' ? 'Clear all done' : 'Delete done', deleteSummary(job));
 }
 window.loadStats();
 window.loadScans();
 }

 function watchDeleteJob(job) {
 if (job) deleteJob = job;
 paintDeleteProgress();
 if (!deleteTimer) deleteTimer = setTimeout(pollDeleteJob, 1200);
 }

 // Called when the scans page renders: picks up a delete started before a
 // reload (one request per page load), and repaints the progress line.
 async function resumeDeleteWatch() {
 if (deleteChecked) { paintDeleteProgress(); return; }
 deleteChecked = true;
 try {
 const res = await window.apiFetch('/api/scans/delete-job');
 if (res && res.job && res.job.running) watchDeleteJob(res.job);
 } catch (e) { /* the buttons still work */ }
 }

 async function startScanDelete(path, body, label) {
 try {
 const res = await window.apiPost(path, body);
 const job = (res && res.job) || null;
 window.showToast('info', label, `Deleting ${job ? Number(job.total) || 0 : 'the'} scan(s) in the background. You can keep working.`);
 watchDeleteJob(job);
 } catch (e) {
 if (e && e.status === 409) { // one is already running: follow it
 window.showToast('info', 'Already deleting', 'Another scan delete is still running.');
 watchDeleteJob(null);
 return;
 }
 window.showToast('error', `${label} failed`, e.message);
 }
 }

 async function deleteSelectedScans() {
 if (isDeleteRunning()) return;
 const cbs = Array.from(document.querySelectorAll('#recent-scans-table .scan-row-select:checked'));
 const ids = cbs.map((cb) => cb.getAttribute('data-scan-id')).filter(Boolean);
 if (!ids.length) {
 window.showToast('error', 'No scans selected', 'Check the rows you want to remove.');
 return;
 }
 if (!await window.uiConfirm(`Delete ${ids.length} scan record(s) and their files?`)) return;
 await startScanDelete('/api/scans/bulk-delete', { scan_ids: ids }, 'Delete selected');
 }

 async function clearAllScans() {
 if (isDeleteRunning()) return;
 if (!await window.uiConfirm('Delete all scan history? Active scans stay; finished scans are removed with their files. Findings are kept.')) return;
 await startScanDelete('/api/scans/clear-all', {}, 'Clear all');
 }

 async function deleteScansNoFindings() {
 if (isDeleteRunning()) return;
 const { recent_scans = [] } = window.state.scans || {};
 const ids = recent_scans.filter(s => {
 const filesUploaded = s.files_uploaded || s.FilesUploaded || 0;
 const statusRaw = (s.status || s.Status || '').toLowerCase();
 const done = ['completed', 'done', 'failed', 'stopped', 'cancelled', 'timed_out'].includes(statusRaw);
 return done && filesUploaded === 0;
 }).map(s => s.scan_id || s.ScanID).filter(Boolean);

 if (!ids.length) {
 window.showToast('info', 'No empty scans', 'No completed scans with 0 findings were found.');
 return;
 }

 if (!await window.uiConfirm(`Found ${ids.length} completed/stopped scan(s) with 0 findings. Delete them and their artifacts?`)) return;
 await startScanDelete('/api/scans/bulk-delete', { scan_ids: ids }, 'Delete no findings');
 }

 async function pauseScan(scanID) {
 try {
 const res = await window.apiPost(`/api/scans/${encodeURIComponent(scanID)}/pause`, {});
 // A sweep first finishes the batch it is running.
 if (res && res.message === 'paused') window.showToast('success', 'Scan paused', '');
 else window.showToast('success', 'Pausing', 'It stops after the batch it is running now. Resume goes on from there.');
 window.loadStats();
 window.loadScans();
 } catch (e) {
 window.showToast('error', 'Pause failed', e.message);
 }
 }

 // Puts a scan before all others that wait.
 async function runScanFirst(scanID) {
 try {
 const res = await window.apiPost(`/api/scans/${encodeURIComponent(scanID)}/run-first`, {});
 window.showToast('success', 'Put first', (res && res.message) || '');
 window.loadScans();
 } catch (e) {
 window.showToast('error', 'Not put first', e.message);
 }
 }

 // Lets a PAUSED scan go on, or takes back a pause that has not begun yet.
 // Distinct from the workflow resumeScan above (a failed or stopped run).
 async function resumePausedScan(scanID) {
 try {
 await window.apiPost(`/api/scans/${encodeURIComponent(scanID)}/resume`, {});
 window.showToast('success', 'The scan goes on', '');
 window.loadStats();
 window.loadScans();
 } catch (e) {
 window.showToast('error', 'Resume failed', e.message);
 }
 }


 window.ScanActionsPage = {
 cancelScan,
 resumeScan,
 deleteScan,
 rescanScan,
 toggleSelectAllRecentScans,
 deleteSelectedScans,
 clearAllScans,
 deleteScansNoFindings,
 resumeDeleteWatch,
 isDeleteRunning,
 deleteProgressText: () => deleteProgressText(deleteJob),
 pauseScan,
 runScanFirst,
 resumePausedScan,
 };
})();
