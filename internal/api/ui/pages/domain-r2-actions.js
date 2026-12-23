(() => {
 async function browseR2ForScan(target, scanType, scanId) {
 const candidates = window.r2PrefixesForScan(target, scanType, scanId);
 if (!candidates.length) {
 window.showToast('error', 'R2', 'No R2 search paths for this scan.');
 return;
 }
 let chosen = candidates[0];
 for (const prefix of candidates) {
 try {
 const data = await window.apiFetch(`/api/r2/files?prefix=${encodeURIComponent(prefix)}&recursive=0`);
 const has = (data.files && data.files.length) || (data.dirs && data.dirs.length);
 if (has) {
 chosen = prefix;
 break;
 }
 } catch (e) { /* try next */ }
 }
 window.state.r2.prefix = chosen;
 window.navigateTo('r2');
 window.showToast('info', 'R2', `Opened ${chosen}`);
 }

 window.DomainR2ActionsPage = {
 browseR2ForScan,
 };
})();
