(() => {
 function renderModuleBadge(module) {
 const info = window.getModuleDisplayInfo(module);
 return `<span class="module-badge" style="background:${info.color}22;color:${info.color};border:1px solid ${info.color}44">${info.icon} ${info.name}</span>`;
 }

 async function copyAllScanResults(scanId) {
 try {
 window.showToast('info', 'Copying results...', 'Fetching all file contents');
 const sum = await window.apiFetch(`/api/scans/${encodeURIComponent(scanId)}/results/summary?page=1&per_page=200`);
 const files = sum.files || [];

 let allContent = `AutoAR Scan Results - ${scanId}\n`;
 allContent += `Generated: ${new Date().toISOString()}\n`;
 allContent += `${'='.repeat(80)}\n\n`;

 for (const f of files) {
 allContent += `\n${'='.repeat(80)}\n`;
 allContent += `FILE: ${f.file_name}\n`;
 allContent += `MODULE: ${window.detectModuleFromFileName(f.file_name, f.module)}\n`;
 allContent += `SOURCE: ${f.source}\n`;
 allContent += `${'='.repeat(80)}\n\n`;

 try {
 const data = await window.apiFetch(`/api/scans/${encodeURIComponent(scanId)}/results/file?file_name=${encodeURIComponent(f.file_name)}&page=1&per_page=500`);
 if (data.format === 'text' && data.lines) allContent += data.lines.join('\n');
 else if (data.format === 'json-array' && data.items) allContent += JSON.stringify(data.items, null, 2);
 else if (data.format === 'json-object' && data.data) allContent += JSON.stringify(data.data, null, 2);
 else allContent += '[Content not available or too large]';
 } catch (e) {
 allContent += `[Error loading file: ${e.message}]`;
 }
 allContent += '\n\n';
 }

 await window.copyToClipboard(allContent);
 window.showToast('success', 'Results copied!', `${files.length} files copied to clipboard`);
 } catch (e) {
 window.showToast('error', 'Copy failed', e.message);
 }
 }

 window.ScanResultsUtilsPage = {
 renderModuleBadge,
 copyAllScanResults,
 };
})();
