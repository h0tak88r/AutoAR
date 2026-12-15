// Scan detail: the nuclei template a sweep ran (GET /api/scans/:id/template),
// with copy and download. Pasted YAML, a staged watcher/race-pass folder and a
// bundled template by path or id all resolve to the YAML that actually ran.
(function () {
  'use strict';

  const cache = new Map(); // scanId → template info; a scan's template never changes

  function esc(v) {
    if (typeof window.esc === 'function') return window.esc(v);
    return String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  // hasTemplate: only nuclei runs record "template=" in their command.
  function hasTemplate(scan) {
    const cmd = String((scan && (scan.command || scan.Command)) || '');
    return /\stemplate=\S/.test(cmd);
  }

  const SEVERITIES = new Set(['critical', 'high', 'medium', 'low', 'info']);

  function fmtSize(n) {
    if (!n) return '0 B';
    if (n < 1024) return `${n} B`;
    return `${(n / 1024).toFixed(n < 10240 ? 1 : 0)} KB`;
  }

  function fileHTML(f, i, open) {
    const sev = SEVERITIES.has(String(f.severity || '').toLowerCase()) ? String(f.severity).toLowerCase() : '';
    const title = f.name || f.id || f.file;
    return `<details class="scan-tpl-file"${open ? ' open' : ''}>
      <summary>
        <span class="scan-tpl-name">${esc(title)}</span>
        ${f.id && f.id !== title ? `<code class="scan-tpl-id">${esc(f.id)}</code>` : ''}
        ${sev ? `<span class="badge severity-${sev}">${sev}</span>` : ''}
        <span class="scan-tpl-meta">${esc(f.file)} · ${fmtSize(f.size)}${f.truncated ? ' · shown in part' : ''}</span>
        <span class="scan-tpl-actions">
          <button type="button" class="btn btn-ghost btn-sm" data-tpl-copy="${i}">Copy</button>
          <button type="button" class="btn btn-ghost btn-sm" data-tpl-dl="${i}">Download</button>
        </span>
      </summary>
      <pre class="scan-tpl-yaml"><code>${esc(f.yaml)}</code></pre>
    </details>`;
  }

  function cardHTML(info) {
    const files = (info && info.files) || [];
    const n = files.length;
    const head = `<div class="card-header">
      <div class="card-title"><span class="card-title-icon"></span>Nuclei template${n > 1 ? 's' : ''}</div>
      <span class="badge">${n ? `${n}${info.more ? '+' : ''} file${n === 1 && !info.more ? '' : 's'}` : 'not found'}</span>
    </div>`;
    const ref = `<div class="scan-tpl-ref" title="What the scan recorded">${esc(info && info.ref)}</div>`;
    const note = info && info.note ? `<div class="scan-tpl-note">${esc(info.note)}</div>` : '';
    const more = info && info.more ? `<div class="scan-tpl-note">${info.more} more file${info.more === 1 ? '' : 's'} not shown.</div>` : '';
    return `${head}<div class="scan-tpl-body">${ref}${note}${files.map((f, i) => fileHTML(f, i, n === 1)).join('')}${more}</div>`;
  }

  function download(name, text) {
    const blob = new Blob([text], { type: 'text/yaml' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = name || 'template.yaml';
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function wire(el, info) {
    el.addEventListener('click', async (e) => {
      const copy = e.target.closest('[data-tpl-copy]');
      const dl = e.target.closest('[data-tpl-dl]');
      if (!copy && !dl) return;
      e.preventDefault(); // the buttons sit in <summary>: don't toggle the panel
      const f = info.files[Number((copy || dl).dataset.tplCopy ?? (copy || dl).dataset.tplDl)];
      if (!f) return;
      if (dl) { download(f.file, f.yaml); return; }
      try {
        await navigator.clipboard.writeText(f.yaml);
        window.showToast?.('success', 'Copied', `${f.file} is on the clipboard.`);
      } catch (err) {
        window.showToast?.('error', 'Copy failed', err.message || String(err));
      }
    });
  }

  // mount adds the template card above the results card of the scan on screen.
  async function mount(scanId, scan, container) {
    if (!hasTemplate(scan) || !container) return;
    let data = cache.get(scanId);
    if (!data) {
      try {
        data = await window.apiFetch(`/api/scans/${encodeURIComponent(scanId)}/template`);
      } catch (e) {
        return; // no template card rather than an error over the results
      }
      if (data && data.template) cache.set(scanId, data);
    }
    if (window.state && window.state.scanDetailId !== scanId) return;
    const root = container.querySelector('.scan-detail-modern');
    if (!root || !data || !data.template) return;
    root.querySelector('.scan-template-card')?.remove();
    const el = document.createElement('div');
    el.className = 'modern-card scan-template-card';
    el.innerHTML = cardHTML(data.template);
    root.insertBefore(el, root.lastElementChild);
    wire(el, data.template);
  }

  window.ScanTemplate = { mount, cardHTML, hasTemplate, fmtSize };
})();
