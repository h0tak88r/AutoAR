// Scan detail: the scan's own log (GET /api/scans/:id/logs?module=scan) — every
// line its code logged, on its goroutine or on workers it started: what it read,
// what it probed, what it found, and every warning or error. Refreshes while the
// scan runs. A workflow's per-phase logs stay in the pipeline card above.
(function () {
  'use strict';

  const REFRESH_MS = 5000;
  const timers = new Map(); // scanId → interval id

  function esc(v) {
    if (typeof window.esc === 'function') return window.esc(v);
    return String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  const LEVELS = { error: 'error', fatal: 'error', panic: 'error', warning: 'warn', warn: 'warn', info: 'info', debug: 'debug' };

  function levelOf(line) {
    return LEVELS[String((line && line.level) || 'info').toLowerCase()] || 'info';
  }

  function isRunning(scan) {
    return /running|starting|queued|paused|cancelling/i.test(String((scan && (scan.status || scan.Status)) || ''));
  }

  function timeOf(ts) {
    if (!ts) return '';
    const d = new Date(ts);
    return Number.isNaN(d.getTime()) ? '' : d.toLocaleTimeString();
  }

  function cardHTML(lines, running) {
    const list = Array.isArray(lines) ? lines : [];
    let warns = 0;
    let errors = 0;
    for (const ln of list) {
      const lv = levelOf(ln);
      if (lv === 'warn') warns++;
      else if (lv === 'error') errors++;
    }
    const counts = [
      `${list.length} line${list.length === 1 ? '' : 's'}`,
      warns ? `${warns} warning${warns === 1 ? '' : 's'}` : '',
      errors ? `${errors} error${errors === 1 ? '' : 's'}` : '',
    ].filter(Boolean).join(' · ');
    const head = `<div class="card-header">
      <div class="card-title"><span class="card-title-icon"></span>Scan log</div>
      <span class="badge${errors ? ' badge-failed' : warns ? ' scan-log-badge-warn' : ''}">${esc(counts)}${running ? ' · live' : ''}</span>
    </div>`;
    if (!list.length) {
      return `${head}<div class="scan-log-empty">${running ? 'Waiting for the scan to log something…' : 'No log lines were saved for this scan (scans from before this version kept none).'}</div>`;
    }
    const rows = list.map((ln) => {
      const lv = levelOf(ln);
      return `<div class="scan-log-line scan-log-${lv}"><span class="scan-log-ts">${esc(timeOf(ln.timestamp))}</span><span class="scan-log-lv">${esc(lv.toUpperCase())}</span><span class="scan-log-msg">${esc(ln.message || '')}</span></div>`;
    }).join('');
    return `${head}<div class="scan-log-body">${rows}</div>`;
  }

  async function fetchLines(scanId) {
    const resp = await window.apiFetch(`/api/scans/${encodeURIComponent(scanId)}/logs?module=scan`);
    return Array.isArray(resp && resp.lines) ? resp.lines : [];
  }

  function stop(scanId) {
    const t = timers.get(scanId);
    if (t) clearInterval(t);
    timers.delete(scanId);
  }

  // mount adds the log card above the results card of the scan on screen, and
  // keeps it fresh while the scan runs and the page still shows this scan.
  async function mount(scanId, scan, container) {
    if (!scanId || !container) return;
    stop(scanId);
    const root = container.querySelector('.scan-detail-modern');
    if (!root) return;
    root.querySelector('.scan-log-card')?.remove();
    const el = document.createElement('div');
    el.className = 'modern-card scan-log-card';
    root.insertBefore(el, root.lastElementChild);

    let running = isRunning(scan);
    const render = async () => {
      if (window.state && window.state.scanDetailId !== scanId) { stop(scanId); return; }
      if (!el.isConnected) { stop(scanId); return; }
      let lines;
      try {
        lines = await fetchLines(scanId);
      } catch (e) {
        el.innerHTML = `<div class="card-header"><div class="card-title"><span class="card-title-icon"></span>Scan log</div></div><div class="scan-log-empty">Could not load the log: ${esc(e.message || String(e))}</div>`;
        return;
      }
      const body = el.querySelector('.scan-log-body');
      const atBottom = !body || body.scrollTop + body.clientHeight >= body.scrollHeight - 8;
      el.innerHTML = cardHTML(lines, running);
      const nb = el.querySelector('.scan-log-body');
      if (nb && atBottom) nb.scrollTop = nb.scrollHeight;
    };
    await render();
    if (running) {
      timers.set(scanId, setInterval(async () => {
        try {
          const s = await window.apiFetch(`/api/scans/${encodeURIComponent(scanId)}`);
          running = isRunning(s && (s.scan || s));
        } catch (e) { /* keep polling the log */ }
        await render();
        if (!running) stop(scanId);
      }, REFRESH_MS));
    }
  }

  window.ScanLog = { mount, cardHTML, levelOf, isRunning };
})();
