// Database backups: the Settings ▸ System card and the "found a backup" banner.
//
// Backups live in a PRIVATE R2 bucket (never the public artifact bucket); see
// internal/dbbackup. Restoring replaces the whole database, so it always goes
// through one flow that makes the operator type RESTORE.
(() => {
  const e = (v) => (typeof window.esc === 'function' ? window.esc(v) : String(v == null ? '' : v));

  function fmtBytes(n) {
    n = Number(n) || 0;
    if (n < 1024) return n + ' B';
    const u = ['KiB', 'MiB', 'GiB', 'TiB'];
    let i = -1;
    do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1);
    return n.toFixed(1) + ' ' + u[i];
  }
  const fmtTime = (iso) => { try { return new Date(iso).toLocaleString(); } catch (_) { return iso || ''; } };
  const num = (n) => Number(n || 0).toLocaleString();
  const countsText = (c) => (c ? `${num(c.scans)} scans · ${num(c.findings)} findings` : '');

  // After a restore the server restarts on the restored database. Wait for it to
  // go away and come back, then reload (sign-in is needed: users came from the backup).
  function waitForRestart() {
    const ov = document.createElement('div');
    ov.style.cssText = 'position:fixed;inset:0;z-index:100000;background:rgba(10,12,18,.92);color:#e6e9ef;display:flex;align-items:center;justify-content:center;text-align:center;font-size:15px;line-height:1.6;padding:24px;';
    ov.innerHTML = '<div><div style="font-size:18px;font-weight:600;margin-bottom:8px;">Restored — restarting AutoAR…</div>' +
      '<div>This page reloads on its own. You will need to sign in with the accounts from the backup.</div></div>';
    document.body.appendChild(ov);
    let sawDown = false;
    let tries = 0;
    const poll = async () => {
      tries++;
      let ok = false;
      try { ok = (await fetch('/health', { cache: 'no-store' })).ok; } catch (_) { ok = false; }
      if (!ok) sawDown = true;
      if ((ok && sawDown) || (ok && tries > 8)) { location.reload(); return; }
      if (tries > 120) { ov.firstChild.firstChild.textContent = 'Restored — the server did not come back by itself. Restart the container.'; return; }
      setTimeout(poll, 2500);
    };
    setTimeout(poll, 3000);
  }

  // The single restore path. `status` is the /api/backup/status payload (for the
  // freshness warning). Returns true when a restore was started.
  async function restoreFlow(key, status) {
    const counts = status && status.counts;
    const notFresh = !!(counts && status && status.fresh === false);
    let warn = 'Restoring REPLACES this AutoAR database (findings, scans, settings, accounts) with the backup.';
    if (notFresh) {
      warn += `\n\nThis instance already holds ${num(counts.scans)} scans and ${num(counts.findings)} findings. They will be lost.`;
    }
    warn += '\n\nType RESTORE to continue.';
    const typed = window.prompt(warn, '');
    if (typed == null) return false;
    if (typed.trim() !== 'RESTORE') {
      window.showToast('error', 'Not restored', 'The confirmation did not match, so nothing was changed.');
      return false;
    }
    try {
      await window.apiPost('/api/backup/restore', { key: key || '', confirm: 'RESTORE', force: notFresh });
      waitForRestart();
      return true;
    } catch (err) {
      window.showToast('error', 'Restore failed', (err && err.message) || String(err));
      return false;
    }
  }

  // ── Banner: shown on an empty instance when a backup is waiting ──────────────
  async function checkBanner() {
    if (document.getElementById('backup-restore-banner')) return;
    let st;
    try { st = await window.apiFetch('/api/backup/status'); } catch (_) { return; }
    if (!st || !st.restore_available || !st.latest) return;
    const b = st.latest;
    const bar = document.createElement('div');
    bar.id = 'backup-restore-banner';
    bar.style.cssText = 'display:flex;gap:12px;align-items:center;flex-wrap:wrap;padding:12px 16px;margin-bottom:16px;border-radius:8px;background:var(--bg-raise,#1b2130);border:1px solid var(--accent-amber,#d9a441);color:var(--text-primary,#e6e9ef);font-size:13px;';
    bar.innerHTML =
      `<span style="flex:1;min-width:260px;line-height:1.5;"><strong>A backup of this AutoAR was found.</strong> ` +
      `This instance is empty, and the private backup bucket holds a backup from ${e(fmtTime(b.created_at))} ` +
      `(${e(countsText(b.counts))}, ${e(fmtBytes(b.size_bytes))}). Continue from it?</span>` +
      `<button class="btn btn-primary" id="backup-banner-restore">Restore it</button>` +
      `<button class="btn btn-secondary" id="backup-banner-dismiss">Start fresh</button>`;
    const host = document.querySelector('.content') || document.body;
    host.insertBefore(bar, host.firstChild);
    bar.querySelector('#backup-banner-restore').onclick = () => restoreFlow(b.key, st);
    bar.querySelector('#backup-banner-dismiss').onclick = async () => {
      try { await window.apiPost('/api/backup/dismiss', { key: b.key }); } catch (_) { /* still hide it */ }
      bar.remove();
    };
  }

  // ── Settings ▸ System card ───────────────────────────────────────────────────
  async function renderCard(id) {
    const el = document.getElementById(id);
    if (!el) return;
    el.innerHTML = '<div class="settings-item"><div class="settings-hint">Loading backup status…</div></div>';
    let st;
    try { st = await window.apiFetch('/api/backup/status'); } catch (err) {
      el.innerHTML = `<div class="settings-item"><div class="settings-hint">Could not load backup status: ${e(err.message)}</div></div>`;
      return;
    }
    let list = [];
    if (!st.problem) {
      try { list = (await window.apiFetch('/api/backup/list')).backups || []; } catch (_) { /* shown as empty */ }
    }
    el._status = st;

    const badge = st.problem ? '<span class="badge badge-failed">not working</span>'
      : st.enabled ? '<span class="badge badge-done">on</span>' : '<span class="badge badge-failed">off</span>';
    const latest = st.latest
      ? `Newest: ${e(fmtTime(st.latest.created_at))} · ${e(countsText(st.latest.counts))} · ${e(fmtBytes(st.latest.size_bytes))}`
      : 'No backup yet.';

    const rows = list.map((m) =>
      `<div style="display:flex;gap:12px;align-items:center;padding:6px 0;border-top:1px solid var(--border);font-size:12px;flex-wrap:wrap;">` +
      `<span style="min-width:170px;">${e(fmtTime(m.created_at))}</span>` +
      `<span style="min-width:80px;color:var(--text-muted);">${e(fmtBytes(m.size_bytes))}</span>` +
      `<span style="flex:1;color:var(--text-secondary);">${m.kind === 'hunt-engine' ? 'Hunt engine database' : e(countsText(m.counts))} · v${e(m.autoar_version || '?')}</span>` +
      (m.kind === 'hunt-engine'
        ? `<code style="user-select:all;overflow-wrap:anywhere;">autoar db restore --key ${e(m.key)} --yes --force</code></div>`
        : `<button class="btn btn-secondary" data-restore-key="${e(m.key)}">Restore…</button></div>`)).join('');

    el.innerHTML = `
      <div class="settings-item">
        <div class="settings-label">
          <div class="settings-title">Status ${badge}</div>
          <div class="settings-hint">${st.problem ? e(st.problem) : latest}</div>
        </div>
        <div class="settings-control">
          <button class="btn btn-primary" id="backup-run-btn" ${st.problem ? 'disabled' : ''}>Back up now</button>
        </div>
      </div>
      <div class="settings-item">
        <div class="settings-label">
          <div class="settings-title">Private backup bucket</div>
          <div class="settings-hint">An R2 bucket with <strong>Public Access off</strong>, different from the artifact bucket (${e(window.state?.config?.r2_bucket || '—')}). The R2 keys above must be allowed to use it.</div>
        </div>
        <div class="settings-control"><input type="text" id="backup-bucket-input" value="${e(st.bucket || '')}" placeholder="autoar-backups" class="form-control premium-input"></div>
      </div>
      <div class="settings-item">
        <div class="settings-label"><div class="settings-title">Schedule</div>
          <div class="settings-hint">Back up every N hours, keep the newest M. Survives restarts: the schedule follows the newest backup's timestamp.</div></div>
        <div class="settings-control" style="gap:8px;flex-wrap:wrap;">
          <label style="display:flex;gap:6px;align-items:center;"><input type="checkbox" id="backup-enabled-input" ${st.enabled ? 'checked' : ''}> enabled</label>
          <input type="number" min="1" max="720" id="backup-interval-input" value="${e(st.interval_hours || 24)}" class="form-control premium-input" style="width:90px;" title="hours between backups">
          <input type="number" min="1" max="365" id="backup-keep-input" value="${e(st.keep || 14)}" class="form-control premium-input" style="width:90px;" title="backups to keep">
        </div>
      </div>
      <div class="settings-item">
        <div class="settings-label"><div class="settings-title">Restore automatically on a fresh server</div>
          <div class="settings-hint">Off by default: an empty instance only <em>offers</em> the restore (banner above the dashboard). Turn on for unattended provisioning: a brand-new instance with no scans or findings restores the newest backup at boot.</div></div>
        <div class="settings-control"><label style="display:flex;gap:6px;align-items:center;"><input type="checkbox" id="backup-autorestore-input" ${st.auto_restore ? 'checked' : ''}> auto-restore</label></div>
      </div>
      <div class="settings-item">
        <div class="settings-label"><div class="settings-hint">Backups contain every secret AutoAR stores. Keep the bucket private.</div></div>
        <div class="settings-control"><button class="btn btn-primary" id="backup-save-btn">Save backup settings</button></div>
      </div>
      <div style="padding:4px 0 0;">
        <div class="settings-title" style="margin:8px 0 4px;">Backups in the bucket</div>
        ${rows || '<div class="settings-hint">None yet.</div>'}
      </div>`;

    el.querySelector('#backup-save-btn').onclick = async () => {
      try {
        await window.apiPost('/api/backup/config', {
          bucket: el.querySelector('#backup-bucket-input').value.trim(),
          enabled: el.querySelector('#backup-enabled-input').checked,
          interval_hours: parseInt(el.querySelector('#backup-interval-input').value, 10) || 24,
          keep: parseInt(el.querySelector('#backup-keep-input').value, 10) || 14,
          auto_restore: el.querySelector('#backup-autorestore-input').checked,
        });
        window.showToast('success', 'Saved', 'Backup settings saved.');
        renderCard(id);
      } catch (err) { window.showToast('error', 'Not saved', err.message); }
    };
    const runBtn = el.querySelector('#backup-run-btn');
    runBtn.onclick = async () => {
      runBtn.disabled = true; runBtn.textContent = 'Backing up…';
      try {
        const r = await window.apiPost('/api/backup/run', {});
        window.showToast('success', 'Backed up', `${fmtBytes(r.backup.size_bytes)} · ${countsText(r.backup.counts)}`);
      } catch (err) { window.showToast('error', 'Backup failed', err.message); }
      renderCard(id);
    };
    el.querySelectorAll('[data-restore-key]').forEach((b) => {
      b.onclick = () => restoreFlow(b.getAttribute('data-restore-key'), el._status);
    });
  }

  window.BackupUI = { renderCard, checkBanner };
})();
