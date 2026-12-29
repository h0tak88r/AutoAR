// Database backups: the Settings ▸ System card and the "found a backup" banner.
//
// Backups live in a PRIVATE R2 bucket (Public Access off); see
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
    ov.innerHTML = '<div><div style="font-size:18px;font-weight:600;margin-bottom:8px;">Restored. AutoAR restarts now…</div>' +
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
      if (tries > 120) { ov.firstChild.firstChild.textContent = 'Restored, but the server did not come back by itself. Restart the container.'; return; }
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
    const { row, field, fields, checkBox, chip, actions, draw, saved } = window.SettingsPage.parts;
    const failed = (text) => { el.innerHTML = row({ key: 'backup', name: 'Database', chips: chip('not working', 'bad'), about: e(text) }); };
    let st;
    try { st = await window.apiFetch('/api/backup/status'); } catch (err) {
      failed(`Could not load the backup status: ${err.message}`);
      return;
    }
    let list = [], unread = '';
    if (!st.problem) {
      try { list = (await window.apiFetch('/api/backup/list')).backups || []; } catch (err) { unread = ` The list could not be read: ${e(err.message)}`; }
    }
    el._status = st;

    const rows = list.map((m) => `<li><span>${e(fmtTime(m.created_at))}</span><span>${e(fmtBytes(m.size_bytes))}</span>` +
      `<span>${m.kind === 'hunt-engine' ? 'AutoAi database' : e(countsText(m.counts))} · v${e(m.autoar_version || '?')}</span>` +
      (m.kind === 'hunt-engine'
        ? `<code>autoar db restore --key ${e(m.key)} --yes --force</code></li>`
        : `<button type="button" class="btn btn-ghost btn-sm" data-restore-key="${e(m.key)}">Restore…</button></li>`)).join('');

    draw(el, row({
      key: 'backup', name: 'Database', chips: st.problem ? chip('not working', 'bad') : st.enabled ? chip('On', 'ok') : chip('Off', 'warn'),
      about: st.problem ? e(st.problem) : st.latest
        ? `Newest: ${e(fmtTime(st.latest.created_at))} · ${e(countsText(st.latest.counts))} · ${e(fmtBytes(st.latest.size_bytes))}${unread}` : unread || 'None yet.',
      act: `<button type="button" class="btn btn-primary btn-sm" id="backup-run-btn" ${st.problem ? 'disabled' : ''}>Back up now</button>`,
      open: `Show ${list.length}`, edit: rows && `<ul class="st-list">${rows}</ul>`,
    }) + row({
      key: 'backup-plan', name: 'Schedule and bucket',
      about: `Every ${e(st.interval_hours || 24)} hours, the newest ${e(st.keep || 14)} are kept${st.bucket ? ` in <code>${e(st.bucket)}</code>` : ''}.`,
      edit: checkBox('backup-enabled-input', 'Back up on this schedule', st.enabled) + fields(
        field({ id: 'backup-interval-input', label: 'Hours between two backups, 1 to 720', type: 'number', value: st.interval_hours || 24 }),
        field({ id: 'backup-keep-input', label: 'Backups to keep, 1 to 365', type: 'number', value: st.keep || 14 }),
        field({ id: 'backup-bucket-input', label: 'R2 bucket', value: st.bucket || '', hint: 'autoar-backups' }))
        + checkBox('backup-autorestore-input', 'A new server without scans and findings restores the newest backup by itself, without asking', st.auto_restore)
        + actions('<button type="button" class="btn btn-primary btn-sm" id="backup-save-btn">Save</button>'),
    }));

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
        saved('backup-bucket-input');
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
