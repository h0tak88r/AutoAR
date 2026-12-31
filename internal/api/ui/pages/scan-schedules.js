(() => {
  // Scheduled scans: the "when" part of the New scan window and the list on the
  // Scans page. The server stores the launch request and sends it at its time.
  // The list has the scheduled hunts too; the New hunt form makes and edits them.
  const esc = (v) =>
    window.esc ? window.esc(v) : String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const icon = (name, size) => (typeof window.uiIcon === 'function' ? window.uiIcon(name, size || 14) : '⋯');
  const $ = (id) => document.getElementById(id);
  const pad = (n) => String(n).padStart(2, '0');
  const zoneHere = () => {
    try { return Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'; } catch (_) { return 'UTC'; }
  };

  const REPEATS = [['once', 'Does not repeat'], ['daily', 'Every day'], ['weekly', 'Every week'], ['monthly', 'Every month']];

  let list = [];
  let showEnded = false;

  // ── New scan window ────────────────────────────────────────────────────────

  // whenFields: "Run now" or "Schedule". s = the schedule that is edited;
  // only = this scan can only be scheduled. Both leave out the choice.
  function whenFields(s, only) {
    const next = new Date(Date.now() + 3600000);
    const [date, time] = s
      ? s.starts_at.split('T')
      : [`${next.getFullYear()}-${pad(next.getMonth() + 1)}-${pad(next.getDate())}`, `${pad(next.getHours())}:00`];
    const repeat = s ? s.repeat : only ? 'daily' : 'once';
    const later = !!s || !!only;
    return `<div class="ss-when" data-zone="${esc(s ? s.timezone : zoneHere())}">
      ${later ? '' : `<div class="ss-seg" role="radiogroup" aria-label="When">
        <label><input type="radio" name="ss-mode" value="now" checked><span>Run now</span></label>
        <label><input type="radio" name="ss-mode" value="later"><span>Schedule</span></label>
      </div>`}
      <div class="ss-fields" id="ss-fields"${later ? '' : ' hidden'}>
        <label class="ff-field"><span>${s ? 'Starts' : 'First run'}</span><input type="date" id="ss-date" value="${esc(date)}"></label>
        <label class="ff-field"><span>Time</span><input type="time" id="ss-time" value="${esc(time)}"></label>
        <label class="ff-field"><span>Repeat</span><select id="ss-repeat">${REPEATS.map(([v, t]) => `<option value="${v}"${v === repeat ? ' selected' : ''}>${t}</option>`).join('')}</select></label>
        <div class="ss-hint">${esc(s ? s.timezone : zoneHere())} time. While the last run is still going, the next one is left out.</div>
      </div>
    </div>`;
  }

  // wireWhen calls onChange(true) when the scan is to be scheduled.
  function wireWhen(root, onChange) {
    root.querySelectorAll('input[name="ss-mode"]').forEach((r) => r.addEventListener('change', () => {
      const later = isLater(root);
      $('ss-fields').hidden = !later;
      onChange(later);
    }));
  }

  function isLater(root) {
    const el = (root || document).querySelector('input[name="ss-mode"]:checked');
    return el ? el.value === 'later' : !!$('ss-fields');
  }

  function readWhen() {
    const date = $('ss-date')?.value, time = $('ss-time')?.value;
    if (!date || !time) throw new Error('Set the date and the time');
    const zone = document.querySelector('.ss-when')?.dataset.zone || zoneHere();
    return { at: `${date}T${time.slice(0, 5)}`, timezone: zone, repeat: $('ss-repeat').value };
  }

  async function save(id, req) {
    const s = id
      ? await window.apiPatch(`/api/scan-schedules/${id}`, req)
      : await window.apiPost('/api/scan-schedules', req);
    window.showToast('success', id ? 'Saved' : 'Scheduled', `Next run ${shortDate(s.next_run_at)}`);
    load();
    return s;
  }

  // ── the list on the Scans page ─────────────────────────────────────────────

  // shortDate: "today 03:00", "tomorrow 03:00", "Sat 26 Dec, 03:00".
  function shortDate(unix, now) {
    if (!unix) return '';
    const d = new Date(unix * 1000), today = now || new Date();
    const clock = `${pad(d.getHours())}:${pad(d.getMinutes())}`;
    const day = (x) => new Date(x.getFullYear(), x.getMonth(), x.getDate()).getTime();
    const off = Math.round((day(d) - day(today)) / 86400000);
    if (off === 0) return `today ${clock}`;
    if (off === 1) return `tomorrow ${clock}`;
    if (off === -1) return `yesterday ${clock}`;
    const opts = { day: 'numeric', month: 'short' };
    if (off > 0 && off < 7) opts.weekday = 'short';
    if (d.getFullYear() !== today.getFullYear()) opts.year = 'numeric';
    return `${d.toLocaleDateString('en-GB', opts)}, ${clock}`;
  }

  const capital = (t) => t.charAt(0).toUpperCase() + t.slice(1);
  const isHunt = (s) => s.kind === 'hunt';
  const huntPath = (id) => `/function/tasks/detail/?id=${encodeURIComponent(id)}`;
  const typeLabel = (t) => (t === 'cves' ? 'CVEs' : t === 'hunt' ? 'AutoAi run' : String(window.scanTypeLabel ? window.scanTypeLabel(t) : t).trim());

  function rowHTML(s) {
    const label = typeLabel(s.scan_type);
    const scans = (isHunt(s) && s.last_failed ? [] : s.last_scans || []).map((id, i, all) =>
      `<a href="${isHunt(s) ? `/hunts${huntPath(id)}` : `/scans/${encodeURIComponent(id)}`}" data-ss-${isHunt(s) ? 'hunt' : 'open'}="${esc(id)}">${all.length > 1 ? i + 1 : 'open'}</a>`).join(' ');
    const last = s.last_run_at ? `${esc(capital(shortDate(s.last_run_at)))}${scans ? ` · ${scans}` : ''}` : '';
    const note = s.last_note ? `<div class="ss-note${s.last_failed ? ' is-bad' : ''}" title="${esc(s.last_note)}">${esc(s.last_note)}</div>` : '';
    const zone = s.repeat !== 'once' && s.timezone !== zoneHere() ? ` <span class="ss-dim">${esc(s.timezone)}</span>` : '';
    const when = s.repeat === 'once' ? 'Once' : capital(s.when);
    const next = s.state === 'on' ? esc(capital(shortDate(s.next_run_at)))
      : `<span class="ss-dim">${s.state === 'paused' ? 'Paused' : 'Ended'}</span>`;
    return `<tr${s.state === 'on' ? '' : ' class="is-off"'}>
      <td><div class="ss-name">${esc(s.name || label)}${s.private && window.scanPrivateBadge ? window.scanPrivateBadge(s) : ''}</div>
        <div class="ss-dim" title="${esc(s.description || s.target)}">${s.name ? `${esc(label)} · ` : ''}${esc(s.target)}</div></td>
      <td class="ss-time">${esc(when)}${zone}</td>
      <td class="ss-time" data-l="Next">${next}</td>
      <td class="ss-last" data-l="Last">${last || (note ? '' : '<span class="ss-dim">Not yet</span>')}${note}</td>
      <td class="ss-act"><button type="button" class="cvr-ibtn" data-ss-menu="${esc(s.id)}" aria-haspopup="menu" aria-label="Actions for ${esc(s.name || label)}">${icon('more')}</button></td>
    </tr>`;
  }

  function render() {
    const box = $('scan-schedules');
    if (!box) return;
    const live = list.filter((s) => s.state !== 'ended' || s.last_failed);
    const ended = list.length - live.length;
    if (!list.length) { box.innerHTML = ''; return; }
    const rows = showEnded ? list : live;
    box.innerHTML = `<div class="card ss-card"><div class="card-header"><div class="card-title">Scheduled</div>
        ${ended ? `<button type="button" class="btn btn-ghost btn-sm" data-ss-ended>${showEnded ? 'Hide ended' : `Show ended (${ended})`}</button>` : ''}</div>
      ${rows.length ? `<div class="table-wrap"><table class="data-table ss-table"><thead><tr><th>Name</th><th>When</th><th>Next run</th><th>Last run</th><th></th></tr></thead>
        <tbody>${rows.map(rowHTML).join('')}</tbody></table></div>` : ''}</div>`;
  }

  async function load() {
    try {
      const data = await window.apiFetch('/api/scan-schedules');
      list = data.schedules || [];
      render();
    } catch (e) {
      const box = $('scan-schedules');
      if (box && !list.length) box.innerHTML = `<div class="ss-note is-bad">Could not load the scheduled scans: ${esc(e.message || e)}</div>`;
    }
  }

  const closeMenu = () => $('ss-menu')?.remove();

  function openMenu(btn, s) {
    const again = $('ss-menu')?.dataset.id === String(s.id);
    closeMenu();
    if (again) return;
    const item = (act, title, sub, tone) => `<button type="button" role="menuitem" data-ss-act="${act}"${tone ? ` data-tone="${tone}"` : ''}><b>${title}</b>${sub ? `<span>${sub}</span>` : ''}</button>`;
    const menu = document.createElement('div');
    menu.id = 'ss-menu';
    menu.dataset.id = s.id;
    menu.className = 'cvr-mark-menu';
    menu.setAttribute('role', 'menu');
    menu.innerHTML = item('run', 'Run now', s.state === 'on' ? 'The next run stays as planned' : '')
      + item('edit', 'Edit', '')
      + (s.state === 'on' ? item('pause', 'Pause', '') : s.state === 'paused' ? item('resume', 'Resume', '') : '')
      + item('delete', 'Delete', isHunt(s) ? 'Its AutoAi runs stay' : 'Its scans stay', 'no');
    document.body.appendChild(menu);
    const rc = btn.getBoundingClientRect();
    const below = rc.bottom + 4 + menu.offsetHeight <= document.documentElement.clientHeight;
    menu.style.top = `${Math.round(window.scrollY + (below ? rc.bottom + 4 : Math.max(8, rc.top - menu.offsetHeight - 4)))}px`;
    menu.style.left = `${Math.round(Math.max(8, window.scrollX + rc.right - menu.offsetWidth))}px`;
    menu.addEventListener('click', (e) => {
      const b = e.target.closest('[data-ss-act]');
      if (!b) return;
      closeMenu();
      act(b.dataset.ssAct, s);
    });
    menu.querySelector('button').focus();
  }

  async function act(what, s) {
    const url = `/api/scan-schedules/${s.id}`;
    try {
      if (what === 'edit') {
        if (isHunt(s)) window.HuntEnginePage.open(`/function/tasks/?schedule=${encodeURIComponent(s.id)}`);
        else window.openLaunchWizard(null, { schedule: s });
        return;
      }
      if (what === 'run') {
        const r = await window.apiPost(`${url}/run`, {});
        window.showToast('success', 'Run now', r.message);
        if (window.loadScans) window.loadScans();
      } else if (what === 'delete') {
        if (!await window.uiConfirm(`Delete the schedule "${s.name || typeLabel(s.scan_type)}"?\n\nThe ${isHunt(s) ? 'AutoAi runs' : 'scans'} it started stay.`)) return;
        await window.apiDelete(url);
      } else {
        await window.apiPatch(url, { enabled: what === 'resume' });
      }
    } catch (e) {
      window.showToast('error', 'Error', e.message || String(e));
    }
    load();
  }

  function onClick(e) {
    const btn = e.target.closest('[data-ss-menu]');
    if (btn) {
      const s = list.find((x) => String(x.id) === btn.dataset.ssMenu);
      if (s) openMenu(btn, s);
      return;
    }
    if (!e.target.closest('#ss-menu')) closeMenu();
    if (e.target.closest('[data-ss-ended]')) { showEnded = !showEnded; render(); return; }
    const open = e.target.closest('[data-ss-open]');
    if (open && !e.metaKey && !e.ctrlKey && window.goToScanResultsPage) {
      e.preventDefault();
      window.goToScanResultsPage(open.dataset.ssOpen);
    }
    const hunt = e.target.closest('[data-ss-hunt]');
    if (hunt && !e.metaKey && !e.ctrlKey && window.HuntEnginePage) {
      e.preventDefault();
      window.HuntEnginePage.open(huntPath(hunt.dataset.ssHunt));
    }
  }
  document.addEventListener('click', onClick);
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeMenu(); });

  window.ScanSchedules = { whenFields, wireWhen, isLater, readWhen, save, load, render, rowHTML, shortDate, act, set: (l) => { list = l; } };
})();
