/**
 * submissions.js: the Submissions view of the Findings tab.
 *
 * Every report the operator sent to HackerOne, Bugcrowd, YesWeHack and Cantina, as the
 * platform last described it. The server re-reads the platforms every 15
 * minutes (POST /api/submissions/sync runs it now). A Notion-style database:
 * views (Table, Board, By program, By platform), search and filters, sortable
 * columns. Members get the rows without bounty amounts (show_bounty false).
 */
(() => {
  'use strict';

  const esc = (v) => (typeof window.esc === 'function' ? window.esc(v) : String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])));
  const icon = (n, s) => (typeof window.uiIcon === 'function' ? window.uiIcon(n, s) : '');
  const num = (v) => (Number.isFinite(Number(v)) ? Number(v) : 0);

  const PLATFORM = { h1: 'HackerOne', bc: 'Bugcrowd', ywh: 'YesWeHack', cantina: 'Cantina' };
  const PLATFORM_SHORT = { h1: 'H1', bc: 'BC', ywh: 'YWH', cantina: 'Cantina' };
  // Normalised status (db.PlatformStatuses) → label and the chip tone the
  // Tasks/Coverage status chips use.
  const STATUS = {
    submitted: ['New', 'not_started'],
    needs_info: ['Needs info', 'on_hold'],
    triaged: ['Triaged', 'in_progress'],
    resolved: ['Resolved', 'done'],
    paid: ['Paid', 'done'],
    duplicate: ['Duplicate', 'closed'],
    informative: ['Informative', 'closed'],
    na: ['N/A', 'closed'],
  };
  // Board columns: closed outcomes share one column.
  const BOARD = [
    ['submitted', 'New', ['submitted', '']],
    ['needs_info', 'Needs info', ['needs_info']],
    ['triaged', 'Triaged', ['triaged']],
    ['resolved', 'Resolved', ['resolved', 'paid']],
    ['closed', 'Closed', ['duplicate', 'informative', 'na']],
  ];
  const VIEWS = [
    { id: 'table', name: 'Table', layout: 'table' },
    { id: 'board', name: 'Board', layout: 'board' },
    { id: 'program', name: 'By program', layout: 'table', group: 'program' },
    { id: 'platform', name: 'By platform', layout: 'table', group: 'platform' },
  ];
  const BC_SEV = { P1: 'critical', P2: 'high', P3: 'medium', P4: 'low', P5: 'info' };

  const st = {
    data: null, view: localStorage.getItem('autoar.subs.view') || 'table', q: '', platform: '', status: '',
    sort: 'activity', dir: -1, timer: null, loading: null,
  };

  function relTime(unix) {
    if (!unix) return '—';
    const s = Math.max(0, Math.floor(Date.now() / 1000 - unix));
    if (s < 60) return 'just now';
    if (s < 3600) return `${Math.floor(s / 60)}m ago`;
    if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
    if (s < 30 * 86400) return `${Math.floor(s / 86400)}d ago`;
    try { return new Date(unix * 1000).toLocaleDateString(undefined, { year: '2-digit', month: 'short', day: 'numeric' }); } catch (_) { return '—'; }
  }
  const fullTime = (unix) => (unix ? new Date(unix * 1000).toLocaleString() : '');
  const activity = (r) => Math.max(num(r.last_activity_at), num(r.status_changed_at), num(r.submitted_at));
  const statusKey = (r) => (STATUS[r.status] ? r.status : 'submitted');
  const boardKey = (r) => (BOARD.find((b) => b[2].includes(r.status || '')) || BOARD[0])[0];
  function money(amount, cur) {
    const n = num(amount);
    const c = /^[A-Z]{3}$/.test(String(cur || '')) ? cur : 'USD';
    try { return n.toLocaleString('en-US', { style: 'currency', currency: c, maximumFractionDigits: n % 1 ? 2 : 0 }); } catch (_) { return `${n} ${c}`; }
  }

  function sevKey(r) {
    const s = String(r.severity || '').trim();
    if (BC_SEV[s.toUpperCase()]) return BC_SEV[s.toUpperCase()];
    const k = s.toLowerCase();
    if (['critical', 'high', 'medium', 'low'].includes(k)) return k;
    if (['none', 'info', 'informational'].includes(k)) return 'info';
    return '';
  }
  const sevPill = (r) => (r.severity ? `<span class="tri-pill" data-sev="${sevKey(r)}">${esc(r.severity)}</span>` : '<span class="sb-muted">—</span>');
  function statusChip(r) {
    const [label, tone] = STATUS[statusKey(r)];
    const raw = String(r.state || '').replace(/[_-]/g, ' ');
    const tip = raw && raw.toLowerCase() !== label.toLowerCase() ? ` title="On ${esc(PLATFORM[r.platform] || r.platform)}: ${esc(raw)}"` : '';
    return `<span class="eg-schip sb-schip" data-s="${tone}"${tip}>${esc(label)}</span>`;
  }
  const platChip = (r) => `<span class="eg-pchip sb-plat" data-p="${esc(r.platform)}" title="${esc(PLATFORM[r.platform] || r.platform)}${r.account ? ' · ' + esc(r.account) : ''}">${esc(PLATFORM_SHORT[r.platform] || r.platform)}</span>`;
  function movedTag(r) {
    // A state that changed in the last 3 days gets a "moved" tag.
    if (!r.prev_state || !r.status_changed_at || Date.now() / 1000 - r.status_changed_at > 3 * 86400) return '';
    return `<span class="sb-moved" title="${esc(String(r.prev_state).replace(/[_-]/g, ' '))} → ${esc(String(r.state).replace(/[_-]/g, ' '))}, ${esc(fullTime(r.status_changed_at))}">${icon('zap', 11)} moved</span>`;
  }
  const actionTag = (r) => (r.needs_action ? `<span class="sb-yourmove" title="The platform is waiting on you">${icon('alarm', 11)} your move</span>` : '');

  // ── data ────────────────────────────────────────────────────────────────
  async function fetchData() {
    if (st.loading) return st.loading;
    st.loading = (async () => {
      try { st.data = await window.apiFetch('/api/submissions'); } finally { st.loading = null; }
      return st.data;
    })();
    return st.loading;
  }
  // count is what the Findings stage bar shows on its Submissions chip.
  async function count() {
    try { await fetchData(); } catch (_) { return 0; }
    return ((st.data && st.data.items) || []).length;
  }

  function filtered() {
    const items = (st.data && st.data.items) || [];
    const words = st.q.toLowerCase().split(/\s+/).filter(Boolean);
    return items.filter((r) => {
      if (st.platform && r.platform !== st.platform) return false;
      if (st.status === 'open' && !['submitted', 'needs_info', 'triaged', ''].includes(r.status || '')) return false;
      if (st.status === 'action' && !r.needs_action && r.status !== 'needs_info') return false;
      if (st.status && !['open', 'action'].includes(st.status) && boardKey(r) !== st.status) return false;
      if (!words.length) return true;
      const hay = [r.title, r.program, r.program_handle, r.state, r.weakness, r.report_id, r.account, PLATFORM[r.platform]].join(' ').toLowerCase();
      return words.every((w) => hay.includes(w));
    });
  }

  const SORTS = {
    title: (r) => String(r.title || '').toLowerCase(),
    platform: (r) => r.platform,
    program: (r) => String(r.program || r.program_handle || '').toLowerCase(),
    status: (r) => BOARD.findIndex((b) => b[0] === boardKey(r)),
    severity: (r) => ['critical', 'high', 'medium', 'low', 'info', ''].indexOf(sevKey(r)) * -1,
    bounty: (r) => num(r.bounty),
    submitted: (r) => num(r.submitted_at),
    activity,
  };
  function sorted(rows) {
    const key = SORTS[st.sort] || activity;
    return rows.slice().sort((a, b) => {
      const x = key(a); const y = key(b);
      return (x < y ? -1 : x > y ? 1 : 0) * st.dir || activity(b) - activity(a);
    });
  }

  // ── render ──────────────────────────────────────────────────────────────
  function statsHTML(items, showBounty) {
    const by = (keys) => items.filter((r) => keys.includes(r.status || '')).length;
    const action = items.filter((r) => r.needs_action || r.status === 'needs_info').length;
    const earned = {};
    for (const r of items) if (num(r.bounty) > 0) earned[r.currency || 'USD'] = (earned[r.currency || 'USD'] || 0) + num(r.bounty);
    const pill = (label, value, cls, filter) => `<button type="button" class="tk-stat sb-stat ${cls || ''}${st.status === filter ? ' on' : ''}" data-sb-stat="${filter}"><span class="tk-stat-value">${value}</span><span class="tk-stat-label">${label}</span></button>`;
    const out = [
      pill('Open', by(['submitted', 'needs_info', 'triaged', '']), 'tk-stat-progress', 'open'),
      pill('Your move', action, action ? 'tk-stat-warn' : '', 'action'),
      pill('Triaged', by(['triaged']), '', 'triaged'),
      pill('Resolved', by(['resolved', 'paid']), 'tk-stat-done', 'resolved'),
      pill('Closed', by(['duplicate', 'informative', 'na']), '', 'closed'),
    ];
    if (showBounty) {
      const text = Object.entries(earned).map(([c, v]) => money(v, c)).join(' + ') || money(0, 'USD');
      out.push(`<div class="tk-stat tk-stat-good sb-earned"><span class="tk-stat-value">${esc(text)}</span><span class="tk-stat-label">Bounties on these reports</span></div>`);
    }
    return out.join('');
  }

  function syncLineHTML(d) {
    const plats = (d.platforms || []).map((p) => {
      const name = PLATFORM[p.platform] || p.platform;
      if (p.error) return `<span class="sb-psync bad" title="${esc(p.error)}">${icon('warning', 11)} ${esc(name)}: ${esc(p.error.length > 70 ? p.error.slice(0, 68) + '…' : p.error)}</span>`;
      if (!p.accounts) return `<span class="sb-psync off" title="No ${esc(name)} account in Settings">${esc(name)}: no account</span>`;
      return `<span class="sb-psync ok">${esc(name)} ${num(p.count)}</span>`;
    }).join('');
    const when = d.syncing ? 'Syncing…' : d.last_sync ? `Synced ${relTime(d.last_sync)}` : 'Not synced yet';
    return `<div class="sb-syncline"><span class="sb-when" title="${esc(fullTime(d.last_sync))}">${esc(when)} · every ${num(d.every_minutes) || 15} min</span>${plats}
      <button type="button" class="btn btn-ghost btn-sm" data-sb-sync ${d.syncing ? 'disabled' : ''}>Sync now</button></div>`;
  }

  function toolbarHTML(shown, total) {
    const opt = (v, l, cur) => `<option value="${v}"${cur === v ? ' selected' : ''}>${esc(l)}</option>`;
    return `<div class="eg-toolbar sb-toolbar">
      <input type="search" class="form-control premium-input sb-search" data-sb-q placeholder="Search reports, programs, weaknesses" aria-label="Search submissions" value="${esc(st.q)}">
      <select class="form-control premium-input" data-sb-platform aria-label="Platform">${opt('', 'All platforms', st.platform)}${Object.keys(PLATFORM).map((k) => opt(k, PLATFORM[k], st.platform)).join('')}</select>
      <select class="form-control premium-input" data-sb-status aria-label="Status">${opt('', 'Any status', st.status)}${opt('open', 'Open', st.status)}${opt('action', 'Your move', st.status)}${BOARD.map((b) => opt(b[0], b[1], st.status)).join('')}</select>
      <span class="eg-spacer"></span><span class="eg-count" data-sb-count>${shown} of ${total}</span>
    </div>`;
  }

  function titleCell(r) {
    return `<a class="eg-open sb-open" href="${esc(r.url || '#')}" target="_blank" rel="noopener noreferrer" title="${esc(r.title)}">
      <span class="eg-title">${esc(r.title || '(untitled)')}</span>${actionTag(r)}${movedTag(r)}<span class="eg-openhint" aria-hidden="true">${icon('external', 11)} Open</span></a>`;
  }

  function tableHTML(rows, show, group) {
    const cols = [
      ['title', 'Report', '360px'], ['platform', 'Platform', '86px'], ['program', 'Program', '190px'],
      ['status', 'Status', '128px'], ['severity', 'Severity', '96px'],
      ...(show ? [['bounty', 'Bounty', '104px']] : []),
      ['submitted', 'Submitted', '104px'], ['activity', 'Last activity', '112px'],
    ];
    const head = cols.map(([k, l], i) => `<th scope="col" class="eg-th${i === 0 ? ' eg-namecell' : ''}" aria-sort="${st.sort === k ? (st.dir < 0 ? 'descending' : 'ascending') : 'none'}"><button type="button" data-sb-sort="${k}">${esc(l)}${st.sort === k ? `<span class="eg-sortmark">${st.dir < 0 ? '↓' : '↑'}</span>` : ''}</button></th>`).join('');
    const row = (r) => `<tr class="eg-tr" data-sb-id="${esc(r.platform + ':' + r.report_id)}">
      <th scope="row" class="eg-td eg-namecell">${titleCell(r)}</th>
      <td class="eg-td">${platChip(r)}</td>
      <td class="eg-td" title="${esc(r.program || r.program_handle || '')}">${r.program || r.program_handle ? esc(r.program || r.program_handle) : '<span class="sb-muted">—</span>'}</td>
      <td class="eg-td">${statusChip(r)}</td>
      <td class="eg-td">${sevPill(r)}</td>
      ${show ? `<td class="eg-td eg-num">${num(r.bounty) > 0 ? esc(money(r.bounty, r.currency)) : '<span class="sb-muted">—</span>'}</td>` : ''}
      <td class="eg-td"><span class="eg-when" title="${esc(fullTime(r.submitted_at))}">${esc(r.submitted_at ? relTime(r.submitted_at) : '—')}</span></td>
      <td class="eg-td"><span class="eg-when" title="${esc(fullTime(activity(r)))}">${esc(relTime(activity(r)))}</span></td>
    </tr>`;
    let body;
    if (group) {
      const groups = new Map();
      for (const r of rows) {
        const k = group === 'platform' ? (PLATFORM[r.platform] || r.platform) : (r.program || r.program_handle || 'No program');
        if (!groups.has(k)) groups.set(k, []);
        groups.get(k).push(r);
      }
      body = [...groups.entries()].sort((a, b) => b[1].length - a[1].length || a[0].localeCompare(b[0])).map(([k, rs]) => {
        const paid = show ? rs.reduce((s, r) => s + num(r.bounty), 0) : 0;
        return `<tr class="eg-grp"><th colspan="${cols.length}" scope="rowgroup"><span>${esc(k)}</span><span class="eg-grp-n">${rs.length}</span>${paid > 0 ? `<span class="eg-grp-meta sb-grp-paid">${esc(money(paid, rs.find((r) => r.currency)?.currency))}</span>` : ''}</th></tr>${rs.map(row).join('')}`;
      }).join('');
    } else {
      body = rows.map(row).join('');
    }
    const width = cols.reduce((s, c) => s + parseInt(c[2], 10), 0);
    return `<div class="eg-scroll"><table class="eg-tbl sb-tbl" style="min-width:${width}px">
      <colgroup>${cols.map((c) => `<col style="width:${c[2]}">`).join('')}</colgroup>
      <thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>`;
  }

  function boardHTML(rows, show) {
    const cols = BOARD.map(([key, label]) => {
      const rs = rows.filter((r) => boardKey(r) === key);
      const tone = { submitted: 'not_started', needs_info: 'on_hold', triaged: 'in_progress', resolved: 'done', closed: 'closed' }[key];
      const cards = rs.map((r) => `<li class="eg-bcard sb-bcard"><a class="eg-bcard-open" href="${esc(r.url || '#')}" target="_blank" rel="noopener noreferrer">
          <span class="eg-title sb-btitle">${esc(r.title || '(untitled)')}</span>
          <span class="eg-bmeta">${platChip(r)}${r.program || r.program_handle ? `<span class="sb-bprog">${esc(r.program || r.program_handle)}</span>` : ''}</span>
          <span class="eg-bline">${sevPill(r)}${show && num(r.bounty) > 0 ? `<span class="eg-num">${esc(money(r.bounty, r.currency))}</span>` : ''}<span class="eg-when">${esc(relTime(activity(r)))}</span>${actionTag(r)}${movedTag(r)}</span>
        </a></li>`).join('');
      return `<section class="eg-bcol"><header><span class="eg-schip" data-s="${tone}">${esc(label)}</span><span class="eg-grp-n">${rs.length}</span></header>
        <ul>${cards || '<li class="eg-bempty sb-muted">Nothing here</li>'}</ul></section>`;
    }).join('');
    return `<div class="eg-board sb-board">${cols}</div>`;
  }

  function emptyHTML(d) {
    const none = (d.platforms || []).every((p) => !p.accounts);
    const msg = none && (d.platforms || []).length
      ? 'Add a HackerOne token, a Bugcrowd API token or a YesWeHack login in <b>Settings → Platforms &amp; Keys</b>, then press <b>Sync now</b>.'
      : d.last_sync ? 'No submissions match these filters.' : 'The first sync runs a few minutes after AutoAR starts. Press <b>Sync now</b> to run it now.';
    return `<div class="empty-state"><div class="empty-title">No submissions</div><div class="empty-sub">${msg}</div></div>`;
  }

  function renderInto(box) {
    const d = st.data || { items: [], platforms: [] };
    // Bounty stays off the findings tab — it lives in Money. Never render it here.
    const show = false;
    const view = VIEWS.find((v) => v.id === st.view) || VIEWS[0];
    const rows = sorted(filtered());
    const content = !rows.length ? emptyHTML(d) : view.layout === 'board' ? boardHTML(rows, show) : tableHTML(rows, show, view.group);
    box.innerHTML = `<div class="sb-root">
      <div class="tk-stats sb-stats">${statsHTML(d.items || [], show)}</div>
      ${syncLineHTML(d)}
      <div class="eg-views sb-views" role="group" aria-label="Views">${VIEWS.map((v) => `<button type="button" class="eg-vtab${st.view === v.id ? ' on' : ''}" data-sb-view="${v.id}" aria-pressed="${st.view === v.id}">${icon(v.layout === 'board' ? 'board' : 'table', 13)} ${esc(v.name)}</button>`).join('')}</div>
      ${toolbarHTML(rows.length, (d.items || []).length)}
      <div class="sb-content">${content}</div>
    </div>`;
    if (!box.dataset.sbWired) wire(box);
  }

  function rerenderContent(box) {
    // Typing in the search box must keep its focus: re-render all but the input.
    const input = box.querySelector('[data-sb-q]');
    const pos = input ? input.selectionStart : null;
    renderInto(box);
    const again = box.querySelector('[data-sb-q]');
    if (input && again && document.activeElement !== again && pos !== null) { again.focus(); again.setSelectionRange(pos, pos); }
  }

  function wire(box) {
    box.dataset.sbWired = '1';
    box.addEventListener('click', async (e) => {
      if (!box.querySelector('.sb-root')) return;
      const t = e.target;
      const v = t.closest('[data-sb-view]');
      if (v) { st.view = v.dataset.sbView; localStorage.setItem('autoar.subs.view', st.view); renderInto(box); return; }
      const s = t.closest('[data-sb-sort]');
      if (s) { const k = s.dataset.sbSort; st.dir = st.sort === k ? -st.dir : (['title', 'platform', 'program', 'status'].includes(k) ? 1 : -1); st.sort = k; renderInto(box); return; }
      const stat = t.closest('[data-sb-stat]');
      if (stat) { st.status = st.status === stat.dataset.sbStat ? '' : stat.dataset.sbStat; renderInto(box); return; }
      if (t.closest('[data-sb-sync]')) {
        try {
          await window.apiPost('/api/submissions/sync', {});
          if (st.data) st.data.syncing = true;
          renderInto(box);
          pollUntilSynced(box);
        } catch (err) { window.showToast && window.showToast('error', 'Sync failed', err.message || String(err)); }
      }
    });
    box.addEventListener('input', (e) => {
      if (!box.querySelector('.sb-root')) return;
      if (e.target.matches('[data-sb-q]')) { st.q = e.target.value; rerenderContent(box); }
    });
    box.addEventListener('change', (e) => {
      if (!box.querySelector('.sb-root')) return;
      if (e.target.matches('[data-sb-platform]')) { st.platform = e.target.value; renderInto(box); }
      if (e.target.matches('[data-sb-status]')) { st.status = e.target.value; renderInto(box); }
    });
  }

  function pollUntilSynced(box, tries = 0) {
    clearTimeout(st.timer);
    st.timer = setTimeout(async () => {
      if (!box.isConnected || !box.querySelector('.sb-root')) return;
      try { await fetchData(); } catch (_) { return; }
      renderInto(box);
      if (st.data && st.data.syncing && tries < 60) pollUntilSynced(box, tries + 1);
    }, 4000);
  }

  // render loads fresh data and draws the view into box.
  async function render(box) {
    if (!st.data) box.innerHTML = '<div class="empty-state"><div class="empty-title">Loading submissions…</div></div>';
    try {
      await fetchData();
    } catch (e) {
      box.innerHTML = `<div class="empty-state"><div class="empty-title" style="color:var(--accent-red)">${esc(e.message || e)}</div></div>`;
      return;
    }
    renderInto(box);
    if (st.data && st.data.syncing) pollUntilSynced(box);
  }

  window.FindingsSubmissions = { render, count, _state: st, _filtered: filtered, _sorted: sorted, _renderInto: renderInto };
})();
