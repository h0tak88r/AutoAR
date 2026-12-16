// Tasks: one board for plain to-do tasks and hunting engagements (a program
// you work, with its platform, URL and methodology checklist). Columns are the
// status; drag a card to move it, or open it to edit details, tick steps, link
// findings and keep a notes timeline. Everything saves as you go through
// /api/tasks.
(() => {
  const STATUSES = [
    { key: 'not_started', label: 'Not started', hint: 'Queued' },
    { key: 'in_progress', label: 'In progress', hint: 'Working on it' },
    { key: 'on_hold', label: 'On hold', hint: 'Paused or blocked' },
    { key: 'done', label: 'Done', hint: 'Wrapped up' },
  ];
  const STATUS_LABELS = Object.fromEntries(STATUSES.map((s) => [s.key, s.label]));
  const PLATFORM_LABELS = {
    h1: 'HackerOne', ywh: 'YesWeHack', bc: 'Bugcrowd', it: 'Intigriti', sa: 'bugbounty.sa',
    bizone: 'BI.ZONE', private: 'Private', other: 'Other',
  };
  const PRIORITY_LABELS = { high: 'High', normal: 'Normal', low: 'Low' };
  const KIND_LABELS = { task: 'Task', engagement: 'Engagement' };
  // Cards from before kinds existed are engagements.
  const kindOf = (t) => (t && t.kind === 'task' ? 'task' : 'engagement');
  // Members create, edit and add notes to cards; deleting a card or a note is
  // the admin's (the server refuses it).
  const isAdmin = () => typeof window.isAdminUser !== 'function' || window.isAdminUser();
  const STAGE_LABELS = {
    not_reviewed: 'Not reviewed', reportable: 'Reportable', reported: 'Reported', not_reportable: 'Not reportable',
  };

  const state = { tasks: [], q: '', platform: 'all', kind: 'all', openId: null, dragId: null, suggestSeq: 0 };

  function esc(v) {
    if (typeof window.esc === 'function') return window.esc(v);
    return String(v ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }
  const icon = (name, size) => (typeof window.uiIcon === 'function' ? window.uiIcon(name, size || 13) : '');
  const root = () => document.getElementById('view-tasks');

  // ── pure helpers (exported for tests) ───────────────────────────────────

  function hostOf(url) {
    try {
      const u = new URL(url);
      return (u.host + u.pathname).replace(/\/+$/, '');
    } catch (e) { return ''; }
  }

  function shortDate(iso) {
    if (!iso) return '';
    const d = new Date(iso.length === 10 ? iso + 'T00:00:00' : iso);
    if (Number.isNaN(d.getTime())) return '';
    return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
  }

  function ago(iso) {
    if (!iso) return '';
    if (typeof window.timeAgo === 'function') return window.timeAgo(iso);
    return shortDate(iso);
  }

  // A note is plain text: URLs become links and "#123" links finding 123.
  // Each piece is escaped on its own, so a note can never inject markup.
  function noteHTML(text) {
    const parts = String(text || '').split(/(https?:\/\/[^\s<>"']+)/g);
    return parts.map((part, i) => {
      if (i % 2 === 1) {
        const href = esc(part);
        return `<a href="${href}" target="_blank" rel="noopener noreferrer">${href}</a>`;
      }
      return esc(part).replace(/(^|[\s(])#(\d{1,9})\b/g, (m, pre, id) => `${pre}<a href="/findings?id=${id}">#${id}</a>`);
    }).join('');
  }

  // A line to paste into an agent chat: it names the engagement and tells the
  // agent how to read and update it through the ASM MCP.
  function agentPrompt(t) {
    return `ASM task ${t.id} ("${t.name}"). Read it with the ASM MCP: tasks action=get id=${t.id}; `
      + `log progress with action=note, tick steps with action=check, link findings with action=link.`;
  }

  // coverageRef names the program an engagement card is for, so the card can
  // open its Coverage map: the program a new-program alert added it for, else
  // the last segment of its program URL.
  function coverageRef(t) {
    if (!t || kindOf(t) !== 'engagement') return null;
    const m = /^program:([^|]+)\|(.+)$/.exec(String(t.source || ''));
    if (m) return { platform: m[1], program: m[2] };
    try {
      const seg = new URL(t.program_url).pathname.split('/').filter(Boolean);
      if (!seg.length) return null;
      return { platform: t.platform || 'other', program: decodeURIComponent(seg[seg.length - 1]) };
    } catch (e) { return null; }
  }

  function filterTasks(tasks, q, platform, kind) {
    const needle = String(q || '').trim().toLowerCase();
    return (tasks || []).filter((t) => {
      if (platform && platform !== 'all' && t.platform !== platform) return false;
      if (kind && kind !== 'all' && kindOf(t) !== kind) return false;
      if (!needle) return true;
      const hay = [t.name, t.program_url, PLATFORM_LABELS[t.platform] || t.platform, (t.tags || []).join(' ')].join(' ').toLowerCase();
      return hay.includes(needle);
    });
  }

  function statsOf(tasks) {
    const s = { by: {}, findings: 0, reportable: 0, overdue: 0, stale: 0 };
    STATUSES.forEach((x) => { s.by[x.key] = 0; });
    (tasks || []).forEach((t) => {
      s.by[t.status] = (s.by[t.status] || 0) + 1;
      s.findings += (t.finding_ids || []).length;
      s.reportable += t.reportable || 0;
      if (t.overdue) s.overdue += 1;
      if (t.stale) s.stale += 1;
    });
    return s;
  }

  function progressOf(t) {
    const total = (t.checklist || []).length;
    const done = t.checklist_done || 0;
    return { done, total, pct: total ? Math.round((done / total) * 100) : 0 };
  }

  function cardHTML(t) {
    const p = progressOf(t);
    const host = hostOf(t.program_url);
    const findings = (t.finding_ids || []).length;
    const badges = [];
    if (t.overdue) badges.push(`<span class="tk-badge tk-badge-overdue">${icon('alarm', 11)} Overdue</span>`);
    if (t.stale) badges.push(`<span class="tk-badge tk-badge-stale" title="In progress with no activity for a week">${icon('warning', 11)} Stale</span>`);
    const meta = [];
    if (p.total) meta.push(`<span title="Checklist">${icon('check', 12)} ${p.done}/${p.total}</span>`);
    if (findings) meta.push(`<span title="Linked findings">${icon('zap', 12)} ${findings}${t.reportable ? ` <b class="tk-reportable">${t.reportable} reportable</b>` : ''}</span>`);
    if (t.notes) meta.push(`<span title="Notes">${icon('comment', 12)} ${t.notes}</span>`);
    if (t.due_date && t.status !== 'done') meta.push(`<span class="${t.overdue ? 'tk-due-late' : ''}" title="Due ${esc(t.due_date)}">${icon('alarm', 12)} ${esc(shortDate(t.due_date))}</span>`);
    if (t.status === 'done' && t.done_date) meta.push(`<span title="Finished ${esc(t.done_date)}">${icon('check', 12)} ${esc(shortDate(t.done_date))}</span>`);
    const tags = (t.tags || []).slice(0, 3).map((g) => `<span class="tk-tag">${esc(g)}</span>`).join('');
    return `
      <article class="tk-card tk-prio-${esc(t.priority)}" draggable="true" tabindex="0" role="button" data-id="${esc(t.id)}" aria-label="Open ${esc(t.name)}">
        <div class="tk-card-top">
          ${kindOf(t) === 'task' && (!t.platform || t.platform === 'other')
    ? '<span class="tk-plat tk-kind-task">Task</span>'
    : `<span class="tk-plat tk-plat-${esc(t.platform)}">${esc(PLATFORM_LABELS[t.platform] || t.platform)}</span>`}
          ${t.priority !== 'normal' ? `<span class="tk-prio">${esc(PRIORITY_LABELS[t.priority] || t.priority)}</span>` : ''}
          ${badges.join('')}
        </div>
        <div class="tk-card-name">${esc(t.name)}</div>
        ${host ? `<div class="tk-card-host">${esc(host)}</div>` : ''}
        ${p.total ? `<div class="tk-progress" title="${p.done} of ${p.total} checklist steps"><span style="width:${p.pct}%"></span></div>` : ''}
        ${tags ? `<div class="tk-tags">${tags}</div>` : ''}
        ${meta.length ? `<div class="tk-card-meta">${meta.join('')}</div>` : ''}
      </article>`;
  }

  // ── rendering ───────────────────────────────────────────────────────────

  function renderShell() {
    const el = root();
    if (!el) return;
    const platforms = Object.keys(PLATFORM_LABELS)
      .map((k) => `<option value="${k}"${state.platform === k ? ' selected' : ''}>${esc(PLATFORM_LABELS[k])}</option>`).join('');
    el.innerHTML = `
      <div class="view-header">
        <div class="view-head-main">
          <h1 class="view-title">Tasks</h1>
          <div class="view-subtitle">Your to-dos and the programs you're hunting: where each stands, your notes and the findings they produced.</div>
        </div>
        <div class="view-head-actions">
          <button type="button" class="btn btn-ghost" data-tk="new-engagement">New engagement</button>
          <button type="button" class="btn btn-primary" data-tk="new">New task</button>
        </div>
      </div>
      <div class="tk-stats" id="tk-stats"></div>
      <div class="tk-toolbar">
        <input type="search" id="tk-search" class="form-control premium-input" placeholder="Search name, URL or tag" aria-label="Search tasks" value="${esc(state.q)}">
        <select id="tk-kind" class="form-control premium-input" aria-label="Filter by type">
          <option value="all"${state.kind === 'all' ? ' selected' : ''}>Tasks and engagements</option>
          <option value="task"${state.kind === 'task' ? ' selected' : ''}>Tasks</option>
          <option value="engagement"${state.kind === 'engagement' ? ' selected' : ''}>Engagements</option>
        </select>
        <select id="tk-platform" class="form-control premium-input" aria-label="Filter by platform">
          <option value="all">All platforms</option>${platforms}
        </select>
      </div>
      <div class="tk-board" id="tk-board"></div>
      <div id="tk-layer"></div>`;
    wire(el);
  }

  function renderStats() {
    const host = document.getElementById('tk-stats');
    if (!host) return;
    const s = statsOf(state.tasks);
    const pill = (label, value, cls) => `<div class="tk-stat ${cls || ''}"><span class="tk-stat-value">${value}</span><span class="tk-stat-label">${label}</span></div>`;
    host.innerHTML = [
      pill('In progress', s.by.in_progress, 'tk-stat-progress'),
      pill('Not started', s.by.not_started),
      pill('On hold', s.by.on_hold),
      pill('Done', s.by.done, 'tk-stat-done'),
      pill('Linked findings', s.findings),
      pill('Reportable', s.reportable, s.reportable ? 'tk-stat-good' : ''),
      s.overdue ? pill('Overdue', s.overdue, 'tk-stat-warn') : '',
      s.stale ? pill('Stale', s.stale, 'tk-stat-warn') : '',
    ].join('');
  }

  function renderBoard() {
    const host = document.getElementById('tk-board');
    if (!host) return;
    const visible = filterTasks(state.tasks, state.q, state.platform, state.kind);
    host.innerHTML = STATUSES.map((col) => {
      const cards = visible.filter((t) => t.status === col.key);
      const body = cards.length
        ? cards.map(cardHTML).join('')
        : `<div class="tk-empty">${state.tasks.length ? 'Nothing here' : esc(col.hint)}</div>`;
      return `
        <section class="tk-col tk-col-${col.key}" aria-label="${esc(col.label)}">
          <header class="tk-col-head">
            <span class="tk-col-dot"></span>
            <h2>${esc(col.label)}</h2>
            <span class="tk-col-count">${cards.length}</span>
          </header>
          <div class="tk-col-body" data-drop="${col.key}">${body}</div>
          <form class="tk-quick" data-status="${col.key}">
            <input class="form-control premium-input" name="name" placeholder="Add a task" aria-label="Add a task to ${esc(col.label)}" maxlength="120">
          </form>
        </section>`;
    }).join('');
  }

  function render() {
    renderStats();
    renderBoard();
    if (state.openId) renderDrawerLists();
  }

  // ── data ────────────────────────────────────────────────────────────────

  async function load() {
    try {
      const d = await window.apiFetch('/api/tasks');
      state.tasks = d.tasks || [];
    } catch (e) {
      const board = document.getElementById('tk-board');
      if (board) board.innerHTML = `<div class="empty-state"><div class="empty-title">Could not load tasks</div><div class="empty-sub">${esc(e.message || String(e))}</div></div>`;
      return;
    }
    render();
  }

  function errText(e) {
    if (e && e.name === 'TypeError') return 'Could not reach ASM, so nothing was saved.';
    return (e && e.message) || String(e);
  }

  function upsert(task) {
    const i = state.tasks.findIndex((t) => t.id === task.id);
    if (i >= 0) state.tasks[i] = task; else state.tasks.push(task);
  }

  async function save(id, patch) {
    try {
      const d = await window.apiPost(`/api/tasks/${encodeURIComponent(id)}`, patch);
      upsert(d.task);
      render();
      flashSaved();
      return d.task;
    } catch (e) {
      window.showToast('error', 'Not saved', errText(e));
      return null;
    }
  }

  async function create(body) {
    try {
      const d = await window.apiPost('/api/tasks', body);
      upsert(d.task);
      render();
      return d.task;
    } catch (e) {
      window.showToast('error', 'Not created', errText(e));
      return null;
    }
  }

  // ── drawer ──────────────────────────────────────────────────────────────

  const current = () => state.tasks.find((t) => t.id === state.openId);

  function openDrawer(id) {
    const t = state.tasks.find((x) => x.id === id);
    if (!t) return;
    state.openId = id;
    state.returnFocus = document.activeElement;
    const layer = document.getElementById('tk-layer');
    const opt = (map, sel) => Object.keys(map).map((k) => `<option value="${k}"${k === sel ? ' selected' : ''}>${esc(map[k])}</option>`).join('');
    const isTask = kindOf(t) === 'task';
    layer.innerHTML = `
      <div class="tk-backdrop" data-tk="close"></div>
      <aside class="tk-drawer" role="dialog" aria-modal="true" aria-label="${esc(KIND_LABELS[kindOf(t)])} ${esc(t.name)}">
        <header class="tk-drawer-head">
          <input id="tk-d-name" class="tk-d-name" value="${esc(t.name)}" maxlength="120" aria-label="${esc(KIND_LABELS[kindOf(t)])} name">
          <span class="tk-saved" id="tk-saved" aria-live="polite"></span>
          <button type="button" class="tk-icon-btn" data-tk="close" aria-label="Close">${icon('close', 16)}</button>
        </header>
        <div class="tk-idrow">
          <code class="tk-id" title="Task id: agents use it with the ASM MCP tasks tool">${esc(t.id)}</code>
          <button type="button" class="btn btn-ghost tk-copy" data-tk="copy-id">${icon('copy', 13)} <span>Copy ID</span></button>
          <button type="button" class="btn btn-ghost tk-copy" data-tk="copy-prompt" title="Copies a line for an agent chat: the task id and how to read and update it through the ASM MCP">${icon('copy', 13)} <span>Copy for agent</span></button>
          ${coverageRef(t) ? '<button type="button" class="btn btn-ghost tk-copy" data-tk="coverage" title="What the agents tested on this program, what they missed and what blocked them">Coverage map</button>' : ''}
        </div>
        <div class="tk-seg" role="group" aria-label="Status" id="tk-d-status"></div>
        <div class="tk-fields">
          <label>Type<select id="tk-d-kind" class="form-control premium-input">${opt(KIND_LABELS, kindOf(t))}</select></label>
          ${isTask ? '' : `<label>Platform<select id="tk-d-platform" class="form-control premium-input">${opt(PLATFORM_LABELS, t.platform)}</select></label>`}
          <label>Priority<select id="tk-d-priority" class="form-control premium-input">${opt(PRIORITY_LABELS, t.priority)}</select></label>
          <label>Started<input id="tk-d-start" type="date" class="form-control premium-input" value="${esc(t.start_date)}"></label>
          <label>Due<input id="tk-d-due" type="date" class="form-control premium-input" value="${esc(t.due_date)}"></label>
        </div>
        <label class="tk-field-wide"${isTask && !t.program_url ? ' hidden' : ''}>${isTask ? 'Link' : 'Program URL'}
          <span class="tk-url-row">
            <input id="tk-d-url" type="url" class="form-control premium-input" value="${esc(t.program_url)}" placeholder="https://hackerone.com/program">
            <a id="tk-d-url-open" class="btn btn-ghost" target="_blank" rel="noopener noreferrer" ${t.program_url ? `href="${esc(t.program_url)}"` : 'hidden'}>${icon('external', 13)} Open</a>
          </span>
        </label>
        <label class="tk-field-wide">Tags
          <input id="tk-d-tags" class="form-control premium-input" value="${esc((t.tags || []).join(', '))}" placeholder="web, api, mobile">
        </label>
        <section class="tk-section">
          <h3>${isTask ? 'Steps' : 'Checklist'} <span id="tk-d-progress"></span></h3>
          <div id="tk-d-checklist"></div>
          <form class="tk-inline-form" data-tk-form="check">
            <input class="form-control premium-input" name="text" placeholder="Add a step" maxlength="200" aria-label="Add a checklist step">
          </form>
        </section>
        <section class="tk-section">
          <h3>Findings</h3>
          <div id="tk-d-findings"></div>
          <form class="tk-inline-form" data-tk-form="link">
            <input class="form-control premium-input" name="ids" placeholder="Finding ids, e.g. 1204, 1210" aria-label="Finding ids to link" inputmode="numeric">
            <button type="submit" class="btn btn-secondary">Link</button>
          </form>
        </section>
        <section class="tk-section">
          <h3>Notes &amp; activity</h3>
          <form class="tk-note-form" data-tk-form="note">
            <textarea class="form-control premium-input" name="text" rows="3" maxlength="5000" placeholder="What did you try, what's next? URLs and #finding ids become links. Ctrl+Enter to save." aria-label="New note"></textarea>
            <button type="submit" class="btn btn-primary">Add note</button>
          </form>
          <div id="tk-d-timeline" class="tk-timeline"></div>
        </section>
        <footer class="tk-drawer-foot">
          <span id="tk-d-dates"></span>
          ${isAdmin() ? `<button type="button" class="btn btn-ghost tk-danger" data-tk="delete">${icon('trash', 13)} Delete</button>` : ''}
        </footer>
      </aside>`;
    renderDrawerLists();
    wireDrawerFields();
    document.getElementById('tk-d-name')?.focus();
  }

  function closeDrawer() {
    state.openId = null;
    const layer = document.getElementById('tk-layer');
    if (layer) layer.innerHTML = '';
    if (state.returnFocus && typeof state.returnFocus.focus === 'function') state.returnFocus.focus();
  }

  function flashSaved() {
    const s = document.getElementById('tk-saved');
    if (!s) return;
    s.textContent = 'Saved';
    clearTimeout(state.savedTimer);
    state.savedTimer = setTimeout(() => { s.textContent = ''; }, 1400);
  }

  // The drawer parts that change after a save; the edited fields themselves
  // are left alone so typing focus is never lost.
  function renderDrawerLists() {
    const t = current();
    if (!t) { closeDrawer(); return; }
    const seg = document.getElementById('tk-d-status');
    if (seg) {
      seg.innerHTML = STATUSES.map((s) => `<button type="button" class="tk-seg-btn tk-seg-${s.key}" data-tk-status="${s.key}" aria-pressed="${t.status === s.key}">${esc(s.label)}</button>`).join('');
    }
    const p = progressOf(t);
    const prog = document.getElementById('tk-d-progress');
    if (prog) prog.textContent = p.total ? `${p.done}/${p.total}` : '';
    const list = document.getElementById('tk-d-checklist');
    if (list) {
      list.innerHTML = (t.checklist || []).map((c) => `
        <div class="tk-check${c.done ? ' is-done' : ''}">
          <label><input type="checkbox" data-tk-check="${esc(c.id)}"${c.done ? ' checked' : ''}> <span>${esc(c.text)}</span></label>
          <button type="button" class="tk-icon-btn" data-tk-uncheck-del="${esc(c.id)}" aria-label="Remove step">${icon('close', 12)}</button>
        </div>`).join('') || '<div class="tk-muted">No steps yet.</div>';
    }
    const fl = document.getElementById('tk-d-findings');
    if (fl) {
      fl.innerHTML = (t.findings || []).map((f) => f.missing
        ? `<div class="tk-finding is-missing"><span>#${Number(f.id)} no longer exists</span><button type="button" class="tk-icon-btn" data-tk-unlink="${Number(f.id)}" aria-label="Unlink finding ${Number(f.id)}">${icon('close', 12)}</button></div>`
        : `<div class="tk-finding">
            <a href="/findings?id=${Number(f.id)}" class="tk-finding-link">
              <span class="tk-sev tk-sev-${esc((f.severity || 'info').toLowerCase())}">${esc(f.severity || 'info')}</span>
              <span class="tk-finding-title">#${Number(f.id)} ${esc(f.title)}</span>
            </a>
            <span class="tk-stage tk-stage-${esc(f.stage)}">${esc(STAGE_LABELS[f.stage] || f.stage)}</span>
            <button type="button" class="tk-icon-btn" data-tk-unlink="${Number(f.id)}" aria-label="Unlink finding ${Number(f.id)}">${icon('close', 12)}</button>
          </div>`).join('') || '<div class="tk-muted">No findings linked yet.</div>';
    }
    const tl = document.getElementById('tk-d-timeline');
    if (tl) {
      tl.innerHTML = (t.entries || []).slice().reverse().map((x) => x.kind === 'note'
        ? `<div class="tk-note">
            <div class="tk-note-head"><span title="${esc(x.at)}">${esc(ago(x.at))}</span>
              ${isAdmin() ? `<button type="button" class="tk-icon-btn" data-tk-del-note="${esc(x.id)}" aria-label="Delete note">${icon('trash', 12)}</button>` : ''}</div>
            <div class="tk-note-body">${noteHTML(x.text)}</div>
          </div>`
        : `<div class="tk-event"><span class="tk-event-dot"></span>${esc(x.text)} <span title="${esc(x.at)}">· ${esc(ago(x.at))}</span></div>`).join('');
    }
    const dates = document.getElementById('tk-d-dates');
    if (dates) dates.textContent = `Created ${shortDate(t.created_at)} · updated ${ago(t.updated_at)}`;
    const open = document.getElementById('tk-d-url-open');
    if (open) {
      if (t.program_url) { open.href = t.program_url; open.hidden = false; } else { open.removeAttribute('href'); open.hidden = true; }
    }
  }

  function wireDrawerFields() {
    const bind = (id, fn) => {
      const el = document.getElementById(id);
      if (el) el.addEventListener('change', () => { if (state.openId) fn(el.value); });
    };
    bind('tk-d-name', (v) => { if (v.trim()) save(state.openId, { name: v }); });
    bind('tk-d-platform', (v) => save(state.openId, { platform: v }));
    // Switching type re-opens the drawer so the fields match it.
    bind('tk-d-kind', async (v) => { const id = state.openId; if (await save(id, { kind: v })) openDrawer(id); });
    bind('tk-d-priority', (v) => save(state.openId, { priority: v }));
    bind('tk-d-start', (v) => save(state.openId, { start_date: v }));
    bind('tk-d-due', (v) => save(state.openId, { due_date: v }));
    bind('tk-d-url', (v) => save(state.openId, { program_url: v.trim() }));
    bind('tk-d-tags', (v) => save(state.openId, { tags: v.split(',').map((x) => x.trim()).filter(Boolean) }));
  }

  // ── new engagement dialog ───────────────────────────────────────────────

  function openNewDialog(kind) {
    if (kind === 'task') { openNewTaskDialog(); return; }
    state.returnFocus = document.activeElement;
    const layer = document.getElementById('tk-layer');
    const opt = (map, sel) => Object.keys(map).map((k) => `<option value="${k}"${k === sel ? ' selected' : ''}>${esc(map[k])}</option>`).join('');
    layer.innerHTML = `
      <div class="tk-backdrop" data-tk="close"></div>
      <form class="tk-dialog" role="dialog" aria-modal="true" aria-labelledby="tk-new-title" data-tk-form="new">
        <h2 id="tk-new-title">New engagement</h2>
        <label>Program
          <span class="tk-suggest-wrap">
            <input name="name" required maxlength="120" class="form-control premium-input" placeholder="Start typing a program name" autocomplete="off"
              role="combobox" aria-autocomplete="list" aria-expanded="false" aria-controls="tk-suggest">
            <span class="tk-suggest" id="tk-suggest" role="listbox" hidden></span>
          </span>
        </label>
        <div class="tk-fields">
          <label>Platform<select name="platform" class="form-control premium-input">${opt(PLATFORM_LABELS, 'h1')}</select></label>
          <label>Status<select name="status" class="form-control premium-input">${opt(STATUS_LABELS, 'not_started')}</select></label>
          <label>Priority<select name="priority" class="form-control premium-input">${opt(PRIORITY_LABELS, 'normal')}</select></label>
          <label>Due<input name="due_date" type="date" class="form-control premium-input"></label>
        </div>
        <label>Program URL<input name="program_url" type="url" class="form-control premium-input" placeholder="https://hackerone.com/program"></label>
        <div class="tk-dialog-actions">
          <button type="button" class="btn btn-ghost" data-tk="close">Cancel</button>
          <button type="submit" class="btn btn-primary">Create</button>
        </div>
      </form>`;
    const form = layer.querySelector('form');
    form.elements.name.focus();
    form.elements.name.addEventListener('input', () => suggest(form));
  }

  // A plain to-do: a title, status, priority and due date; no platform or
  // methodology checklist.
  function openNewTaskDialog() {
    state.returnFocus = document.activeElement;
    const layer = document.getElementById('tk-layer');
    const opt = (map, sel) => Object.keys(map).map((k) => `<option value="${k}"${k === sel ? ' selected' : ''}>${esc(map[k])}</option>`).join('');
    layer.innerHTML = `
      <div class="tk-backdrop" data-tk="close"></div>
      <form class="tk-dialog" role="dialog" aria-modal="true" aria-labelledby="tk-new-title" data-tk-form="new-task">
        <h2 id="tk-new-title">New task</h2>
        <label>Title<input name="name" required maxlength="120" class="form-control premium-input" placeholder="What needs doing?" autocomplete="off"></label>
        <div class="tk-fields">
          <label>Status<select name="status" class="form-control premium-input">${opt(STATUS_LABELS, 'not_started')}</select></label>
          <label>Priority<select name="priority" class="form-control premium-input">${opt(PRIORITY_LABELS, 'normal')}</select></label>
          <label>Due<input name="due_date" type="date" class="form-control premium-input"></label>
        </div>
        <label>Tags<input name="tags" class="form-control premium-input" placeholder="recon, writeup, admin"></label>
        <div class="tk-dialog-actions">
          <button type="button" class="btn btn-ghost" data-tk="close">Cancel</button>
          <button type="submit" class="btn btn-primary">Create</button>
        </div>
      </form>`;
    layer.querySelector('form').elements.name.focus();
  }

  function mapPlatform(p) {
    const v = String(p || '').toLowerCase();
    if (v === 'hackerone') return 'h1';
    if (v === 'bugcrowd') return 'bc';
    if (v === 'intigriti') return 'it';
    if (v === 'yeswehack') return 'ywh';
    return PLATFORM_LABELS[v] ? v : 'other';
  }

  function suggest(form) {
    const input = form.elements.name;
    const box = document.getElementById('tk-suggest');
    const q = input.value.trim();
    const seq = ++state.suggestSeq;
    clearTimeout(state.suggestTimer);
    if (q.length < 2) { box.hidden = true; input.setAttribute('aria-expanded', 'false'); return; }
    state.suggestTimer = setTimeout(async () => {
      let programs = [];
      try { programs = (await window.apiFetch(`/api/tasks/programs?q=${encodeURIComponent(q)}`)).programs || []; } catch (e) { programs = []; }
      if (seq !== state.suggestSeq) return;
      if (!programs.length) { box.hidden = true; input.setAttribute('aria-expanded', 'false'); return; }
      box.innerHTML = programs.map((p, i) => `<button type="button" role="option" class="tk-suggest-item" data-i="${i}">
        <span>${esc(p.name)}</span><span class="tk-muted">${esc(PLATFORM_LABELS[mapPlatform(p.platform)] || p.platform)}</span></button>`).join('');
      box.hidden = false;
      input.setAttribute('aria-expanded', 'true');
      box.onclick = (e) => {
        const b = e.target.closest('[data-i]');
        if (!b) return;
        const p = programs[Number(b.dataset.i)];
        input.value = p.name;
        form.elements.platform.value = mapPlatform(p.platform);
        if (p.url) form.elements.program_url.value = p.url;
        box.hidden = true;
        input.setAttribute('aria-expanded', 'false');
        form.elements.status.focus();
      };
    }, 200);
  }

  // ── events ──────────────────────────────────────────────────────────────

  function wire(el) {
    el.addEventListener('input', (e) => {
      if (e.target.id === 'tk-search') { state.q = e.target.value; renderBoard(); }
    });
    el.addEventListener('change', (e) => {
      if (e.target.id === 'tk-platform') { state.platform = e.target.value; renderBoard(); }
      if (e.target.id === 'tk-kind') { state.kind = e.target.value; renderBoard(); }
    });
    el.addEventListener('click', onClick);
    el.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && document.getElementById('tk-layer')?.innerHTML) { closeDrawer(); return; }
      const card = e.target.closest && e.target.closest('.tk-card');
      if (card && (e.key === 'Enter' || e.key === ' ') && e.target === card) { e.preventDefault(); openDrawer(card.dataset.id); }
      if (e.key === 'Enter' && (e.ctrlKey || e.metaKey) && e.target.closest('[data-tk-form="note"]')) {
        e.preventDefault();
        e.target.closest('form').requestSubmit();
      }
    });
    el.addEventListener('submit', onSubmit);
    el.addEventListener('dragstart', (e) => {
      const card = e.target.closest && e.target.closest('.tk-card');
      if (!card) return;
      state.dragId = card.dataset.id;
      card.classList.add('is-dragging');
      e.dataTransfer.effectAllowed = 'move';
      try { e.dataTransfer.setData('text/plain', card.dataset.id); } catch (_) { /* old browsers */ }
    });
    el.addEventListener('dragend', (e) => {
      e.target.classList && e.target.classList.remove('is-dragging');
      el.querySelectorAll('.tk-col-body.is-over').forEach((x) => x.classList.remove('is-over'));
      state.dragId = null;
    });
    el.addEventListener('dragover', (e) => {
      const zone = e.target.closest && e.target.closest('[data-drop]');
      if (!zone || !state.dragId) return;
      e.preventDefault();
      zone.classList.add('is-over');
    });
    el.addEventListener('dragleave', (e) => {
      const zone = e.target.closest && e.target.closest('[data-drop]');
      if (zone && !zone.contains(e.relatedTarget)) zone.classList.remove('is-over');
    });
    el.addEventListener('drop', (e) => {
      const zone = e.target.closest && e.target.closest('[data-drop]');
      if (!zone || !state.dragId) return;
      e.preventDefault();
      zone.classList.remove('is-over');
      const id = state.dragId;
      const t = state.tasks.find((x) => x.id === id);
      if (t && t.status !== zone.dataset.drop) {
        t.status = zone.dataset.drop; // optimistic; the reply replaces it
        renderBoard();
        save(id, { status: zone.dataset.drop }).then((r) => { if (!r) load(); });
      }
    });
  }

  async function onClick(e) {
    const act = e.target.closest('[data-tk]');
    if (act) {
      const a = act.dataset.tk;
      if (a === 'new') { openNewDialog('task'); return; }
      if (a === 'new-engagement') { openNewDialog('engagement'); return; }
      if (a === 'close') { closeDrawer(); return; }
      if (a === 'coverage') {
        const r = coverageRef(current());
        if (r && window.CoveragePage) { closeDrawer(); window.CoveragePage.open(r.platform, r.program); }
        return;
      }
      if (a === 'copy-id' || a === 'copy-prompt') {
        const t = current();
        if (!t) return;
        const text = a === 'copy-id' ? t.id : agentPrompt(t);
        const copy = window.copyToClipboard || (window.ClipboardUtilsPage && window.ClipboardUtilsPage.copyToClipboard);
        try {
          await copy(text);
          const label = act.querySelector('span');
          const was = label.textContent;
          label.textContent = 'Copied';
          setTimeout(() => { label.textContent = was; }, 1400);
        } catch (err) {
          window.showToast('error', 'Copy failed', `Select and copy it by hand: ${t.id}`);
        }
        return;
      }
      if (a === 'delete') {
        const t = current();
        if (!t) return;
        const ok = window.uiConfirm ? await window.uiConfirm(`Delete "${t.name}" and its notes? Linked findings are not touched.`) : window.confirm('Delete this engagement?');
        if (!ok) return;
        try {
          await window.apiPost(`/api/tasks/${encodeURIComponent(t.id)}/delete`, {});
          state.tasks = state.tasks.filter((x) => x.id !== t.id);
          closeDrawer();
          render();
        } catch (err) { window.showToast('error', 'Not deleted', errText(err)); }
        return;
      }
    }
    const card = e.target.closest('.tk-card');
    if (card) { openDrawer(card.dataset.id); return; }
    const t = current();
    if (!t) return;
    const st = e.target.closest('[data-tk-status]');
    if (st) { save(t.id, { status: st.dataset.tkStatus }); return; }
    const chk = e.target.closest('[data-tk-check]');
    if (chk) {
      const checklist = t.checklist.map((c) => (c.id === chk.dataset.tkCheck ? { ...c, done: chk.checked } : c));
      save(t.id, { checklist });
      return;
    }
    const delStep = e.target.closest('[data-tk-uncheck-del]');
    if (delStep) {
      save(t.id, { checklist: t.checklist.filter((c) => c.id !== delStep.dataset.tkUncheckDel) });
      return;
    }
    const unlink = e.target.closest('[data-tk-unlink]');
    if (unlink) {
      const id = Number(unlink.dataset.tkUnlink);
      save(t.id, { finding_ids: (t.finding_ids || []).filter((x) => x !== id) });
      return;
    }
    const delNote = e.target.closest('[data-tk-del-note]');
    if (delNote) {
      try {
        const d = await window.apiPost(`/api/tasks/${encodeURIComponent(t.id)}/notes/${encodeURIComponent(delNote.dataset.tkDelNote)}/delete`, {});
        upsert(d.task);
        render();
      } catch (err) { window.showToast('error', 'Not deleted', errText(err)); }
    }
  }

  async function onSubmit(e) {
    const form = e.target;
    if (form.classList.contains('tk-quick')) {
      e.preventDefault();
      const name = form.elements.name.value.trim();
      if (!name) return;
      const made = await create({ name, status: form.dataset.status, kind: 'task' });
      if (made) {
        const again = root().querySelector(`.tk-quick[data-status="${form.dataset.status}"] input`);
        if (again) again.focus();
      }
      return;
    }
    const kind = form.dataset.tkForm;
    if (!kind) return;
    e.preventDefault();
    if (kind === 'new-task') {
      const f = form.elements;
      const body = { kind: 'task', name: f.name.value, status: f.status.value, priority: f.priority.value };
      if (f.due_date.value) body.due_date = f.due_date.value;
      const tags = f.tags.value.split(',').map((x) => x.trim()).filter(Boolean);
      if (tags.length) body.tags = tags;
      const made = await create(body);
      if (made) openDrawer(made.id);
      return;
    }
    if (kind === 'new') {
      const f = form.elements;
      const body = { kind: 'engagement', name: f.name.value, platform: f.platform.value, status: f.status.value, priority: f.priority.value };
      if (f.due_date.value) body.due_date = f.due_date.value;
      if (f.program_url.value.trim()) body.program_url = f.program_url.value.trim();
      const made = await create(body);
      if (made) openDrawer(made.id);
      return;
    }
    const t = current();
    if (!t) return;
    if (kind === 'check') {
      const text = form.elements.text.value.trim();
      if (!text) return;
      const r = await save(t.id, { checklist: [...(t.checklist || []), { text, done: false }] });
      if (r) { form.elements.text.value = ''; form.elements.text.focus(); }
      return;
    }
    if (kind === 'link') {
      const ids = form.elements.ids.value.split(/[\s,#]+/).map((x) => Number(x)).filter((n) => Number.isInteger(n) && n > 0);
      if (!ids.length) { window.showToast('warning', 'No ids', 'Enter one or more finding ids, e.g. 1204, 1210.'); return; }
      const r = await save(t.id, { finding_ids: [...new Set([...(t.finding_ids || []), ...ids])] });
      if (r) form.elements.ids.value = '';
      return;
    }
    if (kind === 'note') {
      const text = form.elements.text.value.trim();
      if (!text) return;
      try {
        const d = await window.apiPost(`/api/tasks/${encodeURIComponent(t.id)}/notes`, { text });
        upsert(d.task);
        render();
        form.elements.text.value = '';
        form.elements.text.focus();
      } catch (err) { window.showToast('error', 'Note not saved', errText(err)); }
    }
  }

  async function loadTasksPage() {
    if (!root()) return;
    // A refresh keeps an open drawer open; only the data and the board change.
    if (document.getElementById('tk-board')) { await load(); return; }
    renderShell();
    const board = document.getElementById('tk-board');
    if (board) board.innerHTML = '<div class="tk-muted">Loading…</div>';
    await load();
  }

  window.loadTasksPage = loadTasksPage;
  window.TasksPage = { cardHTML, noteHTML, filterTasks, statsOf, hostOf, progressOf, mapPlatform, agentPrompt, kindOf, coverageRef, STATUSES };
})();
