// Coverage Map: every engagement as a row of a database, like a Notion
// table. A row is a program you work or that agents tested: its Tasks card
// (status, priority, steps, notes, findings) joined with what the coverage
// map holds for it (GET /api/engagements).
//
//   Views     Active, All, Needs you (blocked tests), By platform, Board, and
//             any view you save (filters, sort, grouping, layout), kept in
//             this browser
//   Cells     status, priority and due date are edited in place; the
//             Properties menu shows and hides columns
//   Blocked   every blocked test says what it waits on (a second account, a
//             WAF, 2FA…): the Blocked on column counts them
//   Open      a row opens as a page in a side panel: its fields, what needs
//             you, the steps table (status, priority, who, note, findings per
//             step) with the agents' tests under it, notes, hosts, findings
//
// An agent continues an engagement from its id: MCP tasks action=get returns
// the card, the steps and the coverage still open.
//
// The list is light: each row carries a summary of its card (counts in place
// of the steps, notes and findings). Opening a row loads its whole card
// (GET /api/engagements/card) and its coverage map, once; a refresh reloads
// them only when the row's summary says they changed. Search, filters,
// sorting and grouping run in the browser on the summaries.
(() => {
  const RESULT_LABELS = {
    finding: 'Finding', clean: 'Clean', partial: 'In progress', retry: 'To retry', blocked: 'Blocked', skipped: "Won't do", untested: 'Not tested',
  };
  const GLYPHS = { finding: '!', blocked: '⊘', retry: '↻', partial: '◐', clean: '✓', skipped: '–', untested: '' };
  // Open work first: what needs you, what to retry, what is half done; then
  // what is finished.
  const CELL_ORDER = { blocked: 0, retry: 1, partial: 2, finding: 3, clean: 4, skipped: 5 };
  const HOST_ORDER = ['finding', 'blocked', 'retry', 'partial', 'clean', 'skipped'];
  const PLATFORMS = {
    h1: 'HackerOne', ywh: 'YesWeHack', bc: 'Bugcrowd', it: 'Intigriti', sa: 'bugbounty.sa', cantina: 'Cantina', bizone: 'BI.ZONE',
    ha: 'HackAdvisor', private: 'Private', other: 'Other', manual: 'Imported',
  };
  const STATUSES = { not_started: 'Not started', in_progress: 'In progress', on_hold: 'On hold', done: 'Done' };
  const PRIORITIES = { high: 'High', normal: 'Normal', low: 'Low' };
  const STEP_STATUSES = { todo: 'To do', doing: 'Doing', blocked: 'Blocked', done: 'Done' };
  // What a blocked test waits on (the coverage reason), long and short.
  const REASONS = {
    account: 'Needs an account', 'second-account': 'Needs a 2nd account', mfa: '2FA / OTP / verification', waf: 'WAF / rate limit',
    captcha: 'CAPTCHA', payment: 'Payment / KYC', operator: 'Needs info from you', tool: 'Tool error', other: 'Other', '': 'No reason given',
  };
  const REASON_SHORT = {
    account: 'Account', 'second-account': '2nd account', mfa: '2FA', waf: 'WAF', captcha: 'CAPTCHA', payment: 'Payment',
    operator: 'Your input', tool: 'Tool error', other: 'Other', '': 'No reason',
  };
  const COMMON_CLASSES = ['idor', 'auth-bypass', 'xss', 'sqli', 'ssrf', 'business-logic', 'race', 'file-upload'];
  // The table's columns after the name. hidden: off until shown from Properties.
  const COLUMNS = [
    { key: 'platform', label: 'Platform', width: 108 },
    { key: 'status', label: 'Status', width: 134 },
    { key: 'priority', label: 'Priority', width: 104 },
    { key: 'progress', label: 'Steps', width: 124 },
    { key: 'tests', label: 'Tests', width: 244 },
    { key: 'blocked', label: 'Blocked on', width: 196 },
    { key: 'accounts', label: 'Accounts', width: 92 },
    { key: 'findings', label: 'Findings', width: 84 },
    { key: 'due', label: 'Due', width: 140, hidden: true },
    { key: 'hosts', label: 'Hosts', width: 76, hidden: true },
    { key: 'tags', label: 'Tags', width: 170, hidden: true },
    { key: 'updated', label: 'Updated', width: 104 },
  ];
  const NAME_WIDTH = 280;
  // Built-in views. A view is a filter, a sort, a grouping and a layout.
  const VIEWS = [
    { id: 'active', name: 'Active', status: 'open', sort: { key: 'updated', dir: 'desc' } },
    { id: 'all', name: 'All', status: 'all', sort: { key: 'updated', dir: 'desc' } },
    { id: 'needs', name: 'Needs you', status: 'open', needs: true, sort: { key: 'blocked', dir: 'desc' } },
    { id: 'platform', name: 'By platform', status: 'open', group: 'platform', sort: { key: 'updated', dir: 'desc' } },
    { id: 'board', name: 'Board', status: 'all', layout: 'board', sort: { key: 'updated', dir: 'desc' } },
  ];
  const LIST_ROWS = 150;
  const DETAIL_CLAMP = 240;
  const LIVE_MS = 20000;
  const DEFAULT_SECTIONS = ['needs', 'work'];
  const STORE = { views: 'autoar.coverage.views', cols: 'autoar.coverage.cols', view: 'autoar.coverage.view' };

  const state = {
    rows: [], loaded: false, loading: false, error: '',
    view: 'active', q: '', platform: 'all', status: 'open', needs: false, sort: { key: 'updated', dir: 'desc' }, group: '', layout: 'table',
    cols: null, saved: [], menu: '', peek: '', sections: new Set(), testFilter: {},
    maps: {}, mapErr: {}, mapAt: {}, more: new Set(),
    cards: {}, cardErr: {}, // whole cards by id, loaded when a row is opened
    live: true, timer: null, seq: 0, focusKey: '', drag: null,
    hunts: false, // this server has a hunt engine
  };

  const esc = window.esc || ((v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])));
  const icon = (name, size) => (typeof window.uiIcon === 'function' ? window.uiIcon(name, size || 13) : '');
  const root = () => document.getElementById('view-coverage');
  const toast = (msg, kind) => { if (window.showToast) window.showToast(kind || 'success', msg); };
  const store = {
    get(k, d) { try { const v = window.localStorage && window.localStorage.getItem(k); return v ? JSON.parse(v) : d; } catch (_) { return d; } },
    set(k, v) { try { if (window.localStorage) window.localStorage.setItem(k, JSON.stringify(v)); } catch (_) { /* full or blocked */ } },
  };

  // ── pure helpers (exported for tests) ───────────────────────────────────

  function stateOf(cells) {
    if (!cells || !cells.length) return 'untested';
    for (const r of HOST_ORDER) if (cells.some((c) => c.result === r)) return r;
    return 'clean';
  }

  // testedCounts reads a row's coverage: done (clean or finding), open (in
  // progress or to retry), blocked and won't-do tests.
  function testedCounts(row) {
    const b = (row && row.by_result) || {};
    return {
      done: (b.clean || 0) + (b.finding || 0), open: (b.partial || 0) + (b.retry || 0), blocked: b.blocked || 0,
      skipped: b.skipped || 0, total: row ? row.cells || 0 : 0,
    };
  }

  // blockedOf lists what a row's blocked tests wait on, most first.
  function blockedOf(row) {
    const m = (row && row.blocked) || {};
    const out = Object.entries(m).filter(([, n]) => n > 0).map(([reason, n]) => ({ reason, n }));
    const counted = out.reduce((a, x) => a + x.n, 0);
    const all = testedCounts(row).blocked;
    if (all > counted) out.push({ reason: '', n: all - counted }); // recorded before reasons, or none sent
    out.sort((a, b) => b.n - a.n || a.reason.localeCompare(b.reason));
    return out;
  }

  function checklistCounts(card) {
    if (card && card.checklist_total !== undefined && !Array.isArray(card.checklist)) {
      return { done: card.checklist_done || 0, total: card.checklist_total || 0 }; // a list summary
    }
    const list = (card && card.checklist) || [];
    return { done: list.filter((i) => i.done).length, total: list.length };
  }

  // statusOf: a program the agents tested before it had a card counts as not
  // started; setting its status makes the card.
  function statusOf(row) { return row.card ? (row.card.status || 'not_started') : 'not_started'; }

  // Counts a row shows, from its summary or from its whole card.
  function notesCount(card) {
    if (!card) return 0;
    return Array.isArray(card.entries) ? card.entries.filter((e) => e.kind === 'note').length : (card.notes || 0);
  }
  function findingsCount(card) {
    if (!card) return 0;
    return Array.isArray(card.findings) ? card.findings.length : (card.findings_count || 0);
  }

  // summaryOf turns a whole card (as an edit returns it) back into the row's
  // summary, so the row's counts follow the edit without reloading the list.
  function summaryOf(card) {
    return {
      id: card.id, name: card.name, platform: card.platform, program_url: card.program_url || '', status: card.status,
      priority: card.priority, tags: card.tags || [], start_date: card.start_date || '', due_date: card.due_date || '',
      updated_at: card.updated_at, checklist_done: checklistCounts(card).done, checklist_total: (card.checklist || []).length,
      notes: notesCount(card), findings_count: findingsCount(card),
    };
  }

  function filterRows(rows, f) {
    const o = { q: '', platform: 'all', status: 'open', needs: false, ...(f || {}) };
    const needle = String(o.q || '').trim().toLowerCase();
    return (rows || []).filter((r) => {
      const st = statusOf(r);
      if (o.status === 'open' && st === 'done') return false;
      if (o.status !== 'open' && o.status !== 'all' && st !== o.status) return false;
      if (o.platform !== 'all' && r.platform !== o.platform) return false;
      if (o.needs && !testedCounts(r).blocked) return false;
      if (!needle) return true;
      const c = r.card || {};
      return [r.name, r.program, r.platform, PLATFORMS[r.platform], c.program_url, (c.tags || []).join(' '), r.key]
        .join(' ').toLowerCase().includes(needle);
    });
  }

  const STATUS_RANK = { in_progress: 0, not_started: 1, on_hold: 2, done: 3 };
  const PRIORITY_RANK = { high: 0, normal: 1, low: 2 };
  // sortValue is what a column sorts by; strings sort A-Z, numbers low-high.
  function sortValue(r, key) {
    const c = r.card || {};
    switch (key) {
      case 'name': return String(r.name || r.program || '').toLowerCase();
      case 'platform': return String(PLATFORMS[r.platform] || r.platform || '').toLowerCase();
      case 'status': return STATUS_RANK[statusOf(r)] ?? 9;
      case 'priority': return PRIORITY_RANK[c.priority || 'normal'] ?? 9;
      case 'progress': { const k = checklistCounts(r.card); return k.total ? k.done / k.total : -1; }
      case 'tests': return testedCounts(r).done;
      case 'blocked': return testedCounts(r).blocked;
      case 'accounts': return r.accounts || 0;
      case 'findings': return findingsCount(r.card);
      case 'due': return c.due_date || '9999';
      case 'hosts': return r.hosts || 0;
      case 'tags': return (c.tags || []).join(',');
      default: return r.activity_at || 0;
    }
  }

  function sortRows(rows, sort) {
    const s = sort || { key: 'updated', dir: 'desc' };
    const dir = s.dir === 'asc' ? 1 : -1;
    return (rows || []).slice().sort((a, b) => {
      const x = sortValue(a, s.key); const y = sortValue(b, s.key);
      const d = typeof x === 'number' && typeof y === 'number' ? x - y : String(x).localeCompare(String(y));
      return d * dir || (b.activity_at || 0) - (a.activity_at || 0);
    });
  }

  // groupRows splits rows by platform or status, in a fixed order.
  function groupRows(rows, by) {
    if (!by) return [{ key: '', label: '', rows }];
    const order = by === 'status' ? Object.keys(STATUSES) : Array.from(new Set(rows.map((r) => r.platform || ''))).sort((a, b) => String(PLATFORMS[a] || a).localeCompare(String(PLATFORMS[b] || b)));
    const groups = order.map((k) => ({
      key: k, label: by === 'status' ? STATUSES[k] : (PLATFORMS[k] || k || 'No platform'),
      rows: rows.filter((r) => (by === 'status' ? statusOf(r) : (r.platform || '')) === k),
    }));
    return by === 'status' ? groups : groups.filter((g) => g.rows.length);
  }

  // cellsOf flattens a coverage map into test lines, open work first.
  function cellsOf(map) {
    const out = [];
    for (const h of (map && map.hosts) || []) for (const c of h.cells || []) out.push({ ...c, host: h.host });
    out.sort((a, b) => ((CELL_ORDER[a.result] ?? 9) - (CELL_ORDER[b.result] ?? 9)) || ((b.updated_at || 0) - (a.updated_at || 0)));
    return out;
  }

  // removeText is the confirm dialog for removing an engagement: what goes and
  // what stays.
  function removeText(row) {
    const parts = [];
    const c = row.card;
    if (c) {
      const steps = checklistCounts(c).total;
      const notes = notesCount(c);
      parts.push(`its Tasks card (${steps} step${steps === 1 ? '' : 's'}, ${notes} note${notes === 1 ? '' : 's'})`);
    }
    if (row.cells) parts.push(`the ${row.cells} test${row.cells === 1 ? '' : 's'} the agents recorded on ${row.program}`);
    const what = parts.length ? `This deletes ${parts.join(' and ')}.` : 'This removes it from the list.';
    return `Remove ${row.name || row.program || row.key}?\n${what} Findings stay. This can't be undone. If an agent records a test on this program later, it shows up here again.`;
  }

  // agentHandoff is what you paste to an agent in another session so it picks
  // the engagement up where it stands.
  function agentHandoff(row, origin) {
    const ref = row.card ? row.card.id : row.key;
    const where = [PLATFORMS[row.platform] || row.platform, row.program].filter(Boolean).join(' ');
    const lines = [
      `Continue the AutoAR engagement "${row.name}"${where ? ` (${where})` : ''}. Engagement id: ${ref}`,
      `1. Read it over the AutoAR MCP: tasks action=get id=${ref} (details, notes, the steps, and the coverage still open: retry, blocked, in progress, and the live hosts nobody tested).`,
      `2. Work the open steps and the open coverage first. Record every test with coverage action=record${row.program ? ` (platform=${row.platform}, program=${row.program})` : ''}: partial when you start, then clean, finding or blocked. A blocked test needs a reason (account, second-account, mfa, waf, captcha, payment, operator, tool, other) and the rest in detail.`,
      `3. Tick steps with tasks action=check id=${ref} item=<number>, add the steps you plan with tasks action=add_step id=${ref}, and log progress with tasks action=note id=${ref}.`,
    ];
    if (origin) lines.push(`Dashboard: ${origin}/coverage?e=${encodeURIComponent(ref)}`);
    return lines.join('\n');
  }

  function ago(sec) {
    if (!sec) return '';
    const iso = new Date(sec * 1000).toISOString();
    return typeof window.timeAgo === 'function' ? window.timeAgo(iso) : iso.slice(0, 10);
  }
  const agoISO = (iso) => (iso ? (typeof window.timeAgo === 'function' ? window.timeAgo(iso) : String(iso).slice(0, 10)) : '');

  function visibleCols() {
    const on = state.cols || COLUMNS.filter((c) => !c.hidden).map((c) => c.key);
    return COLUMNS.filter((c) => on.includes(c.key));
  }

  // ── rendering: pieces ───────────────────────────────────────────────────

  function bar(done, total) {
    const pct = total ? Math.round((done / total) * 100) : 0;
    return `<span class="eg-bar" aria-hidden="true"><span style="width:${pct}%"></span></span>`;
  }

  function opts(map, cur, blank) {
    return (blank ? `<option value=""${!cur ? ' selected' : ''}>${esc(blank)}</option>` : '')
      + Object.entries(map).map(([k, l]) => `<option value="${esc(k)}"${k === cur ? ' selected' : ''}>${esc(l)}</option>`).join('');
  }

  // statusSelect is a status chip you can change in place.
  function statusSelect(r, cls) {
    const st = statusOf(r);
    return `<label class="eg-schip ${cls || ''}" data-s="${esc(st)}"><span class="cv-sr">Status</span>
      <select data-eg-field="status" data-key="${esc(r.key)}">${opts(STATUSES, st)}</select></label>`;
  }

  function prioritySelect(r) {
    const p = (r.card && r.card.priority) || 'normal';
    return `<label class="eg-pri" data-p="${esc(p)}"><span class="cv-sr">Priority</span>
      <select data-eg-field="priority" data-key="${esc(r.key)}">${opts(PRIORITIES, p)}</select></label>`;
  }

  function testsWords(r) {
    const t = testedCounts(r);
    if (!t.total) return '<span class="eg-dim">Not tested</span>';
    const part = (cls, n, word, title) => (n ? `<span class="eg-tw" title="${esc(title)}"><span class="eg-dot cv-r-${cls}" aria-hidden="true"></span>${n} ${word}</span>` : '');
    return part('clean', t.done, 'done', 'clean or finding')
      + part('partial', t.open, 'open', 'in progress or to retry')
      + part('blocked', t.blocked, 'blocked', 'waiting on something: see Blocked on')
      + (!t.done && !t.open && !t.blocked ? part('skipped', t.skipped, "won't do", "you decided not to test these") : '');
  }

  function blockedChips(r, max) {
    const list = blockedOf(r);
    if (!list.length) return '<span class="eg-dim">—</span>';
    const shown = list.slice(0, max || 2).map((b) => `<span class="eg-why" data-why="${esc(b.reason)}" title="${esc(`${REASONS[b.reason] || b.reason}: ${b.n}`)}">${esc(REASON_SHORT[b.reason] || b.reason)} <b>${b.n}</b></span>`).join('');
    const rest = list.length - (max || 2);
    return shown + (rest > 0 ? `<span class="eg-dim eg-more-n">+${rest}</span>` : '');
  }

  function cellHTML(r, col) {
    const c = r.card || {};
    switch (col.key) {
      case 'platform': return `<span class="eg-pchip" data-p="${esc(r.platform)}">${esc(PLATFORMS[r.platform] || r.platform || '—')}</span>`;
      case 'status': return statusSelect(r);
      case 'priority': return prioritySelect(r);
      case 'progress': {
        const ck = checklistCounts(r.card);
        return ck.total ? `${bar(ck.done, ck.total)}<span class="eg-num">${ck.done}/${ck.total}</span>` : '<span class="eg-dim">—</span>';
      }
      case 'tests': return testsWords(r);
      case 'blocked': return blockedChips(r, 2);
      case 'accounts': return r.accounts ? `<span class="eg-acc">${icon('user', 12)}${r.accounts}</span>` : '<span class="eg-dim">none</span>';
      case 'findings': { const n = findingsCount(r.card); return n ? `<span class="eg-fxn">${n}</span>` : '<span class="eg-dim">0</span>'; }
      case 'due': return dateInput(r, 'due_date', c.due_date, 'Due date');
      case 'hosts': return r.hosts ? `<span class="eg-num">${r.hosts}</span>` : '<span class="eg-dim">—</span>';
      case 'tags': return (c.tags || []).length ? (c.tags || []).map((t) => `<span class="eg-tag">${esc(t)}</span>`).join('') : '<span class="eg-dim">—</span>';
      case 'updated': return `<span class="eg-when">${esc(ago(r.activity_at))}</span>`;
      default: return '';
    }
  }

  function rowHTML(r) {
    const open = state.peek === r.key;
    return `<tr class="eg-tr${open ? ' open' : ''}" data-key="${esc(r.key)}">
      <th scope="row" class="eg-td eg-namecell">
        <button type="button" class="eg-open" data-eg="open" data-key="${esc(r.key)}" aria-haspopup="dialog">
          <span class="eg-title">${esc(r.name || r.program || r.key)}</span>${r.program && r.program !== r.name ? `<span class="eg-handle">${esc(r.program)}</span>` : ''}
          <span class="eg-openhint" aria-hidden="true">${icon('panel', 12)} Open</span>
        </button></th>
      ${visibleCols().map((col) => `<td class="eg-td eg-c-${col.key}">${cellHTML(r, col)}</td>`).join('')}
    </tr>`;
  }

  function tableHTML(rows) {
    const cols = visibleCols();
    const width = NAME_WIDTH + cols.reduce((a, c) => a + c.width, 0);
    const sortMark = (k) => (state.sort.key === k ? `<span class="eg-sortmark" aria-hidden="true">${state.sort.dir === 'asc' ? '↑' : '↓'}</span>` : '');
    const ariaSort = (k) => (state.sort.key === k ? ` aria-sort="${state.sort.dir === 'asc' ? 'ascending' : 'descending'}"` : '');
    const head = `<tr><th scope="col" class="eg-th eg-namecell"${ariaSort('name')}><button type="button" data-eg="sort" data-k="name">Name ${sortMark('name')}</button></th>
      ${cols.map((c) => `<th scope="col" class="eg-th"${ariaSort(c.key)}>${c.key === 'tags' ? esc(c.label) : `<button type="button" data-eg="sort" data-k="${c.key}">${esc(c.label)} ${sortMark(c.key)}</button>`}</th>`).join('')}</tr>`;
    const groups = groupRows(rows, state.group);
    const body = groups.map((g) => (g.label ? `<tr class="eg-grp"><th colspan="${cols.length + 1}" scope="rowgroup"><span>${esc(g.label)}</span><span class="eg-grp-n">${g.rows.length}</span></th></tr>` : '')
      + g.rows.map(rowHTML).join('')).join('');
    return `<div class="eg-scroll"><table class="eg-tbl" style="min-width:${width}px">
      <colgroup><col style="width:${NAME_WIDTH}px">${cols.map((c) => `<col style="width:${c.width}px">`).join('')}</colgroup>
      <thead>${head}</thead><tbody>${body || `<tr><td colspan="${cols.length + 1}" class="eg-dim eg-pad">Nothing matches these filters.</td></tr>`}</tbody></table></div>`;
  }

  function boardCardHTML(r) {
    const ck = checklistCounts(r.card);
    const fx = findingsCount(r.card);
    return `<li class="eg-bcard" draggable="true" data-key="${esc(r.key)}">
      <button type="button" class="eg-bcard-open" data-eg="open" data-key="${esc(r.key)}" aria-haspopup="dialog">
        <span class="eg-title">${esc(r.name || r.program || r.key)}</span>
        <span class="eg-bmeta"><span class="eg-pchip" data-p="${esc(r.platform)}">${esc(PLATFORMS[r.platform] || r.platform || '—')}</span>${fx ? `<span class="eg-fxn" title="findings">${fx}</span>` : ''}</span>
        ${ck.total ? `<span class="eg-bline">${bar(ck.done, ck.total)}<span class="eg-num">${ck.done}/${ck.total} steps</span></span>` : ''}
        <span class="eg-bline eg-tests">${testsWords(r)}</span>
        ${testedCounts(r).blocked ? `<span class="eg-bline">${blockedChips(r, 3)}</span>` : ''}
      </button></li>`;
  }

  function boardHTML(rows) {
    return `<div class="eg-board">${groupRows(rows, 'status').map((g) => `<section class="eg-bcol" data-drop="${esc(g.key)}" aria-label="${esc(g.label)}">
      <header><span class="eg-schip" data-s="${esc(g.key)}">${esc(g.label)}</span><span class="eg-grp-n">${g.rows.length}</span></header>
      <ul>${g.rows.map(boardCardHTML).join('') || '<li class="eg-dim eg-bempty">Drop an engagement here</li>'}</ul></section>`).join('')}</div>`;
  }

  function viewsHTML() {
    const tab = (v, custom) => `<span class="eg-vtab-wrap"><button type="button" role="tab" class="eg-vtab${state.view === v.id ? ' on' : ''}" aria-selected="${state.view === v.id}" data-eg="view" data-v="${esc(v.id)}">
      ${icon(v.layout === 'board' ? 'board' : 'table', 13)}${esc(v.name)}</button>${custom ? `<button type="button" class="eg-vdel" data-eg="del-view" data-v="${esc(v.id)}" aria-label="Delete the view ${esc(v.name)}" title="Delete this view">${icon('close', 11)}</button>` : ''}</span>`;
    return `<div class="eg-views" role="tablist" aria-label="Views">${VIEWS.map((v) => tab(v, false)).join('')}${state.saved.map((v) => tab(v, true)).join('')}
      <button type="button" class="eg-vadd" data-eg="save-view" title="Save the current filters, sort and grouping as a view">${icon('plus', 13)} Save view</button></div>`;
  }

  function toolbarHTML(rows) {
    const plats = Array.from(new Set(state.rows.map((r) => r.platform).filter(Boolean))).sort();
    const counts = { open: 0, all: state.rows.length };
    for (const r of state.rows) { const s = statusOf(r); counts[s] = (counts[s] || 0) + 1; if (s !== 'done') counts.open++; }
    const stOpts = [['open', 'Not done'], ['all', 'Any status'], ['in_progress', 'In progress'], ['not_started', 'Not started'], ['on_hold', 'On hold'], ['done', 'Done']]
      .map(([k, l]) => `<option value="${k}"${state.status === k ? ' selected' : ''}>${esc(l)} (${counts[k] || 0})</option>`).join('');
    const colMenu = state.menu === 'cols' ? `<div class="eg-menu" role="menu" aria-label="Properties">
        <div class="eg-menu-title">Properties</div>
        ${COLUMNS.map((c) => `<label class="eg-menu-item"><input type="checkbox" data-eg-col="${c.key}"${visibleCols().some((v) => v.key === c.key) ? ' checked' : ''}> ${esc(c.label)}</label>`).join('')}
        <button type="button" class="eg-menu-reset" data-eg="cols-reset">Reset columns</button></div>` : '';
    return `<div class="eg-toolbar">
      <input id="eg-q" type="search" placeholder="Search" value="${esc(state.q)}" aria-label="Search engagements">
      <select id="eg-platform" aria-label="Platform"><option value="all">All platforms</option>${plats.map((p) => `<option value="${esc(p)}"${state.platform === p ? ' selected' : ''}>${esc(PLATFORMS[p] || p)}</option>`).join('')}</select>
      <select id="eg-status" aria-label="Status">${stOpts}</select>
      ${state.layout === 'table' ? `<select id="eg-group" aria-label="Group by"><option value="">No grouping</option><option value="platform"${state.group === 'platform' ? ' selected' : ''}>Group by platform</option><option value="status"${state.group === 'status' ? ' selected' : ''}>Group by status</option></select>` : ''}
      <label class="eg-needs"><input type="checkbox" id="eg-needs"${state.needs ? ' checked' : ''}> Blocked only</label>
      <span class="eg-count">${rows.length} of ${state.rows.length}</span>
      <span class="eg-spacer"></span>
      ${state.layout === 'table' ? `<span class="eg-menu-wrap"><button type="button" class="btn btn-ghost btn-sm" data-eg="menu-cols" aria-expanded="${state.menu === 'cols'}">${icon('sliders', 13)} Properties</button>${colMenu}</span>` : ''}
      <label class="cv-live"><input type="checkbox" id="eg-live"${state.live ? ' checked' : ''}> Live</label>
      <button type="button" class="btn btn-ghost btn-sm" data-eg="refresh">Refresh</button>
    </div>`;
  }

  // ── rendering: the opened engagement (side panel) ───────────────────────

  // fullCard is the row's whole card once its row was opened and it loaded.
  function fullCard(r) { return r.card ? state.cards[r.card.id] || null : null; }

  function cardPendingHTML(r, what) {
    const err = r.card && state.cardErr[r.card.id];
    return err ? `<div class="cv-error">${esc(err)}</div>` : `<div class="eg-dim eg-pad">Loading ${esc(what)}…</div>`;
  }

  function section(r, key, title, meta, inner) {
    const id = `${r.key}:${key}`;
    const open = state.sections.has(id);
    return `<details class="eg-sec" data-sec="${esc(id)}"${open ? ' open' : ''}>
      <summary><span class="eg-sec-caret" aria-hidden="true">▸</span><span class="eg-sec-title">${esc(title)}</span>${meta ? `<span class="eg-sec-meta">${meta}</span>` : ''}</summary>
      <div class="eg-sec-body">${open ? inner() : ''}</div></details>`;
  }

  // dateInput stays blank until it is used while it has no date: Safari shows today's
  // date in an empty field, and on this background it reads like a date that was set.
  function dateInput(r, field, value, label) {
    return `<input type="date" class="eg-datein${value ? '' : ' tk-due-empty'}" data-eg-field="${field}" data-key="${esc(r.key)}" value="${esc(value || '')}" aria-label="${label}">`;
  }

  function prop(label, value) {
    return `<div class="eg-prop"><div class="eg-prop-k">${esc(label)}</div><div class="eg-prop-v">${value}</div></div>`;
  }

  function propsHTML(r) {
    const c = fullCard(r) || r.card || null;
    const link = c && c.program_url ? `<a href="${esc(c.program_url)}" target="_blank" rel="noopener noreferrer">${esc(c.program_url)} ${icon('external', 12)}</a>` : '';
    const ref = c ? c.id : r.key;
    return `<div class="eg-props">
      ${prop('Status', statusSelect(r))}
      ${prop('Priority', prioritySelect(r))}
      ${prop('Platform', `<span class="eg-pchip" data-p="${esc(r.platform)}">${esc(PLATFORMS[r.platform] || r.platform || '—')}</span>`)}
      ${prop('Program', `${r.program ? `<code>${esc(r.program)}</code> ` : ''}${link}${!r.program && !link ? '<span class="eg-dim">—</span>' : ''}`)}
      ${prop('Due', dateInput(r, 'due_date', c && c.due_date, 'Due date'))}
      ${prop('Started', dateInput(r, 'start_date', c && c.start_date, 'Start date'))}
      ${prop('Tags', `<input class="eg-cellin" data-eg-field="tags" data-key="${esc(r.key)}" value="${esc(((c && c.tags) || []).join(', '))}" placeholder="Empty" aria-label="Tags, comma separated">`)}
      ${prop('Test accounts', r.accounts ? `${r.accounts} saved <button type="button" class="eg-link" data-eg="accounts">Open</button>` : '<span class="eg-dim">None saved. Agents save the ones they make with test_accounts.</span>')}
      ${prop('Engagement id', `<code class="eg-id">${esc(ref)}</code>`)}
    </div>`;
  }

  // needsHTML is what is waiting on you: the blocked tests by what they wait on.
  function needsHTML(r, map) {
    const list = blockedOf(r);
    if (!list.length) return '';
    let detail = '';
    if (map) {
      const cells = cellsOf(map).filter((x) => x.result === 'blocked');
      const by = new Map();
      for (const x of cells) { const k = x.reason || ''; if (!by.has(k)) by.set(k, []); by.get(k).push(x); }
      detail = [...by.entries()].sort((a, b) => b[1].length - a[1].length).map(([k, xs]) => `<div class="eg-need">
          <div class="eg-need-head"><span class="eg-why" data-why="${esc(k)}">${esc(REASONS[k] || k)}</span><span class="eg-dim">${xs.length} test${xs.length === 1 ? '' : 's'}</span></div>
          <ul class="eg-need-list">${xs.slice(0, 30).map((x) => `<li><span class="eg-need-what"><strong>${esc(x.class)}</strong> <span class="eg-dim">on</span> <span class="eg-host">${esc(x.host)}</span>${x.area ? ` <code class="cv-area">${esc(x.area)}</code>` : ''}${x.detail ? `<span class="eg-need-detail">${esc(x.detail)}</span>` : ''}</span>
            <span class="eg-need-acts"><button type="button" class="btn btn-primary btn-sm" data-eg="resolve" data-id="${esc(String(x.id))}" title="You fixed what blocked it: the agents test it again">Cleared it</button>
            <button type="button" class="btn btn-ghost btn-sm" data-eg="skip" data-id="${esc(String(x.id))}" title="Don't test this: the agents leave it alone">Won't do</button></span></li>`).join('')}
            ${xs.length > 30 ? `<li class="eg-dim">and ${xs.length - 30} more</li>` : ''}</ul></div>`).join('');
    } else {
      detail = state.mapErr[r.key] ? `<div class="cv-error">${esc(state.mapErr[r.key])}</div>` : '<div class="eg-dim eg-pad">Loading the blocked tests…</div>';
    }
    const total = list.reduce((a, b) => a + b.n, 0);
    return `<div class="eg-needs-box">${section(r, 'needs', `Needs you: ${total} blocked test${total === 1 ? '' : 's'}`, blockedChips(r, 4), () => detail)}</div>`;
  }

  function stepRowHTML(c, it) {
    const st = it.done ? 'done' : (it.status || 'todo');
    const fx = (it.finding_ids || []).length;
    return `<tr class="eg-step${it.done ? ' done' : ''}" draggable="true" data-item="${esc(it.id)}" data-id="${esc(c.id)}">
      <td class="eg-st-grip"><span class="eg-grip" title="Drag to reorder" aria-hidden="true">${icon('grip', 12)}</span><input type="checkbox" data-eg="tick" data-id="${esc(c.id)}" data-item="${esc(it.id)}"${it.done ? ' checked' : ''} aria-label="Done"></td>
      <td><input class="eg-cellin eg-step-text" data-step-field="text" data-id="${esc(c.id)}" data-item="${esc(it.id)}" value="${esc(it.text)}" maxlength="300" aria-label="Step"></td>
      <td><label class="eg-schip eg-sstep" data-s="${esc(st)}"><span class="cv-sr">Step status</span><select data-step-field="status" data-id="${esc(c.id)}" data-item="${esc(it.id)}">${opts(STEP_STATUSES, st)}</select></label></td>
      <td><label class="eg-pri" data-p="${esc(it.priority || '')}"><span class="cv-sr">Step priority</span><select data-step-field="priority" data-id="${esc(c.id)}" data-item="${esc(it.id)}">${opts(PRIORITIES, it.priority || '', '—')}</select></label></td>
      <td><input class="eg-cellin" data-step-field="who" data-id="${esc(c.id)}" data-item="${esc(it.id)}" value="${esc(it.who || '')}" placeholder="—" maxlength="60" aria-label="Who works it"></td>
      <td><input class="eg-cellin" data-step-field="note" data-id="${esc(c.id)}" data-item="${esc(it.id)}" value="${esc(it.note || '')}" placeholder="—" maxlength="300" aria-label="Note"></td>
      <td><button type="button" class="eg-link" data-eg="step-findings" data-id="${esc(c.id)}" data-item="${esc(it.id)}" data-ids="${esc((it.finding_ids || []).join(', '))}" title="Link findings to this step">${fx ? `<span class="eg-fxn">${fx}</span>` : '<span class="eg-dim">+</span>'}</button></td>
      <td><button type="button" class="eg-x" data-eg="del-step" data-id="${esc(c.id)}" data-item="${esc(it.id)}" aria-label="Remove this step" title="Remove this step">${icon('close', 12)}</button></td>
    </tr>`;
  }

  const TEST_FILTERS = { open: 'Open', blocked: 'Blocked', done: 'Done', skipped: "Won't do", all: 'All' };
  function testMatches(x, f) {
    switch (f) {
      case 'open': return x.result === 'blocked' || x.result === 'retry' || x.result === 'partial';
      case 'blocked': return x.result === 'blocked';
      case 'done': return x.result === 'clean' || x.result === 'finding';
      case 'skipped': return x.result === 'skipped';
      default: return true;
    }
  }

  function testRowHTML(x) {
    const who = [x.agent, x.source].filter(Boolean).join(' via ');
    const detail = String(x.detail || '');
    const long = detail.length > DETAIL_CLAMP;
    const opened = state.more.has(String(x.id));
    const hunt = window.HuntEnginePage ? (/^hunt (\d+)$/.exec(x.session || '') || [])[1] : '';
    const acts = x.result === 'blocked' || x.result === 'retry' || x.result === 'partial'
      ? `${x.result === 'blocked' ? `<button type="button" class="btn btn-ghost btn-sm" data-eg="resolve" data-id="${esc(String(x.id))}" title="You fixed what blocked it: the agents test it again">Cleared it</button>` : ''}
         <button type="button" class="btn btn-ghost btn-sm" data-eg="skip" data-id="${esc(String(x.id))}" title="Don't test this: the agents leave it alone">Won't do</button>`
      : '';
    return `<tr class="eg-test cv-r-${esc(x.result)}">
      <td class="eg-st-grip"><span class="eg-cbox cv-r-${esc(x.result)}" aria-hidden="true">${GLYPHS[x.result] || ''}</span></td>
      <td><div class="eg-test-what"><strong>${esc(x.class)}</strong> <span class="eg-dim">on</span> <span class="eg-host">${esc(x.host)}</span>${x.area ? ` <code class="cv-area">${esc(x.area)}</code>` : ''}</div></td>
      <td><span class="eg-rchip cv-r-${esc(x.result)}">${esc(RESULT_LABELS[x.result] || x.result)}</span></td>
      <td>${x.result === 'blocked' ? `<span class="eg-why" data-why="${esc(x.reason || '')}">${esc(REASON_SHORT[x.reason || ''] || x.reason)}</span>` : ''}</td>
      <td class="eg-dim eg-small eg-who" title="${esc(who)}"><div>${hunt ? `<button type="button" class="cv-more" data-eg="hunt" data-id="${hunt}" title="Open the hunt that tested it">Hunt ${hunt}</button>` : esc(x.agent || x.source || '')}</div><div>${esc(ago(x.updated_at))}${x.runs > 1 ? ` · ${x.runs} runs` : ''}</div></td>
      <td colspan="3">${detail ? `<p class="eg-detail${long && !opened ? ' cv-clamp' : ''}">${esc(detail)}</p>${long ? `<button type="button" class="cv-more" data-eg="more" data-id="${esc(String(x.id))}">${opened ? 'Less' : 'More'}</button>` : ''}` : ''}
        ${acts ? `<div class="eg-test-acts">${acts}</div>` : ''}</td>
    </tr>`;
  }

  // workHTML is the step table: your steps (editable) and, under them, every
  // test the agents recorded on the program.
  function workHTML(r, map) {
    const full = fullCard(r);
    const head = '<thead><tr><th class="eg-st-grip"><span class="cv-sr">Done</span></th><th>Step</th><th>Status</th><th>Priority</th><th>Who</th><th>Note</th><th>Findings</th><th><span class="cv-sr">Actions</span></th></tr></thead>';
    const cols = '<colgroup><col style="width:48px"><col><col style="width:110px"><col style="width:86px"><col style="width:96px"><col style="width:176px"><col style="width:60px"><col style="width:36px"></colgroup>';
    let steps;
    if (r.card && !full) steps = `<tr><td colspan="8">${cardPendingHTML(r, 'the steps')}</td></tr>`;
    else {
      const items = (full && full.checklist) || [];
      const ck = checklistCounts(full);
      steps = `<tr class="eg-grp"><th colspan="8" scope="rowgroup"><span>Steps</span>${ck.total ? `<span class="eg-grp-meta">${bar(ck.done, ck.total)} ${ck.done}/${ck.total}</span>` : ''}</th></tr>`
        + (items.map((it) => stepRowHTML(full, it)).join('') || '<tr><td></td><td colspan="7" class="eg-dim eg-pad">No steps yet.</td></tr>');
    }
    const add = `<tr class="eg-addrow"><td></td><td colspan="7"><form class="eg-add" data-eg-form="step" data-key="${esc(r.key)}">
        <input name="text" placeholder="New step, e.g. IDOR on /api/v2/orders with two accounts" maxlength="300" aria-label="New step">
        <button type="submit" class="btn btn-ghost btn-sm">${icon('plus', 12)} Add</button></form></td></tr>`;
    let tests = '';
    if (r.program) {
      if (!map) {
        tests = `<tr><td colspan="8">${state.mapErr[r.key] ? `<div class="cv-error">${esc(state.mapErr[r.key])}</div>` : '<div class="eg-dim eg-pad">Loading what the agents tested…</div>'}</td></tr>`;
      } else {
        const cells = cellsOf(map);
        const counts = {};
        for (const f of Object.keys(TEST_FILTERS)) counts[f] = cells.filter((x) => testMatches(x, f)).length;
        let f = state.testFilter[r.key] || (counts.open ? 'open' : 'all');
        if (!TEST_FILTERS[f]) f = 'all';
        const shown = cells.filter((x) => testMatches(x, f));
        const chips = Object.entries(TEST_FILTERS).map(([k, l]) => `<button type="button" class="eg-fchip${f === k ? ' on' : ''}" data-eg="test-filter" data-key="${esc(r.key)}" data-f="${k}" aria-pressed="${f === k}">${esc(l)} <span>${counts[k]}</span></button>`).join('');
        tests = `<tr class="eg-grp"><th colspan="8" scope="rowgroup"><span>Tests the agents recorded</span><span class="eg-fchips">${chips}</span></th></tr>`
          + (shown.length ? '<tr class="eg-subth"><th></th><th>Test</th><th>Result</th><th>Blocked on</th><th>Who</th><th colspan="3">What came back</th></tr>' : '')
          + (shown.slice(0, LIST_ROWS).map(testRowHTML).join('') || `<tr><td></td><td colspan="7" class="eg-dim eg-pad">${cells.length ? 'None here.' : 'The agents have not recorded a test on this program yet.'}</td></tr>`)
          + (shown.length > LIST_ROWS ? `<tr><td></td><td colspan="7" class="eg-dim eg-pad">and ${shown.length - LIST_ROWS} more</td></tr>` : '');
      }
    }
    return `<div class="eg-scroll"><table class="eg-stbl">${cols}${head}<tbody>${steps}${add}${tests}</tbody></table></div>`;
  }

  function notesHTML(r) {
    const full = fullCard(r);
    const entries = ((full && full.entries) || []).slice().sort((a, b) => String(b.at || '').localeCompare(String(a.at || ''))); // newest first
    const list = entries.slice(0, 40).map((e) => `<li class="eg-note${e.kind === 'event' ? ' event' : ''}">
        <div class="eg-note-text">${esc(e.text)}</div><div class="cv-meta">${esc(e.kind === 'event' ? 'AutoAR' : 'Note')} · ${esc(agoISO(e.at))}</div></li>`).join('');
    return `<form class="eg-add eg-add-note" data-eg-form="note" data-key="${esc(r.key)}">
        <textarea name="text" rows="2" maxlength="5000" placeholder="Add a note: what you tried, what to try next, who has which account…" aria-label="New note"></textarea>
        <button type="submit" class="btn btn-ghost btn-sm">Add note</button></form>
      ${r.card && !full ? cardPendingHTML(r, 'the notes') : list ? `<ul class="eg-notes">${list}</ul>${entries.length > 40 ? `<div class="eg-dim eg-pad">and ${entries.length - 40} older on the Tasks board</div>` : ''}` : '<div class="eg-dim eg-pad">No notes yet.</div>'}`;
  }

  function hostsHTML(r, map) {
    if (!map) return state.mapErr[r.key] ? `<div class="cv-error">${esc(state.mapErr[r.key])}</div>` : '<div class="eg-dim eg-pad">Loading hosts…</div>';
    const hosts = map.hosts || [];
    const tested = hosts.filter((h) => h.cells && h.cells.length);
    const untested = hosts.filter((h) => !h.cells || !h.cells.length);
    const lines = tested.slice(0, LIST_ROWS).map((h) => {
      const byClass = new Map();
      for (const c of h.cells) { if (!byClass.has(c.class)) byClass.set(c.class, []); byClass.get(c.class).push(c); }
      const chips = [...byClass.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([cl, cs]) => {
        const st = stateOf(cs);
        return `<span class="eg-cchip cv-r-${st}" title="${esc(`${cl}: ${RESULT_LABELS[st]}${cs.length > 1 ? `, ${cs.length} areas` : ''}`)}"><span aria-hidden="true">${GLYPHS[st]}</span>${esc(cl)}${cs.length > 1 ? `<span class="eg-dim"> ${cs.length}</span>` : ''}</span>`;
      }).join('');
      const st = stateOf(h.cells);
      return `<li class="eg-hostline"><span class="eg-hstate cv-r-${st}" title="${esc(RESULT_LABELS[st])}" aria-hidden="true"></span>
        <span class="eg-host">${esc(h.host)}</span>${h.findings ? `<span class="eg-fxn" title="findings on this host">${h.findings}</span>` : ''}${h.live === false ? '<span class="cv-tag">not live</span>' : ''}
        <span class="eg-cchips">${chips}</span></li>`;
    }).join('');
    const known = Array.from(new Set([...(map.classes || []), ...COMMON_CLASSES])).sort();
    const listId = `eg-hosts-${String(r.key).replace(/[^a-z0-9]/gi, '')}`;
    return `<div class="eg-legend">${['clean', 'finding', 'partial', 'retry', 'blocked', 'skipped'].map((k) => `<span><span class="eg-dot cv-r-${k}" aria-hidden="true"></span>${esc(RESULT_LABELS[k])}</span>`).join('')}</div>
      ${lines ? `<ul class="eg-hosts">${lines}</ul>` : '<div class="eg-dim eg-pad">No host has a test yet.</div>'}
      ${untested.length ? `<div class="eg-untested"><span class="eg-dim">Not tested (${untested.length}):</span> ${untested.slice(0, 60).map((h) => `<span class="eg-uhost">${esc(h.host)}${h.live === false ? ' <span class="eg-dim">(not live)</span>' : ''}</span>`).join('')}${untested.length > 60 ? ` <span class="eg-dim">and ${untested.length - 60} more</span>` : ''}</div>` : ''}
      <form class="eg-record" data-eg-form="record" data-key="${esc(r.key)}">
        <div class="eg-record-title">Record a test you did by hand</div>
        <datalist id="${listId}">${hosts.slice(0, 500).map((h) => `<option value="${esc(h.host)}"></option>`).join('')}</datalist>
        <datalist id="${listId}-c">${known.map((cl) => `<option value="${esc(cl)}"></option>`).join('')}</datalist>
        <input name="host" list="${listId}" placeholder="host" required maxlength="253" aria-label="Host">
        <input name="class" list="${listId}-c" placeholder="class (idor, xss…)" required maxlength="60" aria-label="Class">
        <input name="area" placeholder="endpoint or feature (optional)" maxlength="300" aria-label="Area">
        <select name="result" aria-label="Result"><option value="clean">Clean</option><option value="finding">Finding</option><option value="partial">In progress</option><option value="blocked">Blocked</option></select>
        <select name="reason" aria-label="Blocked on (when blocked)"><option value="">Blocked on…</option>${Object.entries(REASONS).filter(([k]) => k).map(([k, l]) => `<option value="${esc(k)}">${esc(l)}</option>`).join('')}</select>
        <input name="detail" placeholder="what you tried / why blocked" maxlength="2000" aria-label="Detail">
        <button type="submit" class="btn btn-ghost btn-sm">Record</button>
      </form>`;
  }

  function findingsHTML(r) {
    if (r.card && !fullCard(r) && findingsCount(r.card)) return cardPendingHTML(r, 'the findings');
    const list = (fullCard(r) && fullCard(r).findings) || [];
    if (!list.length) {
      return `<div class="eg-dim eg-pad">No findings linked to this engagement${(r.by_result || {}).finding ? `, though the agents marked ${(r.by_result || {}).finding} test(s) as a finding` : ''}.</div>${r.program ? `<div class="eg-acts"><button type="button" class="btn btn-ghost btn-sm" data-eg="findings" data-q="${esc(r.program)}">Search Findings for ${esc(r.program)}</button></div>` : ''}`;
    }
    return `<ul class="eg-fx-list">${list.map((f) => `<li><span class="eg-sev" data-sev="${esc(String(f.severity || '').toLowerCase())}">${esc(f.severity || '—')}</span>
      <span class="cv-meta">#${esc(String(f.id))}</span><span class="eg-fx-title">${esc(f.title || `#${f.id}`)}</span><span class="eg-host">${esc(f.host || '')}</span>${f.missing ? '<span class="eg-dim">(deleted)</span>' : `<span class="cv-meta">${esc(f.stage || '')}</span>`}</li>`).join('')}</ul>`;
  }

  function peekHTML(r) {
    const map = r.program ? state.maps[r.key] : null;
    const c = fullCard(r) || r.card;
    const ck = checklistCounts(c);
    const t = testedCounts(r);
    const notes = notesCount(r.card);
    const fx = findingsCount(r.card);
    const hostsMeta = map ? `${(map.summary || {}).tested_hosts || 0} of ${(map.summary || {}).hosts || 0} worked on` : (r.hosts ? `${r.hosts} worked on` : '');
    const ref = r.card ? r.card.id : r.key;
    const title = r.card
      ? `<input class="eg-ptitle" data-eg-field="name" data-key="${esc(r.key)}" value="${esc(r.name || '')}" maxlength="120" aria-label="Engagement name">`
      : `<h2 class="eg-ptitle-h">${esc(r.name || r.program || r.key)}</h2>`;
    return `<div class="eg-peek-back" data-eg="close"></div>
      <aside class="eg-peek" tabindex="-1" role="dialog" aria-modal="false" aria-label="${esc(r.name || r.program || r.key)}" data-key="${esc(r.key)}">
        <div class="eg-peek-bar">
          <span class="eg-crumb">Coverage Map <span aria-hidden="true">/</span> ${esc(r.name || r.program || r.key)}</span>
          <span class="eg-spacer"></span>
          <button type="button" class="btn btn-primary btn-sm" data-eg="handoff" data-key="${esc(r.key)}" title="A few lines to paste to an agent in another session: it reads this engagement over MCP and continues from the steps">${icon('copy', 13)} Copy for an agent</button>
          ${state.hunts && r.program && r.platform ? `<button type="button" class="btn btn-ghost btn-sm" data-eg="new-hunt" data-key="${esc(r.key)}" title="Start a hunt on this program">New hunt</button>` : ''}
          <button type="button" class="btn btn-ghost btn-sm" data-eg="copy-link" data-ref="${esc(ref)}">Copy link</button>
          <button type="button" class="btn btn-ghost btn-sm eg-remove" data-eg="remove" data-key="${esc(r.key)}" title="Remove this engagement: its Tasks card and the tests the agents recorded on it" aria-label="Remove">${icon('trash', 13)}</button>
          <button type="button" class="btn btn-ghost btn-sm" data-eg="close" aria-label="Close">${icon('close', 14)}</button>
        </div>
        <div class="eg-peek-body">
          ${title}
          ${propsHTML(r)}
          ${needsHTML(r, map)}
          ${section(r, 'work', 'Steps and tests', `${ck.total ? `${ck.done}/${ck.total} steps` : 'no steps'}${t.total ? ` · ${t.done}/${t.total} tests done` : ''}`, () => workHTML(r, map))}
          ${section(r, 'notes', 'Notes', notes ? String(notes) : '', () => notesHTML(r))}
          ${r.program ? section(r, 'hosts', 'Hosts', esc(hostsMeta), () => hostsHTML(r, map)) : ''}
          ${section(r, 'findings', 'Findings', fx ? String(fx) : '', () => findingsHTML(r))}
        </div>
      </aside>`;
  }

  function render() {
    const el = root();
    if (!el) return;
    const active = document.activeElement;
    const focusSel = active && el.contains(active) ? focusKeyOf(active) : '';
    const scroller = el.querySelector('.eg-peek-body');
    const peekScroll = scroller ? scroller.scrollTop : 0;
    const rows = sortRows(filterRows(state.rows, { q: state.q, platform: state.platform, status: state.status, needs: state.needs }), state.sort);
    let body;
    if (!state.loaded) body = `<div class="empty-state"><div class="empty-title">${state.loading ? 'Loading…' : ''}</div></div>`;
    else if (!state.rows.length) {
      body = `<div class="empty-state"><div class="empty-title">No engagements yet</div>
        <div class="empty-sub">An engagement shows up here when you add a program card on the Tasks board, or when an agent records coverage on a program through MCP.</div></div>`;
    } else body = state.layout === 'board' ? boardHTML(rows) : tableHTML(rows);
    const peekRow = state.peek ? state.rows.find((x) => x.key === state.peek) : null;
    el.innerHTML = `<div class="cv-page${peekRow ? ' eg-peeking' : ''}">
      <div class="eg-pagehead"><div><h2>Coverage Map</h2><div class="cv-meta">Every engagement you work or the agents tested. Click a cell to change it; open a row for its steps, the tests, notes, hosts and findings.</div></div></div>
      ${state.error ? `<div class="cv-error">${esc(state.error)}</div>` : ''}
      ${state.loaded && state.rows.length ? viewsHTML() + toolbarHTML(rows) : ''}
      ${body}
      ${peekRow ? peekHTML(peekRow) : ''}
    </div>`;
    el.querySelectorAll('.cv-clamp').forEach((p) => {
      if (p.scrollHeight <= p.clientHeight + 1) {
        const btn = p.nextElementSibling;
        p.classList.remove('cv-clamp');
        if (btn && btn.dataset.eg === 'more') btn.remove();
      }
    });
    const nb = el.querySelector('.eg-peek-body');
    if (nb && peekScroll) nb.scrollTop = peekScroll;
    if (focusSel) {
      const again = el.querySelector(focusSel);
      if (again && again.focus) { again.focus(); if (active.selectionStart != null && again.setSelectionRange) { try { again.setSelectionRange(active.selectionStart, active.selectionStart); } catch (_) { /* not text */ } } }
    }
  }

  // focusKeyOf names a control so a redraw can put the focus back on it.
  function focusKeyOf(node) {
    if (node.id) return `#${CSS.escape(node.id)}`;
    const attrs = ['data-eg-field', 'data-step-field', 'data-item', 'data-key', 'data-eg', 'data-v', 'data-k', 'data-eg-col', 'name'];
    const parts = attrs.filter((a) => node.hasAttribute && node.hasAttribute(a)).map((a) => `[${a}="${CSS.escape(node.getAttribute(a))}"]`);
    const form = node.closest && node.closest('[data-eg-form]');
    const scope = form ? `[data-eg-form="${CSS.escape(form.dataset.egForm)}"] ` : '';
    return parts.length ? `${scope}${node.tagName.toLowerCase()}${parts.join('')}` : '';
  }

  // ── views ───────────────────────────────────────────────────────────────

  function applyView(id) {
    const v = VIEWS.find((x) => x.id === id) || state.saved.find((x) => x.id === id) || VIEWS[0];
    state.view = v.id;
    state.status = v.status || 'open';
    state.platform = v.platform || 'all';
    state.q = v.q || '';
    state.needs = !!v.needs;
    state.sort = { ...(v.sort || { key: 'updated', dir: 'desc' }) };
    state.group = v.group || '';
    state.layout = v.layout || 'table';
    state.menu = '';
    store.set(STORE.view, v.id);
  }

  async function saveView() {
    const name = typeof window.uiPrompt === 'function'
      ? await window.uiPrompt('Save this view', { label: 'Name', placeholder: 'e.g. HackerOne, blocked', okLabel: 'Save view' })
      : null;
    if (!name || !String(name).trim()) return;
    const v = {
      id: `v${Date.now().toString(36)}`, name: String(name).trim().slice(0, 40), status: state.status, platform: state.platform, q: state.q,
      needs: state.needs, sort: { ...state.sort }, group: state.group, layout: state.layout,
    };
    state.saved = [...state.saved, v];
    store.set(STORE.views, state.saved);
    state.view = v.id;
    store.set(STORE.view, v.id);
    render();
  }

  // ── data ────────────────────────────────────────────────────────────────

  async function loadRows(quiet) {
    const seq = ++state.seq;
    if (!quiet) {
      state.loading = true;
      render();
      if (window.HuntEnginePage) window.HuntEnginePage.loadStatus().then((st) => { if (st && !!st.enabled !== state.hunts) { state.hunts = !!st.enabled; render(); } });
    }
    try {
      const d = await window.apiFetch('/api/engagements');
      if (seq !== state.seq) return;
      state.rows = (d && d.engagements) || [];
      state.error = '';
      state.loaded = true;
    } catch (e) {
      if (seq !== state.seq) return;
      state.error = (e && e.message) || 'Could not load the engagements';
      state.loaded = true;
    }
    state.loading = false;
    if (state.focusKey) {
      const k = state.focusKey; state.focusKey = '';
      const hit = state.rows.find((r) => r.key === k || (r.card && r.card.id === k) || `${r.platform}|${String(r.program || '').toLowerCase()}` === k);
      if (hit) { openPeek(hit.key); return; }
    }
    if (state.peek && !state.rows.some((r) => r.key === state.peek)) state.peek = '';
    render();
    await refreshOpen();
  }

  // staleParts says what an open row needs loaded: its whole card when it has
  // none or the summary is newer, its coverage map when the coverage changed.
  function staleParts(r) {
    const full = fullCard(r);
    return {
      card: !!r.card && (!full || full.updated_at !== r.card.updated_at),
      map: !!r.program && (!state.maps[r.key] || state.mapAt[r.key] !== r.coverage_at),
    };
  }

  // refreshOpen reloads what changed for the open row only, then redraws once.
  async function refreshOpen() {
    const r = state.peek ? state.rows.find((x) => x.key === state.peek) : null;
    if (!r) return;
    const st = staleParts(r);
    const jobs = [];
    if (st.card) jobs.push(loadCard(r.card.id));
    if (st.map) jobs.push(loadMap(r.key));
    if (!jobs.length) return;
    await Promise.all(jobs);
    render();
  }

  async function loadCard(id) {
    try {
      const d = await window.apiFetch(`/api/engagements/card?id=${encodeURIComponent(id)}`);
      if (d && d.card) { state.cards[id] = d.card; delete state.cardErr[id]; }
    } catch (e) {
      state.cardErr[id] = (e && e.message) || 'Could not load the card';
    }
  }

  async function loadMap(key) {
    const r = state.rows.find((x) => x.key === key);
    if (!r || !r.program) return;
    try {
      const d = await window.apiFetch(`/api/coverage/map?platform=${encodeURIComponent(r.platform || '')}&program=${encodeURIComponent(r.program)}`);
      state.maps[key] = d; state.mapAt[key] = r.coverage_at; delete state.mapErr[key];
    } catch (e) {
      state.mapErr[key] = (e && e.message) || 'Could not load the coverage';
    }
  }

  function openPeek(key) {
    state.peek = key;
    for (const s of DEFAULT_SECTIONS) state.sections.add(`${key}:${s}`);
    render();
    const p = root() && root().querySelector('.eg-peek');
    if (p && p.focus) p.focus();
    refreshOpen();
  }

  function closePeek() {
    const k = state.peek;
    state.peek = '';
    render();
    const btn = root() && k && root().querySelector(`[data-eg="open"][data-key="${CSS.escape(k)}"]`);
    if (btn) btn.focus();
  }

  function busy() {
    if (state.drag) return true;
    const el = document.activeElement;
    return !!(el && root() && root().contains(el) && /INPUT|SELECT|TEXTAREA/.test(el.tagName));
  }

  function schedule() {
    clearTimeout(state.timer);
    state.timer = setTimeout(async () => {
      if (window.state && window.state.view !== 'coverage') return; // left the page: stop
      if (state.live && !document.hidden && !busy()) await loadRows(true);
      schedule();
    }, LIVE_MS);
  }

  async function post(path, body, okMsg) {
    try {
      const res = await window.apiPost(path, body);
      if (okMsg) toast(okMsg);
      return res || {};
    } catch (e) {
      toast((e && e.message) || 'Failed', 'error');
      return null;
    }
  }

  // cardFor returns the row's card id, making the program's card when it has
  // none (the row is keyed by the card from then on).
  async function cardFor(r) {
    if (r.card) return r.card.id;
    const res = await post('/api/engagements/card', { platform: r.platform, program: r.program });
    if (!res || !res.id) return '';
    if (res.card) state.cards[res.id] = res.card;
    const newKey = res.id;
    for (const s of ['needs', 'work', 'notes', 'hosts', 'findings']) {
      if (state.sections.has(`${r.key}:${s}`)) state.sections.add(`${newKey}:${s}`);
    }
    if (state.maps[r.key]) { state.maps[newKey] = state.maps[r.key]; state.mapAt[newKey] = state.mapAt[r.key]; }
    if (state.testFilter[r.key]) state.testFilter[newKey] = state.testFilter[r.key];
    if (state.peek === r.key) state.peek = newKey;
    r.key = newKey;
    r.card = res.card ? summaryOf(res.card) : { id: newKey, status: 'not_started' };
    return res.id;
  }

  // applyCard takes a whole card an edit returned: it is the cached card now,
  // and the row's summary follows it.
  function applyCard(card) {
    if (!card) return;
    state.cards[card.id] = card;
    const r = state.rows.find((x) => x.card && x.card.id === card.id);
    if (r) { r.card = summaryOf(card); r.name = card.name || r.name; }
  }

  async function copy(text, okMsg) {
    try {
      await navigator.clipboard.writeText(text);
      toast(okMsg);
    } catch (e) {
      if (typeof window.uiPrompt === 'function') await window.uiPrompt('Copy this', { label: '', placeholder: '', okLabel: 'Done', value: text });
    }
  }

  // setField saves one field of a row's card (making the card first when the
  // program has none).
  async function setField(r, field, value) {
    const id = await cardFor(r);
    if (!id) { render(); return; }
    let v = value;
    if (field === 'tags') v = String(value || '').split(',').map((t) => t.trim()).filter(Boolean);
    const res = await post(`/api/tasks/${encodeURIComponent(id)}`, { [field]: v }, 'Saved');
    if (res && res.task) applyCard(res.task);
    render();
  }

  async function setStep(id, item, field, value) {
    const res = await post('/api/engagements/step/update', { id, item, [field]: value });
    if (res) applyCard(res.card);
    render();
  }

  // ── events ──────────────────────────────────────────────────────────────

  function wire(el) {
    if (el.dataset.egWired) return;
    el.dataset.egWired = '1';
    el.addEventListener('toggle', (e) => {
      const d = e.target;
      if (!d.matches || !d.matches('details[data-sec]')) return;
      const id = d.dataset.sec;
      const was = state.sections.has(id);
      if (d.open === was) return;
      if (d.open) state.sections.add(id); else state.sections.delete(id);
      render();
    }, true);
    el.addEventListener('input', (e) => {
      if (e.target.id !== 'eg-q') return;
      state.q = e.target.value;
      render();
    });
    el.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        if (state.menu) { state.menu = ''; render(); return; }
        if (state.peek) { e.preventDefault(); closePeek(); }
        return;
      }
      // Enter in a cell saves it (change fires) and leaves the cell.
      if (e.key === 'Enter' && e.target.matches && e.target.matches('input.eg-cellin, input.eg-ptitle')) { e.preventDefault(); e.target.blur(); }
    });
    el.addEventListener('change', async (e) => {
      const t = e.target;
      if (t.id === 'eg-platform') { state.platform = t.value; render(); return; }
      if (t.id === 'eg-status') { state.status = t.value; render(); return; }
      if (t.id === 'eg-group') { state.group = t.value; render(); return; }
      if (t.id === 'eg-needs') { state.needs = t.checked; render(); return; }
      if (t.id === 'eg-live') { state.live = t.checked; return; }
      if (t.dataset.egCol) {
        const on = new Set(visibleCols().map((c) => c.key));
        if (t.checked) on.add(t.dataset.egCol); else on.delete(t.dataset.egCol);
        state.cols = COLUMNS.map((c) => c.key).filter((k) => on.has(k));
        store.set(STORE.cols, state.cols);
        render();
        return;
      }
      if (t.dataset.eg === 'tick') {
        const res = await post('/api/engagements/step/check', { id: t.dataset.id, item: t.dataset.item, done: t.checked });
        if (res) applyCard(res.card); else t.checked = !t.checked;
        render();
        return;
      }
      if (t.dataset.stepField) {
        const v = t.value;
        if (t.dataset.stepField === 'text' && !v.trim()) { render(); return; }
        await setStep(t.dataset.id, t.dataset.item, t.dataset.stepField, v);
        return;
      }
      if (t.dataset.egField) {
        const r = state.rows.find((x) => x.key === t.dataset.key);
        if (!r) return;
        if (t.dataset.egField === 'name' && !t.value.trim()) { render(); return; }
        await setField(r, t.dataset.egField, t.value);
      }
    });
    el.addEventListener('submit', async (e) => {
      const form = e.target.closest('[data-eg-form]');
      if (!form) return;
      e.preventDefault();
      const r = state.rows.find((x) => x.key === form.dataset.key);
      if (!r) return;
      const f = new FormData(form);
      const kind = form.dataset.egForm;
      if (kind === 'record') {
        const ok = await post('/api/coverage/cells', {
          host: f.get('host'), class: f.get('class'), area: f.get('area'), result: f.get('result'), reason: f.get('reason'), detail: f.get('detail'),
          platform: r.platform, program: r.program,
        }, 'Recorded');
        if (ok) { delete state.mapAt[r.key]; await loadRows(true); } // reload its map even if the counts did not move
        return;
      }
      const text = String(f.get('text') || '').trim();
      if (!text) return;
      const id = await cardFor(r);
      if (!id) return;
      if (kind === 'step') {
        const res = await post('/api/engagements/step', { id, text });
        if (res && res.card) { applyCard(res.card); render(); const inp = root() && root().querySelector('[data-eg-form="step"] input'); if (inp) inp.focus(); }
        return;
      }
      if (await post(`/api/tasks/${encodeURIComponent(id)}/notes`, { text }, 'Note added')) await loadRows(true);
    });
    el.addEventListener('click', async (e) => {
      if (state.menu && !e.target.closest('.eg-menu-wrap')) { state.menu = ''; render(); }
      const a = e.target.closest('[data-eg]');
      if (!a || a.tagName === 'INPUT') return;
      const r = state.rows.find((x) => x.key === a.dataset.key) || (state.peek ? state.rows.find((x) => x.key === state.peek) : null);
      switch (a.dataset.eg) {
        case 'open': openPeek(a.dataset.key); break;
        case 'close': closePeek(); break;
        case 'hunt': window.HuntEnginePage.open(`/function/tasks/detail/?id=${a.dataset.id}`); break;
        case 'new-hunt': window.HuntEnginePage.open(`/function/tasks/?${new URLSearchParams({ platform: r.platform, handle: r.program })}`); break;
        case 'view': applyView(a.dataset.v); render(); break;
        case 'save-view': await saveView(); break;
        case 'del-view': {
          state.saved = state.saved.filter((v) => v.id !== a.dataset.v);
          store.set(STORE.views, state.saved);
          if (state.view === a.dataset.v) applyView('active');
          render();
          break;
        }
        case 'sort': {
          const k = a.dataset.k;
          state.sort = state.sort.key === k ? { key: k, dir: state.sort.dir === 'asc' ? 'desc' : 'asc' } : { key: k, dir: k === 'name' || k === 'platform' || k === 'status' || k === 'priority' || k === 'due' ? 'asc' : 'desc' };
          render();
          break;
        }
        case 'menu-cols': state.menu = state.menu === 'cols' ? '' : 'cols'; render(); break;
        case 'cols-reset': state.cols = null; store.set(STORE.cols, null); render(); break;
        case 'refresh': state.maps = {}; state.mapAt = {}; state.cards = {}; await loadRows(); break;
        case 'test-filter': state.testFilter[a.dataset.key] = a.dataset.f; render(); break;
        case 'more': {
          const id = a.dataset.id;
          if (state.more.has(id)) state.more.delete(id); else state.more.add(id);
          render();
          break;
        }
        case 'handoff': if (r) await copy(agentHandoff(r, location.origin), 'Copied: paste it to the agent'); break;
        case 'copy-link': await copy(`${location.origin}/coverage?e=${encodeURIComponent(a.dataset.ref)}`, 'Link copied'); break;
        case 'accounts': window.TestAccountsPage.open(r.platform, r.program); break;
        case 'remove': {
          if (!r) return;
          const ok = typeof window.uiConfirm === 'function' ? await window.uiConfirm(removeText(r), { confirmLabel: 'Remove', danger: true }) : false;
          if (!ok) return;
          const res = await post('/api/engagements/remove', { key: r.key });
          if (!res) return;
          state.peek = '';
          delete state.maps[r.key];
          if (r.card) delete state.cards[r.card.id];
          toast(`Removed ${r.name || r.program}`);
          await loadRows(true);
          break;
        }
        case 'findings':
          if (window.FindingsPage && window.FindingsPage.focusTarget) window.FindingsPage.focusTarget(a.dataset.q);
          break;
        case 'del-step': {
          const ok = typeof window.uiConfirm === 'function' ? await window.uiConfirm('Remove this step?') : true;
          if (!ok) return;
          const res = await post('/api/engagements/step/delete', { id: a.dataset.id, item: a.dataset.item });
          if (res) { applyCard(res.card); render(); }
          break;
        }
        case 'step-findings': {
          const v = typeof window.uiPrompt === 'function'
            ? await window.uiPrompt('Findings for this step', { label: 'Finding ids, comma separated', placeholder: 'e.g. 412, 415', okLabel: 'Save', value: a.dataset.ids || '' })
            : null;
          if (v === null) return;
          const ids = String(v).split(/[\s,]+/).map((x) => parseInt(x.replace(/^#/, ''), 10)).filter((n) => n > 0);
          await setStep(a.dataset.id, a.dataset.item, 'finding_ids', ids);
          break;
        }
        case 'resolve': {
          const note = typeof window.uiPrompt === 'function'
            ? await window.uiPrompt('What did you change?', { label: 'Note for the agents (optional)', placeholder: 'e.g. second test account added', okLabel: 'Cleared it' })
            : '';
          if (note === null) return;
          if (await post(`/api/coverage/cells/${encodeURIComponent(a.dataset.id)}/resolve`, { note }, 'The agents will test it again')) {
            if (state.peek) delete state.mapAt[state.peek];
            await loadRows(true);
          }
          break;
        }
        case 'skip': {
          const note = typeof window.uiPrompt === 'function'
            ? await window.uiPrompt("Won't test this", { label: 'Why (optional)', placeholder: 'e.g. needs a paid plan, out of budget', okLabel: "Won't do" })
            : '';
          if (note === null) return;
          if (await post(`/api/coverage/cells/${encodeURIComponent(a.dataset.id)}/skip`, { note }, 'The agents will leave it alone')) {
            if (state.peek) delete state.mapAt[state.peek];
            await loadRows(true);
          }
          break;
        }
        default: break;
      }
    });
    // Drag: a board card onto a status column, or a step to a new place.
    el.addEventListener('dragstart', (e) => {
      const cardEl = e.target.closest && e.target.closest('.eg-bcard');
      const stepEl = e.target.closest && e.target.closest('tr.eg-step');
      if (cardEl) state.drag = { kind: 'row', key: cardEl.dataset.key };
      else if (stepEl) {
        if (/INPUT|SELECT|BUTTON/.test(e.target.tagName)) { e.preventDefault(); return; }
        state.drag = { kind: 'step', id: stepEl.dataset.id, item: stepEl.dataset.item };
      } else return;
      if (e.dataTransfer) { e.dataTransfer.effectAllowed = 'move'; try { e.dataTransfer.setData('text/plain', state.drag.key || state.drag.item); } catch (_) { /* old browsers */ } }
    });
    el.addEventListener('dragover', (e) => {
      if (!state.drag) return;
      const over = state.drag.kind === 'row' ? e.target.closest('[data-drop]') : e.target.closest('tr.eg-step');
      if (!over) return;
      e.preventDefault();
      el.querySelectorAll('.eg-dropping').forEach((n) => { if (n !== over) n.classList.remove('eg-dropping'); });
      over.classList.add('eg-dropping');
    });
    el.addEventListener('dragend', () => { state.drag = null; el.querySelectorAll('.eg-dropping').forEach((n) => n.classList.remove('eg-dropping')); });
    el.addEventListener('drop', async (e) => {
      const d = state.drag;
      state.drag = null;
      if (!d) return;
      e.preventDefault();
      if (d.kind === 'row') {
        const col = e.target.closest('[data-drop]');
        const r = state.rows.find((x) => x.key === d.key);
        if (col && r && statusOf(r) !== col.dataset.drop) await setField(r, 'status', col.dataset.drop);
        else render();
        return;
      }
      const tr = e.target.closest('tr.eg-step');
      const card = state.cards[d.id];
      if (!tr || !card || tr.dataset.item === d.item) { render(); return; }
      const to = (card.checklist || []).findIndex((it) => it.id === tr.dataset.item);
      if (to < 0) { render(); return; }
      const res = await post('/api/engagements/step/move', { id: d.id, item: d.item, to });
      if (res) applyCard(res.card);
      render();
    });
  }

  // open(platform, program) shows one program's engagement, e.g. from a Tasks card.
  async function open(platform, program) {
    state.focusKey = `${platform || ''}|${String(program || '').toLowerCase()}`;
    const hit = state.rows.find((r) => r.platform === platform && String(r.program || '').toLowerCase() === String(program || '').toLowerCase());
    if (hit) state.focusKey = hit.key;
    if (window.navigateTo) window.navigateTo('coverage');
  }

  async function loadCoveragePage() {
    const el = root();
    if (!el) return;
    if (!el.dataset.egWired) {
      state.saved = store.get(STORE.views, []) || [];
      state.cols = store.get(STORE.cols, null);
      applyView(store.get(STORE.view, 'active'));
    }
    wire(el);
    try {
      const k = new URLSearchParams(location.search).get('e');
      if (k) {
        state.focusKey = k;
        history.replaceState(history.state, '', location.pathname); // open it once, not on every visit
      }
    } catch (_) { /* ignore */ }
    await loadRows(state.loaded);
    schedule();
  }

  window.loadCoveragePage = loadCoveragePage;
  window.CoveragePage = {
    loadCoveragePage, open, stateOf, testedCounts, blockedOf, checklistCounts, statusOf, filterRows, sortRows, groupRows, cellsOf,
    agentHandoff, removeText, rowHTML, tableHTML, boardHTML, peekHTML, workHTML, needsHTML, summaryOf, staleParts, applyView,
    REASONS, COLUMNS, VIEWS,
    _state: state,
  };
})();
