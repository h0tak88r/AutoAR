// Tasks: plain to-dos, and engagements (one per program you hunt), as rows of
// one database, like a Notion table. An engagement's row is its card (status,
// priority, steps, notes, findings) joined with the tests the agents recorded
// on the program and with what was seen and proven there
// (GET /api/engagements).
//
//   Add       New task and New engagement; or type a task's name in the last
//             row of the table, or under a column of the board
//   Views     Active, All, Needs you (blocked tests), By platform, Board, and
//             any view you save (filters, sort, grouping, layout), kept in
//             this browser; the Type filter shows tasks or engagements alone
//   Cells     status and priority are edited in place; the Properties menu
//             shows and hides columns
//   Open      a row opens as a page: its fields at the side, the steps and
//             notes, and for an engagement tabs for its tests, observations
//             and facts, findings and hosts
//
// An agent works a row over MCP with the tasks tool; action=get returns all of
// this from its id.
//
// The list is light: each row carries a summary of its card (counts in place
// of the steps, notes and findings). Opening a row loads its whole card
// (GET /api/engagements/card), its tests and its observations and facts, once;
// a refresh reloads them only when the row's summary says they changed.
// Search, filters, sorting and grouping run in the browser on the summaries.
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
  const CARD_PLATFORMS = ['h1', 'ywh', 'bc', 'it', 'sa', 'bizone', 'private', 'other']; // those a card may have
  const KINDS = { task: 'Task', engagement: 'Engagement' };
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
    { key: 'kind', label: 'Type', width: 118 },
    { key: 'platform', label: 'Platform', width: 108 },
    { key: 'status', label: 'Status', width: 116 },
    { key: 'priority', label: 'Priority', width: 80 },
    { key: 'progress', label: 'Steps', width: 96 },
    { key: 'tests', label: 'Tests', width: 104 },
    { key: 'blocked', label: 'Blocked on', width: 134 },
    { key: 'findings', label: 'Findings', width: 72 },
    { key: 'accounts', label: 'Accounts', width: 92, hidden: true },
    { key: 'due', label: 'Due', width: 140, hidden: true },
    { key: 'hosts', label: 'Hosts', width: 76, hidden: true },
    { key: 'tags', label: 'Tags', width: 170, hidden: true },
    { key: 'updated', label: 'Updated', width: 78 },
  ];
  const NAME_WIDTH = 238;
  // Built-in views. A view is a filter, a sort, a grouping and a layout.
  const VIEWS = [
    { id: 'active', name: 'Active', status: 'open', sort: { key: 'updated', dir: 'desc' } },
    { id: 'all', name: 'All', status: 'all', sort: { key: 'updated', dir: 'desc' } },
    { id: 'needs', name: 'Needs you', status: 'open', needs: true, sort: { key: 'blocked', dir: 'desc' } },
    { id: 'platform', name: 'By platform', status: 'open', kind: 'engagement', group: 'platform', sort: { key: 'updated', dir: 'desc' } },
    { id: 'board', name: 'Board', status: 'all', layout: 'board', sort: { key: 'updated', dir: 'desc' } },
  ];
  const LIST_ROWS = 150;
  const DETAIL_CLAMP = 240;
  const LIVE_MS = 20000;
  const NEEDS_SHOWN = 3; // blocked tests the overview lists; the Tests tab has all
  const STORE = { views: 'autoar.coverage.views', cols: 'autoar.tasks.cols', oldCols: 'autoar.coverage.cols', view: 'autoar.coverage.view' };

  const state = {
    rows: [], loaded: false, loading: false, error: '',
    view: 'active', q: '', platform: 'all', status: 'open', needs: false, kind: 'all', sort: { key: 'updated', dir: 'desc' }, group: '', layout: 'table',
    cols: null, saved: [], menu: '', peek: '', tab: 'overview', noteFor: '', testFilter: {}, drafts: {},
    maps: {}, mapErr: {}, mapAt: {}, more: new Set(),
    facts: {}, factsErr: {}, factsAt: {}, // observations and facts by row
    cards: {}, cardErr: {}, // whole cards by id, loaded when a row is opened
    live: true, timer: null, seq: 0, focusKey: '', drag: null,
    hunts: false, // this server has a hunt engine
  };

  const esc = window.esc || ((v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])));
  const icon = (name, size) => (typeof window.uiIcon === 'function' ? window.uiIcon(name, size || 13) : '');
  const root = () => document.getElementById('view-tasks');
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

  // isTodo: a plain task, a card that belongs to no program.
  const isTodo = (row) => !!(row && row.card && row.card.kind === 'task');
  const kindOf = (row) => (isTodo(row) ? 'task' : 'engagement');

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
      id: card.id, kind: card.kind, name: card.name, platform: card.platform, program_url: card.program_url || '', status: card.status,
      priority: card.priority, tags: card.tags || [], start_date: card.start_date || '', due_date: card.due_date || '',
      updated_at: card.updated_at, checklist_done: checklistCounts(card).done, checklist_total: (card.checklist || []).length,
      notes: notesCount(card), findings_count: findingsCount(card),
    };
  }

  function filterRows(rows, f) {
    const o = { q: '', platform: 'all', status: 'open', needs: false, kind: 'all', ...(f || {}) };
    const needle = String(o.q || '').trim().toLowerCase();
    return (rows || []).filter((r) => {
      if (o.kind !== 'all' && kindOf(r) !== o.kind) return false;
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
      case 'kind': return kindOf(r);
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

  // groupRows splits rows by type, platform or status, in a fixed order.
  function groupRows(rows, by) {
    if (!by) return [{ key: '', label: '', rows }];
    const fixed = { status: STATUSES, kind: { engagement: 'Engagements', task: 'Tasks' } }[by];
    const of = by === 'status' ? statusOf : by === 'kind' ? kindOf : (r) => r.platform || '';
    const order = fixed ? Object.keys(fixed) : Array.from(new Set(rows.map(of))).sort((a, b) => String(PLATFORMS[a] || a).localeCompare(String(PLATFORMS[b] || b)));
    const groups = order.map((k) => ({ key: k, label: fixed ? fixed[k] : (PLATFORMS[k] || k || 'No platform'), rows: rows.filter((r) => of(r) === k) }));
    return by === 'status' ? groups : groups.filter((g) => g.rows.length);
  }

  // cellsOf flattens a coverage map into test lines, open work first.
  function cellsOf(map) {
    const out = [];
    for (const h of (map && map.hosts) || []) for (const c of h.cells || []) out.push({ ...c, host: h.host });
    out.sort((a, b) => ((CELL_ORDER[a.result] ?? 9) - (CELL_ORDER[b.result] ?? 9)) || ((b.updated_at || 0) - (a.updated_at || 0)));
    return out;
  }

  // mapPlatform turns a programs-list platform into the one a card has.
  function mapPlatform(p) {
    const v = String(p || '').toLowerCase();
    const long = { hackerone: 'h1', bugcrowd: 'bc', intigriti: 'it', yeswehack: 'ywh' }[v] || v;
    return CARD_PLATFORMS.includes(long) ? long : 'other';
  }

  // cardOnProgram finds the engagement a program already has, from the
  // program's page address.
  function cardOnProgram(rows, platform, url) {
    const handle = String(url || '').replace(/[?#].*$/, '').replace(/\/+$/, '').split('/').pop().toLowerCase();
    if (!handle) return null;
    return (rows || []).find((x) => x.card && !isTodo(x) && x.platform === platform && String(x.program || '').toLowerCase() === handle) || null;
  }

  // A note, an observation or a fact is plain text: URLs become links and
  // "#123" links finding 123. Each piece is escaped on its own, so it can never
  // inject markup.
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

  // noteLink is the first http(s) link in a step note (the review queue puts
  // the template or PoC link there), so the row can offer it as a link.
  function noteLink(note) {
    const m = /https?:\/\/[^\s<>"'`]+/.exec(note || '');
    return m ? m[0].replace(/[.,;)]+$/, '') : '';
  }

  const idsOf = (text) => [...new Set(String(text || '').split(/[\s,#]+/).map(Number).filter((n) => Number.isInteger(n) && n > 0))];
  const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

  // removeText is the confirm dialog for removing a row: what goes and what
  // stays.
  function removeText(row) {
    const parts = [];
    const c = row.card;
    const known = [row.observations ? plural(row.observations, 'observation') : '', row.facts ? plural(row.facts, 'fact') : ''].filter(Boolean).join(' and ');
    if (c) parts.push(`${plural(checklistCounts(c).total, 'step')} and ${plural(notesCount(c), 'note')}`);
    if (row.cells) parts.push(`the ${plural(row.cells, 'test')} the agents recorded on ${row.program}`);
    if (known && !row.program) parts.push(`its ${known}`);
    const what = parts.length ? `This deletes ${parts.join(', and ')}.` : 'This removes it from the list.';
    const stays = known && row.program ? `Findings stay, and so do its ${known}: they are there again if ${row.program} gets an engagement later.` : 'Findings stay.';
    return `Remove ${row.name || row.program || row.key}?\n${what} ${stays} This can't be undone.${row.program ? ' If an agent records a test on this program later, it shows up here again.' : ''}`;
  }

  // agentHandoff is what you paste to an agent in another session so it picks
  // the engagement up where it stands.
  function agentHandoff(row, origin) {
    const ref = row.card ? row.card.id : row.key;
    const where = [PLATFORMS[row.platform] || row.platform, row.program].filter(Boolean).join(' ');
    const lines = isTodo(row) ? [
      `Work the AutoAR task "${row.name}". Id: ${ref}`,
      `1. Read it over the AutoAR MCP: tasks action=get id=${ref} (steps, notes, findings).`,
      `2. Tick steps with tasks action=check id=${ref} item=<number>, log progress with tasks action=note id=${ref}, and set status=done with tasks action=update when it is finished.`,
    ] : [
      `Continue the AutoAR engagement "${row.name}"${where ? ` (${where})` : ''}. Engagement id: ${ref}`,
      `1. Read it over the AutoAR MCP: tasks action=get id=${ref} (details, facts, observations, notes, the steps, and the tests still open: retry, blocked, in progress, and the live hosts nobody tested).`,
      `2. Work the open steps and the open tests first. Record every test with tasks action=record id=${ref}: partial when you start, then clean, finding or blocked. A blocked test needs a reason (account, second-account, mfa, waf, captcha, payment, operator, tool, other) and the rest in detail.`,
      `3. Write down what you learn: tasks action=observe id=${ref} for what you noticed and have not proven, action=fact id=${ref} for what a request proved.`,
      `4. Tick steps with tasks action=check id=${ref} item=<number>, add the steps you plan with action=add_step, log progress with action=note, and link the findings you file with action=link.`,
    ];
    if (origin) lines.push(`Dashboard: ${origin}/tasks?e=${encodeURIComponent(ref)}`);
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

  // dueHTML is the due date beside a name: red once it has passed.
  function dueHTML(r) {
    const due = r.card && r.card.due_date;
    if (!due || statusOf(r) === 'done') return '';
    const late = due < new Date().toISOString().slice(0, 10);
    const day = new Date(`${due}T00:00:00Z`);
    const text = Number.isNaN(day.getTime()) ? due : day.toLocaleDateString('en-GB', { day: 'numeric', month: 'short', timeZone: 'UTC' });
    return `<span class="eg-due${late ? ' late' : ''}" title="${late ? 'Was due' : 'Due'} ${esc(due)}">${esc(text)}</span>`;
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

  // testsHTML is a row's tests in numbers: a dot per result, named on hover.
  function testsHTML(r) {
    const t = testedCounts(r);
    if (!t.total) return '<span class="eg-dim">—</span>';
    const part = (cls, n, title) => (n ? `<span class="eg-tw" title="${n} ${esc(title)}"><span class="eg-dot cv-r-${cls}" aria-hidden="true"></span>${n}<span class="cv-sr"> ${esc(title)}</span></span>` : '');
    return part('clean', t.done, 'done (clean or finding)') + part('partial', t.open, 'open (in progress or to retry)') + part('blocked', t.blocked, 'blocked')
      + (!t.done && !t.open && !t.blocked ? part('skipped', t.skipped, 'you decided not to test') : '');
  }

  function blockedChips(r, max) {
    const list = blockedOf(r);
    if (!list.length) return '<span class="eg-dim">—</span>';
    const shown = list.slice(0, max || 2).map((b) => `<span class="eg-why" data-why="${esc(b.reason)}" title="${esc(`${REASONS[b.reason] || b.reason}: ${b.n}`)}">${esc(REASON_SHORT[b.reason] || b.reason)} <b>${b.n}</b></span>`).join('');
    const rest = list.length - (max || 2);
    return shown + (rest > 0 ? `<span class="eg-dim eg-more-n">+${rest}</span>` : '');
  }

  // A task names a platform only when it was given one.
  function platformChip(r) {
    if (isTodo(r) && (!r.card.platform || r.card.platform === 'other')) return '<span class="eg-dim">—</span>';
    const p = isTodo(r) ? r.card.platform : r.platform;
    return `<span class="eg-pchip" data-p="${esc(p)}">${esc(PLATFORMS[p] || p || '—')}</span>`;
  }

  function cellHTML(r, col) {
    const c = r.card || {};
    switch (col.key) {
      case 'kind': return `<span class="eg-kind" data-k="${kindOf(r)}">${esc(KINDS[kindOf(r)])}</span>`;
      case 'platform': return platformChip(r);
      case 'status': return statusSelect(r);
      case 'priority': return prioritySelect(r);
      case 'progress': {
        const ck = checklistCounts(r.card);
        return ck.total ? `${bar(ck.done, ck.total)}<span class="eg-num">${ck.done}/${ck.total}</span>` : '<span class="eg-dim">—</span>';
      }
      case 'tests': return testsHTML(r);
      case 'blocked': return blockedChips(r, 1);
      case 'accounts': return r.accounts ? `<span class="eg-acc">${icon('user', 12)}${r.accounts}</span>` : '<span class="eg-dim">—</span>';
      case 'findings': { const n = findingsCount(r.card); return n ? `<span class="eg-fxn">${n}</span>` : '<span class="eg-dim">—</span>'; }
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
          <span class="eg-title">${esc(r.name || r.program || r.key)}</span>${r.program && r.program !== r.name ? `<span class="eg-handle">${esc(r.program)}</span>` : ''}${dueHTML(r)}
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
    const status = STATUSES[state.status] ? state.status : '';
    const add = canQuickAdd(status) ? `<tr class="eg-newrow"><td colspan="${cols.length + 1}">${quickAddHTML(status)}</td></tr>` : '';
    return `<div class="eg-scroll"><table class="eg-tbl" style="min-width:${width}px">
      <colgroup><col style="width:${NAME_WIDTH}px">${cols.map((c) => `<col style="width:${c.width}px">`).join('')}</colgroup>
      <thead>${head}</thead><tbody>${body || `<tr><td colspan="${cols.length + 1}" class="eg-dim eg-pad">Nothing matches these filters.</td></tr>`}${add}</tbody></table></div>`;
  }

  // quickAddHTML adds a plain task from its name alone, with a status that the
  // view shows. A view that would not show the new task has none.
  const canQuickAdd = (status) => state.kind !== 'engagement' && !state.needs && state.platform === 'all' && !state.q
    && (state.status === 'all' || state.status === status || (state.status === 'open' && status !== 'done'));
  function quickAddHTML(status) {
    return `<form class="eg-quick" data-eg-form="quick" data-status="${esc(status)}">${icon('plus', 13)}<input name="name" maxlength="120" placeholder="Add a task" aria-label="${esc(status ? `Add a task to ${STATUSES[status]}` : 'Add a task: type a name and press Enter')}" autocomplete="off"></form>`;
  }

  function boardCardHTML(r) {
    const ck = checklistCounts(r.card);
    const fx = findingsCount(r.card);
    return `<li class="eg-bcard" draggable="true" data-key="${esc(r.key)}">
      <button type="button" class="eg-bcard-open" data-eg="open" data-key="${esc(r.key)}" aria-haspopup="dialog">
        <span class="eg-title">${esc(r.name || r.program || r.key)}</span>
        <span class="eg-bmeta"><span class="eg-kind" data-k="${kindOf(r)}">${esc(KINDS[kindOf(r)])}</span>${isTodo(r) ? '' : platformChip(r)}${dueHTML(r)}${fx ? `<span class="eg-fxn" title="findings">${fx}</span>` : ''}</span>
        ${ck.total ? `<span class="eg-bline">${bar(ck.done, ck.total)}<span class="eg-num">${ck.done}/${ck.total} steps</span></span>` : ''}
        ${testedCounts(r).total ? `<span class="eg-bline eg-tests">${testsHTML(r)}</span>` : ''}
        ${testedCounts(r).blocked ? `<span class="eg-bline">${blockedChips(r, 3)}</span>` : ''}
      </button></li>`;
  }

  function boardHTML(rows) {
    return `<div class="eg-board">${groupRows(rows, 'status').map((g) => `<section class="eg-bcol" data-drop="${esc(g.key)}" aria-label="${esc(g.label)}">
      <header><span class="eg-schip" data-s="${esc(g.key)}">${esc(g.label)}</span><span class="eg-grp-n">${g.rows.length}</span></header>
      <ul>${g.rows.map(boardCardHTML).join('') || '<li class="eg-dim eg-bempty">Drop a card here</li>'}</ul>${canQuickAdd(g.key) ? quickAddHTML(g.key) : ''}</section>`).join('')}</div>`;
  }

  function viewsHTML() {
    const tab = (v, custom) => `<span class="eg-vtab-wrap"><button type="button" role="tab" class="eg-vtab${state.view === v.id ? ' on' : ''}" aria-selected="${state.view === v.id}" data-eg="view" data-v="${esc(v.id)}">
      ${icon(v.layout === 'board' ? 'board' : 'table', 13)}${esc(v.name)}</button>${custom ? `<button type="button" class="eg-vdel" data-eg="del-view" data-v="${esc(v.id)}" aria-label="Delete the view ${esc(v.name)}" title="Delete this view">${icon('close', 11)}</button>` : ''}</span>`;
    return `<div class="eg-views" role="tablist" aria-label="Views">${VIEWS.map((v) => tab(v, false)).join('')}${state.saved.map((v) => tab(v, true)).join('')}
      <button type="button" class="eg-vadd" data-eg="save-view" title="Save the current filters, sort and grouping as a view">${icon('plus', 13)} Save view</button></div>`;
  }

  function toolbarHTML(rows) {
    const all = state.rows.filter((r) => state.kind === 'all' || kindOf(r) === state.kind);
    const plats = Array.from(new Set(all.map((r) => r.platform).filter(Boolean))).sort();
    const counts = { open: 0, all: all.length };
    for (const r of all) { const s = statusOf(r); counts[s] = (counts[s] || 0) + 1; if (s !== 'done') counts.open++; }
    const stOpts = [['open', 'Not done'], ['all', 'Any status'], ['in_progress', 'In progress'], ['not_started', 'Not started'], ['on_hold', 'On hold'], ['done', 'Done']]
      .map(([k, l]) => `<option value="${k}"${state.status === k ? ' selected' : ''}>${esc(l)} (${counts[k] || 0})</option>`).join('');
    const colMenu = state.menu === 'cols' ? `<div class="eg-menu" role="menu" aria-label="Properties">
        <div class="eg-menu-title">Properties</div>
        ${COLUMNS.map((c) => `<label class="eg-menu-item"><input type="checkbox" data-eg-col="${c.key}"${visibleCols().some((v) => v.key === c.key) ? ' checked' : ''}> ${esc(c.label)}</label>`).join('')}
        <button type="button" class="eg-menu-reset" data-eg="cols-reset">Reset columns</button></div>` : '';
    return `<div class="eg-toolbar">
      <input id="eg-q" type="search" placeholder="Search" value="${esc(state.q)}" aria-label="Search">
      <select id="eg-kind" aria-label="Type"><option value="all">Tasks and engagements</option><option value="task"${state.kind === 'task' ? ' selected' : ''}>Tasks</option><option value="engagement"${state.kind === 'engagement' ? ' selected' : ''}>Engagements</option></select>
      ${state.kind === 'task' ? '' : `<select id="eg-platform" aria-label="Platform"><option value="all">All platforms</option>${plats.map((p) => `<option value="${esc(p)}"${state.platform === p ? ' selected' : ''}>${esc(PLATFORMS[p] || p)}</option>`).join('')}</select>`}
      <select id="eg-status" aria-label="Status">${stOpts}</select>
      ${state.layout === 'table' ? `<select id="eg-group" aria-label="Group by"><option value="">No grouping</option><option value="kind"${state.group === 'kind' ? ' selected' : ''}>Group by type</option><option value="platform"${state.group === 'platform' ? ' selected' : ''}>Group by platform</option><option value="status"${state.group === 'status' ? ' selected' : ''}>Group by status</option></select>` : ''}
      ${state.kind === 'task' ? '' : `<label class="eg-needs"><input type="checkbox" id="eg-needs"${state.needs ? ' checked' : ''}> Blocked only</label>`}
      <span class="eg-count">${rows.length} of ${all.length}</span>
      <span class="eg-spacer"></span>
      ${state.layout === 'table' ? `<span class="eg-menu-wrap"><button type="button" class="btn btn-ghost btn-sm" data-eg="menu-cols" aria-expanded="${state.menu === 'cols'}">${icon('sliders', 13)} Properties</button>${colMenu}</span>` : ''}
      <label class="cv-live"><input type="checkbox" id="eg-live"${state.live ? ' checked' : ''}> Live</label>
    </div>`;
  }

  // ── rendering: the opened row, as a page ────────────────────────────────

  // fullCard is the row's whole card once its row was opened and it loaded.
  function fullCard(r) { return r.card ? state.cards[r.card.id] || null : null; }

  function cardPendingHTML(r, what) {
    const err = r.card && state.cardErr[r.card.id];
    return err ? `<div class="cv-error">${esc(err)}</div>` : `<div class="eg-dim eg-pad">Loading ${esc(what)}…</div>`;
  }

  // block is a titled part of the page.
  function block(title, meta, inner, cls) {
    return `<section class="eg-block${cls ? ` ${cls}` : ''}"><h3>${esc(title)}${meta ? `<span class="eg-block-meta">${meta}</span>` : ''}</h3>${inner}</section>`;
  }

  // dateInput stays blank until it is used while it has no date: Safari shows today's
  // date in an empty field, and on this background it reads like a date that was set.
  function dateInput(r, field, value, label) {
    return `<input type="date" class="eg-datein${value ? '' : ' tk-due-empty'}" data-eg-field="${field}" data-key="${esc(r.key)}" value="${esc(value || '')}" aria-label="${label}">`;
  }

  function prop(label, value) {
    return `<div class="eg-prop"><div class="eg-prop-k">${esc(label)}</div><div class="eg-prop-v">${value}</div></div>`;
  }

  // propsHTML is the fields at the side of the page.
  function propsHTML(r) {
    const c = fullCard(r) || r.card || null;
    const url = (c && c.program_url) || '';
    const field = (name, value, placeholder, label, extra) => `<input class="eg-cellin" data-eg-field="${name}" data-key="${esc(r.key)}" value="${esc(value)}" placeholder="${placeholder}" aria-label="${label}"${extra || ''}>`;
    const pick = (name, map, cur, label) => `<select class="eg-cellin eg-psel" data-eg-field="${name}" data-key="${esc(r.key)}" aria-label="${label}">${opts(map, cur)}</select>`;
    const engagement = isTodo(r) ? '' : `
      ${prop('Platform', c
        ? pick('platform', Object.fromEntries([...new Set([...CARD_PLATFORMS, r.platform || 'other'])].map((k) => [k, PLATFORMS[k] || k])), r.platform || 'other', 'Platform')
        : platformChip(r))}
      ${c ? prop('Program', `${field('program_url', url, 'Program page', 'Program page address', ' type="url" maxlength="500"')}${url ? `<a class="tk-note-link" href="${esc(url)}" target="_blank" rel="noopener noreferrer" title="Open the program page" aria-label="Open the program page">${icon('external', 12)}</a>` : ''}`) : ''}`;
    return `<aside class="eg-props" aria-label="Details">
      ${prop('Status', statusSelect(r))}
      ${prop('Priority', prioritySelect(r))}
      ${c ? prop('Type', pick('kind', KINDS, kindOf(r), 'Type')) : ''}${engagement}
      ${prop('Due', dateInput(r, 'due_date', c && c.due_date, 'Due date'))}
      ${prop('Started', dateInput(r, 'start_date', c && c.start_date, 'Start date'))}
      ${prop('Tags', field('tags', ((c && c.tags) || []).join(', '), 'Add tags', 'Tags, comma separated'))}
      ${isTodo(r) ? '' : prop('Test accounts', `<button type="button" class="eg-link" data-eg="accounts">${r.accounts ? `${r.accounts} saved` : 'None yet'}</button>`)}
      ${prop('Id', `<button type="button" class="eg-id" data-eg="copy-id" data-ref="${esc(refOf(r))}" title="Copy the id">${esc(refOf(r))}</button>`)}
    </aside>`;
  }

  // factsOf is a row's observations and facts, null until they are loaded.
  function factsOf(r) { return (r.observations || 0) + (r.facts || 0) ? state.facts[r.key] || null : []; }

  // factsHTML lists the observations or the facts, the latest first.
  function factsHTML(r, kind) {
    const all = factsOf(r);
    const fact = kind === 'fact';
    const add = `<form class="eg-add" data-eg-form="fact" data-kind="${kind}" data-key="${esc(r.key)}">
        <input name="text" maxlength="2000" placeholder="${fact ? 'What a request proved' : 'What you noticed'}" aria-label="${fact ? 'New fact' : 'New observation'}">
        <input name="host" class="eg-add-host" maxlength="253" placeholder="Host" aria-label="Host (optional)">
        <button type="submit" class="btn btn-ghost btn-sm">${icon('plus', 12)} Add</button></form>`;
    if (!all) return state.factsErr[r.key] ? `<div class="cv-error">${esc(state.factsErr[r.key])}</div>` : '<div class="eg-dim eg-pad">Loading…</div>';
    const list = all.filter((f) => f.kind === kind);
    const lines = list.slice(0, LIST_ROWS).map((f) => {
      const about = [f.host ? `<span class="eg-host">${esc(f.host)}</span>` : '',
        (f.finding_ids || []).map((id) => `<a href="/findings?id=${Number(id)}">#${Number(id)}</a>`).join(' '),
        esc(f.agent || ''), esc(ago(f.updated_at))].filter(Boolean).join(' · ');
      return `<li class="eg-fact"><div class="eg-note-text">${noteHTML(f.text)}</div>
        <div class="eg-fact-foot"><span class="cv-meta">${about}</span>
          ${fact ? '' : `<button type="button" class="eg-link" data-eg="prove" data-fact="${Number(f.id)}" title="A request proved it">Make it a fact</button>`}
          <button type="button" class="eg-x" data-eg="del-fact" data-fact="${Number(f.id)}" data-kind="${kind}" aria-label="Remove this ${kind}" title="Remove this ${kind}">${icon('close', 12)}</button></div></li>`;
    }).join('');
    return `${add}${lines ? `<ul class="eg-notes">${lines}</ul>` : `<div class="eg-dim eg-pad">${fact ? 'No facts yet.' : 'No observations yet.'}</div>`}${list.length > LIST_ROWS ? `<div class="eg-dim eg-pad">and ${list.length - LIST_ROWS} older</div>` : ''}`;
  }

  // needsHTML is what waits on you: the first blocked tests, by what they wait on.
  function needsHTML(r, map) {
    const total = blockedOf(r).reduce((a, b) => a + b.n, 0);
    if (!total) return '';
    let list;
    if (map) {
      const order = blockedOf(r).map((b) => b.reason);
      const cells = cellsOf(map).filter((x) => x.result === 'blocked').sort((a, b) => order.indexOf(a.reason || '') - order.indexOf(b.reason || ''));
      list = `<ul class="eg-need-list">${cells.slice(0, NEEDS_SHOWN).map((x) => `<li>
          <div class="eg-need-what"><span class="eg-why" data-why="${esc(x.reason || '')}">${esc(REASONS[x.reason || ''] || x.reason)}</span>
            <div>${testName(x)}</div>${x.detail ? `<div class="eg-need-detail">${esc(x.detail)}</div>` : ''}</div>
          <div class="eg-need-acts">${testActs(x, 'btn btn-ghost btn-sm')}</div></li>`).join('')}</ul>
        ${cells.length > NEEDS_SHOWN ? `<button type="button" class="eg-link" data-eg="all-blocked" data-key="${esc(r.key)}">Show all ${cells.length}</button>` : ''}`;
    } else list = state.mapErr[r.key] ? `<div class="cv-error">${esc(state.mapErr[r.key])}</div>` : '<div class="eg-dim eg-pad">Loading the blocked tests…</div>';
    return block('Needs you', `${total} blocked test${total === 1 ? '' : 's'}`, list, 'eg-needs-box');
  }

  // A step is one line: what is set on it stays in sight, the rest shows when
  // the line is pointed at or has the focus.
  function stepHTML(c, it) {
    const st = it.done ? 'done' : (it.status || 'todo');
    const fx = (it.finding_ids || []).length;
    const at = `data-id="${esc(c.id)}" data-item="${esc(it.id)}"`;
    const quiet = (on) => (on ? ' eg-quiet' : '');
    const url = noteLink(it.note);
    const note = it.note || state.noteFor === it.id ? `<div class="tk-stepnote"><input class="eg-cellin" data-step-field="note" ${at} value="${esc(it.note || '')}" title="${esc(it.note || '')}" placeholder="Note" maxlength="300" aria-label="Note">${url ? `<a class="tk-note-link" href="${esc(url)}" target="_blank" rel="noopener noreferrer" title="Open the link in this note" aria-label="Open the link in this note">${icon('external', 12)}</a>` : ''}</div>` : '';
    return `<li class="eg-step${it.done ? ' done' : ''}" draggable="true" ${at}>
      <span class="eg-grip" title="Drag to reorder" aria-hidden="true">${icon('grip', 12)}</span>
      <input type="checkbox" data-eg="tick" ${at}${it.done ? ' checked' : ''} aria-label="Done">
      <div class="eg-step-main"><textarea class="eg-cellin eg-step-text" rows="1" data-step-field="text" ${at} maxlength="300" aria-label="Step">${esc(it.text)}</textarea>${note}</div>
      <div class="eg-step-side">
        ${note ? '' : `<button type="button" class="eg-x eg-quiet" data-eg="step-note" ${at} aria-label="Add a note" title="Add a note">${icon('comment', 13)}</button>`}
        <input class="eg-cellin eg-step-who${quiet(!it.who)}" data-step-field="who" ${at} value="${esc(it.who || '')}" placeholder="Who" maxlength="60" aria-label="Who works it">
        <button type="button" class="eg-link${quiet(!fx)}" data-eg="step-findings" ${at} data-ids="${esc((it.finding_ids || []).join(', '))}" title="Link findings to this step">${fx ? `<span class="eg-fxn">${fx}</span>` : 'Findings'}</button>
        <label class="eg-pri${quiet(!it.priority)}" data-p="${esc(it.priority || '')}"><span class="cv-sr">Step priority</span><select data-step-field="priority" ${at}>${opts(PRIORITIES, it.priority || '', 'Priority')}</select></label>
        <label class="eg-schip eg-sstep${quiet(st === 'todo' || st === 'done')}" data-s="${esc(st)}"><span class="cv-sr">Step status</span><select data-step-field="status" ${at}>${opts(STEP_STATUSES, st)}</select></label>
        <button type="button" class="eg-x eg-quiet" data-eg="del-step" ${at} aria-label="Remove this step" title="Remove this step">${icon('close', 12)}</button>
      </div></li>`;
  }

  // stepsHTML is the checklist, with a line to add a step.
  function stepsHTML(r) {
    const full = fullCard(r);
    if (r.card && !full) return block('Steps', '', cardPendingHTML(r, 'the steps'));
    const items = (full && full.checklist) || [];
    const ck = checklistCounts(full);
    return block('Steps', ck.total ? `${bar(ck.done, ck.total)} ${ck.done} of ${ck.total}` : '', `${items.length ? `<ul class="eg-steps">${items.map((it) => stepHTML(full, it)).join('')}</ul>` : ''}
      <form class="eg-quick" data-eg-form="step" data-key="${esc(r.key)}">${icon('plus', 13)}<input name="text" placeholder="Add a step" maxlength="300" aria-label="Add a step: type it and press Enter" autocomplete="off"></form>`);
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

  const testName = (x) => `<strong>${esc(x.class)}</strong> <span class="eg-dim">on</span> <span class="eg-host">${esc(x.host)}</span>${x.area ? ` <code class="cv-area">${esc(x.area)}</code>` : ''}`;
  function testActs(x, cls) {
    if (x.result !== 'blocked' && x.result !== 'retry' && x.result !== 'partial') return '';
    return `${x.result === 'blocked' ? `<button type="button" class="${cls}" data-eg="resolve" data-id="${esc(String(x.id))}" title="You fixed what blocked it: the agents test it again">Cleared it</button>` : ''}
      <button type="button" class="${cls}" data-eg="skip" data-id="${esc(String(x.id))}" title="Don't test this: the agents leave it alone">Won't do</button>`;
  }

  function testRowHTML(x) {
    const who = [x.agent, x.source].filter(Boolean).join(' via ');
    const detail = String(x.detail || '');
    const long = detail.length > DETAIL_CLAMP;
    const opened = state.more.has(String(x.id));
    const hunt = window.HuntEnginePage ? (/^hunt (\d+)$/.exec(x.session || '') || [])[1] : '';
    const acts = testActs(x, 'eg-link');
    return `<li class="eg-test cv-r-${esc(x.result)}">
      <span class="eg-rchip cv-r-${esc(x.result)}">${esc(RESULT_LABELS[x.result] || x.result)}</span>
      <div class="eg-test-what"><div>${testName(x)}${x.result === 'blocked' ? ` <span class="eg-why" data-why="${esc(x.reason || '')}">${esc(REASON_SHORT[x.reason || ''] || x.reason)}</span>` : ''}</div>
        ${detail ? `<p class="eg-detail${long && !opened ? ' cv-clamp' : ''}">${esc(detail)}</p>${long ? `<button type="button" class="cv-more" data-eg="more" data-id="${esc(String(x.id))}">${opened ? 'Less' : 'More'}</button>` : ''}` : ''}
        ${acts ? `<div class="eg-test-acts">${acts}</div>` : ''}</div>
      <div class="eg-who" title="${esc(who)}"><div>${hunt ? `<button type="button" class="cv-more" data-eg="hunt" data-id="${hunt}" title="Open the AutoAi run that tested it">AutoAi run ${hunt}</button>` : esc(x.agent || x.source || '')}</div><div>${esc(ago(x.updated_at))}${x.runs > 1 ? ` · ${x.runs} runs` : ''}</div></div></li>`;
  }

  // testsTabHTML is every test the agents recorded on the program, open work first.
  function testsTabHTML(r, map) {
    if (!map) return state.mapErr[r.key] ? `<div class="cv-error">${esc(state.mapErr[r.key])}</div>` : '<div class="eg-dim eg-pad">Loading what the agents tested…</div>';
    const cells = cellsOf(map);
    const counts = {};
    for (const f of Object.keys(TEST_FILTERS)) counts[f] = cells.filter((x) => testMatches(x, f)).length;
    let f = state.testFilter[r.key] || (counts.open ? 'open' : 'all');
    if (!TEST_FILTERS[f]) f = 'all';
    const shown = cells.filter((x) => testMatches(x, f));
    const chips = Object.entries(TEST_FILTERS).map(([k, l]) => `<button type="button" class="eg-fchip${f === k ? ' on' : ''}" data-eg="test-filter" data-key="${esc(r.key)}" data-f="${k}" aria-pressed="${f === k}">${esc(l)} <span>${counts[k]}</span></button>`).join('');
    return `<div class="eg-tabbar">${cells.length ? `<div class="eg-fchips">${chips}</div>` : ''}<span class="eg-spacer"></span>
        <button type="button" class="btn btn-ghost btn-sm" data-eg="record" data-key="${esc(r.key)}" title="Record a test you did by hand">${icon('plus', 12)} Record a test</button></div>
      ${shown.length ? `<ul class="eg-tests-list">${shown.slice(0, LIST_ROWS).map(testRowHTML).join('')}</ul>` : `<div class="eg-dim eg-pad">${cells.length ? 'None here.' : 'The agents have not recorded a test on this program yet.'}</div>`}
      ${shown.length > LIST_ROWS ? `<div class="eg-dim eg-pad">and ${shown.length - LIST_ROWS} more</div>` : ''}`;
  }

  function notesHTML(r) {
    const full = fullCard(r);
    const entries = ((full && full.entries) || []).slice().sort((a, b) => String(b.at || '').localeCompare(String(a.at || ''))); // newest first
    const all = state.more.has(`notes:${r.key}`);
    const list = entries.slice(0, all ? entries.length : 40).map((e) => `<li class="eg-note${e.kind === 'event' ? ' event' : ''}">
        <div class="eg-note-text">${noteHTML(e.text)}</div><div class="eg-fact-foot"><span class="cv-meta">${esc(e.kind === 'event' ? 'AutoAR' : 'Note')} · ${esc(agoISO(e.at))}</span>${e.kind === 'event' ? '' : `<button type="button" class="eg-x" data-eg="del-note" data-note="${esc(e.id)}" aria-label="Delete this note" title="Delete this note">${icon('close', 12)}</button>`}</div></li>`).join('');
    return `<form class="eg-add eg-add-note" data-eg-form="note" data-key="${esc(r.key)}">
        <textarea name="text" rows="2" maxlength="5000" placeholder="Write a note" aria-label="New note"></textarea>
        <button type="submit" class="btn btn-ghost btn-sm">Add note</button></form>
      ${r.card && !full ? cardPendingHTML(r, 'the notes') : list ? `<ul class="eg-notes">${list}</ul>${!all && entries.length > 40 ? `<button type="button" class="cv-more" data-eg="more" data-id="notes:${esc(r.key)}">Show ${entries.length - 40} older</button>` : ''}` : ''}`;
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
    return `<div class="eg-legend">${['clean', 'finding', 'partial', 'retry', 'blocked', 'skipped'].map((k) => `<span><span class="eg-dot cv-r-${k}" aria-hidden="true"></span>${esc(RESULT_LABELS[k])}</span>`).join('')}</div>
      ${lines ? `<ul class="eg-hosts">${lines}</ul>` : '<div class="eg-dim eg-pad">No host has a test yet.</div>'}
      ${untested.length ? `<div class="eg-untested"><span class="eg-dim">Not tested (${untested.length}):</span> ${untested.slice(0, 60).map((h) => `<span class="eg-uhost">${esc(h.host)}${h.live === false ? ' <span class="eg-dim">(not live)</span>' : ''}</span>`).join('')}${untested.length > 60 ? ` <span class="eg-dim">and ${untested.length - 60} more</span>` : ''}</div>` : ''}`;
  }

  function findingsHTML(r) {
    if (r.card && !fullCard(r)) return cardPendingHTML(r, 'the findings');
    const list = (fullCard(r) && fullCard(r).findings) || [];
    const marked = (r.by_result || {}).finding || 0;
    const lines = list.map((f) => {
      const id = Number(f.id);
      const about = f.missing ? '<span class="eg-fx-title eg-dim">no longer exists</span>'
        : `<a class="eg-fx-title" href="/findings?id=${id}">${esc(f.title || `#${id}`)}</a><span class="eg-host">${esc(f.host || '')}</span><span class="cv-meta">${esc(String(f.stage || '').replace(/_/g, ' '))}</span>`;
      return `<li>${f.missing ? '' : `<span class="eg-sev" data-sev="${esc(String(f.severity || '').toLowerCase())}">${esc(f.severity || '—')}</span>`}<span class="cv-meta">#${id}</span>${about}
        <button type="button" class="eg-x" data-eg="unlink" data-f="${id}" aria-label="Unlink finding ${id}" title="Unlink it: the finding itself stays">${icon('close', 12)}</button></li>`;
    }).join('');
    return `<form class="eg-add" data-eg-form="link" data-key="${esc(r.key)}">
        <input name="ids" placeholder="Finding numbers, e.g. 412, 415" aria-label="Findings to link">
        <button type="submit" class="btn btn-ghost btn-sm">Link</button></form>
      ${lines ? `<ul class="eg-fx-list">${lines}</ul>` : `<div class="eg-dim eg-pad">No findings linked yet${marked ? `, though the agents marked ${plural(marked, 'test')} as a finding` : ''}.</div>`}
      ${r.program ? `<div class="eg-acts"><button type="button" class="btn btn-ghost btn-sm" data-eg="findings" data-q="${esc(r.program)}">Search Findings for ${esc(r.program)}</button></div>` : ''}`;
  }

  // tabsOf are the parts of an engagement's page; a plain task has one page.
  function tabsOf(r) {
    if (isTodo(r)) return [];
    const known = (r.observations || 0) + (r.facts || 0);
    return [
      { id: 'overview', name: 'Overview' },
      ...(r.program ? [{ id: 'tests', name: 'Tests', n: testedCounts(r).total }] : []),
      { id: 'facts', name: 'Observations and facts', n: known },
      { id: 'findings', name: 'Findings', n: findingsCount(r.card) },
      ...(r.program ? [{ id: 'hosts', name: 'Hosts', n: r.hosts }] : []),
    ];
  }

  function peekHTML(r) {
    const map = r.program ? state.maps[r.key] : null;
    const name = r.name || r.program || r.key;
    const tabs = tabsOf(r);
    const tab = tabs.some((t) => t.id === state.tab) ? state.tab : 'overview';
    const notes = block('Notes', notesCount(r.card) ? String(notesCount(r.card)) : '', notesHTML(r));
    let main;
    if (isTodo(r)) main = stepsHTML(r) + notes + block('Findings', findingsCount(r.card) ? String(findingsCount(r.card)) : '', findingsHTML(r));
    else {
      main = {
        overview: () => needsHTML(r, map) + stepsHTML(r) + notes,
        tests: () => testsTabHTML(r, map),
        facts: () => `<div class="eg-know">${block('Observations', 'noticed, not proven yet', factsHTML(r, 'observation'))}${block('Facts', 'proven by a request', factsHTML(r, 'fact'))}</div>`,
        findings: () => findingsHTML(r),
        hosts: () => hostsHTML(r, map),
      }[tab]();
    }
    const title = r.card
      ? `<input class="eg-ptitle" data-eg-field="name" data-key="${esc(r.key)}" value="${esc(r.name || '')}" maxlength="120" aria-label="Name">`
      : `<h2 class="eg-ptitle-h">${esc(name)}</h2>`;
    return `<div class="eg-peek-back" data-eg="close"></div>
      <div class="eg-peek" tabindex="-1" role="dialog" aria-modal="false" aria-label="${esc(name)}" data-key="${esc(r.key)}">
        <div class="eg-peek-bar">
          <span class="eg-crumb">Tasks <span aria-hidden="true">/</span> ${esc(name)}</span>
          <span class="eg-spacer"></span>
          ${state.hunts && r.program && r.platform ? `<button type="button" class="btn btn-ghost btn-sm" data-eg="new-hunt" data-key="${esc(r.key)}" title="Start an AutoAi run on this program">New AutoAi run</button>` : ''}
          <button type="button" class="btn btn-ghost btn-sm" data-eg="handoff" data-key="${esc(r.key)}" title="A few lines to paste to an agent in another session: it reads this over MCP and continues">${icon('copy', 13)} Copy for an agent</button>
          <button type="button" class="btn btn-ghost btn-sm" data-eg="copy-link" data-ref="${esc(refOf(r))}" aria-label="Copy link" title="Copy link">${icon('link', 14)}</button>
          <button type="button" class="btn btn-ghost btn-sm eg-remove" data-eg="remove" data-key="${esc(r.key)}" title="Remove it" aria-label="Remove">${icon('trash', 14)}</button>
          <button type="button" class="btn btn-ghost btn-sm" data-eg="close" aria-label="Close" title="Close">${icon('close', 14)}</button>
        </div>
        <div class="eg-peek-body">
          <div class="eg-phead">${title}</div>
          ${propsHTML(r)}
          <div class="eg-pmain">
            ${tabs.length ? `<div class="eg-views" role="tablist" aria-label="Parts of ${esc(name)}">${tabs.map((t) => `<button type="button" role="tab" class="eg-vtab${tab === t.id ? ' on' : ''}" aria-selected="${tab === t.id}" data-eg="tab" data-t="${t.id}">${esc(t.name)}${t.n ? ` <span class="eg-tabn">${t.n}</span>` : ''}</button>`).join('')}</div>` : ''}
            <div class="eg-tabbody"${tabs.length ? ' role="tabpanel"' : ''}>${main}</div>
          </div>
        </div>
      </div>`;
  }

  // What somebody typed into a form and has not sent outlives a redraw, another
  // tab and closing the page.
  const draftKey = (form) => ['egForm', 'key', 'kind', 'status'].map((k) => form.dataset[k] || '').join('\n');
  function keepDrafts(el) {
    el.querySelectorAll('[data-eg-form]').forEach((form) => {
      const typed = [...form.querySelectorAll('[name]')].filter((x) => x.value).map((x) => [x.name, x.value]);
      if (typed.length) state.drafts[draftKey(form)] = typed;
      else delete state.drafts[draftKey(form)];
    });
  }
  function putDrafts(el) {
    el.querySelectorAll('[data-eg-form]').forEach((form) => {
      (state.drafts[draftKey(form)] || []).forEach(([name, value]) => { form.querySelector(`[name="${name}"]`).value = value; });
    });
  }

  function render() {
    const el = root();
    if (!el) return;
    keepDrafts(el);
    const active = document.activeElement;
    const focusSel = active && el.contains(active) ? focusKeyOf(active) : '';
    const scroller = el.querySelector('.eg-peek-body');
    const peekScroll = scroller ? scroller.scrollTop : 0;
    const rows = sortRows(filterRows(state.rows, { q: state.q, platform: state.platform, status: state.status, needs: state.needs, kind: state.kind }), state.sort);
    let body;
    if (!state.loaded) body = `<div class="empty-state"><div class="empty-title">${state.loading ? 'Loading…' : ''}</div></div>`;
    else if (!state.rows.length) {
      body = `<div class="empty-state"><div class="empty-title">No tasks yet</div>
        <div class="empty-sub">Add a task, or an engagement for a program you hunt. An agent that records its tests on a program over MCP starts one too.</div></div>`;
    } else body = state.layout === 'board' ? boardHTML(rows) : tableHTML(rows);
    const peekRow = state.peek ? state.rows.find((x) => x.key === state.peek) : null;
    el.innerHTML = `<div class="cv-page${peekRow ? ' eg-peeking' : ''}">
      <div class="eg-pagehead"><div><h2>Tasks</h2><div class="cv-meta">Your to-dos, and an engagement for each program you hunt.</div></div>
        <div class="eg-headacts"><button type="button" class="btn btn-ghost btn-sm" data-eg="new">${icon('plus', 13)} New engagement</button>
          <button type="button" class="btn btn-primary btn-sm" data-eg="new-task">${icon('plus', 13)} New task</button></div></div>
      ${state.error ? `<div class="cv-error">${esc(state.error)}</div>` : ''}
      ${state.loaded && state.rows.length ? viewsHTML() + toolbarHTML(rows) : ''}
      ${body}
      ${peekRow ? peekHTML(peekRow) : ''}
    </div>`;
    putDrafts(el);
    el.querySelectorAll('.cv-clamp').forEach((p) => {
      if (p.scrollHeight <= p.clientHeight + 1) {
        const btn = p.nextElementSibling;
        p.classList.remove('cv-clamp');
        if (btn && btn.dataset.eg === 'more') btn.remove();
      }
    });
    if (!(window.CSS && CSS.supports && CSS.supports('field-sizing', 'content'))) {
      el.querySelectorAll('textarea.eg-step-text').forEach((t) => { t.style.height = `${t.scrollHeight}px`; });
    }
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
    const attrs = ['data-eg-field', 'data-step-field', 'data-item', 'data-key', 'data-eg', 'data-v', 'data-k', 'data-t', 'data-eg-col', 'name'];
    const parts = attrs.filter((a) => node.hasAttribute && node.hasAttribute(a)).map((a) => `[${a}="${CSS.escape(node.getAttribute(a))}"]`);
    const form = node.closest && node.closest('[data-eg-form]');
    const scope = form ? `[data-eg-form="${CSS.escape(form.dataset.egForm)}"]${['status', 'kind'].filter((k) => k in form.dataset).map((k) => `[data-${k}="${CSS.escape(form.dataset[k])}"]`).join('')} ` : '';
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
    state.kind = v.kind || (v.todos === undefined ? 'all' : v.todos ? 'task' : 'engagement'); // todos: a view saved before 7.10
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
      needs: state.needs, kind: state.kind, sort: { ...state.sort }, group: state.group, layout: state.layout,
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
      state.error = (e && e.message) || 'Could not load the tasks';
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

  const factsStamp = (r) => `${r.facts_at || 0}/${r.observations || 0}/${r.facts || 0}`;

  // staleParts says what an open row needs loaded: its whole card when it has
  // none or the summary is newer, its coverage map when the coverage changed,
  // its observations and facts when their count or date did.
  function staleParts(r) {
    const full = fullCard(r);
    return {
      card: !!r.card && (!full || full.updated_at !== r.card.updated_at),
      map: !!r.program && (!state.maps[r.key] || state.mapAt[r.key] !== r.coverage_at),
      facts: !factsOf(r) || (!!factsOf(r).length && state.factsAt[r.key] !== factsStamp(r)),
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
    if (st.facts) jobs.push(loadFacts(r));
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

  async function loadFacts(r) {
    const stamp = factsStamp(r);
    try {
      const d = await window.apiFetch(`/api/engagements/facts?id=${encodeURIComponent(refOf(r))}`);
      state.facts[r.key] = (d && d.facts) || []; state.factsAt[r.key] = stamp; delete state.factsErr[r.key];
    } catch (e) {
      state.factsErr[r.key] = (e && e.message) || 'Could not load the observations and facts';
    }
  }

  // refOf names the engagement to the server: its card, or the program before
  // there is one.
  function refOf(r) { return r.card ? r.card.id : r.key; }

  function openPeek(key) {
    if (state.peek !== key) { state.tab = 'overview'; state.noteFor = ''; }
    state.peek = key;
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
      if (window.state && window.state.view !== 'tasks') return; // left the page: stop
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
    if (state.maps[r.key]) { state.maps[newKey] = state.maps[r.key]; state.mapAt[newKey] = state.mapAt[r.key]; }
    if (state.facts[r.key]) { state.facts[newKey] = state.facts[r.key]; state.factsAt[newKey] = state.factsAt[r.key]; }
    if (state.testFilter[r.key]) state.testFilter[newKey] = state.testFilter[r.key];
    if (state.peek === r.key) state.peek = newKey;
    Object.keys(state.drafts).forEach((k) => {
      const part = k.split('\n');
      if (part[1] !== r.key) return;
      part[1] = newKey;
      state.drafts[part.join('\n')] = state.drafts[k];
      delete state.drafts[k];
    });
    if (root()) root().querySelectorAll('[data-eg-form]').forEach((form) => { if (form.dataset.key === r.key) form.dataset.key = newKey; });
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
    if (res && ['platform', 'program_url', 'kind'].includes(field)) { await loadRows(true); return; } // it may be on another program now
    render();
  }

  // setFindings saves which findings are linked to the row.
  async function setFindings(r, change) {
    const id = await cardFor(r);
    if (!id) return false;
    const have = (state.cards[id] && state.cards[id].finding_ids) || [];
    const res = await post(`/api/tasks/${encodeURIComponent(id)}`, { finding_ids: change(have) }, 'Saved');
    if (res && res.task) applyCard(res.task);
    render();
    return !!res;
  }

  // ── dialogs ─────────────────────────────────────────────────────────────

  // dialog shows a form over the page. It lies outside the page's element,
  // since a refresh redraws that one. send gets the form's fields and closes
  // it by returning true.
  function dialog(title, ok, fields, send) {
    const back = document.activeElement;
    const layer = document.createElement('div');
    layer.innerHTML = `
      <div class="tk-backdrop" data-close></div>
      <form class="tk-dialog" role="dialog" aria-modal="true" aria-labelledby="eg-new-title">
        <h2 id="eg-new-title">${esc(title)}</h2>
        ${fields}
        <div class="tk-dialog-actions">
          <button type="button" class="btn btn-ghost" data-close>Cancel</button>
          <button type="submit" class="btn btn-primary">${esc(ok)}</button>
        </div>
      </form>`;
    document.body.appendChild(layer);
    const form = layer.querySelector('form');
    const due = layer.querySelector('[name="due_date"]');
    if (due) due.addEventListener('input', () => due.classList.toggle('tk-due-empty', !due.value));
    const close = () => { layer.remove(); if (back && back.isConnected) back.focus(); };
    layer.addEventListener('click', (e) => { if (e.target.closest('[data-close]')) close(); });
    layer.addEventListener('keydown', (e) => { if (e.key === 'Escape') { e.stopPropagation(); close(); } });
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      if (await send(form.elements, close)) close();
    });
    return { layer, form };
  }
  const DUE = '<label>Due<input name="due_date" type="date" class="form-control premium-input tk-due-empty"></label>';
  const PLAN = () => `<label>Status<select name="status" class="form-control premium-input">${opts(STATUSES, 'not_started')}</select></label>
          <label>Priority<select name="priority" class="form-control premium-input">${opts(PRIORITIES, 'normal')}</select></label>`;

  // made shows a card that was just added.
  async function made(card) {
    state.cards[card.id] = card;
    await loadRows(true);
    openPeek(card.id);
  }

  function openNewTask() {
    const d = dialog('New task', 'Create', `
        <label>Title<input name="name" required maxlength="120" class="form-control premium-input" placeholder="What needs doing?" autocomplete="off"></label>
        <div class="tk-fields">
          ${PLAN()}
          ${DUE}
          <label>Tags<input name="tags" class="form-control premium-input" placeholder="recon, writeup" autocomplete="off"></label>
        </div>
        <label>Note<textarea name="note" rows="3" maxlength="5000" class="form-control premium-input" placeholder="Details, links"></textarea></label>`, async (f, close) => {
      const body = { kind: 'task', name: f.name.value, status: f.status.value, priority: f.priority.value, tags: f.tags.value.split(',').map((t) => t.trim()).filter(Boolean) };
      if (f.due_date.value) body.due_date = f.due_date.value;
      const res = await post('/api/tasks', body);
      if (!res || !res.task) return false;
      close();
      let card = res.task;
      const note = f.note.value.trim();
      if (note) { const n = await post(`/api/tasks/${encodeURIComponent(card.id)}/notes`, { text: note }); if (n && n.task) card = n.task; }
      await made(card);
      return false;
    });
    d.form.elements.name.focus();
  }

  function openNew() {
    const d = dialog('New engagement', 'Create', `
        <label>Program
          <span class="tk-suggest-wrap">
            <input name="name" required maxlength="120" class="form-control premium-input" placeholder="Start typing a program name" autocomplete="off"
              role="combobox" aria-autocomplete="list" aria-expanded="false" aria-controls="eg-suggest">
            <span class="tk-suggest" id="eg-suggest" role="listbox" hidden></span>
          </span>
        </label>
        <div class="tk-fields">
          <label>Platform<select name="platform" class="form-control premium-input">${opts(Object.fromEntries(CARD_PLATFORMS.map((k) => [k, PLATFORMS[k]])), 'h1')}</select></label>
          ${PLAN()}
          ${DUE}
        </div>
        <label>Program URL<input name="program_url" type="url" class="form-control premium-input" placeholder="https://hackerone.com/program"></label>`, async (f, close) => {
      const url = f.program_url.value.trim();
      const have = cardOnProgram(state.rows, f.platform.value, url);
      if (have) { close(); toast(`${have.name} is already here`); openPeek(have.key); return false; }
      const body = { kind: 'engagement', name: f.name.value, platform: f.platform.value, status: f.status.value, priority: f.priority.value };
      if (f.due_date.value) body.due_date = f.due_date.value;
      if (url) body.program_url = url;
      const res = await post('/api/tasks', body);
      if (!res || !res.task) return false;
      close();
      await made(res.task);
      return false;
    });
    const f = d.form.elements;
    f.name.addEventListener('input', () => suggest(f.name, d.layer.querySelector('.tk-suggest'), (p) => {
      f.name.value = p.name;
      f.platform.value = mapPlatform(p.platform);
      if (p.url) f.program_url.value = p.url;
      f.status.focus();
    }));
    f.name.focus();
  }

  // openRecord notes a test you did by hand on the row's program.
  function openRecord(r) {
    const map = state.maps[r.key] || {};
    const list = (id, items) => `<datalist id="${id}">${items.map((v) => `<option value="${esc(v)}"></option>`).join('')}</datalist>`;
    const input = (name, placeholder, extra) => `<input name="${name}" class="form-control premium-input" placeholder="${placeholder}" autocomplete="off"${extra || ''}>`;
    const d = dialog('Record a test', 'Record', `
        ${list('eg-rec-hosts', (map.hosts || []).slice(0, 500).map((h) => h.host))}${list('eg-rec-classes', Array.from(new Set([...(map.classes || []), ...COMMON_CLASSES])).sort())}
        <div class="tk-fields">
          <label>Host${input('host', 'api.example.com', ' list="eg-rec-hosts" required maxlength="253"')}</label>
          <label>Class${input('class', 'idor, xss…', ' list="eg-rec-classes" required maxlength="60"')}</label>
          <label>Result<select name="result" class="form-control premium-input"><option value="clean">Clean</option><option value="finding">Finding</option><option value="partial">In progress</option><option value="blocked">Blocked</option></select></label>
          <label hidden>Blocked on<select name="reason" class="form-control premium-input">${opts(Object.fromEntries(Object.entries(REASONS).filter(([k]) => k)), '', 'Choose…')}</select></label>
        </div>
        <label>Endpoint or feature${input('area', 'Optional', ' maxlength="300"')}</label>
        <label>What you tried<textarea name="detail" rows="2" maxlength="2000" class="form-control premium-input" placeholder="Optional"></textarea></label>`, async (f) => {
      const ok = await post('/api/coverage/cells', {
        host: f.host.value, class: f.class.value, area: f.area.value, result: f.result.value, reason: f.result.value === 'blocked' ? f.reason.value : '', detail: f.detail.value,
        platform: r.platform, program: r.program,
      }, 'Recorded');
      if (ok) { delete state.mapAt[r.key]; loadRows(true); } // reload its map even if the counts did not move
      return !!ok;
    });
    const f = d.form.elements;
    f.result.addEventListener('change', () => { f.reason.closest('label').hidden = f.result.value !== 'blocked'; f.reason.required = f.result.value === 'blocked'; });
    f.host.focus();
  }

  // suggest offers the programs of your platforms in box while you type in input. pick gets
  // the one that was clicked.
  let suggestTimer = null;
  let suggestSeq = 0;
  function suggest(input, box, pick) {
    const q = input.value.trim();
    const seq = ++suggestSeq;
    const show = (on) => { box.hidden = !on; input.setAttribute('aria-expanded', String(on)); };
    clearTimeout(suggestTimer);
    if (q.length < 2) { show(false); return; }
    suggestTimer = setTimeout(async () => {
      let programs = [];
      try { programs = (await window.apiFetch(`/api/tasks/programs?q=${encodeURIComponent(q)}`)).programs || []; } catch (e) { programs = []; }
      if (seq !== suggestSeq) return;
      if (!programs.length) { show(false); return; }
      box.innerHTML = programs.map((p, i) => `<button type="button" role="option" class="tk-suggest-item" data-i="${i}">
        <span>${esc(p.name)}</span><span class="tk-muted">${esc(PLATFORMS[p.platform] || PLATFORMS[mapPlatform(p.platform)])}</span></button>`).join('');
      show(true);
      box.onclick = (e) => {
        const b = e.target.closest('[data-i]');
        if (!b) return;
        show(false);
        pick(programs[Number(b.dataset.i)]);
      };
    }, 200);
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
      if (e.key === 'Enter' && e.target.matches && e.target.matches('input.eg-cellin, input.eg-ptitle, textarea.eg-step-text')) { e.preventDefault(); e.target.blur(); }
    });
    el.addEventListener('change', async (e) => {
      const t = e.target;
      if (t.id === 'eg-platform') { state.platform = t.value; render(); return; }
      if (t.id === 'eg-status') { state.status = t.value; render(); return; }
      if (t.id === 'eg-kind') { state.kind = t.value; if (t.value === 'task') { state.platform = 'all'; state.needs = false; } render(); return; }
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
      const f = new FormData(form);
      const kind = form.dataset.egForm;
      // The fields are free for the next text at once, and get this one back when it was not taken.
      const typed = [...form.querySelectorAll('[name]')].filter((x) => x.value).map((x) => { const was = [x.name, x.value]; x.value = ''; return was; });
      const failed = () => {
        keepDrafts(root());
        const k = draftKey(form);
        if (!state.drafts[k]) state.drafts[k] = typed;
        putDrafts(root());
      };
      if (kind === 'quick') {
        const name = String(f.get('name') || '').trim();
        if (!name || !(await post('/api/tasks', { kind: 'task', name, status: form.dataset.status || 'not_started' }))) { failed(); return; }
        await loadRows(true);
        return;
      }
      const r = state.rows.find((x) => x.key === form.dataset.key);
      if (!r) { failed(); return; }
      if (kind === 'link') {
        const ids = idsOf(f.get('ids'));
        if (!ids.length || !(await setFindings(r, (have) => [...new Set([...have, ...ids])]))) failed();
        return;
      }
      const text = String(f.get('text') || '').trim();
      const id = text && await cardFor(r);
      if (!id) { failed(); return; }
      if (kind === 'step') {
        const res = await post('/api/engagements/step', { id, text });
        if (res && res.card) { applyCard(res.card); render(); const inp = root() && root().querySelector('[data-eg-form="step"] input'); if (inp) inp.focus(); } else failed();
        return;
      }
      if (kind === 'fact') {
        const what = form.dataset.kind;
        const res = await post('/api/engagements/fact', { id, kind: what, text, host: f.get('host') });
        if (!res) { failed(); return; }
        if (!res.new) toast(res.fact.kind === what ? 'It is already here' : 'It is already here as a fact');
        document.activeElement.blur();
        await loadRows(true);
        const inp = root() && root().querySelector(`[data-eg-form="fact"][data-kind="${what}"] input`);
        if (inp) inp.focus();
        return;
      }
      if (await post(`/api/tasks/${encodeURIComponent(id)}/notes`, { text }, 'Note added')) await loadRows(true);
      else failed();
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
        case 'new': openNew(); break;
        case 'new-task': openNewTask(); break;
        case 'record': openRecord(r); break;
        case 'tab': state.tab = a.dataset.t; render(); break;
        case 'all-blocked': state.tab = 'tests'; state.testFilter[r.key] = 'blocked'; render(); break;
        case 'step-note': {
          state.noteFor = a.dataset.item;
          render();
          const inp = root().querySelector(`[data-step-field="note"][data-item="${CSS.escape(a.dataset.item)}"]`);
          if (inp) inp.focus();
          break;
        }
        case 'prove':
          if (await post('/api/engagements/fact/update', { id: refOf(r), fact: Number(a.dataset.fact), kind: 'fact' })) {
            await loadRows(true);
          }
          break;
        case 'del-fact': {
          const ok = typeof window.uiConfirm === 'function' ? await window.uiConfirm(`Remove this ${a.dataset.kind}? This can't be undone.`, { confirmLabel: 'Remove', danger: true }) : false;
          if (ok && await post('/api/engagements/fact/delete', { id: refOf(r), fact: Number(a.dataset.fact) })) await loadRows(true);
          break;
        }
        case 'del-note': {
          const ok = typeof window.uiConfirm === 'function' ? await window.uiConfirm("Delete this note? This can't be undone.", { confirmLabel: 'Delete', danger: true }) : false;
          if (!ok) return;
          const res = await post(`/api/tasks/${encodeURIComponent(r.card.id)}/notes/${encodeURIComponent(a.dataset.note)}/delete`, {});
          if (res && res.task) { applyCard(res.task); render(); }
          break;
        }
        case 'unlink': await setFindings(r, (have) => have.filter((id) => id !== Number(a.dataset.f))); break;
        case 'test-filter': state.testFilter[a.dataset.key] = a.dataset.f; render(); break;
        case 'more': {
          const id = a.dataset.id;
          if (state.more.has(id)) state.more.delete(id); else state.more.add(id);
          render();
          break;
        }
        case 'handoff': if (r) await copy(agentHandoff(r, location.origin), 'Copied: paste it to the agent'); break;
        case 'copy-link': await copy(`${location.origin}/tasks?e=${encodeURIComponent(a.dataset.ref)}`, 'Link copied'); break;
        case 'copy-id': await copy(a.dataset.ref, 'Id copied'); break;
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
          await setStep(a.dataset.id, a.dataset.item, 'finding_ids', idsOf(v));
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
      const stepEl = e.target.closest && e.target.closest('.eg-step');
      if (cardEl) state.drag = { kind: 'row', key: cardEl.dataset.key };
      else if (stepEl) {
        if (/INPUT|SELECT|BUTTON|TEXTAREA/.test(e.target.tagName)) { e.preventDefault(); return; }
        state.drag = { kind: 'step', id: stepEl.dataset.id, item: stepEl.dataset.item };
      } else return;
      if (e.dataTransfer) { e.dataTransfer.effectAllowed = 'move'; try { e.dataTransfer.setData('text/plain', state.drag.key || state.drag.item); } catch (_) { /* old browsers */ } }
    });
    el.addEventListener('dragover', (e) => {
      if (!state.drag) return;
      const over = state.drag.kind === 'row' ? e.target.closest('[data-drop]') : e.target.closest('.eg-step');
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
      const tr = e.target.closest('.eg-step');
      const card = state.cards[d.id];
      if (!tr || !card || tr.dataset.item === d.item) { render(); return; }
      const to = (card.checklist || []).findIndex((it) => it.id === tr.dataset.item);
      if (to < 0) { render(); return; }
      const res = await post('/api/engagements/step/move', { id: d.id, item: d.item, to });
      if (res) applyCard(res.card);
      render();
    });
  }

  // open(platform, program) shows one program's engagement.
  async function open(platform, program) {
    state.focusKey = `${platform || ''}|${String(program || '').toLowerCase()}`;
    const hit = state.rows.find((r) => r.platform === platform && String(r.program || '').toLowerCase() === String(program || '').toLowerCase());
    if (hit) state.focusKey = hit.key;
    if (window.navigateTo) window.navigateTo('tasks');
  }

  async function loadTasksPage() {
    const el = root();
    if (!el) return;
    if (!el.dataset.egWired) {
      state.saved = store.get(STORE.views, []) || [];
      state.cols = store.get(STORE.cols, null);
      const old = state.cols ? null : store.get(STORE.oldCols, null);
      if (Array.isArray(old)) { // chosen before the table had a Type column
        state.cols = ['kind', ...old];
        store.set(STORE.cols, state.cols);
        store.set(STORE.oldCols, null);
      }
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

  window.loadTasksPage = loadTasksPage;
  window.TasksPage = {
    loadTasksPage, open, stateOf, testedCounts, blockedOf, checklistCounts, statusOf, filterRows, sortRows, groupRows, cellsOf,
    agentHandoff, removeText, mapPlatform, cardOnProgram, noteHTML, noteLink, factsHTML, findingsHTML, notesHTML, isTodo, kindOf, rowHTML, tableHTML, boardHTML, peekHTML, stepsHTML, testsTabHTML, needsHTML, tabsOf, summaryOf, staleParts, applyView,
    REASONS, COLUMNS, VIEWS, PLATFORMS, suggest,
    _state: state,
  };
})();
