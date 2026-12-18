// Coverage: every engagement as one compact row, like a database view. A row
// is a program you work or that agents tested — its Tasks card (status,
// checklist, notes, findings) joined with what the coverage map holds for it
// (GET /api/engagements). Open a row and its toggles show:
//   Details    platform, program, status, the engagement id and a hand-off
//              line to paste to an agent in another session
//   Checklist  the steps (yours, the methodology, the agents') with
//              checkboxes, plus every test the agents recorded, done or open
//   Notes      the card's timeline, and a box to add one
//   Hosts      the program's hosts, what each had tested, and a form to
//              record a test you did by hand
//   Findings   the findings linked to the card
// An agent continues an engagement from its id: MCP tasks action=get returns
// the card, the checklist and the coverage still open. The page refreshes
// itself while it is open.
//
// The list is light: each row carries a summary of its card (counts in place
// of the checklist, notes and findings). Opening a row loads its whole card
// (GET /api/engagements/card) and its coverage map, once; a refresh reloads
// them only for open rows whose summary says they changed. Search and filters
// run in the browser on the summaries.
(() => {
  const RESULT_LABELS = {
    finding: 'Finding', clean: 'Clean', partial: 'In progress', retry: 'Retry', blocked: 'Blocked', untested: 'Not tested',
  };
  const GLYPHS = { finding: '!', blocked: '⊘', retry: '↻', partial: '◐', clean: '✓', untested: '' };
  // Open work first: what needs you, what to retry, what is half done; then
  // what is finished.
  const CELL_ORDER = { blocked: 0, retry: 1, partial: 2, finding: 3, clean: 4 };
  const HOST_ORDER = ['finding', 'blocked', 'retry', 'partial', 'clean'];
  const PLATFORMS = {
    h1: 'HackerOne', ywh: 'YesWeHack', bc: 'Bugcrowd', it: 'Intigriti', sa: 'bugbounty.sa', bizone: 'BI.ZONE',
    ha: 'HackAdvisor', private: 'Private', other: 'Other', manual: 'Imported',
  };
  const STATUSES = { not_started: 'Not started', in_progress: 'In progress', on_hold: 'On hold', done: 'Done' };
  const PRIORITIES = { high: 'High', normal: 'Normal', low: 'Low' };
  const COMMON_CLASSES = ['idor', 'auth-bypass', 'xss', 'sqli', 'ssrf', 'business-logic', 'race', 'file-upload'];
  const LIST_ROWS = 150;
  const DETAIL_CLAMP = 240;
  const LIVE_MS = 20000;
  const DEFAULT_SECTIONS = ['details', 'checklist'];

  const state = {
    rows: [], loaded: false, loading: false, error: '', q: '', platform: 'all', status: 'open',
    expanded: new Set(), sections: new Set(), maps: {}, mapErr: {}, mapAt: {}, more: new Set(),
    cards: {}, cardErr: {}, // whole cards by id, loaded when a row is opened
    live: true, timer: null, seq: 0, focusKey: '',
  };

  function esc(v) {
    if (typeof window.esc === 'function') return window.esc(v);
    return String(v ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }
  const icon = (name, size) => (typeof window.uiIcon === 'function' ? window.uiIcon(name, size || 13) : '');
  const root = () => document.getElementById('view-coverage');
  const toast = (msg, kind) => { if (window.showToast) window.showToast(msg, kind || 'success'); };

  // ── pure helpers (exported for tests) ───────────────────────────────────

  function stateOf(cells) {
    if (!cells || !cells.length) return 'untested';
    for (const r of HOST_ORDER) if (cells.some((c) => c.result === r)) return r;
    return 'clean';
  }

  // testedCounts reads a row's coverage: done (clean or finding), open (in
  // progress or retry) and blocked cells.
  function testedCounts(row) {
    const b = (row && row.by_result) || {};
    return { done: (b.clean || 0) + (b.finding || 0), open: (b.partial || 0) + (b.retry || 0), blocked: b.blocked || 0, total: row ? row.cells || 0 : 0 };
  }

  function checklistCounts(card) {
    if (card && card.checklist_total !== undefined && !Array.isArray(card.checklist)) {
      return { done: card.checklist_done || 0, total: card.checklist_total || 0 }; // a list summary
    }
    const list = (card && card.checklist) || [];
    return { done: list.filter((i) => i.done).length, total: list.length };
  }

  function statusOf(row) { return row.card ? (row.card.status || 'not_started') : 'nocard'; }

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
    const o = { q: '', platform: 'all', status: 'open', ...(f || {}) };
    const needle = String(o.q || '').trim().toLowerCase();
    return (rows || []).filter((r) => {
      const st = statusOf(r);
      if (o.status === 'open' && st === 'done') return false;
      if (o.status !== 'open' && o.status !== 'all' && st !== o.status) return false;
      if (o.platform !== 'all' && r.platform !== o.platform) return false;
      if (!needle) return true;
      const c = r.card || {};
      return [r.name, r.program, r.platform, PLATFORMS[r.platform], c.program_url, (c.tags || []).join(' '), r.key]
        .join(' ').toLowerCase().includes(needle);
    });
  }

  // cellsOf flattens a coverage map into checklist lines, open work first.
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
      `1. Read it over the AutoAR MCP: tasks action=get id=${ref} (details, notes, the checklist, and the coverage still open: retry, blocked, in progress, and the live hosts nobody tested).`,
      `2. Work the unticked checklist steps and the open coverage first. Record every test with coverage action=record${row.program ? ` (platform=${row.platform}, program=${row.program})` : ''}: partial when you start, then clean, finding or blocked (say why).`,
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

  // ── rendering ───────────────────────────────────────────────────────────

  function badge(result) {
    return `<span class="cv-badge cv-r-${esc(result)}"><span class="cv-glyph" aria-hidden="true">${GLYPHS[result] || ''}</span>${esc(RESULT_LABELS[result] || result)}</span>`;
  }

  function bar(done, total) {
    const pct = total ? Math.round((done / total) * 100) : 0;
    return `<span class="eg-bar" aria-hidden="true"><span style="width:${pct}%"></span></span>`;
  }

  function rowHTML(r) {
    const open = state.expanded.has(r.key);
    const st = statusOf(r);
    const ck = checklistCounts(r.card);
    const t = testedCounts(r);
    const fx = findingsCount(r.card);
    const tested = t.total
      ? `<span class="eg-t cv-r-clean" title="${t.done} done: clean or finding"><span class="eg-g" aria-hidden="true">${GLYPHS.clean}</span>${t.done}<span class="cv-sr"> done</span></span>`
        + `${t.open ? `<span class="eg-t cv-r-partial" title="${t.open} in progress or to retry"><span class="eg-g" aria-hidden="true">${GLYPHS.partial}</span>${t.open}<span class="cv-sr"> open</span></span>` : ''}`
        + `${t.blocked ? `<span class="eg-t cv-r-blocked" title="${t.blocked} blocked: needs you"><span class="eg-g" aria-hidden="true">${GLYPHS.blocked}</span>${t.blocked}<span class="cv-sr"> blocked</span></span>` : ''}`
      : '<span class="eg-dim">—</span>';
    return `<div class="eg-item${open ? ' open' : ''}" data-key="${esc(r.key)}">
      <button type="button" class="eg-row" data-eg="toggle" data-key="${esc(r.key)}" aria-expanded="${open}">
        <span class="eg-caret" aria-hidden="true">▸</span>
        <span class="eg-name"><span class="eg-title">${esc(r.name || r.program || r.key)}</span>${r.program && r.program !== r.name ? `<span class="eg-handle">${esc(r.program)}</span>` : ''}</span>
        <span class="eg-col eg-plat"><span class="eg-pchip" data-p="${esc(r.platform)}">${esc(PLATFORMS[r.platform] || r.platform || '—')}</span></span>
        <span class="eg-col eg-status"><span class="eg-schip" data-s="${esc(st)}">${esc(STATUSES[st] || 'No card')}</span></span>
        <span class="eg-col eg-check">${ck.total ? `${bar(ck.done, ck.total)}<span class="eg-num">${ck.done}/${ck.total}</span>` : '<span class="eg-dim">—</span>'}</span>
        <span class="eg-col eg-tested">${tested}</span>
        <span class="eg-col eg-fx">${fx ? `<span class="eg-fxn">${fx}</span>` : '<span class="eg-dim">0</span>'}</span>
        <span class="eg-col eg-when">${esc(ago(r.activity_at))}</span>
      </button>
      ${open ? `<div class="eg-body">${bodyHTML(r)}</div>` : ''}
    </div>`;
  }

  function section(r, key, title, meta, inner) {
    const id = `${r.key}:${key}`;
    const open = state.sections.has(id);
    return `<details class="eg-sec" data-sec="${esc(id)}"${open ? ' open' : ''}>
      <summary><span class="eg-sec-caret" aria-hidden="true">▸</span><span class="eg-sec-title">${esc(title)}</span>${meta ? `<span class="eg-sec-meta">${meta}</span>` : ''}</summary>
      <div class="eg-sec-body">${open ? inner() : ''}</div></details>`;
  }

  function bodyHTML(r) {
    const map = r.program ? state.maps[r.key] : null;
    const ck = checklistCounts(r.card);
    const t = testedCounts(r);
    const notes = notesCount(r.card);
    const fx = findingsCount(r.card);
    const hostsMeta = map ? `${(map.summary || {}).tested_hosts || 0} of ${(map.summary || {}).hosts || 0} worked on` : (r.hosts ? `${r.hosts} worked on` : '');
    return section(r, 'details', 'Details', '', () => detailsHTML(r))
      + section(r, 'checklist', 'Checklist', `${ck.total ? `${ck.done}/${ck.total} steps` : 'no steps'}${t.total ? ` · ${t.done}/${t.total} tests done` : ''}`, () => checklistHTML(r, map))
      + section(r, 'notes', 'Notes', notes ? String(notes) : '', () => notesHTML(r))
      + (r.program ? section(r, 'hosts', 'Hosts', esc(hostsMeta), () => hostsHTML(r, map)) : '')
      + section(r, 'findings', 'Findings', fx ? String(fx) : '', () => findingsHTML(r));
  }

  function prop(label, value) {
    return `<div class="eg-prop"><div class="eg-prop-k">${esc(label)}</div><div class="eg-prop-v">${value}</div></div>`;
  }

  function opts(map, cur) {
    return Object.entries(map).map(([k, l]) => `<option value="${esc(k)}"${k === cur ? ' selected' : ''}>${esc(l)}</option>`).join('');
  }

  function detailsHTML(r) {
    const c = r.card;
    const link = c && c.program_url ? `<a href="${esc(c.program_url)}" target="_blank" rel="noopener noreferrer">${esc(c.program_url)} ${icon('external', 12)}</a>` : '';
    const ref = c ? c.id : r.key;
    const props = [
      prop('Platform', `<span class="eg-pchip" data-p="${esc(r.platform)}">${esc(PLATFORMS[r.platform] || r.platform || '—')}</span>`),
      prop('Program', `${r.program ? `<code>${esc(r.program)}</code> ` : ''}${link}${!r.program && !link ? '<span class="eg-dim">—</span>' : ''}`),
      c ? prop('Status', `<select data-eg-field="status" data-id="${esc(c.id)}" aria-label="Status">${opts(STATUSES, c.status)}</select>`)
        : prop('Status', '<span class="eg-dim">No Tasks card yet. Adding a step or a note makes one.</span>'),
      c ? prop('Priority', `<select data-eg-field="priority" data-id="${esc(c.id)}" aria-label="Priority">${opts(PRIORITIES, c.priority || 'normal')}</select>`) : '',
      c && (c.start_date || c.due_date) ? prop('Dates', esc([c.start_date ? `started ${c.start_date}` : '', c.due_date ? `due ${c.due_date}` : ''].filter(Boolean).join(' · '))) : '',
      c && (c.tags || []).length ? prop('Tags', (c.tags || []).map((tg) => `<span class="eg-tag">${esc(tg)}</span>`).join(' ')) : '',
      prop('Engagement id', `<code class="eg-id">${esc(ref)}</code>`),
    ].join('');
    return `<div class="eg-props">${props}</div>
      <div class="eg-acts">
        <button type="button" class="btn btn-primary btn-sm" data-eg="handoff" data-key="${esc(r.key)}" title="A few lines to paste to an agent in another session: it reads this engagement over MCP and continues from the checklist">${icon('copy', 13)} Copy for an agent</button>
        <button type="button" class="btn btn-ghost btn-sm" data-eg="copy-id" data-ref="${esc(ref)}">Copy id</button>
        <button type="button" class="btn btn-ghost btn-sm" data-eg="copy-link" data-ref="${esc(ref)}">Copy link</button>
        ${c ? '<button type="button" class="btn btn-ghost btn-sm" data-eg="board">Open on the Tasks board</button>' : ''}
        <span class="eg-spacer"></span>
        <button type="button" class="btn btn-ghost btn-sm eg-remove" data-eg="remove" data-key="${esc(r.key)}" title="Remove this engagement: its Tasks card and the tests the agents recorded on it">${icon('trash', 13)} Remove</button>
      </div>`;
  }

  function cellLine(c, withActs) {
    const who = [c.agent, c.source].filter(Boolean).join(' via ');
    const meta = [who, ago(c.updated_at), c.runs > 1 ? `${c.runs} runs` : ''].filter(Boolean).join(' · ');
    const detail = String(c.detail || '');
    const long = detail.length > DETAIL_CLAMP;
    const opened = state.more.has(String(c.id));
    const acts = withActs && c.result === 'blocked'
      ? `<button type="button" class="btn btn-primary btn-sm" data-eg="resolve" data-id="${esc(String(c.id))}" title="You fixed what blocked it: the agents test it again">Cleared it</button>`
      : '';
    return `<li class="eg-cell cv-r-${esc(c.result)}">
      <span class="eg-cbox cv-r-${esc(c.result)}" title="${esc(RESULT_LABELS[c.result] || c.result)}" aria-hidden="true">${GLYPHS[c.result] || ''}</span>
      <div class="eg-cell-main">
        <div class="eg-cell-top"><strong>${esc(c.class)}</strong> <span class="eg-dim">on</span> <span class="eg-host">${esc(c.host)}</span>${c.area ? ` <code class="cv-area">${esc(c.area)}</code>` : ''}
          <span class="cv-sr">${esc(RESULT_LABELS[c.result] || c.result)}</span></div>
        ${detail ? `<p class="eg-detail${long && !opened ? ' cv-clamp' : ''}">${esc(detail)}</p>` : ''}
        ${long ? `<button type="button" class="cv-more" data-eg="more" data-id="${esc(String(c.id))}">${opened ? 'Less' : 'More'}</button>` : ''}
        ${meta ? `<div class="cv-meta">${esc(meta)}</div>` : ''}
      </div>
      ${acts ? `<div class="eg-cell-acts">${acts}</div>` : ''}
    </li>`;
  }

  // fullCard is the row's whole card once its row was opened and it loaded.
  function fullCard(r) { return r.card ? state.cards[r.card.id] || null : null; }

  function cardPendingHTML(r, what) {
    const err = r.card && state.cardErr[r.card.id];
    return err ? `<div class="cv-error">${esc(err)}</div>` : `<div class="eg-dim eg-pad">Loading ${esc(what)}…</div>`;
  }

  function checklistHTML(r, map) {
    const c = fullCard(r) || r.card;
    const items = (fullCard(r) && fullCard(r).checklist) || [];
    const ck = checklistCounts(c);
    const steps = items.map((it) => `<li class="eg-step${it.done ? ' done' : ''}">
        <label><input type="checkbox" data-eg="tick" data-id="${esc(c.id)}" data-item="${esc(it.id)}"${it.done ? ' checked' : ''}><span>${esc(it.text)}</span></label>
        <button type="button" class="eg-x" data-eg="del-step" data-id="${esc(c.id)}" data-item="${esc(it.id)}" aria-label="Remove this step" title="Remove this step">${icon('close', 12)}</button>
      </li>`).join('');
    const add = `<form class="eg-add" data-eg-form="step" data-key="${esc(r.key)}">
        <input name="text" placeholder="Add a step, e.g. IDOR on /api/v2/orders with two accounts" maxlength="300" aria-label="New step">
        <button type="submit" class="btn btn-ghost btn-sm">Add</button></form>`;
    let tested = '';
    if (r.program) {
      if (!map) {
        tested = state.mapErr[r.key] ? `<div class="cv-error">${esc(state.mapErr[r.key])}</div>` : '<div class="eg-dim eg-pad">Loading what the agents tested…</div>';
      } else {
        const cells = cellsOf(map);
        const t = { done: 0, open: 0, blocked: 0 };
        for (const x of cells) { if (x.result === 'blocked') t.blocked++; else if (x.result === 'partial' || x.result === 'retry') t.open++; else t.done++; }
        tested = cells.length
          ? `<ul class="eg-cells">${cells.slice(0, LIST_ROWS).map((x) => cellLine(x, true)).join('')}${cells.length > LIST_ROWS ? `<li class="eg-dim eg-pad">and ${cells.length - LIST_ROWS} more</li>` : ''}</ul>`
          : '<div class="eg-dim eg-pad">The agents have not recorded a test on this program yet.</div>';
        tested = `<div class="eg-subhead"><span>Tested by the agents</span><span class="eg-sec-meta">${GLYPHS.clean} ${t.done} done · ${GLYPHS.partial} ${t.open} open · ${GLYPHS.blocked} ${t.blocked} blocked</span></div>${tested}`;
      }
    }
    return `<div class="eg-subhead"><span>Steps</span>${ck.total ? `<span class="eg-sec-meta">${bar(ck.done, ck.total)} ${ck.done}/${ck.total}</span>` : ''}</div>
      ${r.card && !fullCard(r) ? cardPendingHTML(r, 'the steps') : (steps ? `<ul class="eg-steps">${steps}</ul>` : '<div class="eg-dim eg-pad">No steps yet.</div>')}
      ${add}${tested}`;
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
    return `${lines ? `<ul class="eg-hosts">${lines}</ul>` : '<div class="eg-dim eg-pad">No host has a test yet.</div>'}
      ${untested.length ? `<div class="eg-untested"><span class="eg-dim">Not tested (${untested.length}):</span> ${untested.slice(0, 60).map((h) => `<span class="eg-uhost">${esc(h.host)}${h.live === false ? ' <span class="eg-dim">(not live)</span>' : ''}</span>`).join('')}${untested.length > 60 ? ` <span class="eg-dim">and ${untested.length - 60} more</span>` : ''}</div>` : ''}
      <form class="eg-record" data-eg-form="record" data-key="${esc(r.key)}">
        <div class="eg-record-title">Record a test you did by hand</div>
        <datalist id="${listId}">${hosts.slice(0, 500).map((h) => `<option value="${esc(h.host)}"></option>`).join('')}</datalist>
        <datalist id="${listId}-c">${known.map((cl) => `<option value="${esc(cl)}"></option>`).join('')}</datalist>
        <input name="host" list="${listId}" placeholder="host" required maxlength="253" aria-label="Host">
        <input name="class" list="${listId}-c" placeholder="class (idor, xss…)" required maxlength="60" aria-label="Class">
        <input name="area" placeholder="endpoint or feature (optional)" maxlength="300" aria-label="Area">
        <select name="result" aria-label="Result"><option value="clean">Clean</option><option value="finding">Finding</option><option value="partial">In progress</option><option value="blocked">Blocked</option></select>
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
      <span class="eg-fx-title">${esc(f.title || `#${f.id}`)}</span><span class="eg-host">${esc(f.host || '')}</span>${f.missing ? '<span class="eg-dim">(deleted)</span>' : `<span class="cv-meta">${esc(f.stage || '')}</span>`}</li>`).join('')}</ul>`;
  }

  function toolbarHTML(rows) {
    const plats = Array.from(new Set(state.rows.map((r) => r.platform).filter(Boolean))).sort();
    const counts = { open: 0, all: state.rows.length, nocard: 0 };
    for (const r of state.rows) { const s = statusOf(r); counts[s] = (counts[s] || 0) + 1; if (s !== 'done') counts.open++; }
    const stOpts = [['open', 'Not done'], ['all', 'All'], ['in_progress', 'In progress'], ['not_started', 'Not started'], ['on_hold', 'On hold'], ['done', 'Done'], ['nocard', 'No card yet']]
      .map(([k, l]) => `<option value="${k}"${state.status === k ? ' selected' : ''}>${esc(l)} (${counts[k] || 0})</option>`).join('');
    return `<div class="eg-toolbar">
      <input id="eg-q" type="search" placeholder="Search engagements" value="${esc(state.q)}" aria-label="Search engagements">
      <select id="eg-platform" aria-label="Platform"><option value="all">All platforms</option>${plats.map((p) => `<option value="${esc(p)}"${state.platform === p ? ' selected' : ''}>${esc(PLATFORMS[p] || p)}</option>`).join('')}</select>
      <select id="eg-status" aria-label="Status">${stOpts}</select>
      <span class="eg-count">${rows.length} of ${state.rows.length}</span>
      <span class="eg-spacer"></span>
      <label class="cv-live"><input type="checkbox" id="eg-live"${state.live ? ' checked' : ''}> Live</label>
      <button type="button" class="btn btn-ghost btn-sm" data-eg="refresh">Refresh</button>
    </div>`;
  }

  function render() {
    const el = root();
    if (!el) return;
    const rows = filterRows(state.rows, { q: state.q, platform: state.platform, status: state.status });
    let body;
    if (!state.loaded) body = `<div class="empty-state"><div class="empty-title">${state.loading ? 'Loading…' : ''}</div></div>`;
    else if (!state.rows.length) {
      body = `<div class="empty-state"><div class="empty-title">No engagements yet</div>
        <div class="empty-sub">An engagement shows up here when you add a program card on the Tasks board, or when an agent records coverage on a program through MCP.</div></div>`;
    } else {
      body = `<div class="eg-table" role="list">
        <div class="eg-head" aria-hidden="true"><span></span><span>Engagement</span><span class="eg-col">Platform</span><span class="eg-col">Status</span><span class="eg-col">Checklist</span><span class="eg-col">Tested</span><span class="eg-col">Findings</span><span class="eg-col">Updated</span></div>
        ${rows.map(rowHTML).join('') || '<div class="eg-dim eg-pad">Nothing matches these filters.</div>'}
      </div>`;
    }
    el.innerHTML = `<div class="cv-page">
      <div class="eg-pagehead"><div><h2>Coverage Map</h2><div class="cv-meta">Every engagement: the programs you work and the ones the agents tested. Open a row for its details, checklist, notes, hosts and findings.</div></div></div>
      ${state.error ? `<div class="cv-error">${esc(state.error)}</div>` : ''}
      ${state.loaded && state.rows.length ? toolbarHTML(rows) : ''}
      ${body}
    </div>`;
    el.querySelectorAll('.cv-clamp').forEach((p) => {
      if (p.scrollHeight <= p.clientHeight + 1) {
        const btn = p.nextElementSibling;
        p.classList.remove('cv-clamp');
        if (btn && btn.dataset.eg === 'more') btn.remove();
      }
    });
  }

  // ── data ────────────────────────────────────────────────────────────────

  async function loadRows(quiet) {
    const seq = ++state.seq;
    if (!quiet) { state.loading = true; render(); }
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
      if (hit) { expand(hit.key); return; }
    }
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

  // refreshOpen reloads what changed for the open rows only, then redraws once.
  async function refreshOpen() {
    const jobs = [];
    for (const k of state.expanded) {
      const r = state.rows.find((x) => x.key === k);
      if (!r) continue;
      const st = staleParts(r);
      if (st.card) jobs.push(loadCard(r.card.id));
      if (st.map) jobs.push(loadMap(k));
    }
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

  function expand(key) {
    state.expanded.add(key);
    for (const s of DEFAULT_SECTIONS) state.sections.add(`${key}:${s}`);
    render();
    const el = root();
    const item = el && el.querySelector(`.eg-item[data-key="${CSS && CSS.escape ? CSS.escape(key) : key}"]`);
    if (item && item.scrollIntoView) item.scrollIntoView({ block: 'nearest' });
    refreshOpen();
  }

  function schedule() {
    clearTimeout(state.timer);
    state.timer = setTimeout(async () => {
      if (window.state && window.state.view !== 'coverage') return; // left the page: stop
      if (state.live && !document.hidden) {
        const el = document.activeElement;
        const typing = el && root() && root().contains(el) && /INPUT|SELECT|TEXTAREA/.test(el.tagName);
        if (!typing) await loadRows(true);
      }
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

  // cardFor returns the row's card id, making the program's card when it has none.
  async function cardFor(r) {
    if (r.card) return r.card.id;
    const res = await post('/api/engagements/card', { platform: r.platform, program: r.program });
    if (!res || !res.id) return '';
    if (res.card) state.cards[res.id] = res.card;
    const newKey = res.id;
    state.expanded.delete(r.key); state.expanded.add(newKey);
    for (const s of ['details', 'checklist', 'notes', 'hosts', 'findings']) {
      if (state.sections.has(`${r.key}:${s}`)) state.sections.add(`${newKey}:${s}`);
    }
    if (state.maps[r.key]) { state.maps[newKey] = state.maps[r.key]; state.mapAt[newKey] = state.mapAt[r.key]; }
    return res.id;
  }

  // applyCard takes a whole card an edit returned: it is the cached card now,
  // and the row's summary follows it.
  function applyCard(card) {
    if (!card) return;
    state.cards[card.id] = card;
    const r = state.rows.find((x) => x.card && x.card.id === card.id);
    if (r) r.card = summaryOf(card);
  }

  async function copy(text, okMsg) {
    try {
      await navigator.clipboard.writeText(text);
      toast(okMsg);
    } catch (e) {
      if (typeof window.uiPrompt === 'function') await window.uiPrompt('Copy this', { label: '', placeholder: '', okLabel: 'Done', value: text });
    }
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
      const pos = e.target.selectionStart;
      render();
      const q = document.getElementById('eg-q');
      if (q) { q.focus(); try { q.setSelectionRange(pos, pos); } catch (_) { /* ignore */ } }
    });
    el.addEventListener('change', async (e) => {
      const t = e.target;
      if (t.id === 'eg-platform') { state.platform = t.value; render(); return; }
      if (t.id === 'eg-status') { state.status = t.value; render(); return; }
      if (t.id === 'eg-live') { state.live = t.checked; return; }
      if (t.dataset.eg === 'tick') {
        const res = await post('/api/engagements/step/check', { id: t.dataset.id, item: t.dataset.item, done: t.checked });
        if (res) applyCard(res.card); else t.checked = !t.checked;
        render();
        return;
      }
      if (t.dataset.egField) {
        const res = await post(`/api/tasks/${encodeURIComponent(t.dataset.id)}`, { [t.dataset.egField]: t.value }, 'Saved');
        if (res && res.task) applyCard(res.task);
        render();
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
          host: f.get('host'), class: f.get('class'), area: f.get('area'), result: f.get('result'), detail: f.get('detail'),
          platform: r.platform, program: r.program,
        }, 'Recorded');
        if (ok) { delete state.mapAt[r.key]; await loadRows(true); } // reload its map even if the counts did not move
        return;
      }
      const text = String(f.get('text') || '').trim();
      if (!text) return;
      const id = await cardFor(r);
      if (!id) return;
      const res = kind === 'step'
        ? await post('/api/engagements/step', { id, text })
        : await post(`/api/tasks/${encodeURIComponent(id)}/notes`, { text }, 'Note added');
      if (res) await loadRows(true);
    });
    el.addEventListener('click', async (e) => {
      const a = e.target.closest('[data-eg]');
      if (!a || a.tagName === 'INPUT') return;
      const r = state.rows.find((x) => x.key === a.dataset.key);
      switch (a.dataset.eg) {
        case 'toggle':
          if (state.expanded.has(a.dataset.key)) { state.expanded.delete(a.dataset.key); render(); } else expand(a.dataset.key);
          break;
        case 'refresh': state.maps = {}; state.mapAt = {}; state.cards = {}; await loadRows(); break;
        case 'more': {
          const id = a.dataset.id;
          if (state.more.has(id)) state.more.delete(id); else state.more.add(id);
          render();
          break;
        }
        case 'handoff': if (r) await copy(agentHandoff(r, location.origin), 'Copied: paste it to the agent'); break;
        case 'copy-id': await copy(a.dataset.ref, 'Engagement id copied'); break;
        case 'copy-link': await copy(`${location.origin}/coverage?e=${encodeURIComponent(a.dataset.ref)}`, 'Link copied'); break;
        case 'board': if (window.navigateTo) window.navigateTo('tasks'); break;
        case 'remove': {
          if (!r) return;
          const ok = typeof window.uiConfirm === 'function' ? await window.uiConfirm(removeText(r), { confirmLabel: 'Remove' }) : false;
          if (!ok) return;
          const res = await post('/api/engagements/remove', { key: r.key });
          if (!res) return;
          state.expanded.delete(r.key);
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
          const ok = typeof window.uiConfirm === 'function' ? await window.uiConfirm('Remove this step from the checklist?') : true;
          if (!ok) return;
          const res = await post('/api/engagements/step/delete', { id: a.dataset.id, item: a.dataset.item });
          if (res) { applyCard(res.card); render(); }
          break;
        }
        case 'resolve': {
          const note = typeof window.uiPrompt === 'function'
            ? await window.uiPrompt('What did you change?', { label: 'Note for the agents (optional)', placeholder: 'e.g. second test account added', okLabel: 'Cleared it' })
            : '';
          if (note === null) return;
          if (await post(`/api/coverage/cells/${encodeURIComponent(a.dataset.id)}/resolve`, { note }, 'Marked for retry')) {
            for (const k of state.expanded) delete state.mapAt[k];
            await loadRows(true);
          }
          break;
        }
        default: break;
      }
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
    loadCoveragePage, open, stateOf, testedCounts, checklistCounts, statusOf, filterRows, cellsOf, agentHandoff, removeText, rowHTML,
    summaryOf, staleParts,
    _state: state,
  };
})();
