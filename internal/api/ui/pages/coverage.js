// Coverage map: what the agents tested on a program, what they never reached
// and what stopped them. Agents record cells through the MCP coverage tool
// (hunt mode, or any agent on the ASM MCP); this page draws them as a matrix
// (hosts x bug classes, one square per pair) and splits the work into what
// needs you (blocked), what nobody tested, what is in progress and what is
// done. From here you clear a blocker (the agents retry it), record a test you
// did by hand, put a manual test on the program's Tasks card, or jump to the
// host's findings. The page refreshes itself while it is open.
//
// Every result is a status: it wears its color AND a glyph AND a label (the
// legend chips, the tooltip, the lists), so it never rests on color alone.
(() => {
  const RESULT_LABELS = {
    finding: 'Finding', clean: 'Clean', partial: 'In progress', retry: 'Retry', blocked: 'Blocked', untested: 'Not tested',
  };
  const GLYPHS = { finding: '!', blocked: '⊘', retry: '↻', partial: '◐', clean: '✓', untested: '' };
  // Which result a host (or a host x class square) shows when its cells
  // disagree: the most useful to you.
  const HOST_ORDER = ['finding', 'blocked', 'retry', 'partial', 'clean'];
  const COMMON_CLASSES = ['idor', 'auth-bypass', 'xss', 'sqli', 'ssrf', 'business-logic', 'race', 'file-upload'];
  const FILTERS = [
    ['all', 'All', ''], ['finding', 'Findings', 'finding'], ['blocked', 'Blocked', 'blocked'], ['working', 'In progress', 'partial'],
    ['clean', 'Clean', 'clean'], ['untested', 'Not tested', 'untested'],
  ];
  const TABS = [
    ['blocked', 'Needs you', 'What stopped the agents. Fix it (an account, a WAF allowance, more time), press Cleared it, and the agents test it again.'],
    ['untested', 'Not tested', 'Live in-scope hosts nobody recorded a test on.'],
    ['working', 'In progress', 'Started and not finished, or cleared by you and waiting for an agent to retry.'],
    ['done', 'Done', 'Tested to a conclusion: clean, or a finding.'],
  ];
  const MATRIX_ROWS = 200;
  const LIST_ROWS = 150;
  const DETAIL_CLAMP = 240; // longer details fold behind "More"
  const LIVE_MS = 20000;

  const state = {
    programs: [], pick: '', target: '', data: null, filter: 'all', q: '', gaps: [], host: '', formClass: '',
    tab: '', open: new Set(), showUntested: false, live: true, timer: null, seq: 0, loading: false, error: '',
  };
  let index = new Map(); // host \0 class -> cells, rebuilt on every render (tooltips read it)

  function esc(v) {
    if (typeof window.esc === 'function') return window.esc(v);
    return String(v ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }
  const icon = (name, size) => (typeof window.uiIcon === 'function' ? window.uiIcon(name, size || 13) : '');
  const root = () => document.getElementById('view-coverage');

  // ── pure helpers (exported for tests) ───────────────────────────────────

  function programKey(p) { return `${p.platform || ''}|${p.program || ''}`; }

  // stateOf picks the most useful result among cells (a host, or one square).
  function stateOf(cells) {
    if (!cells || !cells.length) return 'untested';
    for (const r of HOST_ORDER) if (cells.some((c) => c.result === r)) return r;
    return 'clean';
  }

  function hostState(h) { return stateOf((h && h.cells) || []); }

  function matchesFilter(h, filter) {
    const st = hostState(h);
    switch (filter) {
      case 'all': return true;
      case 'untested': return st === 'untested';
      case 'working': return (h.cells || []).some((c) => c.result === 'partial' || c.result === 'retry');
      default: return (h.cells || []).some((c) => c.result === filter);
    }
  }

  function matchesQuery(h, q) {
    const needle = String(q || '').trim().toLowerCase();
    if (!needle) return true;
    if (String(h.host).toLowerCase().includes(needle)) return true;
    return (h.cells || []).some((c) => `${c.class} ${c.area || ''} ${c.detail || ''}`.toLowerCase().includes(needle));
  }

  // filterCounts is how many hosts each filter chip would show (after the query).
  function filterCounts(data, q) {
    const hosts = ((data && data.hosts) || []).filter((h) => matchesQuery(h, q));
    const out = {};
    for (const [k] of FILTERS) out[k] = hosts.filter((h) => matchesFilter(h, k)).length;
    return out;
  }

  // buckets splits the map into the four work lists, and, for each class in
  // gapClasses, the tested hosts with no conclusive (clean/finding) cell for it.
  function buckets(data, gapClasses) {
    const out = { blocked: [], working: [], done: [], untested: [], gaps: [] };
    const classes = (gapClasses || []).filter(Boolean);
    for (const h of (data && data.hosts) || []) {
      if (!h.cells || !h.cells.length) { out.untested.push(h); }
      for (const c of h.cells || []) {
        const row = { ...c, host: h.host };
        if (c.result === 'blocked') out.blocked.push(row);
        else if (c.result === 'partial' || c.result === 'retry') out.working.push(row);
        else out.done.push(row);
      }
      if (classes.length) {
        const missing = classes.filter((cl) => !(h.cells || []).some((c) => c.class === cl && (c.result === 'clean' || c.result === 'finding')));
        if (missing.length) out.gaps.push({ host: h.host, missing });
      }
    }
    const recent = (a, b) => (b.updated_at || 0) - (a.updated_at || 0);
    out.blocked.sort(recent); out.working.sort(recent); out.done.sort(recent);
    return out;
  }

  // matrixModel lays out the matrix: columns are every class a cell names
  // (from all hosts, so filtering never moves a column), then the common
  // classes nobody tested yet; rows are the tested hosts that pass the filter,
  // then the hosts nobody tested (folded unless asked for).
  function matrixModel(data, opts) {
    const o = { filter: 'all', q: '', showUntested: false, ...(opts || {}) };
    const hosts = (data && data.hosts) || [];
    const tested = new Set();
    for (const h of hosts) for (const c of h.cells || []) if (c.class) tested.add(c.class);
    const cols = [...tested].sort().map((name) => ({ name, tested: true }))
      .concat(COMMON_CLASSES.filter((c) => !tested.has(c)).sort().map((name) => ({ name, tested: false })));
    const all = hosts.filter((h) => matchesQuery(h, o.q));
    const rows = o.filter === 'untested' ? [] : all.filter((h) => h.cells && h.cells.length && matchesFilter(h, o.filter)).slice(0, MATRIX_ROWS);
    const untested = (o.filter === 'all' || o.filter === 'untested') ? all.filter((h) => !h.cells || !h.cells.length) : [];
    const open = o.filter === 'untested' || o.showUntested;
    return { cols, rows, untested, open };
  }

  const key = (host, cls) => `${host}\u0000${cls}`;

  function cellButton(host, col, cells) {
    const st = stateOf(cells);
    const n = cells.length;
    const label = n
      ? `${col.name} on ${host}: ${RESULT_LABELS[st]}${n > 1 ? `, ${n} areas` : ''}`
      : `${col.name} on ${host}: not tested, record a test`;
    return `<td><button type="button" class="cv-cell cv-r-${st}" data-cv-cell="1" data-host="${esc(host)}" data-class="${esc(col.name)}" aria-label="${esc(label)}">`
      + `${n ? `<span class="cv-glyph" aria-hidden="true">${GLYPHS[st]}</span>${n > 1 ? `<span class="cv-n" aria-hidden="true">${n}</span>` : ''}` : ''}</button></td>`;
  }

  function hostHead(h, selected) {
    const st = hostState(h);
    const fx = h.findings ? `<span class="cv-fx" title="${esc(`${h.findings} finding(s) on this host`)}">${h.findings}</span>` : '';
    const dead = h.live === false ? '<span class="cv-tag">not live</span>' : '';
    return `<th scope="row" class="cv-rowh cv-r-${st}${selected === h.host ? ' cv-sel' : ''}">`
      + `<button type="button" class="cv-hostbtn" data-cv-host="${esc(h.host)}" title="${esc(`${h.host}: ${RESULT_LABELS[st]}`)}">`
      + `<span class="cv-hostname">${esc(h.host)}</span>${fx}${dead}</button></th>`;
  }

  // matrixHTML draws the matrix as a table: sticky class headers on top,
  // sticky host names on the left, one square per host x class.
  function matrixHTML(data, opts) {
    const m = matrixModel(data, opts);
    const selected = (opts && opts.selected) || '';
    if (!m.rows.length && !m.untested.length) return '';
    const head = m.cols.map((c) => `<th scope="col" class="cv-colh${c.tested ? '' : ' cv-colh-none'}" title="${esc(c.tested ? c.name : `${c.name}: nobody tested it yet`)}"><span>${esc(c.name)}</span></th>`).join('');
    const row = (h) => {
      const byClass = new Map();
      for (const c of h.cells || []) {
        if (!byClass.has(c.class)) byClass.set(c.class, []);
        byClass.get(c.class).push(c);
      }
      return `<tr>${hostHead(h, selected)}${m.cols.map((col) => cellButton(h.host, col, byClass.get(col.name) || [])).join('')}</tr>`;
    };
    const span = m.cols.length + 1;
    let body = m.rows.map(row).join('');
    if (m.untested.length) {
      const showFold = opts && opts.filter !== 'untested';
      if (showFold) {
        body += `<tr class="cv-foldrow"><td colspan="${span}"><button type="button" class="cv-fold" data-cv="fold" aria-expanded="${m.open}">`
          + `${m.open ? 'Hide' : 'Show'} ${m.untested.length} host${m.untested.length === 1 ? '' : 's'} nobody tested</button></td></tr>`;
      }
      if (m.open) body += m.untested.slice(0, MATRIX_ROWS).map(row).join('');
    }
    return `<div class="cv-matrix-scroll"><table class="cv-matrix"><caption class="cv-sr">Coverage: hosts by bug class</caption>`
      + `<thead><tr><th scope="col" class="cv-corner">Host <span class="cv-meta">${m.rows.length + m.untested.length}</span></th>${head}</tr></thead>`
      + `<tbody>${body}</tbody></table></div>`;
  }

  function mapQuery(pick, target) {
    if (pick) {
      const [platform, program] = pick.split('|');
      return `platform=${encodeURIComponent(platform || '')}&program=${encodeURIComponent(program || '')}`;
    }
    return `target=${encodeURIComponent(target || '')}`;
  }

  // ── rendering ───────────────────────────────────────────────────────────

  function ago(sec) {
    if (!sec) return '';
    const iso = new Date(sec * 1000).toISOString();
    return typeof window.timeAgo === 'function' ? window.timeAgo(iso) : iso.slice(0, 16).replace('T', ' ');
  }

  function badge(result) {
    return `<span class="cv-badge cv-r-${esc(result)}"><span class="cv-glyph" aria-hidden="true">${GLYPHS[result] || ''}</span>${esc(RESULT_LABELS[result] || result)}</span>`;
  }

  function cellLine(c, actions) {
    const who = [c.agent, c.source].filter(Boolean).join(' via ');
    const meta = [who, ago(c.updated_at), c.runs > 1 ? `${c.runs} runs` : ''].filter(Boolean).join(' · ');
    const detail = String(c.detail || '');
    const long = detail.length > DETAIL_CLAMP;
    const open = state.open.has(String(c.id));
    return `<li class="cv-item cv-r-${esc(c.result)}">`
      + `<div class="cv-item-top">${badge(c.result)} <strong class="cv-cls">${esc(c.class)}</strong>`
      + `<span class="cv-on">on</span> <button type="button" class="cv-link" data-cv-host="${esc(c.host)}">${esc(c.host)}</button>`
      + `${c.area ? ` <code class="cv-area">${esc(c.area)}</code>` : ''}</div>`
      + `<div class="cv-item-acts">${actions || ''}</div>`
      + `${detail ? `<p class="cv-detail${long && !open ? ' cv-clamp' : ''}">${esc(detail)}</p>` : ''}`
      + `${long ? `<button type="button" class="cv-more" data-cv="more" data-id="${esc(String(c.id))}">${open ? 'Less' : 'More'}</button>` : ''}`
      + `${meta ? `<div class="cv-meta">${esc(meta)}</div>` : ''}</li>`;
  }

  function todoBtn(host, cls, area, label) {
    return `<button type="button" class="btn btn-ghost btn-sm" data-cv="todo" data-host="${esc(host)}" data-class="${esc(cls || '')}" data-area="${esc(area || '')}" title="Put this on the program's Tasks card to test by hand">${esc(label || 'Add to my task')}</button>`;
  }

  function hostLine(h, extra, actions) {
    return `<li class="cv-item cv-r-untested"><div class="cv-item-top">`
      + `<button type="button" class="cv-link" data-cv-host="${esc(h.host)}">${esc(h.host)}</button>${h.live === false ? ' <span class="cv-tag">not live</span>' : ''}${extra || ''}</div>`
      + `<div class="cv-item-acts">${actions}</div></li>`;
  }

  function defaultTab(b) {
    if (b.blocked.length) return 'blocked';
    if (b.working.length) return 'working';
    if (b.untested.length) return 'untested';
    return 'done';
  }

  function queueHTML(data) {
    const b = buckets(data, state.gaps);
    const tab = state.tab || defaultTab(b);
    const more = (list) => (list.length > LIST_ROWS ? `<li class="cv-more-row">and ${list.length - LIST_ROWS} more</li>` : '');
    const empty = (t) => `<li class="cv-empty">${esc(t)}</li>`;
    const counts = { blocked: b.blocked.length, untested: b.untested.length, working: b.working.length, done: b.done.length };
    const tabs = TABS.map(([k, label]) => `<button type="button" role="tab" class="cv-tab${k === tab ? ' on' : ''}${k === 'blocked' && counts.blocked ? ' cv-tab-alert' : ''}" aria-selected="${k === tab}" data-cv-tab="${k}">`
      + `${esc(label)} <span class="cv-tab-n">${counts[k]}</span></button>`).join('');
    const hint = (TABS.find(([k]) => k === tab) || [])[2] || '';
    let body = '';
    let extra = '';
    if (tab === 'blocked') {
      body = b.blocked.slice(0, LIST_ROWS).map((c) => cellLine(c,
        `<button type="button" class="btn btn-primary btn-sm" data-cv="resolve" data-id="${esc(String(c.id))}" title="You fixed what blocked it: the agents test it again">Cleared it</button>`
        + todoBtn(c.host, c.class, c.area, 'Do it by hand'))).join('') || empty('Nothing is blocked.');
      body += more(b.blocked);
    } else if (tab === 'working') {
      body = b.working.slice(0, LIST_ROWS).map((c) => cellLine(c, '')).join('') || empty('Nothing in progress.');
      body += more(b.working);
    } else if (tab === 'done') {
      body = b.done.slice(0, LIST_ROWS).map((c) => cellLine(c, c.result === 'finding'
        ? `<button type="button" class="btn btn-ghost btn-sm" data-cv="findings" data-host="${esc(c.host)}">Findings</button>` : '')).join('') || empty('Nothing finished yet.');
      body += more(b.done);
    } else {
      const known = Array.from(new Set([...(data.classes || []), ...COMMON_CLASSES])).sort();
      extra = `<div class="cv-gapbar"><span class="cv-meta">Also list tested hosts with no clean or finding result for:</span>`
        + `<div class="cv-chips">${known.map((cl) => `<button type="button" class="cv-chip${state.gaps.includes(cl) ? ' on' : ''}" aria-pressed="${state.gaps.includes(cl)}" data-cv="gap" data-class="${esc(cl)}">${esc(cl)}</button>`).join('')}</div></div>`;
      const record = (h) => `<button type="button" class="btn btn-ghost btn-sm" data-cv-host="${esc(h.host)}">Record a test</button>${todoBtn(h.host, '', '')}`;
      const gaps = state.gaps.length
        ? (b.gaps.slice(0, LIST_ROWS).map((g) => hostLine(g, ` <span class="cv-meta">no result for ${esc(g.missing.join(', '))}</span>`, todoBtn(g.host, g.missing.length === 1 ? g.missing[0] : '', ''))).join('')
          || empty('Every host has a result for those classes.')) + more(b.gaps)
        : '';
      const untested = b.untested.slice(0, LIST_ROWS).map((h) => hostLine(h, '', record(h))).join('');
      body = gaps + (untested || (state.gaps.length ? '' : empty('Every host has at least one test.'))) + more(b.untested);
    }
    return `<section class="cv-card cv-queue">
      <div class="cv-tabs" role="tablist" aria-label="Work lists">${tabs}</div>
      <p class="cv-hint">${esc(hint)}</p>${extra}
      <ul class="cv-list">${body}</ul></section>`;
  }

  function hostPanelHTML(data) {
    const h = ((data && data.hosts) || []).find((x) => x.host === state.host);
    if (!h) return '';
    const known = Array.from(new Set([...(data.classes || []), ...COMMON_CLASSES])).sort();
    const cells = (h.cells || []).map((c) => cellLine({ ...c, host: h.host }, c.result === 'blocked'
      ? `<button type="button" class="btn btn-primary btn-sm" data-cv="resolve" data-id="${esc(String(c.id))}">Cleared it</button>` : '')).join('');
    const url = h.url || `https://${h.host}`;
    const st = hostState(h);
    return `<section class="cv-card cv-hostpanel">
      <div class="cv-hostpanel-head">
        <div><h3>${esc(h.host)}</h3><div class="cv-meta">${badge(st)} ${(h.cells || []).length} cell${(h.cells || []).length === 1 ? '' : 's'}${h.live === false ? ' · not live' : ''}</div></div>
        <div class="cv-item-acts">
          <a class="btn btn-ghost btn-sm" href="${esc(url)}" target="_blank" rel="noopener noreferrer">${icon('external', 13)} Open</a>
          <button type="button" class="btn btn-ghost btn-sm" data-cv="findings" data-host="${esc(h.host)}">Findings (${h.findings || 0})</button>
          <button type="button" class="btn btn-ghost btn-sm" data-cv="close-host" aria-label="Close">${icon('close', 13)}</button>
        </div></div>
      <ul class="cv-list">${cells || '<li class="cv-empty">Nothing recorded on this host yet.</li>'}</ul>
      <form class="cv-form" data-cv-form="record" data-host="${esc(h.host)}">
        <div class="cv-form-title">Record a test you did by hand</div>
        <datalist id="cv-classes">${known.map((cl) => `<option value="${esc(cl)}"></option>`).join('')}</datalist>
        <input name="class" list="cv-classes" placeholder="class (idor, xss...)" required maxlength="60" value="${esc(state.formClass)}">
        <input name="area" placeholder="endpoint or feature (optional)" maxlength="300">
        <select name="result"><option value="clean">Clean</option><option value="finding">Finding</option><option value="partial">In progress</option><option value="blocked">Blocked</option></select>
        <input name="detail" placeholder="what you tried / why blocked" maxlength="2000">
        <div class="cv-form-acts">
          <button type="submit" class="btn btn-primary btn-sm">Record my test</button>
          <button type="button" class="btn btn-ghost btn-sm" data-cv="todo-form">Add to my task</button>
        </div>
      </form></section>`;
  }

  function summaryHTML(d) {
    const s = d.summary || {};
    const total = s.hosts || (d.hosts || []).length || 0;
    const worked = s.tested_hosts != null ? s.tested_hosts : (d.hosts || []).filter((h) => h.cells && h.cells.length).length;
    const pct = total ? Math.round((worked / total) * 100) : 0;
    const counts = filterCounts(d, state.q);
    const chips = FILTERS.map(([k, label, r]) => `<button type="button" class="cv-fchip${state.filter === k ? ' on' : ''}" aria-pressed="${state.filter === k}" data-cv-filter="${k}">`
      + `${r ? `<span class="cv-sw cv-r-${r}" aria-hidden="true">${GLYPHS[r]}</span>` : ''}${esc(label)} <span class="cv-fchip-n">${counts[k]}</span></button>`).join('');
    return `<section class="cv-card cv-summary">
      <div class="cv-cover">
        <div class="cv-cover-num">${pct}<span>%</span></div>
        <div class="cv-cover-body">
          <div class="cv-cover-text"><strong>${worked}</strong> of <strong>${total}</strong> in-scope hosts worked on${s.findings ? ` · <strong>${s.findings}</strong> finding${s.findings === 1 ? '' : 's'}` : ''}</div>
          <div class="cv-meter" role="meter" aria-label="Hosts worked on" aria-valuemin="0" aria-valuemax="${total}" aria-valuenow="${worked}"><span style="width:${pct}%"></span></div>
        </div>
      </div>
      <div class="cv-toolbar">
        <div class="cv-fchips" role="group" aria-label="Show hosts"><span class="cv-fchips-label">Hosts</span>${chips}</div>
        <input id="cv-q" type="search" placeholder="Filter hosts, classes or notes" value="${esc(state.q)}" aria-label="Filter">
      </div>
      ${d.truncated ? '<div class="cv-meta">Large program: the map shows the first hosts and cells only.</div>' : ''}
    </section>`;
  }

  function buildIndex(d) {
    index = new Map();
    for (const h of (d && d.hosts) || []) {
      for (const c of h.cells || []) {
        const k = key(h.host, c.class);
        if (!index.has(k)) index.set(k, []);
        index.get(k).push(c);
      }
    }
  }

  function render() {
    const el = root();
    if (!el) return;
    hideTip();
    const d = state.data;
    buildIndex(d);
    const opts = state.programs.map((p) => {
      const k = programKey(p);
      const name = p.name || `${String(p.platform || '').toUpperCase()} ${p.program}`;
      const n = p.cells ? ` - ${p.cells} cells` : '';
      return `<option value="${esc(k)}"${k === state.pick ? ' selected' : ''}>${esc(name + n)}</option>`;
    }).join('');
    const taskBtn = d && d.program
      ? (d.task ? `<button type="button" class="btn btn-ghost btn-sm" data-cv="task" title="${esc(d.task.name)}">Task: ${esc(d.task.name)}</button>`
        : '<span class="cv-meta">No Tasks card yet (Add to my task makes one)</span>') : '';
    const matrix = d ? matrixHTML(d, { filter: state.filter, q: state.q, showUntested: state.showUntested, selected: state.host }) : '';
    el.innerHTML = `<div class="cv-page">
      <div class="cv-head">
        <div class="cv-pick">
          <select id="cv-program" aria-label="Program"><option value="">Pick a program...</option>${opts}</select>
          <span class="cv-meta">or</span>
          <input id="cv-target" placeholder="root domain (example.com)" value="${esc(state.target)}" aria-label="Root domain">
          <button type="button" class="btn btn-ghost btn-sm" data-cv="go-target">Map it</button>
        </div>
        <div class="cv-pick">
          ${taskBtn}
          <label class="cv-live"><input type="checkbox" id="cv-live"${state.live ? ' checked' : ''}> Live</label>
          <button type="button" class="btn btn-ghost btn-sm" data-cv="refresh">Refresh</button>
        </div>
      </div>
      ${state.error ? `<div class="cv-error">${esc(state.error)}</div>` : ''}
      ${!d ? `<div class="empty-state"><div class="empty-title">${state.loading ? 'Loading...' : 'Pick a program or a root domain'}</div>
        <div class="empty-sub">Agents fill this in through the MCP coverage tool: one cell per host, area and bug class, with clean, finding, in progress or blocked.</div></div>` : `
      ${summaryHTML(d)}
      <section class="cv-card cv-map">
        <div class="cv-card-head"><h3>Hosts × bug classes</h3><span class="cv-meta">Hover a square for what was tried · click it to open the host · an empty square records a test</span></div>
        ${matrix || '<div class="cv-empty">Nothing matches this filter.</div>'}
      </section>
      ${hostPanelHTML(d)}
      ${queueHTML(d)}`}
      <div class="cv-tip" role="tooltip" hidden></div>
    </div>`;
    // "More" only where the clamp actually hides text at this width.
    el.querySelectorAll('.cv-clamp').forEach((p) => {
      if (p.scrollHeight <= p.clientHeight + 1) {
        const btn = p.nextElementSibling;
        p.classList.remove('cv-clamp');
        if (btn && btn.dataset.cv === 'more') btn.remove();
      }
    });
  }

  // ── tooltip (built with textContent: cell text is agent-written data) ──

  function tipEl() { const el = root(); return el && el.querySelector('.cv-tip'); }
  function hideTip() { const t = tipEl(); if (t) t.hidden = true; }

  function showTip(btn) {
    const t = tipEl();
    if (!t || !btn) return;
    const host = btn.dataset.host; const cls = btn.dataset.class;
    const cells = index.get(key(host, cls)) || [];
    t.textContent = '';
    const head = document.createElement('div');
    head.className = 'cv-tip-head';
    head.textContent = `${cls} · ${host}`;
    t.appendChild(head);
    if (!cells.length) {
      const p = document.createElement('div');
      p.className = 'cv-tip-row';
      p.textContent = 'Not tested. Click to record a test.';
      t.appendChild(p);
    }
    for (const c of cells.slice(0, 6)) {
      const row = document.createElement('div');
      row.className = `cv-tip-row cv-r-${c.result}`;
      const k = document.createElement('span'); k.className = 'cv-tip-key'; row.appendChild(k);
      const v = document.createElement('strong'); v.textContent = RESULT_LABELS[c.result] || c.result; row.appendChild(v);
      if (c.area) { const a = document.createElement('code'); a.textContent = c.area; row.appendChild(a); }
      if (c.detail) {
        const dd = document.createElement('div'); dd.className = 'cv-tip-detail';
        dd.textContent = c.detail.length > 180 ? `${c.detail.slice(0, 179)}…` : c.detail;
        row.appendChild(dd);
      }
      t.appendChild(row);
    }
    if (cells.length > 6) { const m = document.createElement('div'); m.className = 'cv-tip-detail'; m.textContent = `and ${cells.length - 6} more`; t.appendChild(m); }
    t.hidden = false;
    const r = btn.getBoundingClientRect();
    const w = t.offsetWidth; const h = t.offsetHeight;
    let x = r.right + 8; let y = r.top - 4;
    if (x + w > window.innerWidth - 8) x = Math.max(8, r.left - w - 8);
    if (y + h > window.innerHeight - 8) y = Math.max(8, window.innerHeight - h - 8);
    t.style.left = `${x}px`; t.style.top = `${y}px`;
  }

  // ── data ────────────────────────────────────────────────────────────────

  async function loadPrograms() {
    try {
      const d = await window.apiFetch('/api/coverage/programs');
      state.programs = (d && d.programs) || [];
    } catch (e) { state.programs = []; }
  }

  async function loadMap(quiet) {
    if (!state.pick && !state.target) { render(); return; }
    const seq = ++state.seq;
    if (!quiet) { state.loading = true; render(); }
    try {
      const d = await window.apiFetch(`/api/coverage/map?${mapQuery(state.pick, state.target)}`);
      if (seq !== state.seq) return;
      state.data = d; state.error = '';
    } catch (e) {
      if (seq !== state.seq) return;
      state.error = (e && e.message) || 'Could not load the coverage map';
    }
    state.loading = false;
    render();
  }

  function schedule() {
    clearTimeout(state.timer);
    state.timer = setTimeout(async () => {
      if (window.state && window.state.view !== 'coverage') return; // left the page: stop
      if (state.live && !document.hidden && (state.pick || state.target)) {
        const el = document.activeElement;
        const typing = el && root() && root().contains(el) && /INPUT|SELECT|TEXTAREA/.test(el.tagName);
        const hovering = root() && root().querySelector('.cv-tip:not([hidden])');
        if (!typing && !hovering) await loadMap(true);
      }
      schedule();
    }, LIVE_MS);
  }

  function programOf() {
    const d = state.data;
    return d && d.program ? d.program : { platform: '', handle: '' };
  }

  async function post(path, body, okMsg) {
    try {
      await window.apiPost(path, body);
      if (okMsg && window.showToast) window.showToast(okMsg, 'success');
      await loadMap(true);
      return true;
    } catch (e) {
      if (window.showToast) window.showToast((e && e.message) || 'Failed', 'error');
      return false;
    }
  }

  async function addTodo(host, cls, area) {
    const p = programOf();
    if (!p.handle) { if (window.showToast) window.showToast('Pick a program to add tasks to its card', 'error'); return; }
    const note = typeof window.uiPrompt === 'function'
      ? await window.uiPrompt(`Add a manual test to the ${p.handle} card`, { label: 'Note (optional)', placeholder: 'what to try', okLabel: 'Add' })
      : '';
    if (note === null) return;
    await post('/api/coverage/todo', { platform: p.platform, program: p.handle, host, class: cls, area, note }, 'Added to the Tasks card');
  }

  function openHost(host, cls) {
    state.host = host; state.formClass = cls || '';
    render();
    const el = root();
    const p = el && el.querySelector('.cv-hostpanel');
    if (p && p.scrollIntoView) p.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
  }

  // ── events ──────────────────────────────────────────────────────────────

  function wire(el) {
    if (el.dataset.cvWired) return;
    el.dataset.cvWired = '1';
    el.addEventListener('change', (e) => {
      if (e.target.id === 'cv-program') {
        state.pick = e.target.value; state.target = ''; state.data = null; state.host = ''; state.showUntested = false; state.tab = '';
        loadMap();
      } else if (e.target.id === 'cv-live') {
        state.live = e.target.checked;
      }
    });
    el.addEventListener('input', (e) => {
      if (e.target.id !== 'cv-q') return;
      state.q = e.target.value;
      const pos = e.target.selectionStart;
      render();
      const q = document.getElementById('cv-q');
      if (q) { q.focus(); try { q.setSelectionRange(pos, pos); } catch (_) { /* ignore */ } }
    });
    el.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && e.target.id === 'cv-target') { e.preventDefault(); el.querySelector('[data-cv="go-target"]').click(); }
      if (e.key === 'Escape') hideTip();
    });
    el.addEventListener('pointerover', (e) => { const b = e.target.closest && e.target.closest('[data-cv-cell]'); if (b) showTip(b); });
    el.addEventListener('pointerout', (e) => { const b = e.target.closest && e.target.closest('[data-cv-cell]'); if (b && !b.contains(e.relatedTarget)) hideTip(); });
    el.addEventListener('focusin', (e) => { const b = e.target.closest && e.target.closest('[data-cv-cell]'); if (b) showTip(b); else hideTip(); });
    el.addEventListener('focusout', (e) => { if (e.target.closest && e.target.closest('[data-cv-cell]')) hideTip(); });
    el.addEventListener('scroll', hideTip, true);
    el.addEventListener('submit', async (e) => {
      const form = e.target.closest('[data-cv-form="record"]');
      if (!form) return;
      e.preventDefault();
      const f = new FormData(form);
      const p = programOf();
      const ok = await post('/api/coverage/cells', {
        host: form.dataset.host, class: f.get('class'), area: f.get('area'), result: f.get('result'), detail: f.get('detail'),
        platform: p.platform, program: p.handle,
      }, 'Recorded');
      if (ok) state.formClass = '';
    });
    el.addEventListener('click', async (e) => {
      const t = e.target;
      const cell = t.closest('[data-cv-cell]');
      if (cell) { hideTip(); openHost(cell.dataset.host, (index.get(key(cell.dataset.host, cell.dataset.class)) || []).length ? '' : cell.dataset.class); return; }
      const filt = t.closest('[data-cv-filter]');
      if (filt) { state.filter = filt.dataset.cvFilter; if (state.filter === 'untested') state.showUntested = true; render(); return; }
      const tab = t.closest('[data-cv-tab]');
      if (tab) { state.tab = tab.dataset.cvTab; render(); return; }
      const hostEl = t.closest('[data-cv-host]');
      if (hostEl && !t.closest('[data-cv]')) { openHost(hostEl.dataset.cvHost, ''); return; }
      const a = t.closest('[data-cv]');
      if (!a) return;
      switch (a.dataset.cv) {
        case 'fold': state.showUntested = !state.showUntested; render(); break;
        case 'refresh': await loadPrograms(); await loadMap(); break;
        case 'go-target': {
          const v = String((document.getElementById('cv-target') || {}).value || '').trim();
          if (!v) return;
          state.target = v; state.pick = ''; state.data = null; state.host = ''; state.showUntested = false; state.tab = '';
          await loadMap();
          break;
        }
        case 'close-host': state.host = ''; state.formClass = ''; render(); break;
        case 'more': {
          const id = a.dataset.id;
          if (state.open.has(id)) state.open.delete(id); else state.open.add(id);
          render();
          break;
        }
        case 'gap': {
          const cl = a.dataset.class;
          state.gaps = state.gaps.includes(cl) ? state.gaps.filter((x) => x !== cl) : [...state.gaps, cl];
          render();
          break;
        }
        case 'findings':
          if (window.FindingsPage && window.FindingsPage.focusTarget) window.FindingsPage.focusTarget(a.dataset.host);
          break;
        case 'task':
          if (window.navigateTo) window.navigateTo('tasks');
          break;
        case 'resolve': {
          const note = typeof window.uiPrompt === 'function'
            ? await window.uiPrompt('What did you change?', { label: 'Note for the agents (optional)', placeholder: 'e.g. second test account added in Settings', okLabel: 'Cleared it' })
            : '';
          if (note === null) return;
          await post(`/api/coverage/cells/${encodeURIComponent(a.dataset.id)}/resolve`, { note }, 'Marked for retry');
          break;
        }
        case 'todo': await addTodo(a.dataset.host, a.dataset.class, a.dataset.area); break;
        case 'todo-form': {
          const form = a.closest('form');
          const f = new FormData(form);
          await addTodo(form.dataset.host, f.get('class'), f.get('area'));
          break;
        }
        default: break;
      }
    });
  }

  // open(platform, program) shows one program, e.g. from a Tasks card.
  async function open(platform, program) {
    state.pick = `${platform || ''}|${program || ''}`; state.target = ''; state.data = null; state.host = ''; state.tab = '';
    if (window.navigateTo) window.navigateTo('coverage');
  }

  async function loadCoveragePage() {
    const el = root();
    if (!el) return;
    wire(el);
    if (!state.programs.length) await loadPrograms();
    if (!state.pick && !state.target && state.programs.length) state.pick = programKey(state.programs[0]);
    if (state.pick && !state.programs.some((p) => programKey(p) === state.pick)) {
      const [platform, program] = state.pick.split('|');
      state.programs.unshift({ platform, program });
    }
    await loadMap(!!state.data);
    schedule();
  }

  window.loadCoveragePage = loadCoveragePage;
  window.CoveragePage = {
    loadCoveragePage, open, hostState, stateOf, matchesFilter, matchesQuery, filterCounts, buckets, matrixModel, matrixHTML, mapQuery, programKey,
  };
})();
