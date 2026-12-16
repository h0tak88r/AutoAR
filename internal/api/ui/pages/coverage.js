// Coverage map: what the agents tested on a program, what they never reached
// and what stopped them. Agents record cells through the MCP coverage tool
// (hunt mode, or any agent on the ASM MCP); this page draws them as a graph
// (program -> hosts -> tested classes) and splits the work into what needs
// you (blocked), what nobody tested, what is in progress and what is done.
// From here you clear a blocker (the agents retry it), record a test you did
// by hand, put a manual test on the program's Tasks card, or jump to the
// host's findings. The page refreshes itself while it is open.
(() => {
  const RESULT_LABELS = {
    finding: 'Finding', clean: 'Clean', partial: 'In progress', retry: 'Retry', blocked: 'Blocked', untested: 'Not tested',
  };
  // Which result a host shows when its cells disagree: the most useful to you.
  const HOST_ORDER = ['finding', 'blocked', 'retry', 'partial', 'clean'];
  const COMMON_CLASSES = ['idor', 'auth-bypass', 'xss', 'sqli', 'ssrf', 'business-logic', 'race', 'file-upload'];
  const FILTERS = [
    ['all', 'All'], ['finding', 'Findings'], ['blocked', 'Blocked'], ['working', 'In progress'], ['clean', 'Clean'], ['untested', 'Not tested'],
  ];
  const GRAPH_ROWS = 200;
  const LIST_ROWS = 150;
  const LIVE_MS = 20000;

  const state = {
    programs: [], pick: '', target: '', data: null, filter: 'all', q: '', gaps: [], host: '',
    showUntested: false, live: true, timer: null, seq: 0, loading: false, error: '',
  };

  function esc(v) {
    if (typeof window.esc === 'function') return window.esc(v);
    return String(v ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }
  const icon = (name, size) => (typeof window.uiIcon === 'function' ? window.uiIcon(name, size || 13) : '');
  const root = () => document.getElementById('view-coverage');

  // ── pure helpers (exported for tests) ───────────────────────────────────

  function programKey(p) { return `${p.platform || ''}|${p.program || ''}`; }

  function hostState(h) {
    const cells = (h && h.cells) || [];
    if (!cells.length) return 'untested';
    for (const r of HOST_ORDER) if (cells.some((c) => c.result === r)) return r;
    return 'clean';
  }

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
    if (String(h.host).includes(needle)) return true;
    return (h.cells || []).some((c) => `${c.class} ${c.area || ''} ${c.detail || ''}`.toLowerCase().includes(needle));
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

  function pillWidth(text) { return Math.max(34, String(text).length * 6.6 + 18); }
  function clip(s, n) { s = String(s || ''); return s.length > n ? `${s.slice(0, n - 1)}…` : s; }

  // graphSVG draws program -> hosts -> class pills. Hosts nobody tested fold
  // into one node until expanded.
  function graphSVG(data, opts) {
    const o = { filter: 'all', q: '', showUntested: false, selected: '', ...(opts || {}) };
    const all = ((data && data.hosts) || []).filter((h) => matchesQuery(h, o.q));
    const tested = all.filter((h) => h.cells && h.cells.length && matchesFilter(h, o.filter));
    const untested = all.filter((h) => !h.cells || !h.cells.length);
    const wantUntested = o.filter === 'all' || o.filter === 'untested';
    const rows = o.filter === 'untested' ? [] : tested.slice(0, GRAPH_ROWS);
    const showFold = wantUntested && untested.length > 0;
    const expanded = showFold && (o.showUntested || o.filter === 'untested') ? untested.slice(0, GRAPH_ROWS) : [];
    const ROW = 30; const TOP = 18;
    const n = rows.length + (showFold ? 1 : 0) + expanded.length;
    if (!n) return '';
    const height = TOP * 2 + n * ROW;
    const progY = TOP + Math.min(n, 12) * ROW / 2;
    const hostX = 250; const pillX = 500;
    let maxX = pillX + 200;
    const label = data.program ? `${(data.program.platform || '').toUpperCase()} ${data.program.handle}` : (data.target || 'target');
    const edges = []; const nodes = [];
    const edge = (y, cls) => edges.push(`<path class="cv-edge ${cls || ''}" d="M190 ${progY} C 220 ${progY}, 220 ${y}, ${hostX} ${y}"/>`);
    let y = TOP + ROW / 2;
    for (const h of rows) {
      const st = hostState(h);
      edge(y, `cv-e-${st}`);
      let x = pillX;
      const pills = (h.cells || []).map((c) => {
        const text = c.area ? `${c.class} ${clip(c.area, 18)}` : c.class;
        const w = pillWidth(text);
        const out = `<g class="cv-pill cv-r-${esc(c.result)}"><title>${esc(`${c.class}${c.area ? ` ${c.area}` : ''}: ${RESULT_LABELS[c.result] || c.result}${c.detail ? ` - ${c.detail}` : ''}`)}</title>`
          + `<rect x="${x}" y="${y - 10}" width="${w}" height="20" rx="10"/><text x="${x + w / 2}" y="${y + 4}" text-anchor="middle">${esc(text)}</text></g>`;
        x += w + 6;
        return out;
      }).join('');
      maxX = Math.max(maxX, x + 10);
      edges.push(`<path class="cv-edge cv-e-${st}" d="M${hostX + 230} ${y} L ${pillX - 6} ${y}"/>`);
      const sel = o.selected === h.host ? ' cv-sel' : '';
      const fx = h.findings ? `<text class="cv-fx" x="${hostX + 222}" y="${y + 4}" text-anchor="end">${h.findings} fx</text>` : '';
      nodes.push(`<g class="cv-host cv-h-${st}${sel}" data-cv-host="${esc(h.host)}" tabindex="0"><title>${esc(`${h.host}: ${RESULT_LABELS[st]}`)}</title>`
        + `<rect x="${hostX}" y="${y - 12}" width="230" height="24" rx="6"/><text x="${hostX + 10}" y="${y + 4}">${esc(clip(h.host, h.findings ? 26 : 32))}</text>${fx}</g>${pills}`);
      y += ROW;
    }
    if (showFold) {
      edge(y, 'cv-e-untested');
      const open = expanded.length > 0;
      nodes.push(`<g class="cv-host cv-h-untested cv-fold" data-cv="fold" tabindex="0"><title>Hosts nobody tested yet</title>`
        + `<rect x="${hostX}" y="${y - 12}" width="230" height="24" rx="6"/><text x="${hostX + 10}" y="${y + 4}">${open ? 'Hide' : 'Show'} ${untested.length} not tested</text></g>`);
      y += ROW;
      for (const h of expanded) {
        edges.push(`<path class="cv-edge cv-e-untested" d="M${hostX + 20} ${y - ROW + 12} L ${hostX + 20} ${y} L ${hostX + 36} ${y}"/>`);
        const sel = o.selected === h.host ? ' cv-sel' : '';
        nodes.push(`<g class="cv-host cv-h-untested${sel}" data-cv-host="${esc(h.host)}" tabindex="0"><title>${esc(h.host)}: not tested</title>`
          + `<rect x="${hostX + 36}" y="${y - 11}" width="214" height="22" rx="6"/><text x="${hostX + 46}" y="${y + 4}">${esc(clip(h.host, 30))}</text></g>`);
        y += ROW;
      }
    }
    const prog = `<g class="cv-prog"><rect x="10" y="${progY - 18}" width="180" height="36" rx="8"/><text x="100" y="${progY + 5}" text-anchor="middle">${esc(clip(label, 24))}</text></g>`;
    return `<svg class="cv-svg" width="${maxX}" height="${height}" viewBox="0 0 ${maxX} ${height}" role="img" aria-label="Coverage graph">${edges.join('')}${prog}${nodes.join('')}</svg>`;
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

  function statTile(label, value, accent, filter) {
    return `<button type="button" class="stat-card cv-stat" data-accent="${accent}" data-cv-filter="${filter}">`
      + `<div class="stat-label">${esc(label)}</div><div class="stat-value">${esc(String(value || 0))}</div></button>`;
  }

  function cellLine(c, actions) {
    const where = `${esc(c.host)}${c.area ? ` <span class="cv-area">${esc(c.area)}</span>` : ''}`;
    const who = [c.agent, c.source].filter(Boolean).join(' via ');
    return `<li class="cv-item cv-r-${esc(c.result)}"><div class="cv-item-main">`
      + `<span class="cv-badge cv-r-${esc(c.result)}">${esc(RESULT_LABELS[c.result] || c.result)}</span> <strong>${esc(c.class)}</strong> on ${where}`
      + `${c.detail ? `<div class="cv-detail">${esc(c.detail)}</div>` : ''}`
      + `<div class="cv-meta">${esc(who)}${who && c.updated_at ? ' - ' : ''}${esc(ago(c.updated_at))}${c.runs > 1 ? ` - ${c.runs} runs` : ''}</div></div>`
      + `<div class="cv-item-acts">${actions || ''}</div></li>`;
  }

  function todoBtn(host, cls, area, label) {
    return `<button type="button" class="btn btn-ghost btn-sm" data-cv="todo" data-host="${esc(host)}" data-class="${esc(cls || '')}" data-area="${esc(area || '')}" title="Put this on the program's Tasks card to test by hand">${esc(label || 'Add to my task')}</button>`;
  }

  function panelsHTML(data) {
    const b = buckets(data, state.gaps);
    const more = (list) => (list.length > LIST_ROWS ? `<li class="cv-more">and ${list.length - LIST_ROWS} more</li>` : '');
    const blocked = b.blocked.slice(0, LIST_ROWS).map((c) => cellLine(c,
      `<button type="button" class="btn btn-primary btn-sm" data-cv="resolve" data-id="${c.id}" title="You fixed what blocked it: the agents test it again">Cleared it</button>`
      + todoBtn(c.host, c.class, c.area, 'Do it by hand'))).join('');
    const working = b.working.slice(0, LIST_ROWS).map((c) => cellLine(c, '')).join('');
    const done = b.done.slice(0, LIST_ROWS).map((c) => cellLine(c, c.result === 'finding'
      ? `<button type="button" class="btn btn-ghost btn-sm" data-cv="findings" data-host="${esc(c.host)}">Findings</button>` : '')).join('');
    const untested = b.untested.slice(0, LIST_ROWS).map((h) => `<li class="cv-item cv-r-untested"><div class="cv-item-main">`
      + `<button type="button" class="cv-link" data-cv-host="${esc(h.host)}">${esc(h.host)}</button>${h.live ? '' : ' <span class="cv-meta">not live</span>'}</div>`
      + `<div class="cv-item-acts"><button type="button" class="btn btn-ghost btn-sm" data-cv-host="${esc(h.host)}">Record a test</button>${todoBtn(h.host, '', '')}</div></li>`).join('');
    const known = Array.from(new Set([...(data.classes || []), ...COMMON_CLASSES])).sort();
    const gapChips = known.map((cl) => `<button type="button" class="cv-chip${state.gaps.includes(cl) ? ' on' : ''}" data-cv="gap" data-class="${esc(cl)}">${esc(cl)}</button>`).join('');
    const gaps = state.gaps.length ? b.gaps.slice(0, LIST_ROWS).map((g) => `<li class="cv-item cv-r-untested"><div class="cv-item-main">`
      + `<button type="button" class="cv-link" data-cv-host="${esc(g.host)}">${esc(g.host)}</button> <span class="cv-meta">no result for ${esc(g.missing.join(', '))}</span></div>`
      + `<div class="cv-item-acts">${todoBtn(g.host, g.missing.length === 1 ? g.missing[0] : '', '')}</div></li>`).join('') : '';
    const empty = (t) => `<li class="cv-empty">${esc(t)}</li>`;
    return `<div class="cv-panels">
      <section class="card cv-panel cv-panel-blocked"><h3>Blocked, needs you <span class="cv-count">${b.blocked.length}</span></h3>
        <p class="cv-hint">What stopped the agents. Fix it (an account, a WAF allowance, more time), press Cleared it, and the agents test it again.</p>
        <ul class="cv-list">${blocked || empty('Nothing is blocked.')}${more(b.blocked)}</ul></section>
      <section class="card cv-panel"><h3>Not tested <span class="cv-count">${b.untested.length}</span></h3>
        <p class="cv-hint">Live in-scope hosts nobody recorded a test on. Pick classes to also see tested hosts with no result for them.</p>
        <div class="cv-chips">${gapChips}</div>
        <ul class="cv-list">${state.gaps.length ? (gaps || empty('Every host has a result for those classes.')) + more(b.gaps) : ''}${untested || (state.gaps.length ? '' : empty('Every host has at least one test.'))}${more(b.untested)}</ul></section>
      <section class="card cv-panel"><h3>In progress <span class="cv-count">${b.working.length}</span></h3>
        <p class="cv-hint">Started and not finished, or cleared by you and waiting for an agent to retry.</p>
        <ul class="cv-list">${working || empty('Nothing in progress.')}${more(b.working)}</ul></section>
      <section class="card cv-panel"><h3>Done <span class="cv-count">${b.done.length}</span></h3>
        <p class="cv-hint">Tested to a conclusion: clean, or a finding.</p>
        <ul class="cv-list">${done || empty('Nothing finished yet.')}${more(b.done)}</ul></section>
    </div>`;
  }

  function hostPanelHTML(data) {
    const h = ((data && data.hosts) || []).find((x) => x.host === state.host);
    if (!h) return '';
    const known = Array.from(new Set([...(data.classes || []), ...COMMON_CLASSES])).sort();
    const cells = (h.cells || []).map((c) => cellLine({ ...c, host: h.host }, c.result === 'blocked'
      ? `<button type="button" class="btn btn-primary btn-sm" data-cv="resolve" data-id="${c.id}">Cleared it</button>` : '')).join('');
    const url = h.url || `https://${h.host}`;
    return `<section class="card cv-hostpanel">
      <div class="cv-hostpanel-head"><h3>${esc(h.host)}</h3>
        <div class="cv-item-acts">
          <a class="btn btn-ghost btn-sm" href="${esc(url)}" target="_blank" rel="noopener noreferrer">${icon('external', 13)} Open</a>
          <button type="button" class="btn btn-ghost btn-sm" data-cv="findings" data-host="${esc(h.host)}">Findings (${h.findings || 0})</button>
          <button type="button" class="btn btn-ghost btn-sm" data-cv="close-host">${icon('close', 13)}</button>
        </div></div>
      <ul class="cv-list">${cells || '<li class="cv-empty">Nothing recorded on this host yet.</li>'}</ul>
      <form class="cv-form" data-cv-form="record" data-host="${esc(h.host)}">
        <datalist id="cv-classes">${known.map((cl) => `<option value="${esc(cl)}"></option>`).join('')}</datalist>
        <input name="class" list="cv-classes" placeholder="class (idor, xss...)" required maxlength="60">
        <input name="area" placeholder="endpoint or feature (optional)" maxlength="300">
        <select name="result"><option value="clean">Clean</option><option value="finding">Finding</option><option value="partial">In progress</option><option value="blocked">Blocked</option></select>
        <input name="detail" placeholder="what you tried / why blocked" maxlength="2000">
        <button type="submit" class="btn btn-primary btn-sm">Record my test</button>
        <button type="button" class="btn btn-ghost btn-sm" data-cv="todo-form">Add to my task</button>
      </form></section>`;
  }

  function render() {
    const el = root();
    if (!el) return;
    const d = state.data;
    const opts = state.programs.map((p) => {
      const k = programKey(p);
      const name = p.name || `${String(p.platform || '').toUpperCase()} ${p.program}`;
      const n = p.cells ? ` - ${p.cells} cells` : '';
      return `<option value="${esc(k)}"${k === state.pick ? ' selected' : ''}>${esc(name + n)}</option>`;
    }).join('');
    const s = (d && d.summary) || {};
    const taskBtn = d && d.program
      ? (d.task ? `<button type="button" class="btn btn-ghost" data-cv="task" title="${esc(d.task.name)}">Task: ${esc(d.task.name)}</button>`
        : '<span class="cv-meta">No Tasks card yet (Add to my task makes one)</span>') : '';
    const graph = d ? graphSVG(d, { filter: state.filter, q: state.q, showUntested: state.showUntested, selected: state.host }) : '';
    el.innerHTML = `<div class="cv-page">
      <div class="cv-head">
        <div class="cv-pick">
          <select id="cv-program" aria-label="Program"><option value="">Pick a program...</option>${opts}</select>
          <span class="cv-meta">or</span>
          <input id="cv-target" placeholder="root domain (example.com)" value="${esc(state.target)}" aria-label="Root domain">
          <button type="button" class="btn btn-ghost" data-cv="go-target">Map it</button>
        </div>
        <div class="cv-pick">
          ${taskBtn}
          <label class="cv-live"><input type="checkbox" id="cv-live"${state.live ? ' checked' : ''}> Live</label>
          <button type="button" class="btn btn-ghost" data-cv="refresh">Refresh</button>
        </div>
      </div>
      ${state.error ? `<div class="cv-error">${esc(state.error)}</div>` : ''}
      ${!d ? `<div class="empty-state"><div class="empty-title">${state.loading ? 'Loading...' : 'Pick a program or a root domain'}</div>
        <div class="empty-sub">Agents fill this in through the MCP coverage tool: one cell per host, area and bug class, with clean, finding, in progress or blocked.</div></div>` : `
      <div class="cv-stats">
        ${statTile('Hosts in scope', s.hosts, 'cyan', 'all')}
        ${statTile('Worked on', s.tested_hosts, 'emerald', 'all')}
        ${statTile('Not tested', s.untested_hosts, 'purple', 'untested')}
        ${statTile('Blocked', s.blocked, 'red', 'blocked')}
        ${statTile('In progress', (s.partial || 0) + (s.retry || 0), 'amber', 'working')}
        ${statTile('Findings', s.findings, 'red', 'finding')}
      </div>
      ${d.truncated ? '<div class="cv-meta">Large program: the map shows the first hosts and cells only.</div>' : ''}
      <div class="cv-toolbar">
        <div class="cv-chips">${FILTERS.map(([k, l]) => `<button type="button" class="cv-chip${state.filter === k ? ' on' : ''}" data-cv-filter="${k}">${esc(l)}</button>`).join('')}</div>
        <input id="cv-q" placeholder="filter hosts or classes" value="${esc(state.q)}" aria-label="Filter">
        <div class="cv-legend">${['finding', 'clean', 'partial', 'retry', 'blocked', 'untested'].map((r) => `<span class="cv-badge cv-r-${r}">${RESULT_LABELS[r]}</span>`).join('')}</div>
      </div>
      <div class="card cv-graph">${graph || '<div class="empty-state"><div class="empty-title">Nothing matches</div></div>'}</div>
      ${hostPanelHTML(d)}
      ${panelsHTML(d)}`}
    </div>`;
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
        if (!typing) await loadMap(true);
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

  // ── events ──────────────────────────────────────────────────────────────

  function wire(el) {
    if (el.dataset.cvWired) return;
    el.dataset.cvWired = '1';
    el.addEventListener('change', (e) => {
      if (e.target.id === 'cv-program') {
        state.pick = e.target.value; state.target = ''; state.data = null; state.host = ''; state.showUntested = false;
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
      if ((e.key === 'Enter' || e.key === ' ') && e.target.closest && e.target.closest('[data-cv-host],[data-cv="fold"]') && e.target.tagName !== 'BUTTON') {
        e.preventDefault(); e.target.dispatchEvent(new MouseEvent('click', { bubbles: true }));
      }
    });
    el.addEventListener('submit', async (e) => {
      const form = e.target.closest('[data-cv-form="record"]');
      if (!form) return;
      e.preventDefault();
      const f = new FormData(form);
      const p = programOf();
      await post('/api/coverage/cells', {
        host: form.dataset.host, class: f.get('class'), area: f.get('area'), result: f.get('result'), detail: f.get('detail'),
        platform: p.platform, program: p.handle,
      }, 'Recorded');
    });
    el.addEventListener('click', async (e) => {
      const t = e.target;
      const filt = t.closest('[data-cv-filter]');
      if (filt) { state.filter = filt.dataset.cvFilter; if (state.filter === 'untested') state.showUntested = true; render(); return; }
      const hostEl = t.closest('[data-cv-host]');
      if (hostEl && !t.closest('[data-cv]')) { state.host = hostEl.dataset.cvHost; render(); const p = el.querySelector('.cv-hostpanel'); if (p && p.scrollIntoView) p.scrollIntoView({ block: 'nearest' }); return; }
      const a = t.closest('[data-cv]');
      if (!a) return;
      switch (a.dataset.cv) {
        case 'fold': state.showUntested = !state.showUntested; render(); break;
        case 'refresh': await loadPrograms(); await loadMap(); break;
        case 'go-target': {
          const v = String((document.getElementById('cv-target') || {}).value || '').trim();
          if (!v) return;
          state.target = v; state.pick = ''; state.data = null; state.host = ''; state.showUntested = false;
          await loadMap();
          break;
        }
        case 'close-host': state.host = ''; render(); break;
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
    state.pick = `${platform || ''}|${program || ''}`; state.target = ''; state.data = null; state.host = '';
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
  window.CoveragePage = { loadCoveragePage, open, hostState, matchesFilter, buckets, graphSVG, mapQuery, programKey };
})();
