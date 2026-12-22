// Findings: one table of every finding, with New, Reportable, Reported and Not
// reportable as tabs. Status and severity change by a click on their pill, and
// a row opens beside the table (/findings/<id>) with its fields, its report and
// its comments. Most of the text comes from scanned targets, hunts and the
// platforms: it is escaped wherever it is shown, and only http(s) links link.
(() => {
  const LABELS = { not_reviewed: 'New', reportable: 'Reportable', reported: 'Reported', not_reportable: 'Not reportable' };
  const SEVERITIES = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };
  const PLATFORMS = {
    h1: 'HackerOne', bc: 'Bugcrowd', ywh: 'YesWeHack', it: 'Intigriti', cantina: 'Cantina', bizone: 'BI.ZONE',
    immunefi: 'Immunefi', sa: 'bugbounty.sa', other: 'Other',
  };
  // What a platform answered to a report, and the chip colour it has in Collabs.
  const ANSWERS = {
    submitted: ['Submitted', 'not_started'], triaged: ['Triaged', 'in_progress'], needs_info: ['Needs info', 'on_hold'],
    duplicate: ['Duplicate', 'closed'], informative: ['Informative', 'closed'], na: ['N/A', 'closed'],
    resolved: ['Resolved', 'done'], paid: ['Paid', 'done'],
  };
  const COLUMNS = { title: 'Finding', host: 'Host', severity: 'Severity', status: 'Status', program: 'Program', report: 'Report link', added: 'Added' };
  const PAGE_SIZES = [25, 50, 100, 200];
  const NO_PROGRAM = '__none__';
  const NO_FILTER = { q: '', severity: '', platform: '', program: '', target: '', scanId: '' };

  const state = {
    tab: 'not_reviewed', // a label, '' = all of them, 'submissions' or 'collabs'
    ...NO_FILTER, sort: '-added', offset: 0, size: num(localStorage.getItem('fx.pageSize')) || 50,
    items: [], total: 0, facets: {}, picked: new Set(),
    submissions: undefined, collabs: undefined, shared: {}, mate: '', // no number on a tab until it is known
    open: null, wanted: 0, writing: new Set(), turn: 0,
  };
  const drafts = new Map(); // "report 5", "comment 5": text not saved yet, kept when the panel closes

  const byId = (id) => document.getElementById(id);
  const esc = (v) => window.esc(v);
  const icon = (name, size) => window.uiIcon(name, size);
  const toast = (...args) => window.showToast(...args);
  const say = (html) => `<div class="empty-state"><div class="empty-title">${html}</div></div>`;
  const options = (names, cur) => Object.entries(names).map(([k, l]) => `<option value="${k}"${k === cur ? ' selected' : ''}>${esc(l)}</option>`).join('');
  const webLink = (v) => (/^https?:\/\/[^\s"'<>`]+$/i.test(String(v || '').trim()) ? String(v).trim() : '');
  const isOpen = (id) => !!state.open && state.open.id === id;
  function num(v) { return Number(v) || 0; }
  const fullTime = (unix) => (unix ? new Date(unix * 1000).toLocaleString() : '');
  function when(unix) {
    if (!unix) return '';
    if (Date.now() / 1000 - unix < 30 * 86400) return window.timeAgo(unix * 1000);
    const day = new Date(unix * 1000);
    const year = day.getFullYear() === new Date().getFullYear() ? {} : { year: 'numeric' };
    return day.toLocaleDateString(undefined, { month: 'short', day: 'numeric', ...year });
  }
  // The server wants proof before a finding is Reportable, High or Critical.
  function plain(e) {
    const msg = String((e && e.message) || e);
    return msg.includes('PoC required') ? 'Reportable, High and Critical need proof: write what you found in the report and save it.' : msg;
  }
  // paint replaces a part of the page and leaves the focus on the same control.
  function paint(box, html) {
    const a = document.activeElement;
    const same = a && a !== box && box.contains(a)
      ? [...a.attributes].filter((x) => x.name.startsWith('data-')).map((x) => `[${x.name}="${CSS.escape(x.value)}"]`).join('') : '';
    box.innerHTML = html;
    if (same) box.querySelector(same)?.focus();
  }

  // ── What a finding says ─────────────────────────────────────────────────
  // labelOf is findingStageExpr (internal/db/findings.go) for one finding: the
  // pill and the tab that counts it must agree.
  function labelOf(f) {
    const ai = f.ai || {};
    const ready = ['validated', 'drafted', 'approved'].includes(f.status);
    if (['submitted', 'resolved', 'dup', 'wontfix'].includes(f.status)) return 'reported';
    if (f.status === 'fixed') return 'not_reportable';
    const verdict = ai.human_verdict || (ready ? 'true_positive' : f.status === 'rejected' ? 'false_positive' : ai.verdict);
    if (['false_positive', 'needs_more_impact'].includes(verdict)) return 'not_reportable';
    if (ready || ['true_positive', 'likely'].includes(verdict)) return 'reportable';
    return f.status === 'discovered' && ai.reportable && ai.human_verdict !== 'not_reviewed' ? 'reportable' : 'not_reviewed';
  }
  // severityOf is findingSeverityExpr (internal/db/findings_sort.go).
  function severityOf(f) {
    const ai = String((f.ai && f.ai.severity) || '').toLowerCase();
    const s = ai && ai !== 'unknown' ? ai : String(f.severity || '').toLowerCase();
    return SEVERITIES[s] ? s : '';
  }
  // A reported finding shows the platform's answer once there is one.
  function statusText(f) {
    const label = labelOf(f);
    if (label !== 'reported') return LABELS[label];
    const answer = f.collab && f.collab.platform_status;
    if (ANSWERS[answer] && answer !== 'submitted') return ANSWERS[answer][0];
    return { resolved: 'Resolved', dup: 'Duplicate', wontfix: "Won't fix" }[f.status] || LABELS.reported;
  }
  // pill is a coloured word with the browser's own menu over it.
  function pill(kind, f) {
    const status = kind === 'status';
    const cur = status ? labelOf(f) : severityOf(f);
    return `<span class="tri-pill fx-pill" ${status ? 'data-stage' : 'data-sev'}="${cur}">${esc(status ? statusText(f) : SEVERITIES[cur] || 'Not set')}`
      + `<select data-fx-set="${kind}" data-id="${num(f.id)}" aria-label="${status ? 'Status' : 'Severity'}">${cur ? '' : '<option value="" selected>Not set</option>'}${options(status ? LABELS : SEVERITIES, cur)}</select></span>`;
  }
  const programLabel = (p) => [p.platform === 'other' ? '' : p.platform, p.program].filter(Boolean).join(' ');

  // ── The list ────────────────────────────────────────────────────────────
  const isList = () => !['submissions', 'collabs'].includes(state.tab);

  async function load() {
    const box = byId('fx-results');
    const turn = ++state.turn;
    renderBars();
    box.classList.toggle('fx-busy', state.tab !== 'submissions');
    if (state.tab === 'submissions') {
      const own = document.createElement('div'); // its own box: a late answer cannot overwrite another tab
      box.replaceChildren(own);
      window.FindingsSubmissions.render(own);
      return;
    }
    const q = new URLSearchParams({ limit: state.size, offset: state.offset, sort: state.sort, facets: 1 });
    const wanted = { stage: state.tab, q: state.q, severity: state.severity, platform: state.platform, program: state.program, target: state.target, scan_id: state.scanId };
    for (const [k, v] of Object.entries(wanted)) if (v) q.set(k, v);
    try {
      const d = await window.apiFetch(state.tab === 'collabs' ? '/api/findings/collabs' : `/api/findings?${q}`);
      if (turn !== state.turn) return;
      if (state.tab === 'collabs') {
        Object.assign(state, { shared: d, collabs: num(d.total) });
      } else {
        Object.assign(state, { items: d.findings || [], total: num(d.total), facets: d.facets || {}, collabs: num(d.collabs) });
        if (!state.items.length && state.total && state.offset) { goTo(Infinity); return; } // the last page went away
        renderPrograms();
      }
      box.classList.remove('fx-busy');
      renderBars();
      renderList();
    } catch (e) {
      if (turn !== state.turn) return;
      box.classList.remove('fx-busy');
      paint(box, say(`The findings could not be loaded: ${esc(plain(e))}. <button type="button" class="tri-link" data-fx="retry">Try again</button>`));
    }
  }
  // filter changes what the list shows and starts at its first page.
  function filter(change) {
    Object.assign(state, change, { offset: 0 });
    state.picked.clear();
    return load();
  }
  async function goTo(page) {
    const pages = Math.max(1, Math.ceil(state.total / state.size));
    state.offset = (Math.min(Math.max(1, page), pages) - 1) * state.size;
    state.picked.clear();
    await load();
    byId('fx-tabs').scrollIntoView({ block: 'nearest' });
  }

  // The tabs, the line above the table and the pager.
  function renderBars() {
    const count = state.facets.stages || {};
    const tab = (key, name, n) => `<button type="button" class="eg-vtab${state.tab === key ? ' on' : ''}" data-fx-tab="${key}" aria-pressed="${state.tab === key}">${name}<span class="fx-n">${n === undefined ? '' : num(n).toLocaleString()}</span></button>`;
    paint(byId('fx-tabs'), `${Object.entries(LABELS).map(([k, l]) => tab(k, l, count[k])).join('')}${tab('', 'All', state.facets.total)}
      <span class="eg-spacer"></span>${tab('submissions', 'Submissions', state.submissions)}${tab('collabs', 'Collabs', state.collabs)}`);
    const picked = isList() ? state.picked.size : 0;
    byId('fx-bar').hidden = !isList() || picked > 0;
    byId('fx-picked').hidden = !picked;
    paint(byId('fx-picked'), picked ? `<b>${picked} selected</b>
      <select data-fx-bulk aria-label="Set status"><option value="">Set status</option>${options(LABELS)}</select>
      <button type="button" class="btn btn-ghost btn-sm" data-fx="delete-picked">Delete</button>
      <button type="button" class="btn btn-ghost btn-sm" data-fx="unpick">Cancel</button>` : '');
    if (document.activeElement !== byId('fx-search')) byId('fx-search').value = state.q;
    byId('fx-severity').value = state.severity;
    // Another page can open the list for one target, and an import for one scan.
    const scope = state.target || (state.scanId && `Scan ${state.scanId}`);
    byId('fx-scope').hidden = !scope;
    byId('fx-scope').title = `Remove the filter: ${scope}`;
    byId('fx-scope').innerHTML = scope ? `<span>${esc(scope)}</span>${icon('close', 12)}` : '';
    byId('fx-pager').hidden = !isList() || !state.total;
    paint(byId('fx-pager'), pagerHTML());
  }
  function renderPrograms() {
    const known = state.facets.programs || [];
    const key = (p) => (p.program === NO_PROGRAM ? NO_PROGRAM : `${p.platform || ''}|${p.program}`);
    const cur = state.program ? key(state) : '';
    const missing = cur && cur !== NO_PROGRAM && !known.some((p) => key(p) === cur) ? [state] : [];
    byId('fx-program').innerHTML = `<option value="">All programs</option>${state.facets.no_program ? `<option value="${NO_PROGRAM}">No program</option>` : ''}${[...missing, ...known].map((p) => `<option value="${esc(key(p))}">${esc(programLabel(p))}</option>`).join('')}`;
    byId('fx-program').value = cur;
    byId('fx-programs').innerHTML = known.map((p) => `<option value="${esc(programLabel(p))}"></option>`).join('');
  }
  // Pages: first, last, and two on either side of the current one.
  function pagerHTML() {
    const { total, size, offset } = state;
    const pages = Math.max(1, Math.ceil(total / size));
    const cur = Math.floor(offset / size) + 1;
    const button = (page, name, attrs = '') => `<button type="button" class="btn btn-ghost fx-pg" data-fx-page="${page}"${attrs}>${name}</button>`;
    let nums = '';
    for (let p = 1; p <= pages; p++) {
      if (p === 1 || p === pages || Math.abs(p - cur) <= 2) nums += button(p, p, p === cur ? ' aria-current="page" disabled' : '');
      else if (p === 2 || p === pages - 1) nums += '<span class="fx-pg-gap">…</span>';
    }
    return `<span class="fx-pagecount">${total ? offset + 1 : 0}–${Math.min(offset + size, total)} of ${total.toLocaleString()}</span>
      ${pages > 1 ? `<nav class="fx-pages" aria-label="Pages">${button(cur - 1, '‹', cur <= 1 ? ' aria-label="Previous" disabled' : ' aria-label="Previous"')}${nums}${button(cur + 1, '›', cur >= pages ? ' aria-label="Next" disabled' : ' aria-label="Next"')}</nav>` : ''}
      <label class="fx-pagesize">Per page <select data-fx-size>${PAGE_SIZES.map((n) => `<option${n === size ? ' selected' : ''}>${n}</option>`).join('')}</select></label>`;
  }

  function renderList() {
    if (state.tab === 'submissions') return;
    paint(byId('fx-results'), state.tab === 'collabs' ? collabsHTML() : state.items.length ? tableHTML() : say(emptyText()));
  }
  function emptyText() {
    if (Object.keys(NO_FILTER).some((k) => state[k])) return 'No finding matches. <button type="button" class="tri-link" data-fx="clear">Clear filters</button>';
    if (!state.facets.total) return 'No findings yet. Finished scans and hunts bring them, or add one yourself.';
    return `No ${LABELS[state.tab].toLowerCase()} findings.`;
  }
  function tableHTML() {
    const desc = state.sort.startsWith('-');
    const head = Object.entries(COLUMNS).map(([key, name]) => {
      const on = state.sort.replace('-', '') === key;
      return `<th scope="col" class="eg-th fx-c-${key}" aria-sort="${on ? (desc ? 'descending' : 'ascending') : 'none'}"><button type="button" data-fx-sort="${key}">${name}${on ? `<span class="eg-sortmark">${desc ? '↓' : '↑'}</span>` : ''}</button></th>`;
    }).join('');
    const check = (attrs, on, name) => `<label><input type="checkbox" ${attrs}${on ? ' checked' : ''} aria-label="${name}"></label>`;
    const row = (f) => {
      const url = webLink(f.report_ref);
      return `<tr class="eg-tr${isOpen(f.id) ? ' open' : ''}" data-fx-row="${num(f.id)}">
        <td class="fx-c-check">${check(`data-fx-check="${num(f.id)}"`, state.picked.has(f.id), 'Select')}</td>
        ${titleCell(f)}
        <td class="fx-c-host" title="${esc(f.host)}">${esc(f.host)}</td>
        <td class="fx-c-severity">${pill('severity', f)}</td>
        <td class="fx-c-status">${pill('status', f)}</td>
        ${programCell(f)}
        <td class="fx-c-report" title="${esc(f.report_ref)}">${url ? `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">Open ${icon('external', 12)}</a>` : esc(f.report_ref)}</td>
        <td class="fx-c-added" title="${esc(fullTime(f.first_seen))}">${esc(when(f.first_seen))}</td>
      </tr>`;
    };
    return `<table class="eg-tbl fx-tbl"><thead><tr><th class="eg-th fx-c-check">${check('data-fx-check="all"', state.items.every((f) => state.picked.has(f.id)), 'Select all')}</th>${head}</tr></thead>
      <tbody>${state.items.map(row).join('')}</tbody></table>`;
  }
  const titleCell = (f) => `<th scope="row" class="fx-c-title"><a class="eg-open" href="/findings/${num(f.id)}" data-fx-open="${num(f.id)}" title="${esc(f.title)}"><span class="eg-title" dir="auto">${esc(f.title)}</span></a></th>`;
  const programCell = (f) => `<td class="fx-c-program" title="${esc([PLATFORMS[f.platform], f.program].filter(Boolean).join(' · '))}">${esc(programLabel(f))}</td>`;

  // ── Changing findings ───────────────────────────────────────────────────
  // keep puts a changed finding into the list and the open panel. The answer
  // comes without the collab part, so the one we have stays.
  function keep(f) {
    state.items = state.items.map((x) => (x.id === f.id ? { ...f, collab: x.collab } : x));
    if (isOpen(f.id)) state.open = { ...f, collab: state.open.collab };
  }
  // Changes go out one after the other: of two quick ones the last one stays.
  let lastChange = Promise.resolve();
  const inTurn = (change) => (...args) => {
    const run = () => change(...args);
    lastChange = lastChange.then(run, run);
    return lastChange;
  };
  const save = inTurn(async (id, body) => {
    try {
      keep((await window.apiPatch(`/api/findings/${id}`, body)).finding);
      if (isOpen(id)) flashSaved();
      if (byId('fx-results').classList.contains('fx-busy')) load(); // the list on its way was read before this change
      return true;
    } catch (e) {
      toast('error', 'Not saved', plain(e));
      return false;
    } finally {
      renderList();
      renderPills();
    }
  });
  // A refused status comes back as the unchanged finding and a warning.
  const setStatus = inTurn(async (ids, label) => {
    const refused = [];
    const queue = [...ids];
    await Promise.all(Array.from({ length: 5 }, async () => {
      while (queue.length) {
        try {
          const res = await window.apiPost(`/api/findings/${queue.shift()}/stage`, { stage: label });
          keep(res.finding);
          if (labelOf(res.finding) !== label) refused.push(plain((res.warnings || ['it kept its status'])[0]));
        } catch (e) { refused.push(plain(e)); }
      }
    }));
    const done = ids.length - refused.length;
    if (done) toast('success', `${ids.length > 1 ? `${done} moved` : 'Moved'} to ${LABELS[label]}`);
    if (refused.length) toast('error', ids.length > 1 ? `${refused.length} not changed` : 'Not changed', refused[0]);
    state.picked.clear();
    renderPills();
    load(); // the tabs count anew, and the row may belong to another one now
  });
  async function remove(ids) {
    const what = ids.length > 1 ? `${ids.length} findings` : 'this finding';
    if (!await window.uiConfirm(`Delete ${what}?\nThis cannot be undone.`)) return;
    try {
      await window.apiPost('/api/findings/bulk-delete', { ids });
      state.picked.clear();
      if (ids.some(isOpen)) closeDetail();
      else load();
    } catch (e) { toast('error', 'Not deleted', plain(e)); }
  }

  // ── One finding, opened ─────────────────────────────────────────────────
  const idInPath = () => num((/^(?:\/ui)?\/findings\/(\d+)\/?$/.exec(location.pathname) || [])[1]);

  async function openDetail(id) {
    id = num(id);
    state.wanted = id;
    try {
      const { finding } = await window.apiFetch(`/api/findings/${id}`);
      if (state.wanted !== id) return; // another one was opened, or the panel closed
      state.open = finding;
    } catch (e) {
      if (state.wanted !== id) return;
      toast('error', 'Finding not opened', plain(e));
      if (idInPath()) closeDetail();
      else load(); // it may be gone: then its row goes too
      return;
    }
    if (idInPath() !== id) history.pushState({ fx: 1 }, '', `/findings/${id}`);
    byId('fx-layer').innerHTML = panelHTML(state.open);
    byId('fx-root').inert = true;
    grow(byId('fx-title'));
    byId('fx-panel').focus();
    renderList();
    loadComments();
  }
  // closeDetail goes back to the list's address, and that loads the list anew.
  function closeDetail() {
    dropPanel();
    if (history.state && history.state.fx) { history.back(); return; }
    history.replaceState(null, '', '/findings');
    load();
  }
  function dropPanel() {
    const id = state.open && state.open.id;
    Object.assign(state, { open: null, wanted: 0 });
    byId('fx-layer').innerHTML = '';
    byId('fx-root').inert = false;
    if (id) byId('fx-results').querySelector(`[data-fx-open="${id}"]`)?.focus();
  }

  const HUNT_LINK = /^Open in AutoAR Hunt: \/hunts(\/function\/findings\/detail\/\?id=\d+)$/m;
  const huntPath = (f) => (window.HuntEnginePage ? (HUNT_LINK.exec(f.notes || '') || [])[1] : '');
  const fieldText = (f, key) => (key === 'program' ? programLabel(f) : String(f[key] || ''));

  function panelHTML(f) {
    const item = (act, name) => `<button type="button" class="eg-menu-item" data-fx="${act}">${name}</button>`;
    const field = (key, name, hint, attrs = '') => `<label><span>${name}</span><input class="eg-cellin" data-fx-field="${key}" value="${esc(fieldText(f, key))}" placeholder="${hint}" autocomplete="off" spellcheck="false" ${attrs}></label>`;
    return `<div class="tk-backdrop" data-fx="close"></div>
      <aside class="tk-drawer fx-panel" id="fx-panel" role="dialog" aria-modal="true" aria-label="Finding" tabindex="-1">
        <header class="fx-panel-head">
          <span class="tk-saved" id="fx-saved" role="status"></span>
          <button type="button" class="btn btn-ghost btn-sm" data-fx="discord">Send to Discord</button>
          <details class="eg-menu-wrap"><summary class="tk-icon-btn" aria-label="More">${icon('more', 16)}</summary>
            <div class="eg-menu">${huntPath(f) ? item('hunt', 'Open in hunt') : f.scan_id ? item('scan', 'Open scan') : ''}${item('share', 'Share with a collaborator')}${item('delete', 'Delete')}</div></details>
          <button type="button" class="tk-icon-btn" data-fx="close" aria-label="Close">${icon('close', 16)}</button>
        </header>
        <textarea class="fx-title" id="fx-title" data-fx-field="title" rows="1" maxlength="300" dir="auto" aria-label="Title">${esc(f.title)}</textarea>
        <div class="fx-fields">
          <div><span>Status</span><span id="fx-p-status">${pill('status', f)}</span></div>
          <div><span>Severity</span><span id="fx-p-severity">${pill('severity', f)}</span></div>
          ${field('program', 'Program', 'h1 acme', 'list="fx-programs"')}
          ${field('host', 'Host', 'app.example.com')}
          <div class="fx-ref">${field('report_ref', 'Report link', 'https://')}<span id="fx-ref-open">${refLink(f)}</span></div>
        </div>
        <section class="tk-section" id="fx-report">${reportHTML(f)}</section>
        <section class="tk-section"><h3>Comments</h3>
          <div class="tk-timeline" id="fx-comments"><span class="t-shimmer" data-text="Loading…">Loading…</span></div>
          <form class="tk-note-form" id="fx-comment-form">
            <textarea class="premium-input" id="fx-comment" rows="2" maxlength="8000" dir="auto" placeholder="Write a comment" aria-label="Comment">${esc(drafts.get(`comment ${f.id}`))}</textarea>
            <button type="submit" class="btn btn-secondary btn-sm">Comment</button>
          </form>
        </section>
      </aside>`;
  }
  const refLink = (f) => (webLink(f.report_ref) ? `<a class="tk-icon-btn" href="${esc(webLink(f.report_ref))}" target="_blank" rel="noopener noreferrer" aria-label="Open the report">${icon('external', 14)}</a>` : '');
  function renderPills() {
    if (!state.open || !byId('fx-panel')) return;
    for (const kind of ['status', 'severity']) paint(byId(`fx-p-${kind}`), pill(kind, state.open));
  }
  function flashSaved() {
    const el = byId('fx-saved');
    el.textContent = 'Saved';
    clearTimeout(state.savedTimer);
    state.savedTimer = setTimeout(() => { el.textContent = ''; }, 1400);
  }
  // The title is as high as its text; for browsers whose CSS cannot do that.
  function grow(el) {
    if (CSS.supports('field-sizing', 'content')) return;
    el.style.height = 'auto';
    el.style.height = `${el.scrollHeight + 2}px`;
  }

  // "h1 acme" names the platform too; a name alone keeps the platform it had.
  function programOf(text, platform) {
    const known = (state.facets.programs || []).find((p) => programLabel(p).toLowerCase() === text.toLowerCase());
    if (known) return { platform: known.platform || '', program: known.program };
    const [, first, rest] = /^(\S+) (.+)$/.exec(text) || [];
    const named = first && Object.keys(PLATFORMS).find((k) => [k, PLATFORMS[k].toLowerCase()].includes(first.toLowerCase()));
    return named ? { platform: named, program: rest } : { platform: text && (platform || 'other'), program: text };
  }
  const hostOf = (text) => text.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').replace(/[/?#].*$/, '');
  async function saveField(input) {
    const f = state.open;
    const key = input.dataset.fxField;
    const typed = input.value;
    const text = typed.split(/\s+/).filter(Boolean).join(' ');
    if (text !== fieldText(f, key) && (text || key !== 'title')) {
      await save(f.id, key === 'program' ? programOf(text, f.platform) : { [key]: key === 'host' ? hostOf(text) : text });
      if (!isOpen(f.id) || input.value !== typed) return; // closed, or typed on: that is saved next
    }
    input.value = fieldText(state.open, key); // as it is stored now: a refused text goes away
    if (key === 'title') grow(input);
    if (key === 'report_ref') byId('fx-ref-open').innerHTML = refLink(state.open);
  }

  // ── Its report ──────────────────────────────────────────────────────────
  // found is what a finding without a report shows: its notes, what the scan
  // or the hunt stored as proof, and the request and response. A report synced
  // from a platform has only the platform's record of it: its notes say the
  // same, and amounts stay on the Money page.
  function found(f) {
    const str = (v) => (typeof v === 'string' ? v.trim() : '');
    const synced = f.module === 'platform-report';
    let proof = synced ? '' : str(f.evidence);
    let request = '';
    let response = '';
    const json = (o) => `\`\`\`\n${JSON.stringify(o, null, 2)}\n\`\`\``;
    try {
      const o = JSON.parse(proof);
      const { request: sent, curl, response: got, description, worker_notes, note, ...rest } = o;
      request = str(sent) || str(curl);
      response = str(got);
      proof = [description, worker_notes, note].map(str).filter(Boolean).join('\n\n');
      if (!proof && !request && !response) proof = json(o);
      // An agent's other notes are proof too; a scan's are its template, tags and ids.
      else if (!o.scan_id && Object.keys(rest).length) proof = [proof, json(rest)].filter(Boolean).join('\n\n');
    } catch { /* plain text */ }
    const notes = str(f.notes).replace(HUNT_LINK, '').replace(synced ? / · (?:Bounty|Reward): .*?(?= · |$)/ : '', '').trim();
    const at = notes.includes(str(f.matched_at)) ? '' : str(f.matched_at);
    return { text: [at, notes, proof === notes ? '' : proof].filter(Boolean).join('\n\n'), request, response };
  }
  function reportHTML(f) {
    const button = (act, name, kind = 'ghost') => `<button type="button" class="btn btn-${kind} btn-sm" data-fx="${act}">${name}</button>`;
    const head = (buttons) => `<div class="fx-report-head"><h3>Report</h3>${buttons}</div>`;
    const draft = drafts.get(`report ${f.id}`);
    if (state.writing.has(f.id)) return `${head('')}<p class="tk-muted">Writing the report…</p>`;
    if (draft !== undefined) {
      return `${head(button('cancel', 'Cancel') + button('save', 'Save', 'primary'))}
        <textarea class="premium-input fx-editor" id="fx-editor" dir="auto" spellcheck="false" aria-label="Report in Markdown">${esc(draft)}</textarea>`;
    }
    if (f.report_md) return `${head(button('copy', 'Copy') + button('edit', 'Edit'))}<div class="fx-md" dir="auto">${markdown(f.report_md)}</div>`;
    const { text, request, response } = found(f);
    const raw = (name, body) => (body ? `<h5>${name}</h5><pre>${esc(body)}</pre>` : '');
    return `${head(button('edit', 'Edit') + button('write', 'Write report', 'primary'))}
      <div class="fx-md" dir="auto">${markdown(text)}${raw('Request', request)}${raw('Response', response)}${text || request || response ? '' : '<p class="tk-muted">Nothing is written down yet.</p>'}</div>`;
  }
  function renderReport() {
    if (state.open) paint(byId('fx-report'), reportHTML(state.open));
  }
  // Without a report the text box starts with what was found.
  function editReport() {
    const f = state.open;
    const { text, request, response } = found(f);
    const block = (name, body) => (body ? `## ${name}\n\`\`\`http\n${body.length > 4000 ? `${body.slice(0, 4000)}\n…` : body}\n\`\`\`` : '');
    drafts.set(`report ${f.id}`, f.report_md || [text, block('Request', request), block('Response', response)].filter(Boolean).join('\n\n'));
    renderReport();
    byId('fx-editor').focus();
  }
  function endEdit() {
    drafts.delete(`report ${state.open.id}`);
    renderReport();
  }
  async function saveReport() {
    const f = state.open;
    const key = `report ${f.id}`;
    const draft = drafts.get(key);
    const text = draft.trim();
    // What a person wrote down is the proof when nothing else is stored.
    const proof = text && !f.evidence && !f.poc_ref ? { evidence: text } : {};
    if (!await save(f.id, { report_md: text, ...proof }) || drafts.get(key) !== draft) return; // refused, or typed on
    drafts.delete(key);
    if (isOpen(f.id)) renderReport();
  }
  async function writeReport() {
    const { id } = state.open;
    state.writing.add(id);
    renderReport();
    try {
      const res = await window.apiPost(`/api/findings/${id}/report`, {});
      if (res.source === 'scaffold') {
        // Without an AI the server stores an outline of empty chapters. What was found says more: it stays.
        await window.apiPatch(`/api/findings/${id}`, { report_md: '' });
        throw new Error('The AI did not answer. Press Edit to write it yourself.');
      }
      if (isOpen(id)) state.open.report_md = res.report_md;
    } catch (e) { toast('error', 'No report written', plain(e)); }
    state.writing.delete(id);
    if (isOpen(id)) renderReport();
  }

  // ── Markdown ────────────────────────────────────────────────────────────
  // Every piece of the text is escaped once and only the tags below are added,
  // so no HTML of the text survives. An image is a link: nothing is loaded.
  const INLINE = /`([^`\n]+)`|!?\[([^[\]\n]*)\]\(([^\s()]+(?:\([^\s()]*\)[^\s()]*)*)\)|\*\*([^*\n]+)\*\*|\*([^\s*][^*\n]*)\*|(https?:\/\/[^\s<>"'`]+)/g;
  function inline(text) {
    const link = (url, name) => `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(name || url)}</a>`;
    let html = '';
    let at = 0;
    for (const m of text.matchAll(INLINE)) {
      html += esc(text.slice(at, m.index));
      at = m.index + m[0].length;
      if (m[1]) html += `<code>${esc(m[1])}</code>`;
      else if (m[3]) html += webLink(m[3]) ? link(m[3], m[2]) : esc(m[0]);
      else if (m[4]) html += `<strong>${inline(m[4])}</strong>`;
      else if (m[5]) html += `<em>${inline(m[5])}</em>`;
      else {
        const [url] = /^.*[^.,;:!?)\]}*]/.exec(m[6]); // the full stop behind a link is not part of it
        html += link(url) + esc(m[6].slice(url.length));
      }
    }
    return html + esc(text.slice(at));
  }
  const FENCE = /^(\s*)(```+|~~~+)/;
  const HEADING = /^ {0,3}(#{1,6})\s+(.*)$/;
  const RULE = /^ {0,3}([-*_])(?: *\1){2,}\s*$/;
  const QUOTE = /^ {0,3}> ?/;
  const ITEM = /^(\s*)([-*+]|\d{1,9}[.)])\s+(.*)$/;
  const ROW = /\|/;
  const TABLE = /^(?=.*-)[\s:|-]+$/; // the line under the head of a table

  function markdown(text) {
    const lines = String(text || '').split(/\r\n?|\n/);
    let html = '';
    let i = 0;
    // take collects the lines from here on that match.
    const take = (match) => { const from = i; while (i < lines.length && match(lines[i])) i++; return lines.slice(from, i); };
    const cells = (tag, line) => `<tr>${line.trim().replace(/^\||\|$/g, '').split('|').map((c) => `<${tag}>${inline(c.trim())}</${tag}>`).join('')}</tr>`;
    const isTable = (line, next) => ROW.test(line) && ROW.test(next || '') && TABLE.test(next);
    const startsBlock = (line, next) => !line.trim() || [FENCE, HEADING, RULE, QUOTE, ITEM].some((re) => re.test(line)) || isTable(line, next);
    while (i < lines.length) {
      const line = lines[i];
      let m;
      if (!line.trim()) i++;
      else if ((m = FENCE.exec(line))) {
        i++;
        const code = take((l) => !l.trimStart().startsWith(m[2])).map((l) => (l.startsWith(m[1]) ? l.slice(m[1].length) : l));
        i++;
        html += `<pre>${esc(code.join('\n'))}</pre>`;
      } else if ((m = HEADING.exec(line))) {
        i++;
        const h = Math.min(m[1].length + 3, 6); // below the headings of the panel
        html += `<h${h}>${inline(m[2])}</h${h}>`;
      } else if (RULE.test(line)) {
        i++;
        html += '<hr>';
      } else if (QUOTE.test(line)) html += `<blockquote>${take((l) => QUOTE.test(l)).map((l) => inline(l.replace(QUOTE, ''))).join('<br>')}</blockquote>`;
      else if (ITEM.test(line)) html += list(take((l) => ITEM.test(l) || (/^\s{2,}\S/.test(l) && !FENCE.test(l))));
      else if (isTable(line, lines[i + 1])) {
        i += 2;
        html += `<table><thead>${cells('th', line)}</thead><tbody>${take((l) => ROW.test(l)).map((l) => cells('td', l)).join('')}</tbody></table>`;
      } else {
        i++;
        html += `<p>${[line, ...take((l) => !startsBlock(l, lines[i + 1]))].map(inline).join('<br>')}</p>`;
      }
    }
    return html;
  }
  // list nests by indent. A line without a mark of its own belongs to the item above.
  function list(lines) {
    const open = []; // the lists we are in, outermost first: [indent, tag]
    const last = () => open[open.length - 1];
    let html = '';
    const end = () => { html += `</li></${open.pop()[1]}>`; };
    for (const line of lines) {
      const m = ITEM.exec(line);
      if (!m) { html += `<br>${inline(line.trim())}`; continue; }
      const indent = m[1].length;
      const tag = /\d/.test(m[2]) ? 'ol' : 'ul';
      while (open.length > 1 && indent < last()[0]) end();
      if (open.length && indent <= last()[0] + 1 && last()[1] !== tag) end();
      if (!open.length || indent > last()[0] + 1) {
        html += tag === 'ol' ? `<ol start="${parseInt(m[2], 10)}">` : '<ul>';
        open.push([indent, tag]);
      } else html += '</li>';
      html += `<li>${inline(m[3])}`;
    }
    while (open.length) end();
    return html;
  }

  // ── Its comments ────────────────────────────────────────────────────────
  async function loadComments() {
    const { id } = state.open;
    let html;
    try {
      const { comments } = await window.apiFetch(`/api/findings/${id}/comments`);
      html = (comments || []).map((c) => `<article class="tk-note">
        <div class="tk-note-head"><span title="${esc(fullTime(c.created_at))}"><b>${esc(c.author || 'You')}</b> · ${esc(when(c.created_at))}</span>
          <button type="button" class="tk-icon-btn" data-fx-uncomment="${num(c.id)}" aria-label="Delete comment">${icon('trash', 13)}</button></div>
        <div class="tk-note-body" dir="auto">${esc(c.body)}</div></article>`).join('');
    } catch (e) { html = `<p class="tk-muted">The comments could not be loaded: ${esc(plain(e))}</p>`; }
    if (isOpen(id)) paint(byId('fx-comments'), html);
  }
  async function addComment() {
    const { id } = state.open;
    const box = byId('fx-comment');
    const body = box.value.trim();
    if (!body || box.disabled) return;
    box.disabled = true;
    try {
      await window.apiPost(`/api/findings/${id}/comments`, { body });
      drafts.delete(`comment ${id}`);
      if (isOpen(id)) { byId('fx-comment').value = ''; loadComments(); }
    } catch (e) { toast('error', 'Comment not saved', plain(e)); }
    box.disabled = false;
  }
  async function removeComment(cid) {
    const { id } = state.open;
    if (!await window.uiConfirm('Delete this comment?')) return;
    try {
      await window.apiDelete(`/api/findings/${id}/comments/${cid}`);
      if (isOpen(id)) loadComments();
    } catch (e) { toast('error', 'Not deleted', plain(e)); }
  }
  async function sendToDiscord(button) {
    button.disabled = true;
    try {
      await window.apiPost(`/api/findings/${state.open.id}/notify`, {});
      toast('success', 'Sent to Discord');
    } catch (e) { toast('error', 'Not sent', plain(e)); }
    button.disabled = false;
  }

  // ── Dialogs ─────────────────────────────────────────────────────────────
  // dialog opens a small form. send gets a reader of its fields; the form shows
  // what it throws, and stays when it answers true.
  function dialog(title, body, name, send) {
    const opener = document.activeElement;
    const layer = document.createElement('div');
    layer.className = 'ff-overlay';
    layer.innerHTML = `<form class="ff-dialog" role="dialog" aria-modal="true" aria-label="${title}">
      <div class="ff-head"><h2>${title}</h2><button type="button" class="tri-x" data-close aria-label="Close">${icon('close', 14)}</button></div>
      <div class="ff-body">${body}<div class="ff-err" role="alert" hidden></div></div>
      <div class="ff-foot"><button type="button" class="btn btn-ghost" data-close>Cancel</button><button type="submit" class="btn btn-primary">${name}</button></div></form>`;
    const form = layer.querySelector('form');
    const error = layer.querySelector('.ff-err');
    const ok = layer.querySelector('[type="submit"]');
    const onEscape = (e) => { if (e.key === 'Escape') { e.stopPropagation(); close(); } };
    const close = () => {
      document.removeEventListener('keydown', onEscape, true);
      window.removeEventListener('popstate', close);
      layer.remove();
      byId('view-findings').inert = false;
      if (opener && opener.isConnected) opener.focus();
    };
    layer.addEventListener('mousedown', (e) => { if (e.target === layer) close(); });
    layer.addEventListener('click', (e) => { if (e.target.closest('[data-close]')) close(); });
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      error.hidden = true;
      ok.disabled = true;
      try {
        const data = new FormData(form);
        if (!await send((key) => String(data.get(key) || '').trim(), data, ok)) close();
      } catch (err) {
        error.textContent = plain(err);
        error.hidden = false;
      }
      ok.disabled = false;
    });
    document.addEventListener('keydown', onEscape, true);
    window.addEventListener('popstate', close); // Back leaves the page the form belongs to
    document.body.appendChild(layer);
    byId('view-findings').inert = true;
    layer.querySelector('input, textarea').focus();
    return form;
  }
  const input = (name, label, attrs = '', wide = '') => `<label class="ff-field${wide}"><span>${label}</span><input name="${name}" autocomplete="off" ${attrs}></label>`;

  function addFinding() {
    dialog('Add finding', `${input('title', 'Title', 'required maxlength="300"', ' ff-wide')}
      ${input('host', 'Host', 'placeholder="app.example.com" spellcheck="false"')}
      ${input('program', 'Program', 'placeholder="h1 acme" list="fx-programs" spellcheck="false"')}
      <label class="ff-field"><span>Severity</span><select name="severity"><option value="">Not set</option>${options(SEVERITIES)}</select></label>
      <label class="ff-field ff-wide"><span>What you found</span><textarea name="text" rows="6"></textarea></label>`, 'Add finding', async (v) => {
      const notes = v('text');
      await window.apiPost('/api/findings', { title: v('title'), host: hostOf(v('host')), ...programOf(v('program')), severity: v('severity'), status: 'discovered', source: 'manual', notes, evidence: notes });
      toast('success', 'Finding added');
      filter({ ...NO_FILTER, tab: 'not_reviewed', sort: '-added' });
    });
  }
  function importScan() {
    dialog('Import scan', `${input('scan', 'Scan ID', 'required spellcheck="false"', ' ff-wide')}
      <label class="fx-check"><input type="checkbox" name="info"> Info-level hits too</label>`, 'Import', async (v) => {
      await window.apiPost('/api/findings/import-scan', { scan_id: v('scan'), include_info: !!v('info') });
      toast('success', 'Import started', 'Its findings appear here in a moment.');
      filter({ ...NO_FILTER, tab: '', scanId: v('scan') });
      setTimeout(load, 3000);
    });
  }
  // The first press shows what would be added, the second adds it.
  function bulkAdd() {
    let checked = false;
    const form = dialog('Bulk add', `<p class="fx-help">Paste your write-ups in Markdown, one finding under each heading: the text becomes its report. A JSON list of findings works too.</p>
      <label class="ff-field ff-wide"><textarea name="text" rows="12" required spellcheck="false" aria-label="Write-ups" placeholder="# Stored XSS in the guest portal&#10;Host: app.example.com&#10;Program: h1 acme&#10;Severity: high&#10;Report: https://hackerone.com/reports/1&#10;&#10;## Steps to reproduce&#10;1. …"></textarea></label>
      ${input('program', 'Program, where none is named', 'placeholder="h1 acme" list="fx-programs" spellcheck="false"')}
      <label class="ff-field"><span>Status</span><select name="status"><option value="discovered">New</option><option value="drafted" selected>Reportable</option><option value="submitted">Reported</option></select></label>
      <div class="fx-preview"></div>`, 'Preview', async (v, data, ok) => {
      const text = v('text');
      const json = /^[[{]/.test(text) && JSON.parse(text);
      const res = await window.apiPost('/api/findings/bulk-add', { ...(json ? { findings: json.findings || [json].flat() } : { text }), defaults: { program: v('program'), status: v('status') }, dry_run: !checked });
      if (checked) {
        toast('success', `${num(res.created)} added`);
        filter({ ...NO_FILTER, tab: '', sort: '-added' });
        return false;
      }
      const about = (r) => (r.error ? plain(r.error) : r.duplicate_of ? `Already there as #${num(r.duplicate_of)}` : [r.severity, r.host, programLabel(r)].filter(Boolean).join(' · '));
      form.querySelector('.fx-preview').innerHTML = (res.rows || []).map((r) => `<p><b>${esc(r.title)}</b> ${esc(about(r))}</p>`).join('');
      const n = num(res.total) - num(res.duplicates) - num(res.errors);
      checked = n > 0;
      ok.textContent = checked ? `Add ${n}` : 'Preview';
      return true;
    });
    form.addEventListener('input', () => {
      checked = false;
      form.querySelector('[type="submit"]').textContent = 'Preview';
    });
  }
  function share() {
    const { id, collab } = state.open;
    const row = (p) => `<div class="fx-mate"><input name="name" value="${esc(p.name)}" maxlength="60" placeholder="Name" aria-label="Name" autocomplete="off"><input name="split" type="number" min="0" max="100" step="any" value="${num(p.split) || ''}" placeholder="0" aria-label="Share in percent"><span>%</span></div>`;
    dialog('Share with a collaborator', `<div class="ff-field ff-wide"><span>Who works on it with you, and their share of the bounty</span>${[...((collab && collab.collaborators) || []), {}].map(row).join('')}</div>`, 'Save', async (v, data) => {
      const splits = data.getAll('split');
      const collaborators = data.getAll('name').map((name, i) => ({ name: name.trim(), split: num(splits[i]) })).filter((p) => p.name);
      const res = await window.apiPost(`/api/findings/${id}/collab`, { collaborators });
      if (isOpen(id)) state.open.collab = res.collab;
      toast('success', 'Saved');
      load();
    });
  }
  async function syncReports(button) {
    button.disabled = true;
    toast('info', 'Syncing reports', 'This can take a minute.');
    try {
      const { total = {}, warnings } = await window.apiPost('/api/findings/sync-reports', {});
      toast(warnings ? 'warning' : 'success', 'Reports synced', [`${num(total.created)} new, ${num(total.updated)} updated`, ...(warnings || [])].join('\n'));
      filter({ ...NO_FILTER, tab: 'reported' });
    } catch (e) { toast('error', 'Reports not synced', plain(e)); }
    button.disabled = false;
  }

  // ── Collabs ─────────────────────────────────────────────────────────────
  // The findings shared with somebody: with whom, at what share, and where the
  // report stands. Bounty amounts stay on the Money page.
  function collabsHTML() {
    const all = state.shared.findings || [];
    if (!all.length) return say('No shared findings yet. Open one and share it from its menu.');
    const mates = (state.shared.people || []).filter((p) => p.name !== 'You');
    const same = (p) => p.name.toLowerCase() === state.mate.toLowerCase();
    if (!mates.some(same)) state.mate = '';
    const people = (f) => (f.collab && f.collab.collaborators) || [];
    const row = (f) => {
      const { platform_status: answer = '', updated_at: updated } = f.collab || {};
      const mine = 100 - people(f).reduce((sum, p) => sum + num(p.split), 0);
      return `<tr class="eg-tr" data-fx-row="${num(f.id)}">
        ${titleCell(f)}${programCell(f)}
        <td class="fx-c-status"><label class="eg-schip" data-s="${(ANSWERS[answer] || ['', 'none'])[1]}"><select data-fx-answer="${num(f.id)}" aria-label="Platform status"><option value="">Not reported</option>${options(Object.fromEntries(Object.entries(ANSWERS).map(([k, [name]]) => [k, name])), answer)}</select></label></td>
        <td class="fx-c-with">${people(f).map((p) => `<span class="eg-tag">${esc(p.name)} ${num(p.split)}%</span>`).join('')}</td>
        <td class="fx-c-share">${Math.max(0, Math.round(mine * 100) / 100)}%</td>
        <td class="fx-c-added" title="${esc(fullTime(updated))}">${esc(when(updated))}</td>
      </tr>`;
    };
    const head = { title: 'Finding', program: 'Program', status: 'Platform status', with: 'Shared with', share: 'Your share', added: 'Updated' };
    return `<div class="eg-toolbar"><select data-fx-mate aria-label="Collaborator"><option value="">Everyone</option>${mates.map((p) => `<option value="${esc(p.name)}"${same(p) ? ' selected' : ''}>${esc(p.name)} (${num(p.findings)})</option>`).join('')}</select></div>
      <table class="eg-tbl fx-tbl"><thead><tr>${Object.entries(head).map(([key, name]) => `<th scope="col" class="eg-th fx-c-${key}">${name}</th>`).join('')}</tr></thead>
      <tbody>${all.filter((f) => !state.mate || people(f).some(same)).map(row).join('')}</tbody></table>`;
  }
  const saveAnswer = inTurn(async (id, answer) => {
    try { await window.apiPost(`/api/findings/${id}/collab`, { platform_status: answer }); } catch (e) { toast('error', 'Not saved', plain(e)); }
    load();
  });

  // ── Clicks, changes and keys ────────────────────────────────────────────
  const ACTIONS = {
    retry: load,
    clear: () => filter(NO_FILTER),
    unscope: () => filter({ target: '', scanId: '' }),
    add: addFinding, import: importScan, bulk: bulkAdd, sync: syncReports,
    unpick: () => { state.picked.clear(); renderBars(); renderList(); },
    'delete-picked': () => remove([...state.picked]),
    close: closeDetail,
    discord: sendToDiscord,
    hunt: () => window.HuntEnginePage.open(huntPath(state.open)),
    scan: () => window.openScanResultsPage(state.open.scan_id),
    share,
    delete: () => remove([state.open.id]),
    write: writeReport, edit: editReport, save: saveReport, cancel: endEdit,
    copy: () => window.copyToClipboard(state.open.report_md).then(() => toast('success', 'Copied'), () => toast('error', 'Not copied')),
  };
  function onClick(e) {
    const hit = (attr) => e.target.closest(`[data-fx${attr}]`);
    let el;
    if ((el = hit(''))) ACTIONS[el.dataset.fx](el);
    else if ((el = hit('-tab'))) filter({ tab: el.dataset.fxTab });
    else if ((el = hit('-page'))) goTo(num(el.dataset.fxPage));
    else if ((el = hit('-uncomment'))) removeComment(num(el.dataset.fxUncomment));
    else if ((el = hit('-sort'))) {
      // The worst and the newest first, everything else from A to Z; a second click turns it round.
      const key = el.dataset.fxSort;
      const first = ['severity', 'added'].includes(key) ? `-${key}` : key;
      filter({ sort: state.sort !== first ? first : first === key ? `-${key}` : key });
    } else if ((el = hit('-row')) && !e.target.closest('input, select, label, a:not([data-fx-open])')) {
      if (hit('-open') && (e.metaKey || e.ctrlKey || e.shiftKey)) return; // a new tab
      e.preventDefault();
      openDetail(el.dataset.fxRow);
    }
  }
  function onChange(e) {
    const el = e.target;
    const d = el.dataset;
    if (d.fxSet === 'status') setStatus([num(d.id)], el.value);
    else if (d.fxSet) save(num(d.id), { severity: el.value });
    else if (d.fxField) saveField(el);
    else if (d.fxAnswer) saveAnswer(num(d.fxAnswer), el.value);
    else if (d.fxCheck) {
      for (const f of state.items) if (d.fxCheck === 'all' || num(d.fxCheck) === f.id) state.picked[el.checked ? 'add' : 'delete'](f.id);
      renderBars();
      renderList();
    } else if ('fxBulk' in d) setStatus([...state.picked], el.value);
    else if ('fxMate' in d) { state.mate = el.value; renderList(); }
    else if ('fxSize' in d) { localStorage.setItem('fx.pageSize', el.value); filter({ size: num(el.value) }); }
    else if (el.id === 'fx-severity') filter({ severity: el.value });
    else if (el.id === 'fx-program') {
      const [platform, ...name] = el.value.split('|');
      filter(name.length ? { platform, program: name.join('|') } : { platform: '', program: el.value });
    }
  }
  function onInput(e) {
    const el = e.target;
    if (el.id === 'fx-search') {
      clearTimeout(state.typing);
      state.typing = setTimeout(() => filter({ q: el.value.trim() }), 250);
    } else if (el.id === 'fx-title') grow(el);
    else if (el.id === 'fx-editor') drafts.set(`report ${state.open.id}`, el.value);
    else if (el.id === 'fx-comment') drafts.set(`comment ${state.open.id}`, el.value);
  }
  function onKey(e) {
    const view = byId('view-findings');
    if (e.defaultPrevented || !view.classList.contains('active')) return;
    const el = e.target;
    const field = el.dataset && el.dataset.fxField;
    if (e.key === 'Enter' && field && !e.isComposing) { e.preventDefault(); el.blur(); }
    else if (e.key === 'Enter' && el.id === 'fx-comment' && (e.ctrlKey || e.metaKey)) addComment();
    if (e.key !== 'Escape') return;
    const menu = view.querySelector('details[open]');
    if (menu) menu.open = false;
    else if (field && el.value !== fieldText(state.open, field)) el.value = fieldText(state.open, field);
    else if (state.open) closeDetail();
  }
  // A click next to an open menu, or on one of its entries, closes it.
  function closeMenus(e) {
    for (const menu of byId('view-findings').querySelectorAll('details[open]')) {
      if (!menu.contains(e.target) || e.target.closest('.eg-menu')) menu.open = false;
    }
  }
  function wire() {
    const view = byId('view-findings');
    if (view.dataset.wired) return;
    view.dataset.wired = '1';
    view.addEventListener('click', onClick);
    view.addEventListener('change', onChange);
    view.addEventListener('input', onInput);
    view.addEventListener('submit', (e) => { e.preventDefault(); addComment(); });
    document.addEventListener('keydown', onKey);
    document.addEventListener('click', closeMenus);
  }

  // ── Ways in ─────────────────────────────────────────────────────────────
  // The address decides what is open: /findings/<id> one finding, /findings the
  // list. Links written earlier say ?id=<id or scan key> or ?view=submissions,
  // or start with /ui; they are turned into these two.
  async function loadFindingsPage() {
    wire();
    const q = new URLSearchParams(location.search);
    if (q.get('view') === 'submissions') state.tab = 'submissions';
    let id = idInPath() || num(q.get('id'));
    const address = id ? `/findings/${id}` : '/findings';
    if (location.pathname + location.search !== address) history.replaceState(null, '', address);
    if (!id) dropPanel();
    else if (!isOpen(id)) openDetail(id);
    load();
    window.FindingsSubmissions.count().then((n) => { state.submissions = n; renderBars(); });
    if (id || !q.get('id')) return;
    const { findings } = await window.apiFetch(`/api/findings?limit=1&fkey=${encodeURIComponent(q.get('id'))}`).catch(() => ({}));
    id = findings && findings[0] && findings[0].id;
    if (id) openDetail(id);
    else toast('error', 'Finding not opened', 'It does not exist any more.');
  }
  // Other pages open the list for one program or one target.
  function show(change) {
    Object.assign(state, NO_FILTER, change, { tab: '', offset: 0 });
    state.picked.clear();
    window.navigateTo('findings');
  }

  window.loadFindingsPage = loadFindingsPage;
  window.FindingsPage = {
    LABELS,
    openDetail,
    focusProgram: (platform, program) => show({ platform: platform || '', program: program || '' }),
    focusTarget: (target) => show({ target: target || '' }),
  };
})();
