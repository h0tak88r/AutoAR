// Findings: one table of every finding, whoever found it. Status says whether the
// bug is real, Report what became of its report; both change by a click on their
// pill, Host and Program by a click on their cell. The list is filtered, grouped
// and arranged like a database, and a row opens beside the table (/findings/<id>)
// with its fields, its report and its comments. Most of the text comes from
// scanned targets, hunts and the platforms: it is escaped wherever it is shown,
// and only http(s) links link.
(() => {
  // The words of the hunts' own pages. The server says which of them a finding has
  // (internal/db/finding_state.go).
  const STATUSES = { pending: 'Pending', confirmed: 'Confirmed', false_positive: 'False positive', ignored: 'Ignored', fixed: 'Fixed' };
  const REPORTS = { none: 'Not submitted', ready: 'Ready to submit', submitted: 'Submitted', accepted: 'Accepted', rejected: 'Rejected', duplicate: 'Duplicate' };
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
  const FINDERS = { hunts: 'Hunts', scans: 'Scans', reports: 'Reports', manual: 'Added by hand' };
  const GROUPS = { hunt: 'Hunt', program: 'Program', host: 'Host', severity: 'Severity', status: 'Status', report: 'Report' };
  // The labels links used before there were two columns.
  const STAGES = {
    not_reviewed: { status: ['pending'] }, reportable: { status: ['confirmed'], report: ['none', 'ready'] },
    reported: { report: ['submitted', 'accepted', 'rejected', 'duplicate'] }, not_reportable: { status: ['false_positive', 'ignored', 'fixed'] },
  };
  const COLUMNS = { severity: 'Severity', title: 'Finding', host: 'Host', status: 'Status', report: 'Report', program: 'Program', finder: 'Found by', mates: 'Shared with', comments: 'Comments', added: 'Added' };
  const NO_SORT = ['mates', 'comments'];
  const WIDTHS = { severity: 100, host: 136, status: 132, report: 170, program: 118, finder: 100, mates: 100, comments: 46, added: 76 }; // the finding gets the rest
  const PAGE_SIZES = [25, 50, 100, 200];
  const NO_PROGRAM = '__none__';
  const NO_FILTER = { q: '', severity: '', platform: '', program: '', status: [], report: [], finder: '', target: '', scanId: '' };
  const KEPT = ['severity', 'platform', 'program', 'status', 'report', 'finder']; // the filters a later visit starts with

  function num(v) { return Number(v) || 0; }
  const has = (words, key) => Object.prototype.hasOwnProperty.call(words, key);
  // stored reads what this browser kept; anything else than expected is as good as nothing.
  function stored(key) {
    try { return Object(JSON.parse(localStorage.getItem(key))); } catch { return {}; }
  }
  const store = (key, value) => localStorage.setItem(key, JSON.stringify(value));
  const only = (list, words) => (Array.isArray(list) ? list : []).filter((v) => has(words, v));
  // cleanFilter takes filters from the address or from the browser.
  function cleanFilter(f) {
    const text = (v) => (typeof v === 'string' ? v : '');
    return {
      q: text(f.q), platform: text(f.platform), program: text(f.program), target: text(f.target), scanId: text(f.scanId),
      severity: has(SEVERITIES, f.severity) ? f.severity : '', status: only(f.status, STATUSES), report: only(f.report, REPORTS),
      finder: has(FINDERS, f.finder) || /^(hunt:\d+|reporter:.+)$/.test(f.finder) ? f.finder : '',
    };
  }
  const look = stored('fx.look');
  const state = {
    tab: '', // the table, 'submissions' or 'collabs'
    ...cleanFilter(stored('fx.filters')), offset: 0, size: num(localStorage.getItem('fx.pageSize')) || 50,
    sort: has(COLUMNS, String(look.sort).replace(/^-/, '')) ? look.sort : '-added',
    group: has(GROUPS, look.group) ? look.group : '',
    hidden: new Set(only(look.hidden, WIDTHS)),
    widths: Object.fromEntries(Object.entries(Object(look.widths)).filter(([k, w]) => has(COLUMNS, k) && num(w) >= 60 && num(w) <= 1200).map(([k, w]) => [k, num(w)])),
    items: [], total: 0, facets: {}, counts: {}, picked: new Set(),
    groups: [], opened: new Map(), // the open groups by key: { items, total, offset }
    submissions: undefined, collabs: undefined, shared: {}, mate: '', // no number on a link until it is known
    open: null, wanted: 0, told: false, turn: 0, cell: null,
  };
  const drafts = new Map(); // "report 5", "comment 5": text not saved yet, kept when the panel closes

  const byId = (id) => document.getElementById(id);
  const esc = (v) => window.esc(v);
  const icon = (name, size) => window.uiIcon(name, size);
  const toast = (...args) => window.showToast(...args);
  const say = (html) => `<div class="empty-state"><div class="empty-title">${html}</div></div>`;
  const options = (names, cur) => Object.entries(names).map(([k, l]) => `<option value="${esc(k)}"${k === cur ? ' selected' : ''}>${esc(l)}</option>`).join('');
  const webLink = (v) => (/^https?:\/\/[^\s"'<>`]+$/i.test(String(v || '').trim()) ? String(v).trim() : '');
  const isOpen = (id) => !!state.open && state.open.id === id;
  const fullTime = (unix) => (unix ? new Date(unix * 1000).toLocaleString() : '');
  function when(unix) {
    if (!unix) return '';
    if (Date.now() / 1000 - unix < 30 * 86400) return window.timeAgo(unix * 1000);
    const day = new Date(unix * 1000);
    const year = day.getFullYear() === new Date().getFullYear() ? {} : { year: 'numeric' };
    return day.toLocaleDateString(undefined, { month: 'short', day: 'numeric', ...year });
  }
  // The server wants proof before a finding is Confirmed, High or Critical.
  function plain(e) {
    const msg = String((e && e.message) || e);
    return msg.includes('PoC required') ? 'Confirmed, High and Critical need proof: write what you found in the report and save it.' : msg;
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
  // severityOf is findingSeverityExpr (internal/db/findings_sort.go).
  function severityOf(f) {
    const ai = String((f.ai && f.ai.severity) || '').toLowerCase();
    const s = ai && ai !== 'unknown' ? ai : String(f.severity || '').toLowerCase();
    return has(SEVERITIES, s) ? s : '';
  }
  // The pills: their name, words and field, and what a finding has of them.
  const PILLS = {
    severity: { name: 'Severity', words: SEVERITIES, field: 'severity', of: severityOf },
    status: { name: 'Status', words: STATUSES, field: 'bug_status', of: (f) => (has(STATUSES, f.bug_status) ? f.bug_status : 'pending') },
    report: { name: 'Report', words: REPORTS, field: 'report_state', of: (f) => (has(REPORTS, f.report_state) ? f.report_state : 'none') },
  };
  // AutoAR says by itself when a report is ready: nobody picks that.
  const choices = (kind, cur) => (kind === 'report' ? Object.fromEntries(Object.entries(REPORTS).filter(([k]) => k !== (cur === 'ready' ? 'none' : 'ready'))) : PILLS[kind].words);
  // The platform's own word behind the pill, and a report that has a number but no link.
  function reportHint(f) {
    const answer = f.collab && f.collab.platform_status;
    return [has(ANSWERS, answer) && `The platform says: ${ANSWERS[answer][0]}`, !webLink(f.report_ref) && f.report_ref].filter(Boolean).join(' · ');
  }
  // The report's pill has the platform's own word when that is where its state is from, and
  // the plain one when somebody chose it here.
  function reportWord(f) {
    const { platform_status: answer, updated_by: by } = f.collab || {};
    return PILLS.report.of(f) !== 'none' && by && has(ANSWERS, answer) ? ANSWERS[answer][0] : '';
  }
  // A share nobody has set is no 0%.
  const mateName = (p) => (num(p.split) ? `${p.name} ${num(p.split)}%` : p.name);
  const mates = (f) => (f.collab && f.collab.collaborators) || [];
  // sharedWith is who is on a report beside the one who sent it: we too, when that is
  // somebody else.
  function sharedWith(f) {
    const { reporter = '', me = '' } = f.collab || {};
    const is = (a, b) => a.toLowerCase() === b.toLowerCase();
    const others = mates(f).filter((p) => !reporter || !is(p.name, reporter));
    return reporter && me && !is(me, reporter) && !others.some((p) => is(p.name, me)) ? [{ name: me }, ...others] : others;
  }
  // pill is a coloured word with the browser's own menu over it.
  function pill(kind, f) {
    const { name, words, of } = PILLS[kind];
    const cur = of(f);
    return `<span class="tri-pill fx-pill" data-${kind === 'severity' ? 'sev' : kind}="${cur}"${kind === 'report' ? ` title="${esc(reportHint(f))}"` : ''}>${(kind === 'report' && reportWord(f)) || words[cur] || 'Not set'}`
      + `<select data-fx-set="${kind}" data-id="${num(f.id)}" aria-label="${name}">${cur ? '' : '<option value="" selected>Not set</option>'}${options(choices(kind, cur), cur)}</select></span>`;
  }
  const programLabel = (p) => [p.platform === 'other' ? '' : p.platform, p.program].filter(Boolean).join(' ');
  const huntName = (id, name) => name || `Hunt ${num(id)}`;
  // finder is who found it: a hunt or a scan, with the way there, a platform or a person.
  function finder(f) {
    const link = (href, attr, name) => `<a class="fx-by" href="${href}" ${attr} title="${esc(name)}" dir="auto">${esc(name)}</a>`;
    if (f.module === 'hunt') {
      const id = num(f.hunt_id);
      return id && window.HuntEnginePage ? link(`/hunts/function/tasks/detail/?id=${id}`, `data-fx-hunt="${id}"`, huntName(id, f.hunt_name)) : esc(f.hunt_name || 'Hunt');
    }
    const by = (f.collab && f.collab.reporter) || '';
    const name = by && `<span dir="auto" title="${esc(`Reported by ${by}`)}">${esc(by)}</span>`;
    if (f.module === 'platform-report') return name || 'Report';
    if (name) return !f.module && !f.scan_id ? name : `${name} · ${finder({ ...f, collab: null })}`;
    if (!f.module && !f.scan_id) return 'Added by hand';
    const kind = String(f.module || 'scan').replace(/[-_]+/g, ' ').replace(/^./, (c) => c.toUpperCase());
    return f.scan_id ? link(`/scans/${esc(encodeURIComponent(f.scan_id))}`, `data-fx-scan="${esc(f.scan_id)}"`, kind) : esc(kind);
  }

  // ── The list ────────────────────────────────────────────────────────────
  const isList = () => !state.tab;
  const programKey = (p) => (p.program === NO_PROGRAM ? NO_PROGRAM : p.program ? `${p.platform || ''}|${p.program}` : '');
  const programFrom = (key) => { // the reverse
    const [platform, ...name] = key.split('|');
    return name.length ? { platform, program: name.join('|') } : { platform: '', program: key };
  };

  // The filters are in the address, so a list can be linked, and in this browser.
  function address() {
    if (state.tab) return `/findings?view=${state.tab}`;
    const q = new URLSearchParams();
    const wanted = { q: state.q, severity: state.severity, status: state.status.join(), report: state.report.join(), program: programKey(state), finder: state.finder, target: state.target, scan: state.scanId };
    for (const [k, v] of Object.entries(wanted)) if (v) q.set(k, v);
    const list = q.toString().replace(/%2C/g, ',').replace(/%3A/g, ':');
    return list ? `/findings?${list}` : '/findings';
  }
  function readAddress() {
    const q = new URLSearchParams(location.search);
    const get = (k) => q.get(k) || '';
    state.tab = ['submissions', 'collabs'].includes(get('view')) ? get('view') : '';
    const keys = ['q', 'severity', 'status', 'report', 'program', 'finder', 'target', 'scan', 'stage'];
    if (!keys.some(get)) return; // the menu leads back to the list as it was
    const list = (k) => get(k).split(',');
    Object.assign(state, NO_FILTER, cleanFilter({
      q: get('q'), severity: get('severity'), status: list('status'), report: list('report'), finder: get('finder'), target: get('target'), scanId: get('scan'),
      ...programFrom(get('program')), ...(has(STAGES, get('stage')) ? STAGES[get('stage')] : {}),
    }), { offset: 0 });
  }
  function remember() {
    store('fx.filters', Object.fromEntries(KEPT.map((k) => [k, state[k]])));
    if (byId('view-findings').classList.contains('active') && !idInPath() && location.pathname + location.search !== address()) history.replaceState(null, '', address());
  }
  const keepLook = () => store('fx.look', { sort: state.sort, group: state.group, hidden: [...state.hidden], widths: state.widths });

  // query is a list of the server with the page's filters.
  function query(path, more) {
    const q = new URLSearchParams({ limit: state.size, offset: state.offset, sort: state.sort });
    const wanted = { q: state.q, severity: state.severity, platform: state.platform, program: state.program, bug_status: state.status.join(), report_state: state.report.join(), finder: state.finder, target: state.target, scan_id: state.scanId };
    for (const [k, v] of Object.entries(wanted)) if (v) q.set(k, v);
    for (const [k, v] of Object.entries(more)) q.set(k, v);
    return window.apiFetch(`${path}?${q}`);
  }
  // groupPage reads one page of an open group; the last one when that went away.
  async function groupPage(key, offset) {
    const d = await query('/api/findings', { brief: 1, group_by: state.group, group: key, offset });
    const [items, total] = [d.findings || [], num(d.total)];
    if (!items.length && total && offset) return groupPage(key, (Math.ceil(total / state.size) - 1) * state.size);
    return { items, total, offset };
  }

  async function load() {
    const box = byId('fx-results');
    const turn = ++state.turn;
    remember();
    renderBars();
    box.classList.toggle('fx-busy', state.tab !== 'submissions');
    if (state.tab === 'submissions') {
      const own = document.createElement('div'); // its own box: a late answer cannot overwrite another tab
      box.replaceChildren(own);
      window.FindingsSubmissions.render(own);
      return;
    }
    try {
      if (state.tab === 'collabs') {
        const d = await window.apiFetch('/api/findings/collabs');
        if (turn !== state.turn) return;
        Object.assign(state, { shared: d, collabs: num(d.total) });
      } else {
        const by = state.group;
        const about = { brief: 1, counts: 1, facets: 1 };
        const [d, g] = await Promise.all([query('/api/findings', by ? { ...about, limit: 1, offset: 0 } : about), by && query('/api/findings/groups', { by })]);
        const groups = (g && g.groups) || [];
        const opened = new Map(await Promise.all(groups.filter((x) => state.opened.has(x.key)).map(async (x) => [x.key, await groupPage(x.key, state.opened.get(x.key).offset || 0)])));
        if (turn !== state.turn) return;
        Object.assign(state, { items: by ? [] : d.findings || [], groups, opened, total: num((g || d).total), facets: d.facets || {}, counts: d.counts || {}, collabs: num(d.collabs) });
        if (!(by ? groups : state.items).length && state.total && state.offset) { goTo(Infinity); return; } // the last page went away
        renderSelects();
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
    for (const g of state.opened.values()) g.offset = 0;
    state.picked.clear();
    return load();
  }
  async function goTo(page) {
    const pages = Math.max(1, Math.ceil(state.total / state.size));
    state.offset = (Math.min(Math.max(1, page), pages) - 1) * state.size;
    state.picked.clear();
    await load();
    byId('fx-results').scrollIntoView({ block: 'nearest' });
  }
  // openGroup shows a page of a group below its line.
  async function openGroup(key, offset = 0) {
    const g = { ...(state.opened.get(key) || {}), offset };
    state.opened.set(key, g);
    renderList();
    try {
      const page = await groupPage(key, offset);
      if (state.opened.get(key) !== g) return; // closed or loaded again meanwhile
      state.opened.set(key, page);
    } catch (e) {
      if (state.opened.get(key) !== g) return;
      state.opened.delete(key);
      toast('error', 'Not loaded', plain(e));
    }
    renderList();
  }

  // ── The lines above the table and the pager ─────────────────────────────
  // filters are the chosen ones: what to call each, and what takes it away.
  function filters() {
    const many = (kind) => state[kind].map((v) => [`${PILLS[kind].name}: ${PILLS[kind].words[v]}`, { [kind]: state[kind].filter((x) => x !== v) }]);
    const hunt = num(/^hunt:(\d+)$/.exec(state.finder)?.[1]);
    return [
      state.severity && [`Severity: ${SEVERITIES[state.severity]}`, { severity: '' }],
      ...many('status'), ...many('report'),
      state.program && [`Program: ${state.program === NO_PROGRAM ? 'None' : programLabel(state)}`, { platform: '', program: '' }],
      state.finder && [`Found by: ${hunt ? huntName(hunt, (state.facets.hunts || []).find((h) => h.id === hunt)?.name) : FINDERS[state.finder] || state.finder.replace(/^reporter:/, '')}`, { finder: '' }],
      // Another page can open the list for one target, and an import for one scan.
      state.target && [state.target, { target: '' }],
      state.scanId && [`Scan ${state.scanId}`, { scanId: '' }],
    ].filter(Boolean);
  }
  function renderBars() {
    const n = (v) => (v === undefined ? '' : ` <span class="fx-n">${num(v).toLocaleString()}</span>`);
    const link = (key, name, count) => `<button type="button" class="fx-link" data-fx-tab="${key}" aria-pressed="${state.tab === key}">${name}${n(count)}</button>`;
    paint(byId('fx-links'), `${state.tab ? link('', 'All findings') : ''}${link('submissions', 'Submissions', state.submissions)}${link('collabs', 'Collabs', state.collabs)}<a class="fx-link" href="/hunts/function/findings/" data-hunt-link>Hunt findings</a>`);
    const picked = isList() ? state.picked.size : 0;
    byId('fx-bar').hidden = byId('fx-filters').hidden = !isList() || picked > 0;
    byId('fx-picked').hidden = !picked;
    const bulk = (kind) => `<select data-fx-bulk="${kind}" aria-label="Set ${PILLS[kind].name.toLowerCase()}"><option value="">Set ${PILLS[kind].name.toLowerCase()}</option>${options(choices(kind))}</select>`;
    paint(byId('fx-picked'), picked ? `<b>${picked} selected</b>${bulk('status')}${bulk('report')}
      <button type="button" class="btn btn-ghost btn-sm" data-fx="delete-picked">Delete</button>
      <button type="button" class="btn btn-ghost btn-sm" data-fx="unpick">Cancel</button>` : '');
    if (document.activeElement !== byId('fx-search')) byId('fx-search').value = state.q;
    paint(byId('fx-severity'), Object.entries({ '': 'All', ...SEVERITIES }).map(([k, l]) => `<button type="button" data-fx-severity="${k}" aria-pressed="${state.severity === k}">${l}</button>`).join(''));
    const box = (attrs, on, name, count) => `<label class="eg-menu-item"><input type="checkbox" ${attrs}${on ? ' checked' : ''}><span>${name}</span>${n(count)}</label>`;
    for (const kind of ['status', 'report']) {
      const { words, field } = PILLS[kind];
      const count = state.counts[field];
      paint(byId(`fx-${kind}-menu`), Object.entries(words).map(([k, l]) => box(`data-fx-only="${kind}" data-value="${k}"`, state[kind].includes(k), l, count && num(count[k]))).join(''));
      byId(`fx-${kind}-n`).textContent = state[kind].length || '';
    }
    paint(byId('fx-columns-menu'), `${Object.keys(WIDTHS).map((k) => box(`data-fx-column="${k}"`, !state.hidden.has(k), COLUMNS[k])).join('')}<button type="button" class="eg-menu-reset" data-fx="reset-columns">Reset</button>`);
    byId('fx-group').value = state.group;
    paint(byId('fx-tags'), filters().map(([name], i) => `<button type="button" class="tri-chip" data-fx-untag="${i}" title="Remove the filter"><span dir="auto">${esc(name)}</span>${icon('close', 12)}</button>`).join('')
      + (filters().length > 1 ? '<button type="button" class="tri-link" data-fx="clear">Clear</button>' : ''));
    byId('fx-pager').hidden = !isList() || !state.total;
    paint(byId('fx-pager'), pagerHTML(state));
  }
  // The programs and hunts there are, in their filters.
  function renderSelects() {
    const known = state.facets.programs || [];
    const cur = programKey(state);
    const missing = cur && cur !== NO_PROGRAM && !known.some((p) => programKey(p) === cur) ? [state] : [];
    byId('fx-program').innerHTML = `<option value="">All programs</option>${state.facets.no_program ? `<option value="${NO_PROGRAM}">No program</option>` : ''}${[...missing, ...known].map((p) => `<option value="${esc(programKey(p))}">${esc(programLabel(p))}</option>`).join('')}`;
    byId('fx-program').value = cur;
    byId('fx-programs').innerHTML = known.map((p) => `<option value="${esc(programLabel(p))}"></option>`).join('');
    const hunts = Object.fromEntries((state.facets.hunts || []).map((h) => [`hunt:${num(h.id)}`, huntName(h.id, h.name)]));
    if (/^hunt:/.test(state.finder) && !has(hunts, state.finder)) hunts[state.finder] = huntName(state.finder.slice(5));
    const people = Object.fromEntries((state.facets.reporters || []).map((p) => [`reporter:${p.name}`, p.name]));
    if (/^reporter:/.test(state.finder) && !has(people, state.finder)) people[state.finder] = state.finder.slice(9);
    const { hunts: all, ...others } = FINDERS;
    byId('fx-finder').innerHTML = `<option value="">Found by anyone</option><option value="hunts">${all}</option>${Object.keys(hunts).length ? `<optgroup label="One hunt">${options(hunts)}</optgroup>` : ''}${Object.keys(people).length ? `<optgroup label="One person">${options(people)}</optgroup>` : ''}${options(others)}`;
    byId('fx-finder').value = state.finder;
  }
  // Pages: first, last, and two on either side of the current one. of is the whole list, or
  // one group and its place in the list of groups.
  function pagerHTML({ total, offset }, of = '') {
    const { size } = state;
    const pages = Math.max(1, Math.ceil(total / size));
    const cur = Math.floor(offset / size) + 1;
    const button = (page, name, attrs = '') => `<button type="button" class="btn btn-ghost fx-pg" data-fx-page="${page}" data-fx-of="${of}"${attrs}>${name}</button>`;
    let nums = '';
    for (let p = 1; p <= pages; p++) {
      if (p === 1 || p === pages || Math.abs(p - cur) <= 2) nums += button(p, p, p === cur ? ' aria-current="page" disabled' : '');
      else if (p === 2 || p === pages - 1) nums += '<span class="fx-pg-gap">…</span>';
    }
    const what = of === '' && state.group ? (total === 1 ? ' group' : ' groups') : '';
    return `<span class="fx-pagecount">${total ? offset + 1 : 0}–${Math.min(offset + size, total)} of ${total.toLocaleString()}${what}</span>
      ${pages > 1 ? `<nav class="fx-pages" aria-label="Pages">${button(cur - 1, '‹', cur <= 1 ? ' aria-label="Previous" disabled' : ' aria-label="Previous"')}${nums}${button(cur + 1, '›', cur >= pages ? ' aria-label="Next" disabled' : ' aria-label="Next"')}</nav>` : ''}
      ${of === '' ? `<label class="fx-pagesize">Per page <select data-fx-size>${PAGE_SIZES.map((n) => `<option${n === size ? ' selected' : ''}>${n}</option>`).join('')}</select></label>` : ''}`;
  }

  // ── The table ───────────────────────────────────────────────────────────
  function renderList() {
    if (state.tab === 'submissions' || state.cell) return; // a cell that is being typed in is drawn when that ends
    paint(byId('fx-results'), state.tab === 'collabs' ? collabsHTML()
      : !(state.group ? state.groups : state.items).length ? say(emptyText())
        : state.group ? state.groups.map(groupHTML).join('') : tableHTML(state.items));
  }
  function emptyText() {
    if (state.q || filters().length) return 'No finding matches. <button type="button" class="tri-link" data-fx="clear">Clear filters</button>';
    return 'No findings yet. Finished scans and hunts bring them, or add one yourself.';
  }
  const rows = () => (state.group ? [...state.opened.values()].flatMap((g) => g.items || []) : state.items);
  // One line for a group, and its findings below when it is open.
  function groupHTML(g, i) {
    const by = state.group;
    const [none, name] = {
      hunt: ['Not from a hunt', huntName(g.key, g.name)], program: ['No program', programLabel({ platform: g.platform, program: g.name })], host: ['No host', g.key],
      severity: ['Not set', SEVERITIES[g.key]], status: ['', STATUSES[g.key]], report: ['', REPORTS[g.key]],
    }[by];
    const open = state.opened.get(g.key);
    const counts = Object.keys(SEVERITIES).filter((s) => num(g.severities && g.severities[s]))
      .map((s) => `<span class="tri-pill fx-pill" data-sev="${s}">${num(g.severities[s]).toLocaleString()} ${SEVERITIES[s]}</span>`).join('');
    return `<section class="fx-group"><button type="button" class="fx-group-head" data-fx-group="${i}" aria-expanded="${!!open}">
        <span class="fx-chevron" aria-hidden="true">›</span><b dir="auto">${esc(g.key === '' ? none : name)}</b><span class="fx-n">${num(g.count).toLocaleString()}</span>
        <span class="fx-group-sev">${by === 'severity' ? '' : counts}</span><span class="fx-n" title="${esc(fullTime(g.last))}">${esc(when(g.last))}</span></button>
      ${!open ? '' : open.items ? `${tableHTML(open.items, i)}${open.total > state.size ? `<div class="fx-pager">${pagerHTML(open, i)}</div>` : ''}` : '<p class="tk-muted">Loading…</p>'}</section>`;
  }
  const shown = () => Object.keys(COLUMNS).filter((k) => !state.hidden.has(k));
  const widthOf = (key) => state.widths[key] || WIDTHS[key];
  // The finding takes what the others leave, until its own width is set: then the last
  // column, which is empty, does.
  const colStyle = (key) => (widthOf(key) ? ` style="width:${widthOf(key)}px"` : '');
  const tableWidth = () => shown().reduce((sum, k) => sum + (widthOf(k) || 240), 40);
  function tableHTML(items, of = '') {
    const desc = state.sort.startsWith('-');
    const rest = state.widths.title ? 1 : 0;
    const head = shown().map((key) => {
      const on = state.sort.replace('-', '') === key;
      const grip = `<span class="fx-grip" data-fx-grip="${key}" title="Drag to change the width"></span>`;
      if (NO_SORT.includes(key)) return `<th scope="col" class="eg-th fx-c-${key}" title="${COLUMNS[key]}">${key === 'comments' ? `<span role="img" aria-label="Comments">${icon('comment', 13)}</span>` : COLUMNS[key]}${grip}</th>`;
      return `<th scope="col" class="eg-th fx-c-${key}" aria-sort="${on ? (desc ? 'descending' : 'ascending') : 'none'}"><button type="button" data-fx-sort="${key}">${COLUMNS[key]}${on ? `<span class="eg-sortmark">${desc ? '↓' : '↑'}</span>` : ''}</button>${grip}</th>`;
    }).join('');
    const check = (attrs, on, name) => `<label><input type="checkbox" ${attrs}${on ? ' checked' : ''} aria-label="${name}"></label>`;
    const row = (f) => `<tr class="eg-tr${isOpen(f.id) ? ' open' : ''}" data-fx-row="${num(f.id)}">
        <td class="fx-c-check">${check(`data-fx-check="${num(f.id)}"`, state.picked.has(f.id), 'Select')}</td>${shown().map((k) => CELLS[k](f)).join('')}${rest ? '<td></td>' : ''}</tr>`;
    return `<div class="eg-scroll"><table class="eg-tbl fx-tbl fx-list" style="min-width:${tableWidth()}px"><colgroup><col style="width:40px">${shown().map((k) => `<col data-fx-col="${k}"${colStyle(k)}>`).join('')}${rest ? '<col>' : ''}</colgroup>
      <thead><tr><th class="eg-th fx-c-check">${check(`data-fx-check="all" data-fx-of="${of}"`, items.every((f) => state.picked.has(f.id)), 'Select all')}</th>${head}${rest ? '<th class="eg-th" aria-hidden="true"></th>' : ''}</tr></thead>
      <tbody>${items.map(row).join('')}</tbody></table></div>`;
  }
  const CELLS = {
    severity: (f) => `<td class="fx-c-severity">${pill('severity', f)}</td>`,
    title: titleCell,
    host: (f) => `<td class="fx-c-host" data-fx-box="host">${boxHTML(f, 'host')}</td>`,
    status: (f) => `<td class="fx-c-status">${pill('status', f)}</td>`,
    report: (f) => `<td class="fx-c-report" data-fx-box="report_ref">${boxHTML(f, 'report_ref')}</td>`,
    program: (f) => `<td class="fx-c-program" data-fx-box="program">${boxHTML(f, 'program')}</td>`,
    mates: (f) => {
      const names = sharedWith(f).map((p) => p.name).join(', ');
      const all = sharedWith(f).map(mateName).join(', ');
      return `<td class="fx-c-mates"><button type="button" class="fx-edit" data-fx-share="${num(f.id)}" title="${esc(all || 'Add a collaborator')}" aria-label="${esc(all ? `Shared with ${all}` : 'Add a collaborator')}">${names ? `<span dir="auto">${esc(names)}</span>` : icon('plus', 13)}</button></td>`;
    },
    comments: (f) => {
      const n = num(f.comments);
      const name = n ? `${n} comment${n === 1 ? '' : 's'}` : 'Write a comment';
      return `<td class="fx-c-comments"><button type="button" class="fx-edit" data-fx-comments="${num(f.id)}" title="${name}" aria-label="${name}">${n ? `<span>${n}</span>` : icon('plus', 13)}</button></td>`;
    },
    finder: (f) => `<td class="fx-c-finder">${finder(f)}</td>`,
    added: (f) => `<td class="fx-c-added" title="${esc(fullTime(f.first_seen))}">${esc(when(f.first_seen))}</td>`,
  };
  function titleCell(f) {
    const proof = f.module === 'hunt' && { verified: '<span class="fx-proof ok">Verified</span>', not_verified: '<span class="fx-proof">Not verified</span>' }[f.hunt_check];
    return `<th scope="row" class="fx-c-title"><span class="fx-line"><button type="button" class="fx-id" data-fx-copy="${num(f.id)}" title="Copy the ID">#${num(f.id)}</button><a class="fx-open eg-title" href="/findings/${num(f.id)}" data-fx-open="${num(f.id)}" title="${esc(f.title)}" dir="auto">${esc(f.title)}</a></span>
      ${proof || f.short ? `<span class="fx-line fx-short">${proof || ''}<span dir="auto">${esc(f.short)}</span></span>` : ''}</th>`;
  }
  // boxHTML is what a cell that can be typed in shows: the report's has its pill and link
  // too, the program's the way to its page.
  function boxHTML(f, key) {
    const text = editable(f, key);
    if (key === 'host' || typing(f, key)) return text;
    if (key === 'program') return `<span class="fx-pair">${text}${pageLink(f.program_url, 'Open the program')}</span>`;
    const name = f.report_ref ? 'Change the report link' : 'Add the report link';
    return `<span class="fx-pair">${pill('report', f)}${refLink(f)}<button type="button" class="tk-icon-btn fx-setref" data-fx-edit="report_ref" data-id="${num(f.id)}" title="${name}" aria-label="${name}">${icon('link', 13)}</button></span>`;
  }
  const typing = (f, key) => !!state.cell && state.cell.id === f.id && state.cell.key === key;
  // The cells for text: a click turns them into a box to type in.
  function editable(f, key) {
    const text = fieldText(f, key);
    if (typing(f, key)) {
      const more = { program: ' placeholder="h1 acme" list="fx-programs"', report_ref: ' placeholder="https://"' }[key] || '';
      return `<input class="eg-cellin" data-fx-cell="${key}" data-id="${num(f.id)}" value="${esc(text)}" aria-label="${COLUMNS[key] || 'Report link'}" autocomplete="off" spellcheck="false"${more}>`;
    }
    return `<button type="button" class="fx-edit" data-fx-edit="${key}" data-id="${num(f.id)}" title="${esc(text)}" aria-label="${COLUMNS[key]}: ${esc(text || 'not set')}">${text ? `<span class="${key === 'host' ? 'fx-chip' : ''}">${esc(text)}</span>` : ''}</button>`;
  }
  function drawCell({ id, key }) {
    const f = rows().find((x) => x.id === id);
    const box = byId('fx-results').querySelector(`[data-fx-row="${id}"] [data-fx-box="${key}"]`);
    if (f && box) box.innerHTML = boxHTML(f, key);
    return box;
  }
  function editCell(id, key) {
    if (state.cell) endCell();
    state.cell = { id, key };
    const input = drawCell(state.cell)?.querySelector('input');
    if (input) { input.focus(); input.select?.(); } else state.cell = null;
  }
  // endCell puts the text back. With what was typed it saves that; until the server has
  // answered only this cell is drawn anew, so a click on its way to another one arrives.
  async function endCell(typed) {
    const { cell } = state;
    state.cell = null;
    const f = rows().find((x) => x.id === cell.id);
    const text = typed === undefined ? '' : tidy(typed);
    if (!f || typed === undefined || text === fieldText(f, cell.key)) { drawCell(cell); return; }
    const change = fieldChange(f, cell.key, text);
    keep({ ...f, ...change });
    drawCell(cell);
    if (!await save(cell.id, change, () => drawCell(cell))) {
      keep({ ...f });
      drawCell(cell);
    }
  }
  // The edge of a head changes the width of its column.
  function onGrip(e) {
    const grip = e.target.closest('[data-fx-grip]');
    if (!grip) return;
    e.preventDefault();
    const key = grip.dataset.fxGrip;
    const from = e.clientX;
    const was = grip.closest('th').offsetWidth;
    const move = (m) => {
      const first = !state.widths.title && key === 'title';
      state.widths[key] = Math.round(Math.min(1200, Math.max(60, was + m.clientX - from)));
      if (first) { renderList(); return; }
      for (const t of byId('fx-results').querySelectorAll('table')) {
        t.style.minWidth = `${tableWidth()}px`;
        for (const c of t.querySelectorAll(`[data-fx-col="${key}"]`)) c.style.width = `${state.widths[key]}px`;
      }
    };
    const end = () => {
      for (const [type, fn] of [['pointermove', move], ['pointerup', end], ['pointercancel', end]]) document.removeEventListener(type, fn);
      keepLook();
    };
    for (const [type, fn] of [['pointermove', move], ['pointerup', end], ['pointercancel', end]]) document.addEventListener(type, fn);
  }

  // ── Changing findings ───────────────────────────────────────────────────
  // keep puts a changed finding into the list and the open panel. An answer that comes
  // without the collab part leaves the one we have.
  function keep(f) {
    const put = (x) => (x.id === f.id ? { ...f, collab: f.collab || x.collab } : x);
    state.items = state.items.map(put);
    for (const g of state.opened.values()) if (g.items) g.items = g.items.map(put);
    if (isOpen(f.id)) state.open = put(state.open);
  }
  // Changes go out one after the other: of two quick ones the last one stays.
  let lastChange = Promise.resolve();
  const inTurn = (change) => (...args) => {
    const run = () => change(...args);
    lastChange = lastChange.then(run, run);
    return lastChange;
  };
  const save = inTurn(async (id, body, draw = renderList) => {
    try {
      keep((await window.apiPatch(`/api/findings/${id}`, body)).finding);
      if (isOpen(id)) flashSaved();
      if (byId('fx-results').classList.contains('fx-busy')) load(); // the list on its way was read before this change
      return true;
    } catch (e) {
      toast('error', 'Not saved', plain(e));
      return false;
    } finally {
      draw();
      renderPills();
    }
  });
  // setPill changes one of the three pills of one or many findings.
  const setPill = inTurn(async (ids, kind, value) => {
    const { name, words, field } = PILLS[kind];
    const refused = [];
    const queue = [...ids];
    await Promise.all(Array.from({ length: 5 }, async () => {
      while (queue.length) {
        try { keep((await window.apiPatch(`/api/findings/${queue.shift()}`, { [field]: value })).finding); } catch (e) { refused.push(plain(e)); }
      }
    }));
    const done = ids.length - refused.length;
    if (done && ids.some(isOpen)) flashSaved();
    if (ids.length > 1 && done) toast('success', `${name} of ${done} findings: ${words[value]}`);
    if (refused.length) toast('error', ids.length > 1 ? `${refused.length} not changed` : 'Not changed', refused[0]);
    state.picked.clear();
    renderList();
    renderPills();
    load(); // the filters count anew, and the row may not belong to this list any more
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

  // copy gives a finding to an agent, which wants the bare number, or to somebody else, who
  // wants the address. A browser that refuses shows the text to copy it by hand.
  async function copy(text) {
    try {
      await window.copyToClipboard(text);
      toast('success', 'Copied', text);
    } catch { window.uiPrompt('Copy this', { label: '', okLabel: 'Done', value: text }); }
  }

  async function openDetail(id) {
    id = num(id);
    state.wanted = id;
    try {
      const { finding } = await window.apiFetch(`/api/findings/${id}`);
      if (state.wanted !== id) return; // another one was opened, or the panel closed
      Object.assign(state, { open: finding, told: false });
    } catch (e) {
      if (state.wanted !== id) return;
      if (/^Session expired/.test(e.message)) return; // the sign-in page is up, and leads back to this address
      toast('error', 'Finding not opened', e.status === 404 ? 'It does not exist any more, or only admins can see it.' : plain(e));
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
    followReport();
  }
  // closeDetail goes back to the list's address, and that loads the list anew.
  function closeDetail() {
    dropPanel();
    if (history.state && history.state.fx) { history.back(); return; }
    history.replaceState(null, '', address());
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

  // Who sent the report and who else is on it.
  function matesHTML(f) {
    const people = (label, list) => (list.length ? `<div><span>${label}</span><span class="fx-names">${list.map((p) => `<span class="eg-tag" dir="auto">${esc(mateName(p))}</span>`).join('')}</span></div>` : '');
    const { reporter } = f.collab || {};
    return people('Found by', reporter ? [mates(f).find((p) => p.name.toLowerCase() === reporter.toLowerCase()) || { name: reporter }] : []) + people('Shared with', sharedWith(f));
  }

  function panelHTML(f) {
    const item = (act, name) => `<button type="button" class="eg-menu-item" data-fx="${act}">${name}</button>`;
    const field = (key, name, hint, attrs = '') => `<label><span>${name}</span><input class="eg-cellin" data-fx-field="${key}" value="${esc(fieldText(f, key))}" placeholder="${hint}" autocomplete="off" spellcheck="false" ${attrs}></label>`;
    return `<div class="tk-backdrop" data-fx="close"></div>
      <aside class="tk-drawer fx-panel" id="fx-panel" role="dialog" aria-modal="true" aria-label="Finding" tabindex="-1">
        <header class="fx-panel-head">
          <span class="tk-saved" id="fx-saved" role="status"></span>
          <button type="button" class="btn btn-ghost btn-sm" data-fx="discord">Send to Discord</button>
          <details class="eg-menu-wrap"><summary class="tk-icon-btn" aria-label="More">${icon('more', 16)}</summary>
            <div class="eg-menu">${item('copy-link', 'Copy link')}${item('copy-id', 'Copy ID')}${huntPath(f) ? item('hunt', 'Open in hunt') : f.scan_id ? item('scan', 'Open scan') : ''}${item('share', 'Share with a collaborator')}${item('delete', 'Delete')}</div></details>
          <button type="button" class="tk-icon-btn" data-fx="close" aria-label="Close">${icon('close', 16)}</button>
        </header>
        <textarea class="fx-title" id="fx-title" data-fx-field="title" rows="1" maxlength="300" dir="auto" aria-label="Title">${esc(f.title)}</textarea>
        <div class="fx-fields">
          <div><span>Status</span><span id="fx-p-status">${pill('status', f)}</span></div>
          <div><span>Report</span><span id="fx-p-report">${pill('report', f)}</span></div>
          <div><span>Severity</span><span id="fx-p-severity">${pill('severity', f)}</span></div>
          <div class="fx-ref">${field('program', 'Program', 'h1 acme', 'list="fx-programs"')}<span id="fx-program-open">${pageLink(f.program_url, 'Open the program')}</span></div>
          ${field('host', 'Host', 'app.example.com')}
          <div class="fx-ref">${field('report_ref', 'Report link', 'https://')}<span id="fx-ref-open">${refLink(f)}</span></div>
          <div class="fx-with" id="fx-p-mates">${matesHTML(f)}</div>
        </div>
        <div id="fx-decoy">${decoyHTML(f)}</div>
        <section class="tk-section" id="fx-report">${drawReport(f)}</section>
        <section class="tk-section"><h3>Comments</h3>
          <div class="tk-timeline" id="fx-comments"><span class="t-shimmer" data-text="Loading…">Loading…</span></div>
          <form class="tk-note-form" id="fx-comment-form">
            <textarea class="premium-input" id="fx-comment" rows="2" maxlength="8000" dir="auto" placeholder="Write a comment" aria-label="Comment">${esc(drafts.get(`comment ${f.id}`))}</textarea>
            <button type="submit" class="btn btn-secondary btn-sm">Comment</button>
          </form>
        </section>
      </aside>`;
  }
  // decoyHTML says over a report that the hunt doubts its own proof, until a person sets the
  // status. Without a report the notes are shown, and they say it.
  function decoyHTML(f) {
    const { provider, reason } = f.ai || {};
    return f.report_md && !f.bug_status_set && provider === 'autoar-hunt' && /\bdecoy\b/.test(reason) ? `<p class="fx-ready">${esc(reason)}</p>` : '';
  }
  const pageLink = (url, name) => (webLink(url) ? `<a class="tk-icon-btn" href="${esc(webLink(url))}" target="_blank" rel="noopener noreferrer" title="${name}" aria-label="${name}">${icon('external', 14)}</a>` : '');
  const refLink = (f) => pageLink(f.report_ref, 'Open the report');
  function renderPills() {
    if (!state.open || !byId('fx-panel')) return;
    for (const kind of Object.keys(PILLS)) paint(byId(`fx-p-${kind}`), pill(kind, state.open));
    paint(byId('fx-decoy'), decoyHTML(state.open));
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
  const tidy = (text) => text.split(/\s+/).filter(Boolean).join(' ');
  const fieldChange = (f, key, text) => (key === 'program' ? programOf(text, f.platform) : { [key]: key === 'host' ? hostOf(text) : text });
  async function saveField(input) {
    const f = state.open;
    const key = input.dataset.fxField;
    const typed = input.value;
    const text = tidy(typed);
    if (text !== fieldText(f, key) && (text || key !== 'title')) {
      await save(f.id, fieldChange(f, key, text));
      if (!isOpen(f.id) || input.value !== typed) return; // closed, or typed on: that is saved next
    }
    input.value = fieldText(state.open, key); // as it is stored now: a refused text goes away
    if (key === 'title') grow(input);
    if (key === 'report_ref') byId('fx-ref-open').innerHTML = refLink(state.open);
    if (key === 'program') byId('fx-program-open').innerHTML = pageLink(state.open.program_url, 'Open the program');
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
    if (draft !== undefined) {
      return `${head(button('cancel', 'Cancel') + button('save', 'Save', 'primary'))}
        <textarea class="premium-input fx-editor" id="fx-editor" dir="auto" spellcheck="false" aria-label="Report in Markdown">${esc(draft)}</textarea>`;
    }
    if (f.report_md) return `${head(button('copy', copyName(f), 'primary') + button('edit', 'Edit'))}${readyHTML(f)}<div class="fx-md" dir="auto">${markdown(f.report_md)}</div>`;
    const { text, request, response } = found(f);
    const raw = (name, body) => (body ? `<h5>${name}</h5><pre>${esc(body)}</pre>` : '');
    const busy = f.writeup && f.writeup.state;
    return `${head(button('edit', 'Edit') + (busy || f.module === 'platform-report' ? '' : button('write', 'Write report', 'primary')))}${readyHTML(f)}
      <div class="fx-md" dir="auto">${markdown(text)}${raw('Request', request)}${raw('Response', response)}${text || request || response ? '' : '<p class="tk-muted">Nothing is written down yet.</p>'}</div>`;
  }
  const copyName = (f) => (f.platform && f.platform !== 'other' && has(PLATFORMS, f.platform) ? `Copy for ${PLATFORMS[f.platform]}` : 'Copy report');
  const refName = (ref) => String(ref || '').replace(/^(h1|bc|ywh|it) (?=\S)/, (_, p) => `${PLATFORMS[p]} #`);
  // readyHTML is one line over the report: whether it can be sent, and opened, what is missing.
  function readyHTML(f) {
    const w = f.writeup;
    if (!w) return '';
    if (w.state) return `<p class="fx-ready tk-muted" role="status">${w.ask === 'check' ? 'Checking the report…' : 'Writing the report…'}</p>`;
    if (!f.report_md) return w.problem ? `<p class="fx-ready tk-muted">Not written: ${esc(w.problem)}</p>` : '';
    const list = (v) => (Array.isArray(v) ? v : []);
    const same = w.duplicates && w.duplicates.same;
    const must = [...list(w.critical), ...list(w.major)];
    const never = /^DO NOT/.test(w.verdict); // another text does not change that
    const [tone, says] = w.ready ? ['ok', 'Ready to submit']
      : same ? ['bad', `Same bug as ${refName(same.ref)}`]
        : !w.checked ? ['', 'Not checked yet']
          : never ? ['bad', 'Do not submit']
            : ['warn', must.length ? `${must.length} ${must.length > 1 ? 'things' : 'thing'} to fix` : 'Not ready'];
    const item = (i) => `<li>${inline(String(i.issue || ''))}${i.fix && i.fix !== i.issue ? ` <span>${inline(String(i.fix))}</span>` : ''}</li>`;
    const part = (name, items) => (items.length ? `<h5>${name}</h5><ul>${items.join('')}</ul>` : '');
    const near = (r) => {
      const href = num(r.finding) ? `/findings/${num(r.finding)}` : webLink(r.url);
      const name = esc([refName(r.ref), r.title].filter(Boolean).join(': '));
      return `<li>${href ? `<a href="${esc(href)}" target="_blank" rel="noopener noreferrer">${name}</a>` : name}${r.state ? ` <span>${esc(r.state)}</span>` : ''}${r.why ? ` <span>${esc(r.why)}</span>` : ''}</li>`;
    };
    const act = (name, act) => `<button type="button" class="btn btn-ghost btn-sm" data-fx="${act}">${name}</button>`;
    const body = [
      w.problem ? `<p>${esc(w.problem)}</p>` : '',
      part('For you to do', must.filter((i) => i.by === 'operator').map(item)),
      part('To fix in the text', must.filter((i) => i.by !== 'operator').map(item)),
      part('Small things', list(w.minor).map(item)),
      part('Changed on the finding', list(w.changed).map((c) => `<li>${esc(c)}</li>`)),
      part(same ? 'The same bug' : 'Similar reports', (same ? [same] : list(w.duplicates && w.duplicates.near).slice(0, 5)).map(near)),
      w.secrets ? '<p>Only admins see the passwords and tokens in this report.</p>' : '',
      `<div class="fx-ready-acts">${w.own || same || never ? act(w.checked ? 'Check again' : 'Check it', 'check') : act(w.checked ? 'Fix and check again' : 'Write in full and check', 'write')}${w.own ? act('Rewrite it', 'rewrite') : ''}</div>`,
    ].join('');
    return `<details class="fx-ready"${state.told ? ' open' : ''}><summary data-tone="${tone}">${esc(says)}</summary><div>${body}</div></details>`;
  }
  function renderReport() {
    if (!state.open) return;
    state.told = !!byId('fx-report').querySelector('details.fx-ready')?.open; // stays open when it is drawn again
    paint(byId('fx-report'), drawReport(state.open));
  }
  // drawReport remembers what is on the page: the same again is not put there twice.
  const drawReport = (f) => (state.drawn = reportHTML(f));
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
    if (isOpen(f.id)) { renderReport(); followReport(); }
  }
  // The server writes and checks reports one after the other: ask and look again.
  async function askReport(action) {
    const { id } = state.open;
    try {
      const { writeup } = await window.apiPost(`/api/findings/${id}/report`, { action });
      if (!isOpen(id)) return;
      state.open.writeup = writeup;
      renderReport();
      followReport();
    } catch (e) { toast('error', action === 'check' ? 'Not checked' : 'No report written', plain(e)); }
  }
  async function rewriteReport() {
    if (await window.uiConfirm('Write this report again?\nYour own text is replaced.')) await askReport('rewrite');
  }
  // followReport asks for the open finding until its report is done.
  function followReport() {
    clearTimeout(state.followTimer);
    const f = state.open;
    if (!f || !f.writeup || !f.writeup.state) return;
    state.followTimer = setTimeout(async () => {
      if (!isOpen(f.id) || !byId('fx-panel')) return;
      try {
        const { finding } = await window.apiFetch(`/api/findings/${f.id}`);
        if (!isOpen(f.id)) return;
        keep(finding);
        // Drawing the same again would drop what is marked and how far a request is scrolled.
        if (!drafts.has(`report ${f.id}`) && reportHTML(state.open) !== state.drawn) renderReport();
        if (!finding.writeup || !finding.writeup.state) {
          renderPills();
          renderList();
          const title = byId('fx-title');
          if (document.activeElement !== title) { title.value = finding.title; grow(title); } // the report may have a better one
        }
      } catch { /* the next look may work */ }
      if (isOpen(f.id)) followReport();
    }, 4000);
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
      filter({ ...NO_FILTER, tab: '', sort: '-added' });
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
    const form = dialog('Bulk add', `<p class="fx-help">Paste your write-ups in Markdown, one finding under each heading: the text becomes its report. A JSON list of findings works too, and so do links of reports, one per line: AutoAR fills those in from the platform.</p>
      <label class="ff-field ff-wide"><textarea name="text" rows="12" required spellcheck="false" aria-label="Write-ups" placeholder="# Stored XSS in the guest portal&#10;Host: app.example.com&#10;Program: h1 acme&#10;Severity: high&#10;Report: https://hackerone.com/reports/1&#10;&#10;## Steps to reproduce&#10;1. …"></textarea></label>
      ${input('program', 'Program, where none is named', 'placeholder="h1 acme" list="fx-programs" spellcheck="false"')}
      <label class="ff-field"><span>Status</span><select name="status"><option value="discovered">Pending</option><option value="drafted" selected>Confirmed</option><option value="submitted">Submitted</option></select></label>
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
  function share({ id, collab }) {
    const row = (p) => `<div class="fx-mate"><input name="name" value="${esc(p.name)}" maxlength="60" placeholder="Name" aria-label="Name" autocomplete="off"><input name="split" type="number" min="0" max="100" step="any" value="${num(p.split) || ''}" placeholder="0" aria-label="Share in percent"><span>%</span></div>`;
    dialog('Share with a collaborator', `<div class="ff-field ff-wide"><span>Who works on it with you, and their share of the bounty</span>${[...((collab && collab.collaborators) || []), {}].map(row).join('')}</div>`, 'Save', async (v, data) => {
      const splits = data.getAll('split');
      const collaborators = data.getAll('name').map((name, i) => ({ name: name.trim(), split: num(splits[i]) })).filter((p) => p.name);
      const res = await window.apiPost(`/api/findings/${id}/collab`, { collaborators });
      if (isOpen(id)) {
        state.open.collab = res.collab;
        paint(byId('fx-p-mates'), matesHTML(state.open));
      }
      toast('success', 'Saved');
      load();
    });
  }
  async function syncReports(button) {
    button.disabled = true;
    try {
      await window.apiPost('/api/submissions/sync', {});
      toast('info', 'Reading your reports', 'New ones appear here in a few minutes. This also happens by itself every 15 minutes.');
      filter({ ...NO_FILTER, tab: '', ...STAGES.reported });
    } catch (e) { toast('error', 'Reports not synced', plain(e)); }
    button.disabled = false;
  }

  // ── Collabs ─────────────────────────────────────────────────────────────
  // The findings shared with somebody: with whom, at what share, and where the
  // report stands. Bounty amounts stay on the Money page.
  function collabsHTML() {
    const all = state.shared.findings || [];
    if (!all.length) return say('No shared findings yet. Open one and share it from its menu.');
    const everyone = (state.shared.people || []).filter((p) => p.name !== 'You');
    const same = (p) => p.name.toLowerCase() === state.mate.toLowerCase();
    if (!everyone.some(same)) state.mate = '';
    const row = (f) => {
      const { platform_status: answer = '', updated_at: updated } = f.collab || {};
      const mine = 100 - mates(f).reduce((sum, p) => sum + num(p.split), 0);
      return `<tr class="eg-tr" data-fx-row="${num(f.id)}">
        ${titleCell(f)}<td class="fx-c-program" title="${esc([PLATFORMS[f.platform], f.program].filter(Boolean).join(' · '))}">${esc(programLabel(f))}</td>
        <td class="fx-c-status"><label class="eg-schip" data-s="${(ANSWERS[answer] || ['', 'none'])[1]}"><select data-fx-answer="${num(f.id)}" aria-label="Platform status"><option value="">Not reported</option>${options(Object.fromEntries(Object.entries(ANSWERS).map(([k, [name]]) => [k, name])), answer)}</select></label></td>
        <td class="fx-c-with">${mates(f).map((p) => `<span class="eg-tag" dir="auto">${esc(mateName(p))}</span>`).join('')}</td>
        <td class="fx-c-share">${Math.max(0, Math.round(mine * 100) / 100)}%</td>
        <td class="fx-c-added" title="${esc(fullTime(updated))}">${esc(when(updated))}</td>
      </tr>`;
    };
    const head = { title: 'Finding', program: 'Program', status: 'Platform status', with: 'Shared with', share: 'Your share', added: 'Updated' };
    return `<div class="eg-toolbar"><select data-fx-mate aria-label="Collaborator"><option value="">Everyone</option>${everyone.map((p) => `<option value="${esc(p.name)}"${same(p) ? ' selected' : ''}>${esc(p.name)} (${num(p.findings)})</option>`).join('')}</select></div>
      <table class="eg-tbl fx-tbl"><thead><tr>${Object.entries(head).map(([key, name]) => `<th scope="col" class="eg-th fx-c-${key}">${name}</th>`).join('')}</tr></thead>
      <tbody>${all.filter((f) => !state.mate || mates(f).some(same)).map(row).join('')}</tbody></table>`;
  }
  const saveAnswer = inTurn(async (id, answer) => {
    try { await window.apiPost(`/api/findings/${id}/collab`, { platform_status: answer }); } catch (e) { toast('error', 'Not saved', plain(e)); }
    load();
  });

  // ── Clicks, changes and keys ────────────────────────────────────────────
  const ACTIONS = {
    retry: load,
    clear: () => filter(NO_FILTER),
    'reset-columns': () => { Object.assign(state, { hidden: new Set(), widths: {} }); keepLook(); renderBars(); renderList(); },
    add: addFinding, import: importScan, bulk: bulkAdd, sync: syncReports,
    unpick: () => { state.picked.clear(); renderBars(); renderList(); },
    'delete-picked': () => remove([...state.picked]),
    close: closeDetail,
    'copy-link': () => copy(`${location.origin}/findings/${state.open.id}`),
    'copy-id': () => copy(String(state.open.id)),
    discord: sendToDiscord,
    hunt: () => window.HuntEnginePage.open(huntPath(state.open)),
    scan: () => window.openScanResultsPage(state.open.scan_id),
    share: () => share(state.open),
    delete: () => remove([state.open.id]),
    write: () => askReport('write'), check: () => askReport('check'), rewrite: rewriteReport, edit: editReport, save: saveReport, cancel: endEdit,
    copy: () => window.copyToClipboard(state.open.report_md).then(() => toast('success', 'Copied'), () => toast('error', 'Not copied')),
  };
  function onClick(e) {
    const hit = (attr) => e.target.closest(`[data-fx${attr}]`);
    let el;
    if ((el = hit(''))) ACTIONS[el.dataset.fx](el);
    else if ((el = hit('-tab'))) filter({ tab: el.dataset.fxTab });
    else if ((el = hit('-copy'))) copy(el.dataset.fxCopy);
    else if ((el = hit('-untag'))) filter(filters()[num(el.dataset.fxUntag)][1]);
    else if ((el = hit('-severity'))) filter({ severity: el.dataset.fxSeverity });
    else if ((el = hit('-group'))) {
      const { key } = state.groups[num(el.dataset.fxGroup)];
      if (state.opened.delete(key)) { state.picked.clear(); renderBars(); renderList(); } else openGroup(key);
    } else if ((el = hit('-page'))) {
      const { fxPage: page, fxOf: of } = el.dataset;
      if (of === '') goTo(num(page));
      else openGroup(state.groups[num(of)].key, (num(page) - 1) * state.size);
    } else if ((el = hit('-edit'))) editCell(num(el.dataset.id), el.dataset.fxEdit);
    else if ((el = hit('-share'))) share(rows().find((f) => f.id === num(el.dataset.fxShare)));
    else if ((el = hit('-comments'))) openDetail(el.dataset.fxComments).then(() => byId('fx-comment')?.focus());
    else if ((el = hit('-hunt')) || (el = hit('-scan'))) {
      if (e.metaKey || e.ctrlKey || e.shiftKey) return; // a new tab
      e.preventDefault();
      if (el.dataset.fxHunt) window.HuntEnginePage.open(`/function/tasks/detail/?id=${num(el.dataset.fxHunt)}`);
      else window.openScanResultsPage(el.dataset.fxScan);
    }
    else if ((el = hit('-uncomment'))) removeComment(num(el.dataset.fxUncomment));
    else if ((el = hit('-sort'))) {
      // The worst and the newest first, everything else from A to Z; a second click turns it round.
      const key = el.dataset.fxSort;
      const first = ['severity', 'added'].includes(key) ? `-${key}` : key;
      state.sort = state.sort !== first ? first : first === key ? `-${key}` : key;
      keepLook();
      filter({});
    } else if ((el = hit('-row')) && !e.target.closest('input, select, label, button, a:not([data-fx-open])')) {
      if (hit('-open') && (e.metaKey || e.ctrlKey || e.shiftKey)) return; // a new tab
      e.preventDefault();
      openDetail(el.dataset.fxRow);
    }
  }
  function onChange(e) {
    const el = e.target;
    const d = el.dataset;
    if (d.fxSet) setPill([num(d.id)], d.fxSet, el.value);
    else if (d.fxField) saveField(el);
    else if (d.fxAnswer) saveAnswer(num(d.fxAnswer), el.value);
    else if (d.fxCheck) {
      const all = d.fxOf ? state.opened.get(state.groups[num(d.fxOf)].key).items : state.items;
      for (const { id } of d.fxCheck === 'all' ? all : [{ id: num(d.fxCheck) }]) state.picked[el.checked ? 'add' : 'delete'](id);
      renderBars();
      renderList();
    } else if (d.fxBulk) setPill([...state.picked], d.fxBulk, el.value);
    else if (d.fxOnly) filter({ [d.fxOnly]: el.checked ? [...state[d.fxOnly], d.value] : state[d.fxOnly].filter((v) => v !== d.value) });
    else if (d.fxColumn) {
      state.hidden[el.checked ? 'delete' : 'add'](d.fxColumn);
      keepLook();
      renderList();
    }
    else if ('fxMate' in d) { state.mate = el.value; renderList(); }
    else if ('fxSize' in d) { localStorage.setItem('fx.pageSize', el.value); filter({ size: num(el.value) }); }
    else if (el.id === 'fx-program') filter(programFrom(el.value));
    else if (el.id === 'fx-finder') filter({ finder: el.value });
    else if (el.id === 'fx-group') {
      Object.assign(state, { group: el.value, groups: [], opened: new Map() });
      keepLook();
      filter({});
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
    if (el.dataset && el.dataset.fxCell && ['Enter', 'Escape'].includes(e.key) && !e.isComposing) {
      e.preventDefault();
      const { cell } = state;
      endCell(e.key === 'Enter' ? el.value : undefined);
      byId('fx-results').querySelector(`[data-fx-edit="${cell.key}"][data-id="${cell.id}"]`)?.focus();
      return;
    }
    if (e.key === 'Enter' && field && !e.isComposing) { e.preventDefault(); el.blur(); }
    else if (e.key === 'Enter' && el.id === 'fx-comment' && (e.ctrlKey || e.metaKey)) addComment();
    if (e.key !== 'Escape') return;
    const menu = view.querySelector('.eg-menu-wrap[open]');
    if (menu) menu.open = false;
    else if (field && el.value !== fieldText(state.open, field)) el.value = fieldText(state.open, field);
    else if (state.open) closeDetail();
  }
  // A click next to an open menu, or on one of its buttons, closes it. Its check boxes do not.
  function closeMenus(e) {
    for (const menu of byId('view-findings').querySelectorAll('.eg-menu-wrap[open]')) {
      if (!menu.contains(e.target) || e.target.closest('.eg-menu button')) menu.open = false;
    }
  }
  function wire() {
    const view = byId('view-findings');
    if (view.dataset.wired) return;
    view.dataset.wired = '1';
    view.addEventListener('click', onClick);
    view.addEventListener('change', onChange);
    view.addEventListener('input', onInput);
    view.addEventListener('pointerdown', onGrip);
    view.addEventListener('focusout', (e) => { if (state.cell && e.target.dataset.fxCell) endCell(e.target.value); });
    view.addEventListener('submit', (e) => { e.preventDefault(); addComment(); });
    document.addEventListener('keydown', onKey);
    document.addEventListener('click', closeMenus);
  }

  // ── Ways in ─────────────────────────────────────────────────────────────
  // The address decides what is open: /findings/<id> one finding, /findings the
  // list with its filters. Links written earlier say ?id=<id or scan key> or
  // ?stage=<label>, or start with /ui; they are turned into these two.
  async function loadFindingsPage() {
    wire();
    const q = new URLSearchParams(location.search);
    let id = idInPath() || num(q.get('id'));
    if (!id) readAddress();
    const now = id ? `/findings/${id}` : address();
    if (location.pathname + location.search !== now) history.replaceState(null, '', now);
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
    openDetail,
    focusProgram: (platform, program) => show({ platform: platform || '', program: program || '' }),
    focusTarget: (target) => show({ target: target || '' }),
  };
})();
