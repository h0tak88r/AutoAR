/**
 * leaked-keys.js: the keys and tokens that targets leaked (Found Secrets), what
 * opens something first. Hunts and MCP clients record them. Admin only.
 *
 * A value comes from its own audited request and is on the page only until the
 * page is left. Names, places and notes are other people's text: every node
 * here is built with textContent, never innerHTML.
 */
(() => {
  'use strict';

  const PER_PAGE = 50;
  const LONG = 200; // characters shown before "More"
  // Label and colour of each status, the useful ones first, as the server sorts them.
  const STATUS = {
    valid: ['Opens something', 'done'],
    unverified: ['Nobody tried', 'on_hold'],
    reported: ['Reported', 'in_progress'],
    revoked: ['No longer works', 'closed'],
    invalid: ['Opens nothing', 'closed'], // refused, or a public key of the page itself
  };
  const KIND = { api_key: 'API key', token: 'Token', jwt: 'JWT', password: 'Password', cookie: 'Cookie', private_key: 'Private key', connection_string: 'Connection string' };
  const PLATFORM = { bc: 'Bugcrowd', h1: 'HackerOne', ywh: 'YesWeHack', it: 'Intigriti', cantina: 'Cantina' };
  const CSS = `
.lk-bar { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 12px; }
.lk-bar .search-input { flex: 1 1 240px; max-width: 360px; min-width: 0; }
.lk-bar select { flex: 0 1 220px; min-width: 0; min-height: 36px; text-overflow: ellipsis; }
#lk-list { outline: none; margin-bottom: 14px; }
.lk-table { table-layout: fixed; }
.lk-table th:nth-child(1) { width: 25%; }
.lk-table th:nth-child(3) { width: 24%; }
.lk-table th:nth-child(4) { width: 124px; }
.lk-table th:nth-child(5) { width: 176px; }
.lk-table td { vertical-align: top; line-height: 1.5; overflow-wrap: anywhere; }
.lk-table tr.has-extra > td { border-bottom: 0; }
.lk-table .lk-extra > td { padding-top: 0; }
.lk-name, .lk-host { font-weight: 600; color: var(--text-primary); }
.lk-sub, .lk-note { font-size: 12px; color: var(--text-muted); }
.lk-mono { font-family: 'JetBrains Mono', monospace; font-size: 12px; }
.lk-location { font-size: 12px; }
.lk-location a, .lk-by a { color: var(--text-accent); }
.lk-table .eg-schip select { field-sizing: content; }
.lk-access, .lk-note { margin-top: 6px; white-space: pre-wrap; }
.lk-by .cv-more { font-size: 13px; }
.lk-acts { display: grid; grid-template-columns: 1fr 1fr; gap: 6px; }
.lk-acts .btn { justify-content: center; }
.lk-value { margin: 2px 0 10px; padding: 8px 10px; max-height: 220px; overflow: auto; white-space: pre-wrap; background: var(--bg-sunken); border: 1px solid var(--border); border-radius: 8px; color: var(--text-primary); }
.lk-edit textarea { display: block; width: 100%; max-width: none; box-sizing: border-box; min-height: 72px; resize: vertical; margin: 2px 0 8px; line-height: 1.5; }
.lk-edit .btn { margin-right: 6px; }
#lk-list .empty-desc { max-width: 420px; }
.lk-pager { display: flex; align-items: center; justify-content: center; gap: 10px; font-size: 12px; color: var(--text-muted); }
@media (max-width: 1279px) {
  .lk-table, .lk-table tbody, .lk-table td { display: block; }
  .lk-table thead { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); }
  .lk-table tbody tr { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 260px), 1fr)); gap: 12px 20px; padding: 14px 16px; border-bottom: 1px solid var(--border); }
  .lk-table tbody tr.has-extra { border-bottom: 0; }
  .lk-table tbody tr.lk-extra { padding-top: 0; }
  .lk-table tbody tr:last-child { border-bottom: 0; }
  .lk-table td { padding: 0; border: 0; min-width: 0; }
  .lk-table td[data-label]::before { content: attr(data-label); display: block; margin-bottom: 2px; font-size: 11px; font-weight: 600; color: var(--text-muted); text-transform: uppercase; letter-spacing: 0.06em; }
  .lk-acts { grid-template-columns: repeat(4, 1fr); align-items: end; }
}
@media (max-width: 760px) {
  .lk-bar .search-input { flex-basis: 100%; max-width: none; }
  .lk-bar select { flex: 1 1 140px; }
}`;

  const fresh = () => ({ q: '', status: '', program: '', id: 0, offset: 0, list: null, error: '', open: new Set(), values: new Map(), note: null });
  const S = fresh();
  let ui = null; // the page's fixed nodes
  let shown = []; // the ids on the page
  let controls = new Map(); // "<id> <name>" of every control in a row, to give the keyboard its place back
  let visit = 0; // an answer that arrives after the page was left is dropped
  let loadSeq = 0;
  let searchTimer = null;
  const busy = new Set();

  function h(tag, props, ...kids) {
    const n = document.createElement(tag);
    Object.entries(props || {}).forEach(([k, v]) => {
      if (k === 'class') n.className = v;
      else if (k === 'on') Object.entries(v).forEach(([ev, fn]) => n.addEventListener(ev, fn));
      else if (k in { disabled: 1, value: 1, selected: 1 }) n[k] = v;
      else n.setAttribute(k, v);
    });
    kids.flat(Infinity).forEach((c) => {
      if (c == null || c === '') return;
      n.appendChild(typeof c === 'object' ? c : document.createTextNode(String(c)));
    });
    return n;
  }
  const button = (label, cls, fn) => h('button', { type: 'button', class: 'btn btn-sm ' + cls, on: { click: fn } }, label);
  const toast = (type, title, msg) => { if (typeof window.showToast === 'function') window.showToast(type, title, msg); };
  const failed = (title, e) => toast('error', title, (e && e.message) || String(e || ''));
  // Only a plain web address becomes a link: one that holds the value does not.
  const safeURL = (u) => (/^https?:\/\/[^\s"'<>]+$/i.test(String(u || '')) ? String(u) : '');
  const cut = (chars) => chars.slice(0, LONG).join('').trimEnd() + '…';

  function build() {
    const view = document.getElementById('view-leaked-keys');
    if (!view) return false;
    if (ui && ui.root.parentNode === view) return true;
    if (!document.getElementById('lk-style')) {
      const style = document.createElement('style');
      style.id = 'lk-style';
      style.textContent = CSS;
      document.head.appendChild(style);
    }
    ui = {
      subtitle: h('div', { class: 'view-subtitle', role: 'status' }),
      search: h('input', { type: 'search', class: 'search-input', placeholder: 'Search name, host, program or note', 'aria-label': 'Search leaked keys', autocomplete: 'off', spellcheck: 'false', value: S.q, on: { input: onSearch } }),
      status: h('select', { 'aria-label': 'Status', on: { change: (e) => { S.status = e.target.value; reload(); } } }),
      program: h('select', { 'aria-label': 'Program', on: { change: (e) => { S.program = e.target.value; reload(); } } }),
      bar: h('div', { class: 'lk-bar' }),
      list: h('div', { id: 'lk-list', tabindex: '-1' }),
      pager: h('div', { class: 'lk-pager' }),
    };
    ui.root = h('div', {},
      h('div', { class: 'view-header' }, h('div', { class: 'view-head-main' }, h('div', { class: 'view-title' }, 'Leaked keys'), ui.subtitle)),
      ui.bar, ui.list, ui.pager);
    view.replaceChildren(ui.root);
    return true;
  }

  function onSearch(e) {
    S.q = e.target.value;
    clearTimeout(searchTimer);
    searchTimer = setTimeout(reload, 300);
  }

  function reload() { S.offset = 0; return load(); }

  async function load() {
    const seq = ++loadSeq;
    const p = new URLSearchParams({ limit: String(PER_PAGE), offset: String(S.offset) });
    if (S.id) p.set('id', String(S.id));
    else {
      if (S.q.trim()) p.set('q', S.q.trim());
      if (S.status) p.set('status', S.status);
      if (S.program) p.set('program', S.program);
    }
    let list = null;
    let error = '';
    try { list = await window.apiFetch('/api/found-secrets?' + p); } catch (e) { error = (e && e.message) || 'The server did not answer.'; }
    if (seq !== loadSeq) return; // a newer search or filter is on its way
    if (list && !list.rows.length && S.offset > 0 && list.total > 0) {
      S.offset = Math.floor((list.total - 1) / PER_PAGE) * PER_PAGE; // the last page is gone
      await load();
      return;
    }
    S.error = error;
    if (list) {
      S.list = list;
      const here = new Set(list.rows.map((k) => k.id));
      Array.from(S.values.keys()).forEach((id) => { if (!here.has(id)) S.values.delete(id); });
    }
    render();
  }

  // ── Actions ────────────────────────────────────────────────────────────────

  // fetchValue asks for a value, or returns null when it failed or the page was left.
  async function fetchValue(k) {
    if (busy.has(k.id)) return null;
    busy.add(k.id);
    const mine = visit;
    try {
      const v = await window.apiFetch(`/api/found-secrets/${k.id}/reveal`);
      return mine === visit ? v : null;
    } catch (e) {
      if (mine === visit) failed('Could not read the value', e);
      return null;
    } finally { busy.delete(k.id); }
  }

  async function reveal(k) {
    if (S.values.delete(k.id)) { render(); return; }
    const v = await fetchValue(k);
    if (!v) return;
    S.values.set(k.id, v);
    render();
  }

  async function copy(k) {
    const v = S.values.get(k.id) || await fetchValue(k);
    if (!v) return;
    try {
      await window.copyToClipboard(v.secret);
      toast('success', 'Copied', k.name);
    } catch (e) {
      // Some browsers allow it only right after the click, not after a request.
      S.values.set(k.id, v);
      render();
      toast('warning', 'The browser did not copy it', 'The value is shown now. Press Copy again.');
    }
  }

  async function setStatus(k, status) {
    try {
      await window.apiPatch(`/api/found-secrets/${k.id}`, { status });
      toast('success', 'Status saved', `${k.name}: ${STATUS[status][0]}`);
    } catch (e) { failed('Could not save the status', e); }
    await load(); // it moves to its new place
  }

  function editNote(k, open) {
    S.note = open ? { id: k.id, text: k.note || '' } : null;
    render();
    const next = controls.get(`${k.id} ${open ? 'text' : 'note'}`);
    if (next) next.focus();
  }

  async function saveNote(k) {
    const mine = S.note;
    try {
      const r = await window.apiPatch(`/api/found-secrets/${k.id}`, { note: mine.text });
      if (S.list) S.list.rows = S.list.rows.map((x) => (x.id === k.id ? r.row : x));
      if (S.note === mine) editNote(k, false);
      else render(); // another note was opened meanwhile
    } catch (e) { failed('Could not save the note', e); }
  }

  async function remove(k) {
    const ok = await window.uiConfirm(`Delete “${k.name}”?\nThe key, its value and its note are removed from AutoAR. A hunt that finds it again adds it again.`, { confirmLabel: 'Delete', danger: true });
    if (!ok) return;
    try { await window.apiDelete(`/api/found-secrets/${k.id}`); } catch (e) { failed('Could not delete the key', e); }
    await load();
  }

  function openFinding(e, id) {
    if (e.metaKey || e.ctrlKey || e.shiftKey) return; // a tab of its own
    e.preventDefault();
    window.navigateTo('findings');
    setTimeout(() => window.FindingsPage.openDetail(String(id)), 120);
  }

  function showAll() {
    S.id = 0;
    history.replaceState({ view: 'leaked-keys' }, '', '/leaked-keys');
    reload().then(() => ui && ui.search.focus());
  }

  // ── Drawing ────────────────────────────────────────────────────────────────

  function render() {
    if (!build()) return;
    const held = Array.from(controls).find(([, n]) => n === document.activeElement);
    const before = shown;
    const l = S.list;
    const rows = (l && !S.error && l.rows) || [];
    const filtered = !!(S.q.trim() || S.status || S.program);
    controls = new Map();
    shown = rows.map((k) => k.id);
    renderBar();
    ui.subtitle.textContent = l && !S.error ? summary(l, filtered) : 'Keys and tokens that targets leaked';
    if (S.error) ui.list.replaceChildren(empty('Could not load the leaked keys', S.error, button('Try again', 'btn-ghost', load)));
    else if (rows.length) ui.list.replaceChildren(table(rows));
    else if (S.id) ui.list.replaceChildren(empty('This key is not here any more', 'Somebody deleted it.'));
    else if (filtered) ui.list.replaceChildren(empty('Nothing matches', 'Change the search or the filters.'));
    else ui.list.replaceChildren(empty('No leaked keys yet', 'When a hunt finds a key or token that a target leaked, it is here within a minute, with what it opens. Agents connected over MCP can add keys too.'));
    renderPager((!S.error && l && l.total) || 0);
    if (held) {
      const [id, name] = held[0].split(' ');
      // A row that left: the one in its place.
      const next = shown[Math.min(before.indexOf(Number(id)), shown.length - 1)];
      (controls.get(held[0]) || (shown.includes(Number(id)) ? controls.get(`${id} ${name === 'text' ? 'note' : 'reveal'}`) : controls.get(`${next} reveal`)) || ui.search).focus({ preventScroll: true });
    }
  }

  function summary(l, filtered) {
    if (S.id) return 'One key';
    if (!l.total) return filtered ? 'No key matches' : 'Keys and tokens that targets leaked';
    const n = `${l.total} ${l.total === 1 ? 'key' : 'keys'}`;
    if (filtered) return `${n} found`;
    const opens = (l.statuses || {}).valid || 0;
    return `${n}, ${opens || 'none'} ${opens > 1 ? 'open' : 'opens'} something`;
  }

  function renderBar() {
    if (S.id) { ui.bar.replaceChildren(button('Show all keys', 'btn-ghost', showAll)); return; }
    const l = S.list || {};
    const n = l.statuses || {};
    ui.status.replaceChildren(h('option', { value: '' }, 'All statuses'),
      ...Object.entries(STATUS).map(([s, [label]]) => h('option', { value: s }, `${label} (${n[s] || 0})`)));
    ui.status.value = S.status;
    const programs = l.programs || [];
    ui.program.replaceChildren(h('option', { value: '' }, 'All programs'),
      ...(!S.program || programs.includes(S.program) ? programs : programs.concat(S.program)).map((p) => h('option', { value: p }, p)));
    ui.program.value = S.program;
    if (ui.search.parentNode !== ui.bar) ui.bar.replaceChildren(ui.search, ui.status, ui.program);
  }

  function renderPager(total) {
    const go = (d) => async () => {
      S.offset = Math.max(0, S.offset + d);
      await load();
      if (!ui) return;
      ui.list.focus({ preventScroll: true });
      ui.root.scrollIntoView();
    };
    ui.pager.replaceChildren(...(total > PER_PAGE ? [
      Object.assign(button('Previous', 'btn-ghost', go(-PER_PAGE)), { disabled: S.offset === 0 }),
      h('span', {}, `${S.offset + 1} to ${Math.min(S.offset + PER_PAGE, total)} of ${total}`),
      Object.assign(button('Next', 'btn-ghost', go(PER_PAGE)), { disabled: S.offset + PER_PAGE >= total }),
    ] : []));
  }

  function empty(title, desc, more) {
    return h('div', { class: 'empty-state' }, h('div', { class: 'empty-title' }, title), h('div', { class: 'empty-desc' }, desc), more);
  }

  function table(rows) {
    return h('div', { class: 'table-wrap' }, h('table', { class: 'data-table lk-table' },
      h('thead', {}, h('tr', {}, ['Key', 'Found in', 'What it opens', 'Recorded'].map((t) => h('th', { scope: 'col' }, t)),
        h('th', { scope: 'col' }, h('span', { class: 'cv-sr' }, 'Actions')))),
      h('tbody', {}, rows.map(row))));
  }

  // row draws one key, and under it its value and the note that is being written.
  function row(k) {
    const act = (name, node) => { controls.set(`${k.id} ${name}`, node); return node; };
    const btn = (name, label, fn, cls, props) => act(name, h('button', { type: 'button', class: 'btn btn-sm btn-ghost ' + (cls || ''), 'aria-label': `${label}: ${k.name}`, on: { click: fn }, ...props }, label));
    // What would fill the screen is cut, with a button for the rest.
    const text = (field, make) => {
      const chars = Array.from(String(k[field] || ''));
      if (!chars.length) return null;
      const key = `${k.id} ${field}`;
      const open = S.open.has(key);
      return h('div', { class: 'lk-' + field }, make(chars.length > LONG && !open ? cut(chars) : chars.join('')),
        chars.length > LONG ? [' ', act('more-' + field, h('button', { type: 'button', class: 'cv-more', 'aria-expanded': String(open), on: { click: () => { if (!S.open.delete(key)) S.open.add(key); render(); } } }, open ? 'Less' : 'More'))] : null);
    };
    const value = S.values.get(k.id);
    const editing = S.note && S.note.id === k.id;
    const link = safeURL(k.location);
    const hunt = window.HuntEnginePage ? (/^hunt (\d+)$/.exec(k.session || '') || [])[1] : '';
    const [, tone] = STATUS[k.status] || [];
    const when = new Date(k.first_seen * 1000);
    const main = h('tr', { class: value || editing ? 'has-extra' : '' },
      h('td', {},
        h('div', { class: 'lk-name' }, k.name),
        h('div', { class: 'lk-sub' }, KIND[k.kind] || 'Secret', ' ', h('span', { class: 'lk-mono' }, k.preview), k.has_login ? ', with a login' : '')),
      h('td', { 'data-label': 'Found in' },
        h('div', { class: 'lk-host' }, k.host || 'Unknown host'),
        k.location === k.host ? null : text('location', (t) => (link ? h('a', { class: 'lk-mono', href: link, target: '_blank', rel: 'noopener noreferrer' }, t) : h('span', { class: 'lk-mono' }, t))),
        h('div', { class: 'lk-sub' }, k.program ? `${k.program}${k.platform ? ` on ${PLATFORM[k.platform] || k.platform}` : ''}` : 'No program')),
      h('td', { 'data-label': 'What it opens' },
        h('label', { class: 'eg-schip', 'data-s': tone || 'none' }, h('span', { class: 'cv-sr' }, `Status of ${k.name}`),
          act('status', h('select', { on: { change: (e) => setStatus(k, e.target.value) } },
            Object.entries(STATUS).map(([s, [label]]) => h('option', { value: s, selected: s === k.status }, label))))),
        text('access', (t) => t),
        text('note', (t) => `Note: ${t}`)),
      h('td', { 'data-label': 'Recorded', class: 'lk-by' },
        h('div', { title: when.toLocaleString() }, typeof window.timeAgo === 'function' ? window.timeAgo(when) : when.toLocaleDateString()),
        h('div', {}, hunt
          ? act('hunt', h('button', { type: 'button', class: 'cv-more', title: 'Open the hunt that found it', on: { click: () => window.HuntEnginePage.open(`/function/tasks/detail/?id=${hunt}`) } }, `Hunt ${hunt}`))
          : k.agent || (k.source === 'mcp' ? 'An MCP client' : k.source || 'Unknown')),
        k.finding_id ? h('div', {}, act('finding', h('a', { href: `/findings?id=${k.finding_id}`, on: { click: (e) => openFinding(e, k.finding_id) } }, `Finding ${k.finding_id}`))) : null),
      h('td', {}, h('div', { class: 'lk-acts' },
        btn('reveal', value ? 'Hide' : 'Reveal', () => reveal(k), '', { 'aria-expanded': String(!!value) }),
        btn('copy', 'Copy', () => copy(k)),
        btn('note', 'Note', () => editNote(k, !editing), '', { 'aria-expanded': String(!!editing) }),
        btn('delete', 'Delete', () => remove(k), 'is-danger'))));
    if (!value && !editing) return [main];
    const field = (label, v) => [h('div', { class: 'lk-sub' }, label), h('div', { class: 'lk-mono lk-value', tabindex: '0', role: 'group', 'aria-label': `${label} of ${k.name}` }, v)];
    return [main, h('tr', { class: 'lk-extra' }, h('td', { colspan: '5' },
      value ? [value.login ? field('Login', value.login) : null, field('Value', value.secret)] : null,
      editing ? h('div', { class: 'lk-edit' },
        act('text', h('textarea', { class: 'search-input', maxlength: '4000', 'aria-label': `Note on ${k.name}`, placeholder: 'What you tried, or what to do with it', value: S.note.text, on: { input: (e) => { S.note.text = e.target.value; }, keydown: (e) => { if (e.key === 'Escape') editNote(k, false); } } })),
        button('Save note', 'btn-primary', () => saveNote(k)), button('Cancel', 'btn-ghost', () => editNote(k, false))) : null))];
  }

  async function loadLeakedKeysPage() {
    if (!build()) return;
    // A notice links to one key: /leaked-keys?id=12.
    const id = Number(new URLSearchParams(location.search).get('id')) || 0;
    if (id !== S.id) Object.assign(S, { id, offset: 0, list: null });
    if (!S.list) { renderBar(); ui.pager.replaceChildren(); ui.list.replaceChildren(empty('Loading…', '')); }
    await load();
  }

  // leave takes the values off the page when another one opens.
  function leave() {
    visit++;
    if (!S.values.size) return;
    S.values.clear();
    render();
  }

  // The next user of this tab must not see any of it.
  function clearSessionState() {
    visit++;
    loadSeq++;
    clearTimeout(searchTimer);
    Object.assign(S, fresh());
    shown = [];
    controls = new Map();
    if (ui) ui.root.replaceChildren();
    ui = null;
  }

  // The browser can keep a left page in memory and show it again.
  window.addEventListener('pagehide', leave);
  window.LeakedKeysPage = { leave, clearSessionState };
  window.loadLeakedKeysPage = loadLeakedKeysPage;
})();
