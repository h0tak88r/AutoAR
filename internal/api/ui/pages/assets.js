// Assets: everything AutoAR knows about its targets, in nine tabs from the program down to
// the open port. One search box, one table, one menu with what can be done on the tab.
// Programs, Scope and Announcements have files of their own, which give their tab to add.
// The address says what is shown, so a link, Back and a reload lead to the same rows.
// Names, titles and addresses come from targets: they are escaped wherever they are
// shown, and only http(s) links link.
(() => {
  // The pages this one replaced, and what it shows at their addresses.
  const OLD = {
    '/domains': { tab: 'domains' }, '/subdomains': { tab: 'subdomains' }, '/ports': { tab: 'ports' }, '/targets': { tab: 'domains' }, '/programs': { tab: 'programs' },
    '/program-lookup': { tab: 'programs', act: 'lookup' }, '/credentials': { tab: 'programs', f: { creds: 'claimed' } }, '/announcements': { tab: 'announcements' },
  };
  const ORDER = ['programs', 'scope', 'domains', 'subdomains', 'ips', 'endpoints', 'js', 'ports', 'announcements'];
  const SIZES = [25, 50, 100, 200];
  const PAUSE = 400; // ms without a key, then the search runs
  const COPY_MOST = 100000; // a longer list is a file, not a clipboard

  // f: the filters that are set, each under its name in the address; several values stand behind each other with commas.
  const state = { tab: 'subdomains', q: '', live: true, f: {}, items: [], page: 1, size: 50, total: 0, counts: null, turn: 0, typing: 0, hints: [], picked: -1 };

  const byId = (id) => document.getElementById(id);
  const esc = (v) => window.esc(v);
  const icon = (name, size) => window.uiIcon(name, size);
  const num = (v) => Number(v) || 0;
  const count = (v) => num(v).toLocaleString('en-US');
  const toast = (...args) => window.showToast(...args);
  const why = (e) => String((e && e.message) || e);
  const say = (html) => `<div class="empty-state"><div class="empty-title">${html}</div></div>`;
  const button = (act, name, cls = 'tri-link') => `<button type="button" class="${cls}" data-as="${act}">${name}</button>`;
  const webLink = (v) => (/^https?:\/\/[^\s"'<>`]+$/i.test(String(v || '').trim()) ? String(v).trim() : '');

  // ── Addresses ───────────────────────────────────────────────────────────
  // address is the page's own address of a tab, a search and a page in it; read takes one apart.
  // With a platform and a handle on it an address opens that program.
  function address({ tab, q = '', live = true, f = {}, page = 1 }) {
    const p = new URLSearchParams({ tab, ...f });
    if (q) p.set('q', q);
    if (tab === 'subdomains' && !live) p.set('live', '0');
    if (page > 1) p.set('page', page);
    return `/assets?${p}`;
  }
  function read(url, { tab = '', f = {} } = {}) {
    const p = new URLSearchParams(url.slice(url.indexOf('?') + 1));
    const program = p.get('handle') && { platform: p.get('platform') || '', handle: p.get('handle') };
    const at = { tab: tab || p.get('tab'), q: p.get('q') || (tab === 'programs' && p.get('program')) || '', live: p.get('live') !== '0', f: { ...f }, page: Math.max(1, Math.trunc(num(p.get('page')))) };
    if (at.tab === 'apps') at.tab = 'scope'; // the mobile apps had a tab of their own
    for (const key of program ? [] : (TABS[at.tab] || {}).keys || []) if (p.get(key)) at.f[key] = p.get(key);
    const { role = 'admin' } = window.state._me || {};
    if (role !== 'admin') for (const key of (TABS[at.tab] || {}).adminKeys || []) delete at.f[key];
    return { at, program };
  }
  // is writes field==value. Spaces and brackets need quotes; a quote itself cannot be searched for.
  const is = (field, v) => `${field}==${/^[\w.:-]+$/.test(v) ? v : `"${String(v).replaceAll('"', '')}"`}`;
  const link = (tab, q, html, live = false) => `<a href="${esc(address({ tab, q, live }))}">${html}</a>`;

  // ── Cells ───────────────────────────────────────────────────────────────
  const NONE = '<span class="fx-muted">—</span>';
  const SOURCES = { scan: 'Scan', js: 'JS scan', hunt: 'Hunt', traffic: 'Traffic' };
  const METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'];

  const td = (html, title, cls) => `<td${cls ? ` class="${cls}"` : ''}${title ? ` title="${esc(title)}"` : ''}>${html || NONE}</td>`;
  const text = (v, cls) => td(esc(v), v, cls);
  const amount = (tab, q, n, live) => td(num(n) ? link(tab, q, count(n), live) : '0', '', 'as-n');
  function out(url, name) {
    const at = webLink(url);
    return at ? `<a href="${esc(at)}" target="_blank" rel="noopener noreferrer">${esc(name)}</a>` : esc(name);
  }
  const tag = (name, title = name) => `<span class="eg-tag${String(name).length > 12 ? '' : ' short'}" title="${esc(title)}">${esc(name)}</span>`;
  const time = (v) => new Date(typeof v === 'number' ? v * 1000 : v);
  const ago = (v) => td(v && window.timeAgo(time(v)), v && time(v).toLocaleString());
  const seen = (r) => [['First', r.first_seen], ['Last', r.last_seen]].filter(([, v]) => v).map(([name, v]) => `${name} seen ${window.timeAgo(time(v))}`).join(' · ');

  const ofProgram = (p) => is('program', p.handle || p.name);
  const programName = (p) => p.name || p.handle;
  const programPage = (p, html) => `<a href="${esc(`/assets?${new URLSearchParams({ tab: 'programs', platform: p.platform, handle: p.handle })}`)}">${html}</a>`;
  // onPlatform leads to the page of a program at its platform.
  const onPlatform = (url) => (webLink(url) ? `<a href="${esc(webLink(url))}" target="_blank" rel="noopener noreferrer" aria-label="Open on the platform" title="Open on the platform">${icon('external', 11)}</a>` : '');
  // Programs of one company with the same name go by their handles.
  function programs(list) {
    const all = list || [];
    const name = (p) => (all.filter((o) => programName(o) === programName(p)).length > 1 && p.handle) || programName(p);
    const once = all.filter((p, i) => all.findIndex((o) => name(o) === name(p)) === i);
    return td(once.map((p) => link('domains', ofProgram(p), esc(name(p)))).join(', '), once.map(name).join(', '));
  }
  const domain = (d) => td(d && link('subdomains', is('root_domain', d), esc(d)), d, 'as-mono');
  const ip = (v) => td(v && link('subdomains', is('ip', v), esc(v)), v, 'as-mono');
  const code = (n, name = '') => (num(n) ? `<span class="as-code" style="color:${window.UIHelpers.httpColor(num(n))}">${name && `<small>${name}</small> `}${num(n)}</span>` : '');
  function method(v) {
    const name = String(v || '').toUpperCase();
    return td(name && `<span class="as-method" data-m="${METHODS.includes(name) ? name : ''}">${esc(name)}</span>`);
  }
  // file shows a script: its name, and behind it the folder it is in.
  function file(url) {
    const [, folder, name] = /^https?:\/\/[^/]+(.*\/)([^/]+)\/*$/i.exec(url) || [, '', url];
    return td(`<b>${out(url, name)}</b> <span class="fx-muted">${esc(folder)}</span>`, url, 'as-mono');
  }
  // chips shows the first few; a click on "+4" opens the rest, one on "Less" folds it. The server sends only the
  // first ones of a long list: what is beyond them is said by more.
  function chips(list, total = list.length, more, few = 3, front = '') {
    const rest = [...list.slice(few), total > list.length ? more(count(total - list.length)) : ''].join('');
    return td((front || list.length) && `<span class="as-chips">${front}${list.slice(0, few).join('')}${rest && `<button type="button" class="as-more" data-as-more="${count(total - few)}" aria-expanded="false" aria-label="Show ${count(total - few)} more">+${count(total - few)}</button><span class="as-rest">${rest}</span>`}</span>`);
  }

  // ── Tabs ────────────────────────────────────────────────────────────────
  // cols: heading, width in percent, cell, and what a click on the heading sorts by ('-' in
  // front: the most first). fields: what the search knows on this tab; without them it takes
  // words only. actions: entry, name and what it does. A tab that add brings can also have
  //   keys       the names of its filters in the address, and sort: the order it starts with
  //   rows       (state, again) → { items, total }; again: somebody wants them fresh
  //   note       (state) → a line beside the search box
  //   platforms  (state) → [[value, name, how many]]: the choice beside the search box
  //   filters    (state) → [{ key, name, many | one: [[value, name, how many]] | text: placeholder }]
  //   draw       (items) → nodes, in place of the table
  //   names      (state) → what "Copy all" copies, where the server has no list of it
  //   open       (row): a click on a row; may () → is this tab for the user; count () → how many
  const LAUNCH = 'Launch a scan to find some.';
  const TABS = {
    domains: {
      name: 'Domains', one: 'domain', width: 860,
      fields: 'domain program platform'.split(' '), examples: ['domain=shop', 'program=bank', 'domain=.io OR domain=.ai'],
      nothing: ['No domains tracked', 'Launch a scan to start tracking domains, or import those of your programs from a platform.'],
      actions: () => [['platform', 'Import from a platform', () => window.ImportPage.platform()]],
      cols: [
        ['Domain', 29, (r) => domain(r.domain)],
        ['Program', 26, (r) => programs(r.programs)],
        ['Subdomains', 11, (r) => amount('subdomains', is('root_domain', r.domain), r.subdomains)],
        ['Live', 9, (r) => amount('subdomains', is('root_domain', r.domain), r.live, true)],
        ['Endpoints', 10, (r) => amount('endpoints', is('root_domain', r.domain), r.endpoints)],
        ['Added', 10, (r) => ago(r.added)],
        ['', 5, (r) => td(r.domain ? `<button type="button" class="as-icon" data-as-delete="${esc(r.domain)}" aria-label="Delete ${esc(r.domain)}" title="Delete">${icon('trash', 14)}</button>` : ' ')],
      ],
    },
    subdomains: {
      name: 'Subdomains', one: 'subdomain', width: 1120,
      fields: 'domain root_domain program status tech title cname record_type ip url'.split(' '), examples: ['tech=nginx AND status==200', 'status>=500', 'cname=cloudfront.net'],
      nothing: ['No subdomains tracked', 'Launch a scan to enumerate subdomains for your domains.'],
      actions: () => [ // the scan over everything is not for every instance
        ['pipeline', 'Root pipeline', () => window.promptRootPipeline()], ...((window.state.config || {}).tenant ? [] : [['nuclei', 'Run nuclei template', () => window.openLaunchWizard('nuclei')]]),
        ['import', 'Import subdomains', () => window.promptImportSubdomains()], ['chaos', 'Get subdomains from Chaos', () => window.ImportPage.chaos()], ['cnames', 'Resolve missing CNAMEs', () => window.promptRetryCnames()],
      ],
      cols: [
        ['Subdomain', 28, (r) => td(`<span class="as-dot" data-live="${r.live ? 1 : 0}" role="img" aria-label="${r.live ? 'Live' : 'Dead'}" title="${r.live ? 'Live' : 'Dead'}"></span>${out(r.url, r.host)}`, r.host, 'as-mono')],
        ['Root domain', 14, (r) => domain(r.domain)],
        ['Status', 8, (r) => td(code(r.https_status, 'https') + code(r.http_status, 'http') || code(r.status) || (r.live ? '' : '<span class="fx-muted">Dead</span>'))],
        ['Title', 10, (r) => td(r.title && `<span dir="auto">${esc(r.title)}</span>`, r.title)],
        ['Technologies', 17, (r) => chips((r.tech || []).map((t) => tag(t)), undefined, null, 2)],
        ['Record', 11, (r) => td(`${r.record_type ? `<span class="as-type">${esc(r.record_type)}</span> ` : ''}${esc((r.records || []).join(', '))}`, (r.records || []).join(', '), 'as-mono')],
        ['IP', 12, (r) => ip(r.ip)],
      ],
    },
    ips: {
      name: 'IPs', one: 'address', width: 900,
      fields: 'ip port service domain root_domain program'.split(' '), examples: ['port==22', 'ip=192.168.', 'service==ssh AND domain=dev'],
      nothing: ['No addresses yet', LAUNCH],
      cols: [
        ['IP', 17, (r) => ip(r.ip)],
        ['C-segment', 17, (r) => text(r.net, 'as-mono')],
        ['Hosts', 36, (r) => chips((r.hosts || []).map((h) => tag(h)), r.hosts_total, (n) => link('subdomains', is('ip', r.ip), `+${n}`))],
        ['Open ports', 30, (r) => chips((r.ports || []).map((p) => tag([p.port, p.service].filter(Boolean).join(' '))), r.ports_total, (n) => link('ports', is('ip', r.ip), `+${n}`))],
      ],
    },
    endpoints: {
      name: 'Endpoints', one: 'endpoint', width: 820,
      fields: 'url method path param domain root_domain program source'.split(' '), examples: ['param=redirect', 'method==POST AND path=/api/', 'source==hunt'],
      nothing: ['No endpoints yet', LAUNCH],
      cols: [
        ['Method', 9, (r) => method(r.method)],
        ['URL', 57, (r) => text(r.url, 'as-mono')],
        ['Params', 24, (r) => chips((r.params || []).map((p) => tag(p.name, [p.name, p.location].filter(Boolean).join(' in '))))],
        ['Found by', 10, (r) => td(SOURCES[r.source] || esc(r.source))],
      ],
    },
    js: {
      name: 'JavaScript', one: 'file', width: 860,
      fields: 'url path domain root_domain program platform source'.split(' '), examples: ['url=admin', 'path=/static/', 'source==js'],
      nothing: ['No JavaScript files yet', LAUNCH],
      cols: [
        ['File', 47, (r) => file(r.url)],
        ['Host', 23, (r) => text(r.host, 'as-mono')],
        ['Endpoints', 10, (r) => td(num(r.endpoints) ? count(r.endpoints) : '', '', 'as-n')],
        ['Found by', 10, (r) => td(SOURCES[r.source] || esc(r.source))],
        ['Last seen', 10, (r) => ago(r.last_seen)],
      ],
    },
    ports: {
      name: 'Open ports', one: 'open port', width: 820,
      fields: 'port service domain root_domain ip program platform live'.split(' '), examples: ['port==22', 'service==mysql', 'port>=8000 AND live=true'],
      nothing: ['No open ports yet', 'Scan for them on the Monitor page.', 'Open Monitor', 'monitor'],
      cols: [
        ['Host', 32, (r) => td(out(r.url, r.host), r.host, 'as-mono')],
        ['Port', 9, (r) => td(num(r.port), '', 'as-mono')],
        ['Service', 16, (r) => td(r.service && tag(r.service))],
        ['IP', 17, (r) => ip(r.ip)],
        ['First seen', 13, (r) => ago(r.first_seen)],
        ['Last seen', 13, (r) => ago(r.last_seen)],
      ],
    },
  };

  const tabs = () => ORDER.filter((tab) => TABS[tab] && (!TABS[tab].may || TABS[tab].may()));
  // carried is what a search is on another tab: field=value means nothing where only words are looked for.
  const carried = (q, tab) => (TABS[tab].fields || !/[=<>()"]|\b(?:and|or)\b/i.test(q) ? q : '');

  // ── The rows ────────────────────────────────────────────────────────────
  const listed = ({ page, size }) => window.apiFetch(`/api/assets?${query({ page, size })}`);
  function query(more) {
    return new URLSearchParams({ tab: state.tab, ...(state.q && { q: state.q }), ...(state.tab === 'subdomains' && state.live && { live: 1 }), ...more });
  }

  async function load() {
    if (window.state.view !== 'assets') return;
    wire();
    const old = OLD[location.pathname.replace(/^\/ui(?=\/)/, '').replace(/\/$/, '')] || {};
    const { at, program } = read(location.search, old);
    const tab = at.tab || localStorage.getItem('as.tab');
    const size = num(localStorage.getItem('as.size'));
    Object.assign(state, at, { tab: tabs().includes(tab) ? tab : 'subdomains', size: SIZES.includes(size) ? size : 50 });
    const rows = show(true, true);
    if (program) window.ProgramsPage.openByHandle(program.platform, program.handle);
    if (old.act) TABS[state.tab].actions().find(([act]) => act === old.act)[2]();
    try {
      state.counts = await window.apiFetch('/api/assets/counts');
      localStorage.setItem('as.counts', JSON.stringify(state.counts));
      paintBar();
    } catch { /* the tabs do without their numbers */ }
    await rows;
  }

  // go shows something else of the page. What is in the search box counts, searched for
  // already or not. same: the address changes without a step for Back.
  function go(change, same) {
    Object.assign(state, { page: 1, q: byId('as-q').value.trim() }, change);
    show(same);
  }
  const turnTo = (page, same) => go({ page, q: state.q }, same);
  const goTab = (tab, same) => go({ tab, f: {}, q: carried(byId('as-q').value.trim(), tab) }, same);
  // filter sets some of the filters. A program of one platform is not one of another.
  function filter(change) {
    const f = { ...state.f, ...('platform' in change && { program: '' }), ...change };
    go({ f: Object.fromEntries(Object.entries(f).filter(([, v]) => v)) }, true);
  }

  // keepPlace notes how far the list is scrolled in the step that Back leads to.
  const keepPlace = () => history.replaceState({ top: byId('as-table').scrollTop }, '', location.pathname + location.search);

  // A row that is drawn again between press and release takes the click with it: news waits for
  // the release, and for 3 seconds at most.
  let pressed = null;
  let release = () => {};
  function onPress() {
    release();
    const press = new Promise((done) => { release = done; setTimeout(done, 3000); });
    pressed = press;
    press.then(() => { if (pressed === press) pressed = null; });
  }
  const onRelease = () => setTimeout(() => release(), 50); // the click comes right after it

  // news: the rows are drawn again by themselves, and what somebody is typing stays.
  async function show(same, again, news) {
    if (window.state.view !== 'assets') return; // the user is on another page by now
    if (!news) clearTimeout(state.typing);
    const turn = ++state.turn;
    const box = byId('as-table');
    const at = address(state);
    localStorage.setItem('as.tab', state.tab);
    if (location.pathname + location.search !== at && !same) keepPlace();
    if (location.pathname + location.search !== at) history[same ? 'replaceState' : 'pushState'](null, '', at);
    if (!news && byId('as-q').value.trim() !== state.q) byId('as-q').value = state.q;
    paintBar();
    if (box.dataset.tab !== state.tab) fill(say('Loading…'), 0);
    box.classList.add('fx-busy');
    try {
      const d = await (TABS[state.tab].rows || listed)(state, again);
      if (news) await pressed;
      if (turn !== state.turn) return;
      const last = Math.max(1, Math.ceil(num(d.total) / state.size));
      if (state.page > last) { turnTo(last, true); return; } // there are fewer than there were
      paint(d);
      const { top = 0 } = history.state || {};
      if (box.dataset.at !== at || top) box.scrollTo(0, top);
      if (top) history.replaceState(null, '', at); // once: a Refresh stays where it is
      Object.assign(box.dataset, { at, tab: state.tab });
    } catch (e) {
      if (turn !== state.turn) return;
      const place = e.at >= 0 ? [...state.q].slice(e.at).join('') : ''; // "Write AND or OR before this": shop
      fill(say(state.q && [400, 503].includes(e.status) // it cannot be read, or it takes the database too long
        ? `${esc(why(e))}${place && `: <code>${esc(place)}</code>`}. ${button('clear', 'Clear the search')}`
        : `The list could not be loaded: ${esc(why(e))}. ${button('retry', 'Try again')}`), 0);
      byId('as-note').textContent = '';
    }
    box.classList.remove('fx-busy');
  }

  function paint({ items, total, ignored = [] }) {
    const { draw = tableHTML, note } = TABS[state.tab];
    state.items = items;
    fill(items.length ? draw(items) : emptyHTML(), num(total));
    paintFilters(); // how many each would give is known now
    byId('as-note').textContent = note ? note(state) : ignored.length ? `This tab does not know: ${ignored.join(', ')}` : '';
  }

  // fill writes the card: the rows, and under them which of how many.
  function fill(what, total) {
    if (Array.isArray(what)) byId('as-table').replaceChildren(...what);
    else byId('as-table').innerHTML = what;
    state.total = total;
    const from = (state.page - 1) * state.size;
    const pages = Math.ceil(total / state.size);
    byId('as-foot').hidden = !total;
    byId('as-size').value = state.size;
    byId('as-range').textContent = `${count(from + 1)}–${count(Math.min(from + state.size, total))} / ${count(total)}`;
    byId('as-page').value = state.page;
    byId('as-pages').textContent = `/ ${count(pages)}`;
    byId('as-prev').disabled = state.page <= 1;
    byId('as-next').disabled = state.page >= pages;
  }

  function heading([name, , , by]) {
    if (!by) return `<th scope="col" class="eg-th">${name}</th>`;
    const now = state.f.sort || TABS[state.tab].sort;
    const on = now.replace('-', '') === by.replace('-', '');
    const down = now[0] === '-';
    return `<th scope="col" class="eg-th" aria-sort="${on ? (down ? 'descending' : 'ascending') : 'none'}"><button type="button" data-as-sort="${on ? (down ? now.slice(1) : `-${now}`) : by}">${name}${on ? ` <span class="eg-sortmark">${down ? '↓' : '↑'}</span>` : ''}</button></th>`;
  }

  function tableHTML(rows) {
    const { cols, width, open } = TABS[state.tab];
    return `<table class="eg-tbl as-tbl" style="min-width:${width}px"><colgroup>${cols.map(([, w]) => `<col style="width:${w}%">`).join('')}</colgroup>
      <thead><tr>${cols.map(heading).join('')}</tr></thead>
      <tbody>${rows.map((r, i) => `<tr class="eg-tr"${open ? ` data-as-row="${i}"` : ''} title="${esc(seen(r))}">${cols.map(([, , cell]) => cell(r)).join('')}</tr>`).join('')}</tbody></table>`;
  }

  function emptyHTML() {
    const { one, nothing } = TABS[state.tab];
    const [title, about, label = 'Launch a scan', view = 'scans'] = typeof nothing === 'function' ? nothing() : nothing;
    const live = state.tab === 'subdomains' && state.live;
    if (filtersSet().length) return say(`No ${one} matches ${state.q ? 'this search and these filters' : 'these filters'}. ${button('clear', 'Clear them')}`);
    if (state.q) return say(`No ${live ? 'live ' : ''}${one} matches this search. ${button('clear', 'Clear the search')}`);
    if (live && !(state.counts && !state.counts.subdomains)) return say(`No subdomain is live. ${button('dead', 'Show all')}`);
    return window.UIHelpers.emptyState('', title, about, label && { label, onclick: `window.navigateTo('${view}')` });
  }

  // ── What is above them ──────────────────────────────────────────────────
  function paintBar() {
    const { examples = [], find } = TABS[state.tab];
    const c = state.counts || JSON.parse(localStorage.getItem('as.counts')); // those of the last visit hold the tabs in place until the new ones are here
    byId('as-total').textContent = c ? `${count(c.total)} assets in total` : '';
    const open = tabs();
    for (const tab of ORDER.filter((t) => TABS[t])) {
      const el = byId(`as-tab-${tab}`);
      const on = tab === state.tab;
      const n = (TABS[tab].count && TABS[tab].count()) || (c && c[tab]);
      el.hidden = !open.includes(tab);
      el.classList.toggle('on', on);
      el.setAttribute('aria-selected', on);
      el.tabIndex = on ? 0 : -1;
      el.querySelector('.fx-n').textContent = n === undefined || n === null ? '' : count(n);
    }
    const strip = byId('as-tabs');
    const chosen = byId(`as-tab-${state.tab}`);
    const left = chosen.offsetLeft - strip.scrollLeft; // on a phone the strip is wider than the page
    if (left < 0 || left + chosen.offsetWidth > strip.clientWidth) strip.scrollLeft = chosen.offsetLeft - (strip.clientWidth - chosen.offsetWidth) / 2;
    byId('as-table').setAttribute('aria-labelledby', chosen.id);
    byId('as-q').placeholder = find || `Search, or ${examples[0]}`;
    byId('as-live').hidden = state.tab !== 'subdomains';
    byId('as-live').querySelector('input').checked = state.live;
    byId('as-how').hidden = !examples.length;
    byId('as-help').innerHTML = `<p>Type a word to look everywhere, or a field and a value: <code>=</code> contains, <code>==</code> is, <code>!=</code> is not. Join them with <code>AND</code>, <code>OR</code> and brackets.</p>
      ${examples.map((q) => `<button type="button" class="eg-menu-item as-mono" data-as-example>${esc(q)}</button>`).join('')}`;
    paintFilters();
  }

  // ── The filters: the platform beside the search box, all others in one menu ──
  const words = (v) => String(v || '').split(',').filter(Boolean);
  const filtersSet = () => Object.keys(state.f).filter((key) => key !== 'sort');
  const options = (list, now) => list.map(([v, name, n]) => `<option value="${esc(v)}"${String(v) === (now || '') ? ' selected' : ''}>${esc(name)}${n === undefined ? '' : ` (${count(n)})`}</option>`).join('');
  function groupHTML({ key, name, many, one, text: about }) {
    const now = state.f[key] || '';
    if (many) {
      return `<fieldset class="as-set"><legend>${esc(name)}</legend>${many.map(([v, label, n, title = '']) => `<label${title && ` title="${esc(title)}"`}><input type="checkbox" data-as-filter="${key}" value="${esc(v)}"${words(now).includes(v) ? ' checked' : ''}> ${esc(label)}${n === undefined ? '' : ` <span class="fx-n">${count(n)}</span>`}</label>`).join('')}</fieldset>`;
    }
    return `<label class="as-set"><span>${esc(name)}</span>${one ? `<select data-as-filter="${key}">${options(one, now)}</select>` : `<input type="search" data-as-filter="${key}" value="${esc(now)}" placeholder="${esc(about)}" autocomplete="off">`}</label>`;
  }
  function paintFilters() {
    const { platforms, filters, main } = TABS[state.tab];
    byId('as-main').hidden = !main;
    if (main) [byId('as-main').textContent, ACTIONS.main] = main;
    const put = (el, html) => { if (el.was !== html) { el.innerHTML = html; el.was = html; } }; // a choice in the middle of being made stays
    byId('as-platform').hidden = !platforms;
    if (platforms) put(byId('as-platform'), options([['', 'All platforms'], ...platforms(state)], state.f.platform));
    byId('as-filters').hidden = !filters;
    if (!filters) return;
    const menu = byId('as-filter-menu');
    const held = document.activeElement && menu.contains(document.activeElement) ? document.activeElement : null;
    const set = filtersSet().filter((key) => key !== 'platform').length;
    byId('as-filters-n').textContent = set || '';
    put(menu, `${filters(state).map(groupHTML).join('')}${set ? button('unfilter', 'Clear filters', 'eg-menu-item') : ''}`);
    if (held && !held.isConnected) [...menu.querySelectorAll('[data-as-filter]')].find((el) => el.dataset.asFilter === held.dataset.asFilter && (el.type !== 'checkbox' || el.value === held.value))?.focus();
  }

  // The menu is written when it opens: by then it is known how many rows there are.
  function paintMenu() {
    const { actions, rows, names } = TABS[state.tab];
    const entries = actions ? actions() : [];
    if (names || !rows) {
      if (state.total && state.total <= COPY_MOST) entries.push(['copy', 'Copy all', copy]);
      if (state.total) entries.push(['download', 'Download', download]);
    }
    entries.push(['hunts', 'Assets of the hunts', () => window.HuntEnginePage.open('/function/assets/')]);
    for (const [act, , run] of entries) ACTIONS[act] = run;
    byId('as-menu').innerHTML = entries.map(([act, name]) => button(act, name, 'eg-menu-item')).join('');
  }

  // ── The search box ──────────────────────────────────────────────────────
  // It suggests like the one of the hunts' Assets page (artex/web, asset-dsl-search.tsx):
  // the fields of the tab, then the signs a field takes, then AND and OR.
  const FIELDS = {
    cname: 'Where a CNAME leads', domain: 'Host or root domain', ip: 'IP address', method: 'GET, POST, …',
    param: 'Name of a parameter', path: 'Path of the URL', platform: 'Platform', port: 'Port', program: 'Name or handle of the program', record_type: 'A, CNAME, …',
    root_domain: 'Root domain', service: 'https, ssh, …', source: 'scan, js, hunt or traffic', status: 'HTTP status', tech: 'Technology', title: 'Title of the page', url: 'Whole URL', live: 'true or false',
  };
  const SIGNS = [['=', 'contains'], ['==', 'is'], ['!=', 'is not']];
  const NUMBER_SIGNS = [['==', 'is'], ['!=', 'is not'], ['>', 'more than'], ['>=', 'this or more'], ['<', 'less than'], ['<=', 'this or less']];
  const JOINS = [['AND', 'both are true'], ['OR', 'one of them is true']];
  // One word of a search: a quoted value or a run without spaces, with a field in front or
  // not. Group 1 is the closing quote, empty while the value is still open.
  const WORD = new RegExp(`(?:(?:${[...Object.keys(FIELDS), 'page_title', 'technology', 'status_code'].join('|')})(?:[=!<>]=|[=<>]))?(?:"[^"]*("?)|[^\\s()]+)`, 'gi');
  const inQuotes = (before) => [...before.matchAll(WORD)].some((w) => w[1] === '');

  function hintsAt(before) {
    if (inQuotes(before)) return []; // a value is being written
    const word = /[^\s()]*$/.exec(before)[0].toLowerCase();
    const hints = (kind, list, end = '') => list.map(([put, about]) => ({ kind, put: put + end, about, over: word.length }));
    const { fields } = TABS[state.tab];
    if (!fields) return []; // plain words
    if (fields.includes(word)) return hints('sign', (['port', 'status'].includes(word) ? NUMBER_SIGNS : SIGNS).map(([sign, about]) => [word + sign, about]));
    const front = before.slice(0, before.length - word.length).trimEnd();
    const joins = front && !/(?:\b(?:and|or)|\()$/i.test(front) ? JOINS.filter(([name]) => name.toLowerCase().startsWith(word)) : [];
    return joins.length ? hints('join', joins, ' ') : hints('field', fields.filter((f) => f.startsWith(word)).map((f) => [f, FIELDS[f]]));
  }

  function paintHints(hints, picked = -1) {
    const box = byId('as-q');
    const list = byId('as-hints');
    Object.assign(state, { hints, picked });
    list.hidden = !hints.length;
    box.setAttribute('aria-expanded', !!hints.length);
    list.innerHTML = hints.map((h, i) => `<li role="option" id="as-hint-${i}" data-as-hint="${i}" data-kind="${h.kind}" aria-selected="${i === picked}"><b>${esc(h.put)}</b> ${esc(h.about)}</li>`).join('');
    if (picked < 0) box.removeAttribute('aria-activedescendant');
    else {
      box.setAttribute('aria-activedescendant', `as-hint-${picked}`);
      list.children[picked].scrollIntoView({ block: 'nearest' });
    }
  }
  const suggest = () => paintHints(hintsAt(byId('as-q').value.slice(0, byId('as-q').selectionStart)));

  // After a pause the search runs, unless its end is still missing: a field without its
  // sign, a sign without its value, half an AND, AND without what follows. Enter searches at once.
  function onType() {
    suggest();
    clearTimeout(state.typing);
    const q = byId('as-q').value;
    const [hint = {}] = state.hints;
    const open = TABS[state.tab].fields && (hint.kind === 'sign' || (hint.kind === 'join' && hint.over) || inQuotes(q) || /(?:[=!<>(]|\b(?:and|or))\s*$/i.test(q));
    if (!open) state.typing = setTimeout(() => { if (q.trim() !== state.q) go({}, true); }, PAUSE);
  }

  function take({ put, over }) {
    const box = byId('as-q');
    const at = box.selectionStart;
    box.setRangeText(put, at - over, at, 'end');
    box.focus();
    onType();
  }

  function onSearchKey(e) {
    const { hints, picked } = state;
    const step = { ArrowDown: 1, ArrowUp: -1 }[e.key];
    if (e.isComposing) return;
    if (hints.length && step) {
      e.preventDefault();
      paintHints(hints, Math.min(Math.max(picked + step, 0), hints.length - 1));
    } else if (hints.length && (picked >= 0 ? ['Enter', 'Tab'].includes(e.key) : e.key === 'Tab' && !e.shiftKey && hints[0].over)) {
      e.preventDefault();
      take(hints[Math.max(picked, 0)]);
    } else if (e.key === 'Enter') {
      paintHints([]);
      go({}, true);
    } else if (hints.length && e.key === 'Escape') {
      e.preventDefault();
      paintHints([]);
    }
  }

  // ── What can be done ────────────────────────────────────────────────────
  // everyName asks for all rows of the search, one name in a line.
  async function everyName() {
    if (TABS[state.tab].names) return new Response(TABS[state.tab].names(state).join('\n'));
    const res = await fetch(`${window.API}/api/assets/export?${query()}`, { headers: await window.buildAuthHeaders() });
    if (!res.ok) throw new Error(((await res.json().catch(() => null)) || {}).error || `HTTP ${res.status}`);
    return res;
  }
  async function copy() {
    try {
      const names = everyName().then((r) => r.text());
      await window.copyToClipboard(names); // the promise itself: Safari refuses what comes long after the click
      toast('success', 'Copied', `${count((await names).trim().split('\n').length)} lines`);
    } catch (e) { toast('error', 'Not copied', why(e)); }
  }
  async function download() {
    const name = `${state.tab}.txt`;
    if (state.total > COPY_MOST) toast('info', 'Preparing the file', 'A list this long takes a moment.');
    try {
      const a = document.createElement('a');
      a.href = URL.createObjectURL(await (await everyName()).blob());
      a.download = name;
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 60000);
    } catch (e) { toast('error', 'Not downloaded', why(e)); }
  }
  async function removeDomain(name) {
    if (!await window.uiConfirm(`Remove "${name}" from the database? This deletes subdomains, related scans (with their files), monitor history for this root, and the subdomain monitor target if present.`)) return;
    try {
      await window.apiDelete(`/api/domains/${encodeURIComponent(name)}`);
      toast('success', 'Domain removed', name);
      load();
    } catch (e) { toast('error', 'Could not delete domain', why(e)); }
  }

  // ── Clicks, changes and keys ────────────────────────────────────────────
  // Those of the menu come from paintMenu.
  const ACTIONS = {
    refresh: load, retry: () => show(true, true), dead: () => go({ live: false }),
    clear: () => go({ q: '', f: {} }), unfilter: () => go({ f: Object.fromEntries(Object.entries(state.f).filter(([key]) => ['platform', 'sort'].includes(key))) }, true),
  };
  function unfold(el) {
    const open = el.parentElement.classList.toggle('open');
    el.textContent = open ? 'Less' : `+${el.dataset.asMore}`;
    el.setAttribute('aria-expanded', open);
    el.setAttribute('aria-label', open ? 'Show less' : `Show ${el.dataset.asMore} more`);
  }
  function onClick(e) {
    const hit = (sel) => e.target.closest(sel);
    const plain = !(e.metaKey || e.ctrlKey || e.shiftKey || e.altKey); // else the browser opens the link somewhere else
    let el;
    if ((el = hit('[data-as]'))) {
      if (hit('#as-menu')) byId('as-actions').querySelector('summary').focus(); // the entry is hidden by the time its dialog closes
      ACTIONS[el.dataset.as]();
    }
    else if ((el = hit('[data-as-tab]'))) goTab(el.dataset.asTab);
    else if ((el = hit('[data-as-sort]'))) filter({ sort: el.dataset.asSort });
    else if ((el = hit('[data-as-more]'))) unfold(el);
    else if ((el = hit('[data-as-delete]'))) removeDomain(el.dataset.asDelete);
    else if ((el = hit('[data-as-example]'))) go({ q: el.textContent });
    else if ((el = hit('#as-prev, #as-next'))) turnTo(state.page + (el.id === 'as-next' ? 1 : -1));
    else if ((el = hit('a[href^="/assets?"]')) && plain) {
      e.preventDefault();
      const { at, program } = read(el.getAttribute('href'));
      if (program) window.ProgramsPage.openByHandle(program.platform, program.handle);
      else go(at);
    } else if (hit('#as-q')) suggest();
    else if ((el = hit('[data-as-row]')) && !hit('a, button')) TABS[state.tab].open(state.items[el.dataset.asRow]);
  }
  function onChange({ target: el }) {
    const key = el.dataset.asFilter;
    if (key && el.type === 'checkbox') filter({ [key]: (el.checked ? [...words(state.f[key]), el.value] : words(state.f[key]).filter((v) => v !== el.value)).join(',') });
    else if (key) filter({ [key]: el.value.trim() });
    else if (el.id === 'as-size') {
      localStorage.setItem('as.size', el.value);
      go({ size: num(el.value) }, true);
    } else if (el.id === 'as-page') {
      const page = num(el.value.replace(/\D/g, ''));
      if (page) turnTo(Math.min(page, Math.ceil(state.total / state.size)));
      else el.value = state.page;
    } else if (el.type === 'checkbox') go({ live: el.checked });
  }
  function onTabKey(e) {
    const open = tabs();
    const to = { ArrowRight: open.indexOf(state.tab) + 1, ArrowLeft: open.indexOf(state.tab) - 1, Home: 0, End: -1 }[e.key];
    if (to === undefined) return;
    e.preventDefault();
    goTab(open.at(to % open.length), true);
    byId(`as-tab-${state.tab}`).focus();
  }
  // Escape, a click next to an open menu and one on an entry close it.
  function closeMenus(e) {
    for (const menu of byId('view-assets').querySelectorAll('details[open]')) {
      if (e.type === 'click' && menu.contains(e.target) && !e.target.closest('.eg-menu button')) continue;
      if (e.type === 'keydown' && e.key !== 'Escape') continue;
      menu.open = false;
      if (e.type === 'keydown') menu.querySelector('summary').focus();
    }
  }
  function wire() {
    const view = byId('view-assets');
    if (view.dataset.wired) return;
    view.dataset.wired = '1';
    byId('as-tabs').innerHTML = ORDER.filter((tab) => TABS[tab]).map((tab) => `<button type="button" class="eg-vtab" role="tab" id="as-tab-${tab}" data-as-tab="${tab}" aria-controls="as-table">${TABS[tab].name} <span class="fx-n"></span></button>`).join('');
    view.addEventListener('click', onClick);
    view.addEventListener('change', onChange);
    byId('as-table').addEventListener('pointerdown', onPress);
    for (const end of ['pointerup', 'pointercancel']) document.addEventListener(end, onRelease);
    byId('as-tabs').addEventListener('keydown', onTabKey);
    byId('as-actions').addEventListener('toggle', paintMenu);
    const box = byId('as-q');
    box.addEventListener('input', onType);
    box.addEventListener('keydown', onSearchKey);
    box.addEventListener('keyup', (e) => { if (['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(e.key)) suggest(); });
    box.addEventListener('focus', suggest);
    box.addEventListener('blur', () => paintHints([]));
    byId('as-hints').addEventListener('mousedown', (e) => {
      e.preventDefault(); // the box keeps the focus
      const el = e.target.closest('[data-as-hint]');
      if (el) take(state.hints[el.dataset.asHint]);
    });
    document.addEventListener('click', closeMenus);
    document.addEventListener('keydown', closeMenus);
  }

  // ── The dialogs of the tabs ─────────────────────────────────────────────
  // dialog opens one of a tab's tools over the page and answers its body. Escape, its
  // button, a click beside it and Back close it.
  function dialog(title) {
    const opener = document.activeElement;
    const layer = document.createElement('div');
    layer.className = 'ff-overlay';
    layer.innerHTML = `<section class="ff-dialog as-dialog" role="dialog" aria-modal="true" aria-label="${esc(title)}" tabindex="-1">
      <div class="ff-head"><h2>${esc(title)}</h2><button type="button" class="tri-x" data-close aria-label="Close">${icon('close', 14)}</button></div>
      <div class="as-dialog-body"></div></section>`;
    const close = () => {
      document.removeEventListener('keydown', onKey, true);
      window.removeEventListener('popstate', close);
      layer.remove();
      byId('view-assets').inert = false;
      if (opener && opener.isConnected) opener.focus();
    };
    const onKey = (e) => { if (e.key === 'Escape') { e.stopPropagation(); close(); } };
    layer.addEventListener('mousedown', (e) => { if (e.target === layer) close(); });
    layer.addEventListener('click', (e) => { if (e.target.closest('[data-close]')) close(); });
    document.addEventListener('keydown', onKey, true);
    window.addEventListener('popstate', close);
    document.body.appendChild(layer);
    byId('view-assets').inert = true;
    layer.querySelector('section').focus();
    return Object.assign(layer.querySelector('.as-dialog-body'), { close });
  }

  window.loadAssetsPage = load;
  window.AssetsPage = {
    // open leads here from another page. url: an address of this page, /assets?tab=…, or of one it replaced
    open(url) {
      history.pushState(null, '', url);
      window.navigateTo('assets', { noHistory: true });
    },
    add(tab, spec) { TABS[tab] = spec; },
    // update draws the rows of a tab again, if it is the one on the screen: there is news in them.
    update(tab) { if (state.tab === tab) show(true, false, true); },
    // redraw draws those that are there once more: they only look different.
    redraw(tab) {
      if (pressed) pressed.then(() => window.AssetsPage.redraw(tab));
      else if (window.state.view === 'assets' && byId('as-table').dataset.tab === tab && state.tab === tab) paint(state);
    },
    dialog, words,
    cells: { NONE, count, icon, td, text, tag, out, ago, time, amount, chips, programPage, onPlatform, ofProgram },
    // clearSessionState forgets the rows when somebody signs out: the next one may see fewer.
    clearSessionState() {
      state.turn++;
      state.counts = null;
      localStorage.removeItem('as.counts');
      Object.assign(state, { f: {}, q: '', items: [] });
      if (!byId('view-assets').dataset.wired) return;
      byId('as-q').value = '';
      fill('', 0);
      delete byId('as-table').dataset.tab;
    },
  };
})();
