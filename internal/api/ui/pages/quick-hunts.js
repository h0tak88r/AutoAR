// Quick hunts: hunts on one new address, which AutoAR starts itself. On top are the
// addresses it is not sure about: they wait for a yes or a no. Below is everything else.
// The page's frame is in index.html and stays while the list is read again, so a search, an
// open editor and a half typed program survive. Addresses, programs, reasons and facts come
// from targets and platforms: they are escaped wherever they are shown, and only web
// addresses link.
(() => {
  const API = '/api/hunt/engine/quick';
  const SIZE = 50;
  const STATES = { running: 'Running', queued: 'Queued', checking: 'Checking', done: 'Done', skipped: 'Skipped', failed: 'Failed' };
  const KINDS = { subdomain: 'New subdomain', scope: 'New in scope', manual: 'Added by hand', hit: 'Nuclei hit' };
  const SEVERITIES = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' };
  const NONE = {
    '': 'No other quick runs yet.', running: 'No quick run is active.', queued: 'No quick run is waiting for its turn.', checking: 'No address is being checked.',
    done: 'No quick run is done yet.', skipped: 'Nothing was skipped.', failed: 'No quick run has failed.',
  };
  // What a click on a row does. A running hunt is stopped on its own page.
  const AGAIN = { skipped: 'Run it', done: 'Run again', failed: 'Run again' };
  const STOPS = ['queued', 'checking'];

  // busy: the ids whose answer is on its way. pending: how many changes are.
  const state = { data: null, asks: [], settings: null, tab: '', q: '', offset: 0, turn: 0, pending: 0, busy: new Set() };

  const byId = (id) => document.getElementById(id);
  const esc = (v) => window.esc(v == null ? '' : v);
  const icon = (name, size) => window.uiIcon(name, size);
  const num = (v) => Number(v) || 0;
  const has = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
  const toast = (...args) => window.showToast(...args);
  const why = (e) => String((e && e.message) || e);
  const platformName = (p) => (has(window.TasksPage.PLATFORMS, p) ? window.TasksPage.PLATFORMS[p] : p);

  // ── Reading ─────────────────────────────────────────────────────────────
  // load reads the page again. A quiet one is not asked for by anybody: when it fails, what is
  // on the page stays.
  async function load(quiet = false) {
    wire();
    const turn = ++state.turn;
    const query = new URLSearchParams({ state: state.tab, q: state.q, limit: SIZE, offset: state.offset });
    try {
      const [asks, data] = await Promise.all([window.apiFetch(`${API}?state=waiting&limit=${SIZE}&offset=0`), window.apiFetch(`${API}?${query}`)]);
      if (turn !== state.turn) return;
      if (state.offset && state.offset >= num(data.total)) { // the last page has become empty
        state.offset = Math.max(0, Math.ceil(num(data.total) / SIZE) - 1) * SIZE;
        await load(quiet);
        return;
      }
      Object.assign(state, { data, asks: inPlace(asks.items || []) });
      if (!state.pending || !state.settings) state.settings = data.settings || {};
      render();
    } catch (e) {
      if (turn !== state.turn || (quiet && state.data)) return;
      paint(byId('qh-list'), say('The quick runs could not be loaded', `${esc(why(e))} <button type="button" class="tri-link" data-qh="retry">Try again</button>`));
      byId('qh-pager').hidden = true;
    }
  }

  // inPlace keeps the cards where they are and puts new ones behind them: none may slide
  // under a click that was meant for another.
  function inPlace(items) {
    const at = new Map(state.asks.map((x, i) => [x.id, i]));
    const place = (x) => (at.has(x.id) ? at.get(x.id) : at.size);
    return [...items].sort((a, b) => place(a) - place(b));
  }

  // refresh is the page's part in the polling of the dashboard.
  const refresh = () => (state.pending ? undefined : load(true));

  // change sends something and reads the page again once nothing else is on its way.
  async function change(failed, send) {
    state.turn++; // an answer that is on its way does not know of it yet
    state.pending++;
    try { await send(); } catch (e) { toast('error', failed, why(e)); }
    state.pending--;
    if (!state.pending) await load(true);
  }

  // ── Drawing ─────────────────────────────────────────────────────────────
  // paint writes a part when it has changed, and leaves the focus on the same control.
  const painted = new WeakMap();
  function paint(el, html) {
    if (painted.get(el) === html) return;
    painted.set(el, html);
    const at = el.contains(document.activeElement) ? document.activeElement.dataset : {};
    el.innerHTML = html;
    if (at.qh) el.querySelector(`[data-qh="${at.qh}"]${at.id ? `[data-id="${at.id}"]` : ''}`)?.focus();
  }

  const say = (title, html = '') => `<div class="empty-state"><div class="empty-title">${title}</div>${html ? `<div class="empty-sub qh-say">${html}</div>` : ''}</div>`;

  function render() {
    const { data } = state;
    const waiting = num(data.counts?.waiting);
    const ready = String(data.ready || '');
    byId('qh-ready').hidden = !ready;
    paint(byId('qh-ready'), ready ? `${icon('warning', 14)}<div>${esc(ready)} <a href="/settings" data-qh="settings">Open Settings</a></div>` : '');
    if (!state.pending) renderBar();
    renderAsks();
    renderTabs();
    renderList();
    window.HuntEnginePage.quickWaiting(waiting);
  }

  function renderBar() {
    const s = state.settings;
    if (!s) return;
    document.querySelectorAll('[data-qh-set]').forEach((el) => {
      el.disabled = false;
      if (el.type === 'checkbox') el.checked = !!s[el.dataset.qhSet];
      else el.value = String(num(s[el.dataset.qhSet]) || 1);
    });
    const skip = s.skip || [];
    byId('qh-never').disabled = false;
    byId('qh-never').textContent = skip.length ? `Never on ${skip.length} ${skip.length === 1 ? 'program' : 'programs'}` : 'Never on';
    paint(byId('qh-skip-list'), skip.map((key, i) => {
      const [platform, handle] = split(key);
      return `<span class="tri-chip"><span dir="auto">${esc(handle)}</span> ${esc(platformName(platform))}<button type="button" class="qh-x" data-qh="unskip" data-id="${i}" aria-label="Remove ${esc(key)}" title="Remove">${icon('close', 12)}</button></span>`;
    }).join(''));
  }

  // split takes a program written as "h1 acme" apart.
  function split(key) {
    const [, platform, handle] = /^\s*(\S+)\s+(\S.*?)\s*$/.exec(String(key || '')) || ['', '', String(key || '')];
    return [platform, handle];
  }

  function renderAsks() {
    const { asks, data } = state;
    const waiting = Math.max(num(data.counts?.waiting), asks.length);
    byId('qh-asks').hidden = !asks.length;
    paint(byId('qh-asks'), !asks.length ? '' : `<h2 class="qh-title">Waiting for your decision <span>${waiting.toLocaleString()}</span></h2>
      <div class="qh-cards">${asks.map(askHTML).join('')}</div>
      ${waiting > asks.length ? `<p class="qh-more">${(waiting - asks.length).toLocaleString()} more after these.</p>` : ''}`);
  }

  function askHTML(x) {
    const id = num(x.id);
    const off = state.busy.has(id) ? ' disabled' : '';
    const facts = (x.facts || []).filter((f) => f && (f.label || f.value));
    return `<article class="qh-card">
      <h3>${siteLink(x.target)}</h3>
      <div class="qh-sub">${[programHTML(x), kindOf(x), foundAt(x)].filter(Boolean).join(' · ')}</div>
      ${x.reason ? `<p dir="auto">${esc(x.reason)}</p>` : ''}
      ${facts.length ? `<dl>${facts.map((f) => `<div><dt dir="auto">${esc(f.label)}</dt><dd dir="auto">${esc(f.value)}</dd></div>`).join('')}</dl>` : ''}
      <div class="qh-act"><button type="button" class="btn btn-primary btn-sm" data-qh="hunt" data-id="${id}"${off}>Run it</button><button type="button" class="btn btn-ghost btn-sm" data-qh="skip" data-id="${id}"${off}>Skip</button></div>
    </article>`;
  }

  const kindOf = (x) => (has(KINDS, x.kind) ? KINDS[x.kind] : '');
  const ago = (sec) => esc(window.timeAgo(num(sec) * 1000));
  const fullTime = (sec) => new Date(num(sec) * 1000).toLocaleString();
  const foundAt = (x) => (num(x.created_at) ? `<span title="${esc(fullTime(x.created_at))}">${ago(x.created_at)}</span>` : '');

  // webAddress is the address a browser opens for a target, or '' when it is none.
  function webAddress(v) {
    const text = String(v || '').trim();
    const url = /^https?:\/\//i.test(text) ? text : /^[\w.-]+(:\d+)?([/?#]|$)/.test(text) ? `https://${text}` : '';
    if (!url || /[\s"'<>`\\]/.test(url)) return '';
    try { return new URL(url).href; } catch { return ''; }
  }

  // siteLink opens the address itself in a new tab: its name with an icon, or the icon alone.
  function siteLink(target, alone) {
    const url = webAddress(target);
    if (!url) return alone ? '' : esc(target);
    return `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer"${alone ? ` class="qh-out" aria-label="Open ${esc(target)}" title="Open the address"` : ''}>${alone ? '' : esc(target)}${icon('external', 13)}</a>`;
  }

  function programHTML(x) {
    const name = esc(x.program || x.handle);
    if (!name) return '';
    const url = /^https?:/i.test(String(x.program_url || '')) ? webAddress(x.program_url) : '';
    const shown = url ? `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer" dir="auto">${name}</a>` : `<span dir="auto">${name}</span>`;
    return x.platform ? `${shown} on ${esc(platformName(x.platform))}` : shown;
  }

  function renderTabs() {
    const counts = state.data.counts || {};
    const all = Object.keys(STATES).reduce((sum, k) => sum + num(counts[k]), 0);
    paint(byId('qh-tabs'), Object.entries({ '': 'All', ...STATES }).map(([k, name]) => {
      const n = k ? num(counts[k]) : all;
      const on = k === state.tab;
      return `<button type="button" class="eg-vtab${on ? ' on' : ''}" data-qh="tab" data-id="${k || 'all'}"${on ? ' aria-current="true"' : ''}>${name}${n ? `<span class="qh-n">${n.toLocaleString()}</span>` : ''}</button>`;
    }).join(''));
  }

  function renderList() {
    const { data, offset } = state;
    const rows = (data.items || []).filter((x) => x.state !== 'waiting'); // those are the cards
    const total = num(data.total);
    const pager = byId('qh-pager');
    paint(byId('qh-list'), rows.length ? tableHTML(rows) : emptyHTML());
    pager.hidden = total <= SIZE;
    const turn = (to, name, label, off) => `<button type="button" class="btn btn-ghost fx-pg" data-qh="page" data-id="${to}" aria-label="${label}"${off ? ' disabled' : ''}>${name}</button>`;
    paint(pager, total <= SIZE ? '' : `<span class="fx-pagecount">Page ${offset / SIZE + 1} of ${Math.ceil(total / SIZE)}</span>
      ${turn('back', '‹', 'Previous page', !offset)}${turn('on', '›', 'Next page', offset + SIZE >= total)}`);
  }

  function emptyHTML() {
    if (state.q) return say('No quick run matches.');
    if (state.tab || Object.values(state.data.counts || {}).some((n) => num(n) > 0)) return say(NONE[state.tab]);
    const { subdomains, scope, hits } = state.settings;
    const what = new Intl.ListFormat('en').format([subdomains && 'new live subdomains', scope && 'addresses newly added to a scope', hits && 'high and critical nuclei hits'].filter(Boolean));
    return say('No quick runs yet', what ? `AutoAR looks for ${what}. What it finds appears here.`
      : 'Switch on New subdomains, New scope or Nuclei hits, and what AutoAR finds and tests appears here. Or start one yourself with Quick run.');
  }

  function tableHTML(rows) {
    const head = { target: 'Address', program: 'Program', state: 'State', why: 'Why', found: 'Findings', when: 'When' };
    return `<table class="eg-tbl fx-tbl qh-tbl"><thead><tr>${Object.entries(head).map(([k, name]) => `<th scope="col" class="eg-th qh-c-${k}">${name}</th>`).join('')}
      <th scope="col" class="eg-th qh-c-act" aria-label="Actions"></th></tr></thead><tbody>${rows.map(rowHTML).join('')}</tbody></table>`;
  }

  const huntAt = (x) => (num(x.task_id) > 0 ? `/hunts/function/tasks/detail/?id=${num(x.task_id)}` : '');

  function rowHTML(x) {
    const id = num(x.id);
    const hunt = huntAt(x);
    const name = `<span class="qh-name">${esc(x.target)}</span>`;
    const button = (act, text) => `<button type="button" class="btn btn-ghost btn-sm" data-qh="${act}" data-id="${id}" aria-label="${text}: ${esc(x.target)}"${state.busy.has(id) ? ' disabled' : ''}>${text}</button>`;
    return `<tr class="eg-tr">
      <th scope="row" class="qh-c-target" title="${esc(x.target)}"><div class="qh-line">${hunt ? `<a href="${hunt}" data-hunt-link>${name}</a>` : name}${siteLink(x.target, true)}</div><div class="qh-sub">${kindOf(x)}</div></th>
      <td class="qh-c-program">${programHTML(x)}</td>
      <td class="qh-c-state"${x.decided_by ? ` title="Decided by ${esc(x.decided_by)}"` : ''}>${has(STATES, x.state) ? `<span class="tri-pill" data-qh-state="${x.state}">${STATES[x.state]}</span>` : esc(x.state)}</td>
      <td class="qh-c-why" title="${esc(x.reason)}">${x.reason ? `<div dir="auto">${esc(x.reason)}</div>` : ''}</td>
      <td class="qh-c-found">${hunt ? `<a href="${hunt}" data-hunt-link title="Open the AutoAi run">${foundHTML(x)}</a>` : ''}</td>
      <td class="qh-c-when" title="${esc(timesOf(x))}">${ago(x.ended_at || x.started_at || x.changed_at || x.created_at)}</td>
      <td class="qh-c-act">${has(AGAIN, x.state) ? button('hunt', AGAIN[x.state]) : STOPS.includes(x.state) ? button('skip', 'Skip') : ''}</td>
    </tr>`;
  }

  function foundHTML(x) {
    const pills = Object.keys(SEVERITIES).filter((s) => num(x.findings?.[s]) > 0)
      .map((s) => `<span class="tri-pill" data-sev="${s}">${num(x.findings[s]).toLocaleString()} ${SEVERITIES[s]}</span>`).join('');
    return pills || (x.state === 'done' ? 'No findings' : 'Open AutoAi run');
  }

  const timesOf = (x) => [['Found', x.created_at], ['Started', x.started_at], ['Ended', x.ended_at]].filter(([, sec]) => num(sec)).map(([name, sec]) => `${name} ${fullTime(sec)}`).join('\n');

  // ── What people do ──────────────────────────────────────────────────────
  async function decide(id, hunt) {
    if (state.busy.has(id)) return;
    state.busy.add(id);
    renderAsks();
    renderList();
    await change(hunt ? 'The quick run was not started' : 'The address was not skipped', async () => {
      try {
        const res = await window.apiPost(`${API}/${id}/decide`, { hunt });
        toast('success', (res && res.message) || (hunt ? 'The quick run is queued' : 'Skipped'));
      } finally { state.busy.delete(id); }
      state.asks = state.asks.filter((x) => num(x.id) !== id);
    });
    if (state.data) render(); // the list could not be read again: its buttons work all the same
  }

  // save sends one setting. The page shows it at once and takes it back when it fails.
  async function save(name, value) {
    const before = state.settings[name];
    state.settings = { ...state.settings, [name]: value };
    renderBar();
    await change('Not saved', async () => {
      try { await window.apiPut(`${API}/settings`, { [name]: value }); } catch (e) {
        state.settings = { ...state.settings, [name]: before };
        throw e;
      }
    });
    renderBar();
  }

  // programIn reads "h1 acme" out of a field, which is also what a pick from the list writes.
  function programIn(text) {
    const [platform, handle] = split(text);
    if (!handle || !has(window.TasksPage.PLATFORMS, platform.toLowerCase())) throw new Error('Choose a program from the list, or type its platform and handle, like h1 acme.');
    return { platform: platform.toLowerCase(), handle };
  }

  function addSkip(text) {
    const field = byId('qh-skip-in');
    let key;
    try {
      const p = programIn(text);
      key = `${p.platform} ${p.handle}`;
    } catch (e) { toast('error', 'Not added', why(e)); return; }
    field.value = '';
    field.focus();
    const skip = state.settings.skip || [];
    if (!skip.includes(key)) save('skip', [...skip, key]);
  }

  function showSkip(on) {
    byId('qh-skip').hidden = !on;
    byId('qh-never').setAttribute('aria-expanded', String(on));
    if (on) byId('qh-skip-in').focus();
  }

  function add() {
    const { box, form } = window.TestAccountsPage.openForm('Quick run', `
        <div class="ff-field ff-wide"><span id="qh-new-program">Program</span><div class="tk-suggest-wrap"><input name="program" required maxlength="200" spellcheck="false" autocomplete="off" placeholder="Program name, or h1 acme"
          role="combobox" aria-labelledby="qh-new-program" aria-autocomplete="list" aria-expanded="false" aria-controls="qh-new-hits"><div class="tk-suggest" id="qh-new-hits" role="listbox" hidden></div></div></div>
        <label class="ff-field ff-wide"><span>Address</span><input name="target" required maxlength="500" spellcheck="false" autocomplete="off" placeholder="app.example.com"></label>
        <p class="ta-hint ff-wide">It is hunted without a check whether the address is new.</p>`, 'Start', async (text) => {
      const res = await window.apiPost(API, { ...programIn(text('program')), target: text('target') });
      toast('success', (res && res.message) || 'The quick run is queued');
    }, () => load(true));
    box.classList.add('qh-dialog');
    const { program, target } = form.elements;
    program.addEventListener('input', () => window.TasksPage.suggest(program, box.querySelector('.tk-suggest'), (p) => {
      program.value = `${p.platform} ${p.handle}`;
      target.focus();
    }));
    program.focus();
  }

  const acts = {
    add,
    retry: () => load(),
    hunt: (id) => decide(num(id), true),
    skip: (id) => decide(num(id), false),
    tab: (id) => { Object.assign(state, { tab: id === 'all' ? '' : id, offset: 0 }); if (state.data) renderTabs(); load(); },
    page: (id) => { state.offset = Math.max(0, state.offset + (id === 'on' ? SIZE : -SIZE)); load(); },
    never: () => showSkip(byId('qh-skip').hidden),
    unskip: (i) => save('skip', (state.settings.skip || []).filter((_, at) => at !== num(i))),
    settings: () => { window.state._settingsTab = 'ai'; window.navigateTo('settings'); },
  };

  function wire() {
    const view = byId('view-quick-hunts');
    if (view.dataset.wired) return;
    view.dataset.wired = '1';
    view.addEventListener('click', (e) => {
      const on = e.target.closest('[data-qh]');
      if (!on) return;
      if (e.detail > 1 && ['hunt', 'skip'].includes(on.dataset.qh)) return; // the second half of a double click would land on the next card
      if (on.getAttribute('href')) {
        if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return; // the browser opens it somewhere else
        e.preventDefault();
      }
      acts[on.dataset.qh](on.dataset.id);
    });
    view.addEventListener('change', (e) => {
      const name = e.target.dataset.qhSet;
      if (name) save(name, e.target.type === 'checkbox' ? e.target.checked : num(e.target.value));
    });
    let typing = null;
    byId('qh-search').addEventListener('input', (e) => {
      clearTimeout(typing);
      typing = setTimeout(() => { Object.assign(state, { q: e.target.value.trim(), offset: 0 }); load(); }, 250);
    });
    const field = byId('qh-skip-in');
    const hits = byId('qh-skip-hits');
    field.addEventListener('input', () => window.TasksPage.suggest(field, hits, (p) => addSkip(`${p.platform} ${p.handle}`)));
    byId('qh-skip-form').addEventListener('submit', (e) => { e.preventDefault(); hits.hidden = true; addSkip(field.value); });
    byId('qh-skip').addEventListener('keydown', (e) => {
      if (e.key !== 'Escape') return;
      if (!hits.hidden) hits.hidden = true;
      else { showSkip(false); byId('qh-never').focus(); }
    });
  }

  // The next user of this tab must not see this one's hunts.
  function clearSessionState() {
    Object.assign(state, { data: null, asks: [], settings: null, tab: '', q: '', offset: 0, turn: state.turn + 1 });
    state.busy.clear();
    if (!byId('view-quick-hunts')) return;
    byId('qh-search').value = '';
    byId('qh-skip-in').value = '';
    showSkip(false);
    ['qh-ready', 'qh-skip-list', 'qh-asks', 'qh-tabs', 'qh-list', 'qh-pager'].forEach((id) => paint(byId(id), ''));
  }

  window.QuickHuntsPage = { load: () => load(), refresh, clearSessionState };
})();
