/**
 * announcements.js: what the bug bounty platforms announced about their
 * programs, newest first. The server reads the platforms every 30 minutes
 * (POST /api/announcements/sync runs it now); read marks are per user.
 *
 * Titles and bodies are other people's text: every node here is built with
 * textContent, never innerHTML.
 */
(() => {
  'use strict';

  const PER_PAGE = 50;
  const PLATFORM = { bc: 'Bugcrowd', h1: 'HackerOne', ywh: 'YesWeHack', it: 'Intigriti', cantina: 'Cantina' };
  const CSS = `
.ann-bar { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 12px; }
.ann-bar .search-input { flex: 1 1 220px; max-width: 360px; min-width: 0; }
.ann-bar select.search-input { flex: 0 1 220px; }
.ann-check { display: inline-flex; align-items: center; gap: 6px; font-size: 13px; color: var(--text-secondary); }
.ann-status { font-size: 12px; color: var(--text-muted); margin-bottom: 12px; overflow-wrap: anywhere; }
.ann-status .is-error { color: var(--accent-red); }
.ann-item { background: var(--bg-card); border: 1px solid var(--border); border-radius: 12px; padding: 14px 16px; margin-bottom: 10px; }
.ann-item.unread { border-left: 3px solid var(--accent-primary); }
.ann-meta { display: flex; flex-wrap: wrap; align-items: center; gap: 4px 10px; font-size: 12px; color: var(--text-muted); overflow-wrap: anywhere; }
.ann-meta a { color: var(--accent-primary); font-weight: 600; }
.ann-new { color: var(--accent-primary); font-weight: 700; }
.ann-title { margin: 6px 0; font-size: 15px; font-weight: 600; line-height: 1.35; color: var(--text-primary); overflow-wrap: anywhere; }
.ann-body { font-size: 13px; line-height: 1.55; color: var(--text-secondary); white-space: pre-wrap; overflow-wrap: anywhere; }
.ann-actions { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 10px; }
.ann-pager { display: flex; align-items: center; justify-content: center; gap: 10px; font-size: 12px; color: var(--text-muted); }
@media (max-width: 760px) {
  .ann-bar .search-input, .ann-bar select.search-input { flex: 1 1 100%; max-width: none; }
  .ann-actions .btn { flex: 1 1 auto; justify-content: center; }
}`;

  // A body longer than this starts folded.
  const FOLD_CHARS = 480;
  const FOLD_LINES = 6;

  const fresh = () => ({ q: '', platform: '', program: '', unreadOnly: false, offset: 0, list: null, status: null, statusError: false, error: '', open: new Set() });
  const S = fresh();
  let ui = null; // the page's fixed nodes
  let shown = []; // the cards on the page: [id, node]
  let session = 0; // a new sign-in ignores answers meant for the previous one
  let loadSeq = 0;
  let pollTimer = null;
  let searchTimer = null;

  function h(tag, props, ...kids) {
    const n = document.createElement(tag);
    Object.entries(props || {}).forEach(([k, v]) => {
      if (k === 'class') n.className = v;
      else if (k === 'on') Object.entries(v).forEach(([ev, fn]) => n.addEventListener(ev, fn));
      else if (k in { disabled: 1, checked: 1, value: 1, selected: 1 }) n[k] = v;
      else n.setAttribute(k, v);
    });
    kids.flat().forEach((c) => {
      if (c == null || c === '') return;
      n.appendChild(typeof c === 'object' ? c : document.createTextNode(String(c)));
    });
    return n;
  }
  const button = (label, cls, fn) => h('button', { type: 'button', class: 'btn btn-sm ' + cls, on: { click: fn } }, label);
  const active = () => !!(window.state && window.state.view === 'announcements');
  const toast = (title, e) => { if (typeof window.showToast === 'function') window.showToast('error', title, (e && e.message) || String(e || '')); };
  const when = (unix) => (unix ? new Date(unix * 1000).toLocaleString(undefined, { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }) : '');
  // Only a plain https address becomes a link.
  const safeURL = (u) => (/^https:\/\/[^\s"'<>]+$/i.test(String(u || '')) ? String(u) : '');

  function build() {
    const view = document.getElementById('view-announcements');
    if (!view) return false;
    if (ui && ui.root.parentNode === view) return true;
    if (!document.getElementById('ann-style')) {
      const style = document.createElement('style');
      style.id = 'ann-style';
      style.textContent = CSS;
      document.head.appendChild(style);
    }
    ui = {
      search: h('input', { type: 'search', class: 'search-input', placeholder: 'Search announcements', 'aria-label': 'Search announcements', value: S.q, on: { input: onSearch } }),
      program: h('select', { class: 'search-input', 'aria-label': 'Program', on: { change: onProgram } }),
      platform: h('select', { class: 'search-input', 'aria-label': 'Platform', on: { change: onPlatform } }),
      unread: h('input', { type: 'checkbox', checked: S.unreadOnly, on: { change: (e) => { S.unreadOnly = e.target.checked; reload(); } } }),
      sync: button('Sync now', 'btn-primary', syncNow),
      readAll: button('Mark all read', 'btn-ghost', () => markRead(null)),
      subtitle: h('div', { class: 'view-subtitle' }),
      status: h('div', { class: 'ann-status', role: 'status' }),
      list: h('div', { id: 'ann-list' }),
      pager: h('div', { class: 'ann-pager' }),
    };
    ui.root = h('div', {},
      h('div', { class: 'view-header' },
        h('div', { class: 'view-head-main' }, h('div', { class: 'view-title' }, 'Announcements'), ui.subtitle),
        h('div', { class: 'view-head-actions' }, ui.readAll, ui.sync)),
      h('div', { class: 'ann-bar' }, ui.search, ui.platform, ui.program, h('label', { class: 'ann-check' }, ui.unread, 'Unread only')),
      ui.status, ui.list, ui.pager);
    view.replaceChildren(ui.root);
    return true;
  }

  function onSearch(e) {
    S.q = e.target.value;
    clearTimeout(searchTimer);
    searchTimer = setTimeout(reload, 300);
  }
  function onProgram(e) {
    // "bc/acme": the same handle can exist on two platforms.
    const v = e.target.value;
    const cut = v.indexOf('/');
    S.program = cut < 0 ? null : { platform: v.slice(0, cut), program: v.slice(cut + 1) };
    reload();
  }
  function onPlatform(e) {
    S.platform = e.target.value;
    S.program = null;
    reload();
  }

  function reload() { S.offset = 0; return loadList(); }

  async function loadList() {
    const seq = ++loadSeq;
    const p = new URLSearchParams({ limit: String(PER_PAGE), offset: String(S.offset) });
    if (S.q.trim()) p.set('q', S.q.trim());
    const platform = S.program ? S.program.platform : S.platform;
    if (platform) p.set('platform', platform);
    if (S.program) p.set('program', S.program.program);
    if (S.unreadOnly) p.set('unread', '1');
    let list = null;
    let error = '';
    try { list = await window.apiFetch('/api/announcements?' + p); } catch (e) { error = (e && e.message) || 'Could not load announcements'; }
    if (seq !== loadSeq) return; // a newer search or filter is on its way
    S.error = error;
    if (list) S.list = list;
    render();
  }

  async function loadStatus() {
    const was = !!(S.status && S.status.syncing);
    const mine = session;
    let status = null;
    try { status = await window.apiFetch('/api/announcements/status'); } catch (e) { /* asked again below */ }
    if (mine !== session) return;
    clearTimeout(pollTimer);
    S.statusError = !status;
    if (status) S.status = status;
    renderStatus();
    if (!status) {
      if (active()) pollTimer = setTimeout(loadStatus, 15000);
      return;
    }
    if (S.status.syncing && active()) pollTimer = setTimeout(loadStatus, 4000);
    if (was && !S.status.syncing) loadList();
  }

  async function syncNow() {
    ui.sync.disabled = true;
    try {
      await window.apiPost('/api/announcements/sync', {});
      S.status = Object.assign({}, S.status, { syncing: true });
    } catch (e) { toast('Could not start the sync', e); }
    await loadStatus();
    renderStatus();
  }

  // markRead marks one announcement, or every one when item is null.
  async function markRead(item) {
    try {
      const r = await window.apiPost('/api/announcements/read', item ? { ids: [item.id] } : { all: true, up_to: (S.list && S.list.newest) || 0 });
      if (!S.list) return;
      (item ? [item] : S.list.items).forEach((a) => { a.read = true; });
      S.list.unread = Number(r.unread) || 0;
      render();
    } catch (e) { toast('Could not mark as read', e); }
  }

  function render() {
    if (!build()) return;
    const focused = document.activeElement;
    const held = focused && shown.find(([, node]) => node.contains(focused));
    renderFilters();
    renderStatus();
    const l = S.list;
    ui.subtitle.textContent = l ? `${Number(l.unread) || 0} unread` : 'News from the bug bounty platforms about their programs';
    ui.readAll.disabled = !l || !l.unread;
    shown = [];
    if (S.error) {
      ui.list.replaceChildren(empty('Could not load announcements', S.error));
      ui.pager.replaceChildren();
      return;
    }
    const items = (l && l.items) || [];
    const filtered = S.q.trim() || S.platform || S.program || S.unreadOnly;
    shown = items.map((a) => [a.id, card(a)]);
    ui.list.replaceChildren(...(items.length ? shown.map(([, node]) => node)
      : [filtered ? empty('Nothing matches', 'Change the search or the filters.') : empty('No announcements yet', 'They appear here after the first sync.')]));
    // The cards are new nodes: give the keyboard its place back.
    const again = held && shown.find(([id]) => id === held[0]);
    if (again) (again[1].querySelector(focused.tagName === 'A' ? 'a' : 'button') || again[1]).focus({ preventScroll: true });
    const total = (l && l.total) || 0;
    const go = (d) => () => {
      // Ones read on this page have left the unread list, so what follows moved up.
      const gone = d > 0 && S.unreadOnly ? items.filter((a) => a.read).length : 0;
      S.offset = Math.max(0, S.offset + d - gone);
      loadList();
    };
    ui.pager.replaceChildren(...(total > PER_PAGE || S.offset > 0 ? [
      Object.assign(button('Newer', 'btn-ghost', go(-PER_PAGE)), { disabled: S.offset === 0 }),
      h('span', {}, `${total ? Math.min(S.offset + 1, total) : 0} to ${Math.min(S.offset + PER_PAGE, total)} of ${total}`),
      Object.assign(button('Older', 'btn-ghost', go(PER_PAGE)), { disabled: S.offset + PER_PAGE >= total }),
    ] : []));
  }

  function empty(title, desc) {
    return h('div', { class: 'empty-state' }, h('div', { class: 'empty-title' }, title), h('div', { class: 'empty-desc' }, desc));
  }

  function card(a) {
    const body = String(a.body || '');
    const long = body.length > FOLD_CHARS || body.split('\n').length > FOLD_LINES;
    const open = S.open.has(a.id);
    const link = safeURL(a.url);
    const program = a.program_name || a.program_handle || '';
    const platform = PLATFORM[a.platform] || a.platform;
    const folded = Array.from(body.split('\n').slice(0, FOLD_LINES).join('\n')).slice(0, FOLD_CHARS).join('').trimEnd() + '…';
    const actions = [];
    if (long) {
      actions.push(button(open ? 'Show less' : 'Show more', 'btn-ghost', () => {
        if (open) S.open.delete(a.id); else S.open.add(a.id);
        render();
        if (!open && !a.read) markRead(a);
      }));
    }
    if (!a.read) actions.push(button('Mark read', 'btn-ghost', () => markRead(a)));
    return h('article', { class: 'ann-item' + (a.read ? '' : ' unread'), tabindex: '-1' },
      h('div', { class: 'ann-meta' },
        a.read ? null : h('span', { class: 'ann-new' }, 'Unread'),
        program && (link ? h('a', { href: link, target: '_blank', rel: 'noopener noreferrer', title: `Open on ${platform}` }, program) : h('strong', {}, program)),
        h('span', { class: 'badge badge-muted' }, platform),
        h('span', {}, when(a.published_at) || `Seen ${when(a.first_seen_at)}`),
        a.author ? h('span', {}, `by ${a.author}`) : null),
      h('h3', { class: 'ann-title' }, a.title),
      body ? h('div', { class: 'ann-body' }, long && !open ? folded : body) : null,
      actions.length ? h('div', { class: 'ann-actions' }, actions) : null);
  }

  function renderFilters() {
    const all = (S.list && S.list.programs) || [];
    const platforms = Array.from(new Set(Object.keys({ bc: 1 }).concat(all.map((p) => p.platform))));
    ui.platform.replaceChildren(h('option', { value: '' }, 'All platforms'),
      ...platforms.map((p) => h('option', { value: p }, PLATFORM[p] || p)));
    ui.platform.value = S.platform;
    ui.program.replaceChildren(h('option', { value: '' }, 'All programs'),
      ...all.filter((p) => !S.platform || p.platform === S.platform)
        .map((p) => h('option', { value: `${p.platform}/${p.program}` }, `${p.name} (${p.count})`)));
    ui.program.value = S.program ? `${S.program.platform}/${S.program.program}` : '';
  }

  function renderStatus() {
    if (!build()) return;
    const st = S.status;
    ui.sync.disabled = !st || !!st.syncing || !st.has_account;
    ui.sync.textContent = st && st.syncing ? 'Syncing…' : 'Sync now';
    const lost = S.statusError ? [h('div', { class: 'is-error' }, 'Could not read the sync status. Trying again soon.')] : [];
    if (!st) { ui.status.replaceChildren(...lost); return; }
    if (!st.has_account) {
      ui.status.replaceChildren(h('div', {}, 'No Bugcrowd account is saved. An admin can add one in Settings.'), ...lost);
      return;
    }
    const ago = typeof window.timeAgo === 'function' ? window.timeAgo : (d) => new Date(d).toLocaleString();
    const rows = [...lost, h('div', {}, st.last_sync ? `Last sync ${ago(st.last_sync * 1000)}. ` : 'Not synced yet. ', `Runs every ${Number(st.every_minutes) || 30} minutes.`)];
    if (st.error) rows.push(h('div', { class: 'is-error' }, `The last sync had a problem: ${st.error}`));
    (st.accounts || []).forEach((a) => {
      const name = `${PLATFORM[a.platform] || a.platform} ${a.account}`;
      if (a.error) rows.push(h('div', { class: 'is-error' }, `${name}: ${a.error}`));
      else if (st.syncing && a.due) rows.push(h('div', {}, `${name}: read ${Number(a.checked) || 0} of ${a.due} programs`));
      if (a.source === 'session' && a.next_at * 1000 > Date.now()) {
        rows.push(h('div', {}, `${name} has no API token, so it is read at most once an hour. Next read after ${new Date(a.next_at * 1000).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })}.`));
      }
    });
    ui.status.replaceChildren(...rows);
  }

  async function loadAnnouncementsPage() {
    if (!build()) return;
    if (!S.list) ui.list.replaceChildren(empty('Loading…', ''));
    await Promise.all([loadList(), loadStatus()]);
  }

  // The next user of this tab has their own read marks.
  function clearSessionState() {
    session++;
    loadSeq++;
    clearTimeout(pollTimer);
    clearTimeout(searchTimer);
    Object.assign(S, fresh());
    shown = [];
    if (ui) ui.root.replaceChildren();
    ui = null;
  }

  window.AnnouncementsPage = { clearSessionState };
  window.loadAnnouncementsPage = loadAnnouncementsPage;
})();
