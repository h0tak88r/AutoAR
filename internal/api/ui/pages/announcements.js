/**
 * announcements.js: what the bug bounty platforms announced about their
 * programs, newest first: the last tab of Assets. The server reads the platforms
 * every 30 minutes (POST /api/announcements/sync runs it now); read marks are per user.
 *
 * Titles and bodies are other people's text: every node here is built with
 * textContent, never innerHTML.
 */
(() => {
  'use strict';

  const PLATFORM = { bc: 'Bugcrowd', h1: 'HackerOne', ywh: 'YesWeHack', it: 'Intigriti', cantina: 'Cantina' };
  // A body longer than this starts folded.
  const FOLD_CHARS = 480;
  const FOLD_LINES = 6;

  // gone: how many were read while only the unread ones were listed. They have left that
  // list on the server, so what comes behind them has moved up by as many.
  const fresh = () => ({ list: null, of: '', gone: 0, status: null, statusError: false, open: new Set() });
  const S = fresh();
  let session = 0; // a new sign-in ignores answers meant for the previous one
  let pollTimer = null;

  function h(tag, props, ...kids) {
    const n = document.createElement(tag);
    Object.entries(props || {}).forEach(([k, v]) => {
      if (k === 'class') n.className = v;
      else if (k === 'on') Object.entries(v).forEach(([ev, fn]) => n.addEventListener(ev, fn));
      else n.setAttribute(k, v);
    });
    kids.flat().forEach((c) => {
      if (c == null || c === '') return;
      n.appendChild(typeof c === 'object' ? c : document.createTextNode(String(c)));
    });
    return n;
  }
  const button = (label, fn, more) => h('button', { type: 'button', class: 'btn btn-sm btn-ghost', ...more, on: { click: fn } }, label);
  const active = () => window.state.view === 'assets' && new URLSearchParams(location.search).get('tab') === 'announcements';
  // redraw keeps the keyboard on the announcement it was on: its buttons are new ones.
  function redraw() {
    const at = document.activeElement;
    const held = at && at.closest && at.closest('.ann-item');
    window.AssetsPage.redraw('announcements');
    if (!held) return;
    const now = document.querySelector(`.ann-item[data-key="${Number(held.dataset.key)}"]`);
    if (now) ((at.matches('[data-fold]') && now.querySelector('[data-fold]')) || now).focus();
  }
  const toast = (title, e) => window.showToast('error', title, (e && e.message) || String(e || ''));
  const when = (unix) => (unix ? new Date(unix * 1000).toLocaleString(undefined, { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }) : '');
  // Only a plain https address becomes a link.
  const safeURL = (u) => (/^https:\/\/[^\s"'<>]+$/i.test(String(u || '')) ? String(u) : '');

  let asked = 0; // the number of the last question: only its answer counts
  async function rows({ q, f, page, size }, again) {
    const turn = ++asked;
    const cut = (f.program || '').indexOf('/'); // "bc/acme": the same handle can exist on two platforms
    const p = new URLSearchParams({ ...(q && { q }), ...(f.platform && { platform: f.platform }), ...(f.unread && { unread: '1' }) });
    if (f.program) { p.set('platform', f.program.slice(0, cut)); p.set('program', f.program.slice(cut + 1)); }
    if (S.of !== String(p) || page === 1) Object.assign(S, { of: String(p), gone: 0 });
    p.set('limit', size);
    p.set('offset', Math.max(0, (page - 1) * size - S.gone));
    if (again || !S.status) loadStatus();
    const d = await window.apiFetch(`/api/announcements?${p}`);
    if (turn === asked) S.list = d;
    return { items: d.items || [], total: (Number(d.total) || 0) + S.gone };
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
    if (!active()) return;
    if (!status || status.syncing) pollTimer = setTimeout(loadStatus, status ? 4000 : 15000);
    if (was && status && !status.syncing) window.AssetsPage.update('announcements');
    else redraw();
  }

  async function sync() {
    try {
      await window.apiPost('/api/announcements/sync', {});
      S.status = { ...S.status, syncing: true };
    } catch (e) { toast('Could not start the sync', e); }
    await loadStatus();
  }

  // markRead marks one announcement, or every one when item is null.
  async function markRead(item) {
    try {
      const r = await window.apiPost('/api/announcements/read', item ? { ids: [item.id] } : { all: true, up_to: (S.list && S.list.newest) || 0 });
      if (!S.list) return;
      for (const a of item ? [item] : S.list.items) {
        if (!a.read && S.of.includes('unread=1')) S.gone++;
        a.read = true;
      }
      S.list.unread = Number(r.unread) || 0;
      redraw();
    } catch (e) { toast('Could not mark as read', e); }
  }

  // note says how many are unread and how old the list is, and what went wrong when no
  // card is there to stand under it.
  function note() {
    return [state(), ...(S.list && (S.list.items || []).length ? [] : troubles())].join(' ');
  }
  function state() {
    const st = S.status;
    const unread = S.list ? `${Number(S.list.unread) || 0} unread. ` : '';
    if (!st) return unread;
    return unread + (st.syncing ? 'Reading the platforms now.' : st.last_sync ? `Last sync ${window.timeAgo(st.last_sync * 1000)}.` : 'Not synced yet.');
  }

  // problems are what stands above the cards: only what went wrong, or why nothing comes.
  function problems() {
    const lines = troubles();
    return lines.length ? [h('div', { class: 'ann-status' }, lines.map((line) => h('div', {}, line)))] : [];
  }
  function troubles() {
    const st = S.status;
    const lines = S.statusError ? ['Could not read the sync status. Trying again soon.'] : [];
    if (st && !st.has_account) lines.push('No Bugcrowd account is saved. An admin can add one in Settings.');
    if (st && st.error) lines.push(`The last sync had a problem: ${st.error}`);
    for (const a of (st && st.accounts) || []) {
      const name = `${PLATFORM[a.platform] || a.platform} ${a.account}`;
      if (a.error) lines.push(`${name}: ${a.error}`);
      else if (st.syncing && a.due) lines.push(`${name}: read ${Number(a.checked) || 0} of ${a.due} programs`);
      if (a.source === 'session' && a.next_at * 1000 > Date.now()) {
        lines.push(`${name} has no API token, so it is read at most once an hour. Next read after ${new Date(a.next_at * 1000).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })}.`);
      }
    }
    return lines;
  }

  function draw(items) {
    return [h('div', { class: 'ann-list' }, problems(), items.map(card))];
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
      actions.push(button(open ? 'Show less' : 'Show more', () => {
        if (open) S.open.delete(a.id); else S.open.add(a.id);
        redraw();
        if (!open && !a.read) markRead(a);
      }, { 'data-fold': '' }));
    }
    if (!a.read) actions.push(button('Mark read', () => markRead(a)));
    return h('article', { class: 'ann-item' + (a.read ? '' : ' unread'), tabindex: '-1', 'data-key': a.id },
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

  // Those of the last list, and the one that is set.
  function programs({ f }) {
    const all = ((S.list && S.list.programs) || []).map((p) => [`${p.platform}/${p.program}`, p.name, p.count]).filter(([key]) => !f.platform || key.startsWith(`${f.platform}/`));
    return f.program && !all.some(([key]) => key === f.program) ? [[f.program, f.program.slice(f.program.indexOf('/') + 1)], ...all] : all;
  }

  window.AssetsPage.add('announcements', {
    name: 'Announcements', one: 'announcement', find: 'Search announcements', keys: ['platform', 'program', 'unread'],
    rows, draw, note,
    platforms: () => [...new Set(['bc', ...((S.list && S.list.programs) || []).map((p) => p.platform)])].map((p) => [p, PLATFORM[p] || p]),
    filters: (state) => [
      { key: 'program', name: 'Program', one: [['', 'All programs'], ...programs(state)] },
      { key: 'unread', name: 'Show', many: [['1', 'Unread only']] },
    ],
    actions: () => [
      ...(S.list && S.list.unread ? [['read', 'Mark all read', () => markRead(null)]] : []),
      ...(S.status && S.status.has_account && !S.status.syncing ? [['sync', 'Sync now', sync]] : []),
    ],
    nothing: () => ['No announcements yet', S.status && !S.status.has_account ? 'They come from a Bugcrowd account, which an admin adds in Settings.' : 'They appear here after the first sync.', ''],
  });

  window.AnnouncementsPage = {
    // The next user of this tab has their own read marks.
    clearSessionState() {
      session++;
      clearTimeout(pollTimer);
      Object.assign(S, fresh());
    },
  };
})();
