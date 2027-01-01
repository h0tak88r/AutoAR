// Find a program: the programs of a company or a domain, out of the catalog of every
// account and of a public list. An action of the Programs tab, as is reading the catalog anew.
(() => {
  const SOURCES = { h1: 'HackerOne', bc: 'Bugcrowd', it: 'Intigriti', ywh: 'YesWeHack', as93: 'External' };
  // A program that takes no reports now is found all the same: it may come back.
  const STATUS = {
    paused: ['Paused', 'The program takes no reports now.'],
    closed: ['Closed', 'The program takes no reports any more.'],
    gone: ['No longer listed', 'Its platform does not list it to your accounts any more.'],
  };
  const { tag } = window.AssetsPage.cells;
  const esc = (v) => window.esc(v);
  // Addresses come from the platforms and a public list: only http(s) may become a link.
  const webLink = (u) => (/^https?:\/\/[^\s"'<>]+$/i.test(String(u || '')) ? String(u) : '');

  let box = null; // the body of the dialog, while it is open
  const status = () => window.apiFetch('/api/assets/catalog-status').catch(() => null);
  function paintStatus(s) {
    if (!s || !box || !box.isConnected) return;
    box.querySelector('[data-pl-status]').textContent = `${Number(s.programs) || 0} programs with ${Number(s.domains) || 0} hosts in their scope. ${s.sync_running ? 'Reading the platforms now.' : `Last read: ${s.last_sync_at ? window.timeAgo(s.last_sync_at) : 'never'}.`}`;
  }

  function open() {
    box = window.AssetsPage.dialog('Find a program');
    box.innerHTML = `<form class="as-line"><input type="search" name="q" required placeholder="Company or domain, such as api.example.com" aria-label="Company or domain" autocomplete="off" autocapitalize="off" spellcheck="false">
      <button type="submit" class="btn btn-primary btn-sm">Search</button></form><p class="fx-muted" data-pl-status></p><div data-pl-results role="status"></div>`;
    const form = box.querySelector('form');
    form.addEventListener('submit', (e) => { e.preventDefault(); search(form.elements.q.value.trim()); });
    form.elements.q.focus();
    return status().then(paintStatus);
  }

  async function search(q) {
    const results = box.querySelector('[data-pl-results]');
    results.innerHTML = '<p class="fx-muted">Searching…</p>';
    try { results.innerHTML = resultsHTML(await window.apiFetch(`/api/assets/program-lookup?q=${encodeURIComponent(q)}`)); } catch (e) { results.innerHTML = `<p>The search failed: ${esc(e.message)}</p>`; }
  }

  // scopeTag says what the program's scope has for a host that was searched for: the host
  // itself or a wildcard over it, in scope or out. A program that only lists a related host,
  // or is only named like the domain, is no verdict. One that lists hosts below it says so.
  function scopeTag(r) {
    if (r.match_type !== 'domain' || r.old_scope) return '';
    if (r.match_kind === 'guess') return tag('Name match', `No program lists this host. This one is named like ${r.matched_domain}: see whether the host is in its scope before testing.`);
    if (r.match_kind === 'below') {
      return r.in_scope_hosts ? '<span class="as-in" title="The program lists hosts of this domain in its scope, not the domain itself.">Subdomain in scope</span>'
        : '<span class="as-out" title="The program lists hosts of this domain only as out of scope.">Subdomain out of scope</span>';
    }
    if (r.match_kind === 'related' || typeof r.in_scope !== 'boolean') return tag('Related', 'The program lists a parent host or a wildcard of this one: read how its scope is worded.');
    return r.in_scope ? '<span class="as-in">In scope</span>' : '<span class="as-out">Out of scope</span>';
  }

  // The host that matched, and how many more hosts below the domain are in scope.
  function matchedHost(r) {
    const more = (r.in_scope_hosts || 0) - 1;
    return `${r.old_scope ? `listed ${r.matched_domain} when its scope was last read` : `lists ${r.matched_domain}`}${r.match_kind === 'below' && more > 0 ? ` and ${more} more in scope` : ''}`;
  }

  function resultsHTML({ query, results, root }) {
    if (!results?.length) return `<p>No program found for “${esc(query)}”. Another word may do, or Actions, Sync catalog if it was never read.</p>`;
    return `<p class="fx-muted">${results.length === 1 ? '1 program' : `${results.length} programs`} for “${esc(query)}”${root ? `; none lists the host itself, these belong to ${esc(root)}` : ''}</p>
      <ul class="as-results">${results.map((r) => {
    const about = [
      r.match_type === 'domain' && r.match_kind !== 'guess' && matchedHost(r), r.rewards, r.safe_harbor && `safe harbor: ${r.safe_harbor}`,
      (r.accounts || []).length && `seen by ${r.accounts.join(', ')}`, // which account can submit there
    ].filter(Boolean).join(' · ');
    const [state, why] = STATUS[r.status] || [];
    return `<li><div><b>${webLink(r.url) ? `<a href="${esc(webLink(r.url))}" target="_blank" rel="noopener noreferrer">${esc(r.company)}</a>` : esc(r.company)}</b> ${tag(SOURCES[r.source] || r.source)}${state ? ` <span class="as-paused" title="${esc(why)}">${state}</span>` : ''}<small>${esc(about)}</small></div>${scopeTag(r)}</li>`;
  }).join('')}</ul>`;
  }

  // One sync is watched at a time. Watching stops when it is over, when its state cannot be
  // read (a session that ended, no network), when the user leaves Assets, and after the
  // longest time a sync may take.
  const POLL_MS = 3000;
  const POLL_MAX_MS = 3 * 60 * 60 * 1000; // the time limits of all sources together
  let watching = 0;
  function watch(until = Date.now() + POLL_MAX_MS) {
    clearTimeout(watching);
    watching = setTimeout(async () => {
      if (window.state.view !== 'assets' || Date.now() > until) return;
      const s = await status();
      paintStatus(s);
      if (!s) return;
      if (s.sync_running) { watch(until); return; }
      const errors = ((s.last_sync || {}).errors || []).length;
      window.showToast(errors ? 'info' : 'success', 'Catalog synced', `${s.programs || 0} programs, ${s.domains || 0} hosts${errors ? `, ${errors} source${errors === 1 ? '' : 's'} with a warning` : ''}`);
      window.loadAssetsPage();
    }, POLL_MS);
  }
  async function sync() {
    try {
      await window.apiPost('/api/assets/program-sync', {});
      window.showToast('info', 'Sync started', 'The platforms are read in the background.');
    } catch (e) {
      if (e.status !== 409) { window.showToast('error', 'Sync failed', e.message); return; }
      window.showToast('info', 'Sync already running', 'You are told when it is done.');
    }
    watch();
  }

  window.ProgramLookup = { open, sync };
})();
