(() => {
  'use strict';

  let overlay, input, resultsList, debounceTimer;

  function create() {
    overlay = document.createElement('div');
    overlay.id = 'global-search-overlay';
    overlay.innerHTML = `
      <div class="gs-box">
        <input class="gs-input" type="text" placeholder="Search findings, programs, domains, CVEs, AutoAi pages…" autocomplete="off" />
        <div class="gs-results"></div>
        <div class="gs-hint">↑↓ navigate · Enter open · Esc close · Ctrl+K to toggle</div>
      </div>`;
    overlay.addEventListener('click', (e) => { if (e.target === overlay) close(); });
    document.body.appendChild(overlay);
    input = overlay.querySelector('.gs-input');
    resultsList = overlay.querySelector('.gs-results');
    input.addEventListener('input', () => {
      clearTimeout(debounceTimer);
      debounceTimer = setTimeout(search, 200);
    });
    input.addEventListener('keydown', onKey);
  }

  function open() {
    if (!overlay) create();
    overlay.classList.add('gs-open');
    input.value = '';
    resultsList.innerHTML = '';
    input.focus();
  }

  function close() {
    if (overlay) overlay.classList.remove('gs-open');
  }

  function isOpen() { return overlay && overlay.classList.contains('gs-open'); }

  // The pages of AutoAi whose name or area has q in it, the quick hunts and the test accounts.
  function huntPages(q) {
    return [...window.HuntEnginePage.pages(), { url: '/ui/quick-hunts', title: 'Quick hunts', group: 'AutoAi' }, { url: '/ui/test-accounts', title: 'Test accounts', group: 'Logins on targets' }]
      .filter((p) => `hunt ${p.group} ${p.title}`.toLowerCase().includes(q.toLowerCase()))
      .map((p) => ({ link: p.url, title: p.title, sub: p.group, kind: 'hunt' }));
  }

  async function search() {
    const q = input.value.trim();
    if (!q) { resultsList.innerHTML = ''; return; }
    const pages = huntPages(q);
    try {
      const data = await window.apiFetch('/api/search?q=' + encodeURIComponent(q));
      render([...pages, ...(data.results || [])]);
    } catch (e) {
      if (pages.length) render(pages);
      else resultsList.innerHTML = '<div class="gs-empty">Search failed</div>';
    }
  }

  let selectedIdx = 0;

  function render(items) {
    selectedIdx = 0; // Enter opens the first one
    if (!items.length) {
      resultsList.innerHTML = '<div class="gs-empty">No results</div>';
      return;
    }
    resultsList.innerHTML = items.map((r, i) =>
      `<a class="gs-item${i ? '' : ' gs-active'}" href="${window.esc(r.link)}" data-idx="${i}">
        <span class="gs-text">
          <span class="gs-title">${window.esc(r.title)}</span>
          <span class="gs-sub">${window.esc(r.sub || '')}</span>
        </span>
        <span class="gs-kind">${window.esc(r.kind)}</span>
      </a>`
    ).join('');
    resultsList.querySelectorAll('.gs-item').forEach((el) => {
      el.addEventListener('click', (e) => {
        e.preventDefault();
        close();
        const link = el.getAttribute('href');
        if (link.startsWith('https://')) { window.open(link, '_blank', 'noopener,noreferrer'); return; }
        if (link.startsWith('/hunts/')) { window.HuntEnginePage.open(link.slice('/hunts'.length)); return; }
        const finding = /^\/findings\/(\d+)$/.exec(link);
        if (finding) {
          window.navigateTo('findings');
          setTimeout(() => window.FindingsPage.openDetail(finding[1]), 120);
          return;
        }
        const page = link.replace(/^\/ui(?=\/)/, ''); // /ui/programs?program=acme is /programs?program=acme
        const view = window.viewForPath(page.split('?')[0]);
        if (view === 'assets') window.AssetsPage.open(page); // the address says which tab, and what is in it
        else window.navigateTo(view || 'overview');
      });
    });
  }

  function onKey(e) {
    const items = resultsList.querySelectorAll('.gs-item');
    if (e.key === 'Escape') { close(); e.preventDefault(); return; }
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      selectedIdx = Math.min(selectedIdx + 1, items.length - 1);
      highlight(items);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      selectedIdx = Math.max(selectedIdx - 1, 0);
      highlight(items);
    } else if (e.key === 'Enter' && items[selectedIdx]) {
      e.preventDefault();
      items[selectedIdx].click();
    }
  }

  function highlight(items) {
    items.forEach((el, i) => el.classList.toggle('gs-active', i === selectedIdx));
    if (items[selectedIdx]) items[selectedIdx].scrollIntoView({ block: 'nearest' });
  }

  document.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'k') {
      e.preventDefault();
      isOpen() ? close() : open();
    }
  });

  window.globalSearchOpen = open;
})();
