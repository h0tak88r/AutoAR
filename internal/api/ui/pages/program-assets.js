/* Cross-account bug-bounty asset inventory. Lives under Programs as a tab and
   reads the normalized /api/programs/assets endpoint. Every operation is
   read-only: reloading this page never starts reconnaissance or a scan. */
(() => {
  'use strict';

  const PAGE_SIZE = 100;
  const PLATFORM_LABELS = {
    h1: 'HackerOne', ywh: 'YesWeHack', bc: 'Bugcrowd', it: 'Intigriti', cantina: 'Cantina',
    ha: 'HackAdvisor', sa: 'bugbounty.sa', bizone: 'BI.ZONE', manual: 'Manual',
  };
  const TYPE_LABELS = {
    web: 'Web', ios: 'iOS', android: 'Android', desktop: 'Desktop', api: 'API',
    source_code: 'Source Code', smart_contract: 'Smart Contract', hardware: 'Hardware',
    ai_model: 'AI Model', ip_range: 'IP / CIDR', other: 'Other',
  };
  let activeTab = 'programs';
  let loadSeq = 0;
  let searchTimer = null;
  let loaded = false;
  let state = {
    platform: 'all', scope: 'all', type: 'all', account: 'all', q: '',
    present: 'current', limit: PAGE_SIZE, offset: 0,
  };

  function esc(value) {
    return String(value ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function typeLabel(type) {
    const key = String(type || 'other').toLowerCase();
    return TYPE_LABELS[key] || String(type || 'Other').replace(/_/g, ' ');
  }

  function platformLabel(platform) {
    const key = String(platform || '').toLowerCase();
    return PLATFORM_LABELS[key] || String(platform || 'Unknown').toUpperCase();
  }

  function boundedInt(value, fallback, min, max) {
    const n = Math.floor(Number(value));
    if (!Number.isFinite(n)) return fallback;
    return Math.min(max, Math.max(min, n));
  }

  function buildAssetQuery(input) {
    const s = input || {};
    const params = new URLSearchParams();
    ['platform', 'scope', 'type', 'account', 'q', 'present'].forEach((key) => {
      const value = String(s[key] || '').trim();
      const excluded = key === 'present' ? (!value || value === 'current') : (!value || value === 'all');
      if (!excluded) params.set(key, value);
    });
    params.set('limit', String(boundedInt(s.limit, PAGE_SIZE, 1, 500)));
    params.set('offset', String(boundedInt(s.offset, 0, 0, Number.MAX_SAFE_INTEGER)));
    return params.toString();
  }

  function safeProgramURL(value) {
    const raw = String(value || '').trim();
    if (!/^https?:\/\//i.test(raw)) return '';
    try {
      const u = new URL(raw);
      return (u.protocol === 'https:' || u.protocol === 'http:') ? u.href : '';
    } catch (_) {
      return '';
    }
  }

  function formatDate(value) {
    const raw = String(value ?? '').trim();
    if (!raw) return '—';
    const numeric = typeof value === 'number' || /^\d+(?:\.\d+)?$/.test(raw);
    if (numeric && Number(raw) <= 0) return '—';
    const d = numeric ? new Date(Number(raw) * 1000) : new Date(raw);
    if (Number.isNaN(d.getTime())) return raw;
    return `${d.toISOString().replace('T', ' ').slice(0, 16)}Z`;
  }

  function assetRowHTML(asset) {
    const a = asset || {};
    const type = String(a.type_class || 'other').toLowerCase();
    const inScope = a.in_scope === true;
    const present = a.present !== false;
    const programURL = safeProgramURL(a.url);
    const programName = String(a.program_name || a.handle || 'Unknown program');
    const program = programURL
      ? `<a href="${esc(programURL)}" target="_blank" rel="noopener noreferrer" style="color:var(--accent-primary);text-decoration:none;">${esc(programName)}</a>`
      : esc(programName);
    const accounts = Array.isArray(a.accounts) ? a.accounts.filter(Boolean).map(String) : [];
    const accountText = accounts.length ? accounts.join(', ') : '—';
    const scopeBadge = inScope
      ? '<span style="padding:2px 7px;border-radius:4px;background:rgba(46,204,113,.13);color:var(--scope-in);font-size:10px;font-weight:700;">IN</span>'
      : '<span style="padding:2px 7px;border-radius:4px;background:rgba(231,76,60,.12);color:var(--scope-out);font-size:10px;font-weight:700;">OOS</span>';
    const removedBadge = present ? '' : '<span style="padding:2px 7px;border-radius:4px;background:var(--bg-raise);color:var(--text-muted);font-size:10px;font-weight:700;">Removed</span>';
    return `<tr style="border-bottom:1px solid var(--border);">
      <td style="padding:10px 12px;max-width:360px;">
        <div style="color:var(--text-primary);font-size:12px;overflow-wrap:anywhere;">${esc(a.asset || '—')}</div>
        <div style="color:var(--text-faint);font-size:10px;margin-top:3px;overflow-wrap:anywhere;">${esc(a.asset_type || 'untyped')}</div>
      </td>
      <td style="padding:10px 12px;white-space:nowrap;"><span style="padding:3px 8px;border-radius:5px;background:var(--bg-raise);border:1px solid var(--border);color:var(--text-secondary);font-size:10px;font-weight:600;">${esc(typeLabel(type))}</span></td>
      <td style="padding:10px 12px;white-space:nowrap;">${scopeBadge}${removedBadge ? ` ${removedBadge}` : ''}</td>
      <td style="padding:10px 12px;max-width:240px;">
        <div style="font-size:12px;overflow-wrap:anywhere;">${program}</div>
        <div style="color:var(--text-faint);font-size:10px;margin-top:3px;overflow-wrap:anywhere;">${esc(a.handle || '—')}</div>
      </td>
      <td style="padding:10px 12px;color:var(--text-secondary);font-size:11px;white-space:nowrap;">${esc(platformLabel(a.platform))}</td>
      <td style="padding:10px 12px;max-width:200px;color:var(--text-muted);font-size:11px;overflow-wrap:anywhere;" title="${esc(accountText)}">${esc(accountText)}</td>
      <td style="padding:10px 12px;color:var(--text-muted);font-size:11px;white-space:nowrap;" title="${esc(a.updated_at || '')}">${esc(formatDate(a.updated_at))}</td>
    </tr>`;
  }

  function paginationState(total, limit, offset) {
    const t = Math.max(0, Number(total) || 0);
    const lim = boundedInt(limit, PAGE_SIZE, 1, 500);
    const requested = Math.max(0, Number(offset) || 0);
    const lastOffset = t ? Math.floor((t - 1) / lim) * lim : 0;
    const off = Math.min(requested, lastOffset);
    return {
      start: t ? off + 1 : 0,
      end: Math.min(t, off + lim),
      prev: off > 0,
      next: off + lim < t,
    };
  }

  function facetRowsWithSelected(rows, selected) {
    const out = Array.isArray(rows) ? rows.slice() : [];
    if (selected && selected !== 'all' && !out.some((row) => String(row.value || '').toLowerCase() === selected.toLowerCase())) {
      out.push({ value: selected, count: 0 });
    }
    return out;
  }

  function facetCount(facets, name, value) {
    const rows = facets && Array.isArray(facets[name]) ? facets[name] : [];
    const found = rows.find((row) => String(row.value) === String(value));
    return found ? Number(found.count) || 0 : 0;
  }

  function renderFacets(facets) {
    const f = facets || {};
    const summary = document.getElementById('program-assets-summary');
    if (summary) {
      const parts = [
        `${facetCount(f, 'scopes', 'in')} in scope`,
        `${facetCount(f, 'scopes', 'out')} out of scope`,
        `${facetCount(f, 'types', 'ios')} iOS`,
        `${facetCount(f, 'types', 'android')} Android`,
        `${facetCount(f, 'types', 'desktop')} Desktop`,
        `${facetCount(f, 'types', 'web')} Web`,
      ];
      summary.textContent = parts.join(' · ');
    }
    const select = document.getElementById('program-assets-account-filter');
    if (select) {
      const current = state.account;
      const options = ['<option value="all">All accounts</option>'].concat(facetRowsWithSelected(f.accounts, current).map((row) => {
        const value = String(row.value || '');
        const label = `${value} (${Number(row.count) || 0})`;
        return `<option value="${esc(value)}">${esc(label)}</option>`;
      }));
      select.innerHTML = options.join('');
      select.value = current;
    }
    const platformSelect = document.getElementById('program-assets-platform-filter');
    if (platformSelect) {
      const current = state.platform;
      const counts = new Map((Array.isArray(f.platforms) ? f.platforms : []).map((row) => [String(row.value || '').toLowerCase(), Number(row.count) || 0]));
      const base = ['h1', 'ywh', 'bc', 'it'].map((value) => ({ value }));
      const rows = facetRowsWithSelected(base.concat(Array.isArray(f.platforms) ? f.platforms : []), current);
      const seen = new Set(['all']);
      const options = ['<option value="all">All platforms</option>'];
      rows.forEach((row) => {
        const value = String(row.value || '');
        const key = value.toLowerCase();
        if (!value || seen.has(key)) return;
        seen.add(key);
        const label = platformLabel(value) + (counts.has(key) ? ` (${counts.get(key)})` : '');
        options.push(`<option value="${esc(value)}">${esc(label)}</option>`);
      });
      platformSelect.innerHTML = options.join('');
      platformSelect.value = current;
    }
  }

  function renderAssets(data) {
    const container = document.getElementById('program-assets-container');
    if (!container) return;
    const assets = Array.isArray(data.assets) ? data.assets : [];
    if (!assets.length) {
      container.innerHTML = window.emptyState
        ? window.emptyState('', 'No assets found', 'Adjust the filters or run Sync catalog from Programs → Find program to refresh platform scope.')
        : '<div class="empty-state"><div class="empty-title">No assets found</div></div>';
    } else {
      container.innerHTML = `<div style="overflow-x:auto;">
        <table style="width:100%;min-width:1080px;border-collapse:collapse;">
          <thead><tr style="border-bottom:1px solid var(--border);">
            ${['Asset', 'Type', 'Scope', 'Program', 'Platform', 'Accounts', 'Updated'].map((label) => `<th style="padding:8px 12px;text-align:left;color:var(--text-muted);font-size:10px;font-weight:600;text-transform:uppercase;">${label}</th>`).join('')}
          </tr></thead>
          <tbody>${assets.map(assetRowHTML).join('')}</tbody>
        </table>
      </div>`;
    }
    const total = Number(data.total) || 0;
    const page = paginationState(total, state.limit, state.offset);
    const status = document.getElementById('program-assets-page-status');
    if (status) status.textContent = `${page.start}–${page.end} of ${total}`;
    const prev = document.getElementById('program-assets-prev');
    const next = document.getElementById('program-assets-next');
    if (prev) prev.disabled = !page.prev;
    if (next) next.disabled = !page.next;
    renderFacets(data.facets);
  }

  function readFilters() {
    state.platform = document.getElementById('program-assets-platform-filter')?.value || 'all';
    state.scope = document.getElementById('program-assets-scope-filter')?.value || 'all';
    state.type = document.getElementById('program-assets-type-filter')?.value || 'all';
    state.account = document.getElementById('program-assets-account-filter')?.value || 'all';
    state.present = document.getElementById('program-assets-present-filter')?.value || 'current';
    state.q = (document.getElementById('program-assets-search')?.value || '').trim();
  }

  async function loadAssets() {
    const seq = ++loadSeq;
    readFilters();
    const container = document.getElementById('program-assets-container');
    if (container) container.innerHTML = '<div class="empty-state"><div class="empty-title">Loading assets…</div></div>';
    try {
      const data = await window.apiFetch(`/api/programs/assets?${buildAssetQuery(state)}`);
      if (seq !== loadSeq) return;
      const total = Math.max(0, Number(data && data.total) || 0);
      state.limit = boundedInt(data && data.limit, state.limit, 1, 500);
      const lastOffset = total ? Math.floor((total - 1) / state.limit) * state.limit : 0;
      if (state.offset > lastOffset) {
        state.offset = lastOffset;
        return loadAssets();
      }
      loaded = true;
      renderAssets(data || {});
    } catch (err) {
      if (seq !== loadSeq) return;
      const message = err && err.message ? err.message : String(err);
      if (container) container.innerHTML = `<div class="empty-state"><div class="empty-title">Could not load asset inventory</div><div class="empty-sub">${esc(message)}</div></div>`;
    }
  }

  function clearPendingSearch() {
    clearTimeout(searchTimer);
    searchTimer = null;
  }

  function setFilter() {
    clearPendingSearch();
    state.offset = 0;
    return loadAssets();
  }

  function onSearch() {
    clearPendingSearch();
    searchTimer = setTimeout(() => {
      searchTimer = null;
      state.offset = 0;
      loadAssets();
    }, 300);
  }

  function resetFilters() {
    clearPendingSearch();
    const values = {
      'program-assets-platform-filter': 'all', 'program-assets-scope-filter': 'all',
      'program-assets-type-filter': 'all', 'program-assets-account-filter': 'all',
      'program-assets-present-filter': 'current', 'program-assets-search': '',
    };
    Object.entries(values).forEach(([id, value]) => {
      const el = document.getElementById(id);
      if (el) el.value = value;
    });
    state.offset = 0;
    return loadAssets();
  }

  function prevPage() {
    clearPendingSearch();
    state.offset = Math.max(0, state.offset - state.limit);
    return loadAssets();
  }

  function nextPage() {
    clearPendingSearch();
    state.offset += state.limit;
    return loadAssets();
  }

  // Every signed-in user (admin or member) reads the inventory and the
  // program lookup; an unknown session (identity not loaded) fails closed.
  function canViewInventory() {
    const me = window.state && window.state._me;
    return !!(me && me.role);
  }

  function clearSessionState() {
    clearPendingSearch();
    loadSeq += 1; // invalidate any admin response still in flight
    loaded = false;
    state = {
      platform: 'all', scope: 'all', type: 'all', account: 'all', q: '',
      present: 'current', limit: PAGE_SIZE, offset: 0,
    };
    const accounts = document.getElementById('program-assets-account-filter');
    if (accounts) accounts.innerHTML = '<option value="all">All accounts</option>';
    const values = {
      'program-assets-platform-filter': 'all', 'program-assets-scope-filter': 'all',
      'program-assets-type-filter': 'all', 'program-assets-account-filter': 'all',
      'program-assets-present-filter': 'current', 'program-assets-search': '',
    };
    Object.entries(values).forEach(([id, value]) => {
      const el = document.getElementById(id);
      if (el) el.value = value;
    });
    const container = document.getElementById('program-assets-container');
    if (container) container.innerHTML = '';
    const summary = document.getElementById('program-assets-summary');
    if (summary) summary.textContent = '';
    const status = document.getElementById('program-assets-page-status');
    if (status) status.textContent = '';
    if (activeTab === 'assets' || activeTab === 'lookup') selectTab('programs');
  }

  function syncAccess() {
    const allowed = canViewInventory();
    ['assets', 'lookup'].forEach((name) => {
      const button = document.getElementById(`programs-tab-${name}`);
      if (button) button.style.display = allowed ? '' : 'none';
    });
    if (!allowed) clearSessionState();
    return allowed;
  }

  function selectTab(tab) {
    if ((tab === 'assets' || tab === 'lookup') && !canViewInventory()) {
      if (window.showToast) window.showToast('error', 'Sign in first', 'The asset inventory and program lookup need a signed-in user.');
      return;
    }
    activeTab = tab === 'assets' || tab === 'lookup' ? tab : 'programs';
    const programs = document.getElementById('programs-main-panel');
    const assets = document.getElementById('programs-assets-panel');
    const lookup = document.getElementById('programs-lookup-panel');
    if (programs) programs.style.display = activeTab === 'programs' ? '' : 'none';
    if (assets) assets.style.display = activeTab === 'assets' ? '' : 'none';
    if (lookup) lookup.style.display = activeTab === 'lookup' ? '' : 'none';
    if (activeTab === 'lookup' && typeof window.loadProgramLookup === 'function') {
      window.loadProgramLookup();
      setTimeout(() => document.getElementById('plookup-search')?.focus(), 0);
    }
    ['programs', 'assets', 'lookup'].forEach((name) => {
      const button = document.getElementById(`programs-tab-${name}`);
      if (!button) return;
      const selected = activeTab === name;
      button.className = selected ? 'btn btn-primary btn-sm' : 'btn btn-ghost btn-sm';
      button.setAttribute('aria-pressed', selected ? 'true' : 'false');
    });
    if (activeTab === 'assets' && !loaded) loadAssets();
  }

  function isActive() {
    return activeTab === 'assets';
  }

  window.ProgramAssetsPage = {
    buildAssetQuery,
    typeLabel,
    assetRowHTML,
    paginationState,
    loadAssets,
    setFilter,
    onSearch,
    resetFilters,
    prevPage,
    nextPage,
    clearSessionState,
    showAssets: () => selectTab('assets'),
    showPrograms: () => selectTab('programs'),
    showLookup: () => selectTab('lookup'),
    syncAccess,
    isActive,
  };
})();
