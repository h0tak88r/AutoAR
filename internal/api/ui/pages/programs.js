(() => {
 const PLATFORM_COLORS = {
 h1: { bg: '#1a2e1a', border: '#2a5a2a', accent: '#2ecc71', text: '#2ecc71' },
 bc: { bg: '#2e1e10', border: '#5a3820', accent: '#e67e22', text: '#e67e22' },
 it: { bg: '#1a1430', border: '#3a2a6a', accent: '#9b8cff', text: '#b3a6ff' },
 ha: { bg: '#2e1020', border: '#5a2040', accent: '#f472b6', text: '#f472b6' },
 sa: { bg: '#10281e', border: '#1f5a42', accent: '#34d399', text: '#34d399' },
 manual: { bg: '#1e2430', border: '#3a4a60', accent: '#93c5fd', text: '#93c5fd' },
 };

 const PLATFORM_LABELS = { h1: 'H1', bc: 'BC', it: 'IT', ha: 'HA', sa: 'SA', manual: 'IMP' };
 // Spelled out wherever there is room: "SA" on its own says nothing.
 const PLATFORM_NAMES = { h1: 'HackerOne', bc: 'Bugcrowd', it: 'Intigriti', ha: 'HackAdvisor', ywh: 'YesWeHack', sa: 'bugbounty.sa', cantina: 'Cantina', manual: 'Imported' };
 const STATE_LABELS = {
 public_mode: 'Public',
 soft_launched: 'Private',
 open: 'Open',
 closed: 'Closed',
 paused: 'Paused',
 launched: 'Launched',
 };

 // Members read the Programs tab but cannot record decisions or fire the watch
 // test (the server refuses those writes); hide those controls for them.
 function isAdmin() { const me = window.state && window.state._me; return !me || me.role === 'admin'; }

 let programsData = [];
 let tokenHints = [];
 let decisionsData = [];
 let decisionReasonCodes = [];
 // Hall of Fame: per-program labels + notes (how a program behaves on triage).
 let intelData = [];
 let intelLabelDefs = [];
 // Merged credentials view: "platform:slug" -> {accounts:[labels], claimed, available, total, rows:[]}.
 let credByProgram = {};
 let credsFilter = ''; // '' all · 'any' has creds · 'claimed' usable now · 'pending' requested
 let loadSeq = 0;
 let scopeLoadedCount = 0;
 let cacheWarm = false;
 let cacheStale = false;
 let cacheGeneratedAt = '';
 // Default sort: freshest scope update first — that's the most actionable view
 // for a hunter (programs that just changed scope = lowest competition right now).
 let sortState = { key: 'latest', direction: 'desc' };

 // Asset-type + flag facets. Types come from the normalized scope inventory
 // (type_counts on each program); a program matches when it has ANY selected type.
 const ASSET_TYPES = [
 ['web', 'Web'], ['api', 'API'], ['ios', 'iOS'], ['android', 'Android'], ['desktop', 'Desktop'],
 ['source_code', 'Source code'], ['hardware', 'Hardware'], ['smart_contract', 'Smart contract'],
 ['ai_model', 'AI model'], ['ip_range', 'IP / CIDR'], ['other', 'Other'],
 ];
 const TYPE_SHORT = { web: 'Web', api: 'API', ios: 'iOS', android: 'APK', desktop: 'Desk', source_code: 'Src', hardware: 'HW', smart_contract: 'SC', ai_model: 'AI', ip_range: 'IP', other: 'Other' };
 const TYPE_COLORS = { ios: '#60a5fa', android: '#34d399', desktop: '#f59e0b', api: '#a78bfa', source_code: '#f472b6', hardware: '#fb7185', smart_contract: '#facc15', ai_model: '#22d3ee', ip_range: '#94a3b8', other: '#94a3b8', web: '#64748b' };
 const FLAGS = [
 ['bounty', 'Bounty', 'Pays bounties'],
 ['open', 'Accepting reports', 'Submissions are open (not paused or closed)'],
 ['open_scope', 'Open scope', 'HackerOne open scope: any asset the company owns is in scope'],
 ['safe_harbor', 'Safe harbor', 'Gold Standard Safe Harbor'],
 ['fast', 'Fast pay', 'Fast payments'],
 ['new', 'New ≤ 90d', 'Started accepting reports in the last 90 days (HackerOne)'],
 ];
 const PAYOUT_STEPS = [[1000, '≥ 1k'], [5000, '≥ 5k'], [10000, '≥ 10k'], [25000, '≥ 25k']];
 const SPEED_FLAGS = [
 ['responsive', 'Response ≥ 90%', 'HackerOne response efficiency of 90% or more'],
 ['fast_first', 'First reply ≤ 1 day', 'HackerOne average time to first response is a day or less'],
 ['fast_bounty', 'Bounty ≤ 30 days', 'HackerOne average time to bounty is 30 days or less'],
 ];
 const PAGE_STEP = 200;
 const typeFilter = new Set();
 const flagFilter = new Set();
 const speedFilter = new Set();
 let payoutMin = 0;
 let paidOnly = false;
 let policyQuery = '';
 let policyKeys = null; // Set of "platform:handle" or null when no policy query
 let policyBusy = false;
 let policyTimer = null;
 let visibleLimit = PAGE_STEP;

 // With "bounty-eligible only" on, a type counts only assets that pay: the
 // platform's per-asset terms when published (H1 eligible_for_bounty, YWH
 // value tier), else every asset of a bounty program.
 function allTypeCountsOf(p) { return p.type_counts || {}; }
 function typeCountsOf(p) {
 if (!paidOnly) return allTypeCountsOf(p);
 if (p.paid_counts) return p.paid_counts;
 return p.offers_bounties ? allTypeCountsOf(p) : {};
 }
 function metricsOf(p) { return p.metrics || {}; }
 function payoutMax(p) { return Number(metricsOf(p).bounty_max || 0); }
 function speedMatches(p, f) {
 const m = metricsOf(p);
 switch (f) {
 case 'responsive': return m.response_efficiency != null && m.response_efficiency >= 90;
 case 'fast_first': return m.first_response_hours != null && m.first_response_hours <= 24;
 case 'fast_bounty': return m.bounty_hours != null && m.bounty_hours <= 30 * 24;
 default: return true;
 }
 }
 function fmtMoney(v, cur) {
 const n = Number(v || 0);
 if (!n) return '';
 const sym = ({ USD: '$', EUR: '€', GBP: '£' })[String(cur || 'USD').toUpperCase()] || '';
 const txt = n >= 1000 ? (n % 1000 === 0 ? (n / 1000) + 'k' : (n / 1000).toFixed(1).replace(/\.0$/, '') + 'k') : String(Math.round(n));
 return sym ? sym + txt : txt + ' ' + String(cur || '').toUpperCase();
 }
 function fmtHours(h) {
 if (h == null || Number.isNaN(Number(h))) return '';
 const v = Number(h);
 if (v < 1) return '<1h';
 if (v < 48) return Math.round(v) + 'h';
 const d = v / 24;
 if (d < 14) return Math.round(d) + 'd';
 if (d < 60) return Math.round(d / 7) + 'w';
 return Math.round(d / 30) + 'mo';
 }
 function assetTotal(p) {
 const c = typeCountsOf(p);
 const sum = Object.values(c).reduce((a, b) => a + Number(b || 0), 0);
 return sum || Number(p.scope_targets || 0);
 }
 function isAccepting(p) {
 const s = String(p.submission_state || p.state || '').toLowerCase();
 return !['closed', 'paused', 'disabled', 'inactive'].includes(s);
 }
 function isNewProgram(p) {
 const ts = Date.parse(p.started_at || '');
 return !Number.isNaN(ts) && Date.now() - ts <= 90 * 86400000;
 }
 function flagMatches(p, f) {
 switch (f) {
 case 'bounty': return !!p.offers_bounties;
 case 'open': return isAccepting(p);
 case 'open_scope': return !!p.open_scope;
 case 'safe_harbor': return !!p.safe_harbor;
 case 'fast': return !!p.fast_payments;
 case 'new': return isNewProgram(p);
 default: return true;
 }
 }
 function hasAnyType(p, types) {
 const c = typeCountsOf(p);
 for (const t of types) if (Number(c[t] || 0) > 0) return true;
 return false;
 }

 // filterPrograms applies every active filter; skip names one facet to leave
 // out so its chips can show how many programs each choice would give.
 function filterPrograms(skip = '') {
 const query = (document.getElementById('programs-search')?.value || '').toLowerCase().trim();
 let out = programsData;
 if (query) out = out.filter((p) => matchesProgram(p, query));
 if (credsFilter) out = out.filter((p) => {
 const cs = credSummaryFor(p);
 if (!cs) return false;
 if (credsFilter === 'claimed') return cs.claimed > 0;
 if (credsFilter === 'pending') return cs.claimed === 0 && cs.available > 0;
 return true;
 });
 if (policyKeys) out = out.filter((p) => policyKeys.has(programKey(p)));
 if (skip !== 'flags' && flagFilter.size) out = out.filter((p) => [...flagFilter].every((f) => flagMatches(p, f)));
 if (skip !== 'payout' && payoutMin) out = out.filter((p) => payoutMax(p) >= payoutMin);
 if (skip !== 'speed' && speedFilter.size) out = out.filter((p) => [...speedFilter].every((f) => speedMatches(p, f)));
 if (skip !== 'types' && typeFilter.size) out = out.filter((p) => hasAnyType(p, typeFilter));
 return out;
 }

 function chip(label, active, onclick, title, count, color) {
 const bg = active ? 'var(--accent-primary)' : 'var(--bg-raise)';
 const fg = active ? '#fff' : 'var(--text-secondary)';
 const dot = color ? `<span style="display:inline-block;width:6px;height:6px;border-radius:50%;background:${color};margin-right:4px;vertical-align:1px;"></span>` : '';
 const n = count == null ? '' : `<span style="opacity:.7;margin-left:4px;font-variant-numeric:tabular-nums;">${count}</span>`;
 const dim = !active && count === 0 ? 'opacity:.45;' : '';
 return `<button type="button" aria-pressed="${active}" title="${esc(title || label)}" onclick="${onclick}" style="appearance:none;border:1px solid ${active ? 'var(--accent-primary)' : 'var(--border)'};background:${bg};color:${fg};font-size:11px;line-height:1;padding:4px 8px;border-radius:999px;cursor:pointer;${dim}">${dot}${esc(label)}${n}</button>`;
 }

 function renderFacets(shown, total) {
 const el = document.getElementById('programs-facets');
 if (!el) return;
 const forTypes = filterPrograms('types');
 const forFlags = filterPrograms('flags');
 const typeChips = ASSET_TYPES.map(([key, label]) => {
 const n = forTypes.filter((p) => Number(typeCountsOf(p)[key] || 0) > 0).length;
 return chip(label, typeFilter.has(key), `window.ProgramsPage.toggleType('${key}')`, `Programs with in-scope ${label} assets`, n, TYPE_COLORS[key]);
 }).join('');
 const flagChips = FLAGS.map(([key, label, title]) => {
 const n = forFlags.filter((p) => flagMatches(p, key)).length;
 return chip(label, flagFilter.has(key), `window.ProgramsPage.toggleFlag('${key}')`, title, n);
 }).join('');
 const forPayout = filterPrograms('payout');
 const payoutChips = PAYOUT_STEPS.map(([v, label]) => {
 const n = forPayout.filter((p) => payoutMax(p) >= v).length;
 return chip(label, payoutMin === v, `window.ProgramsPage.setPayout(${v})`, `Top bounty of at least ${v.toLocaleString()} (USD or EUR as published)`, n);
 }).join('');
 const forSpeed = filterPrograms('speed');
 const speedChips = SPEED_FLAGS.map(([key, label, title]) => {
 const n = forSpeed.filter((p) => speedMatches(p, key)).length;
 return chip(label, speedFilter.has(key), `window.ProgramsPage.toggleSpeed('${key}')`, title, n);
 }).join('');
 const paidToggle = chip('Bounty-eligible assets only', paidOnly, 'window.ProgramsPage.togglePaidOnly()', 'Count only assets that pay a bounty (per-asset terms from HackerOne and YesWeHack; other platforms: all assets of bounty programs)');
 const active = typeFilter.size || flagFilter.size || policyKeys || payoutMin || speedFilter.size || paidOnly;
 const clear = active ? `<button type="button" class="btn btn-ghost btn-sm" style="font-size:11px;padding:2px 8px;" onclick="window.ProgramsPage.clearFacets()">Clear filters</button>` : '';
 const policyNote = policyQuery
 ? `<span style="font-size:11px;color:var(--text-muted);">${policyBusy ? 'searching policies…' : `policy mentions “${esc(policyQuery)}”: <strong>${policyKeys ? policyKeys.size : 0}</strong>`}</span>`
 : '';
 el.innerHTML = `
 <div style="display:flex;flex-wrap:wrap;gap:5px;align-items:center;margin-bottom:6px;">
 <span style="font-size:10px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;color:var(--text-faint);width:64px;">Assets</span>${typeChips}<span style="width:8px"></span>${paidToggle}
 </div>
 <div style="display:flex;flex-wrap:wrap;gap:5px;align-items:center;margin-bottom:6px;">
 <span style="font-size:10px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;color:var(--text-faint);width:64px;">Payout</span>${payoutChips}
 <span style="font-size:10px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;color:var(--text-faint);margin-left:10px;">Speed</span>${speedChips}
 </div>
 <div style="display:flex;flex-wrap:wrap;gap:5px;align-items:center;">
 <span style="font-size:10px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;color:var(--text-faint);width:64px;">Program</span>${flagChips}
 <span style="flex:1"></span>${policyNote}
 <span style="font-size:11px;color:var(--text-muted);">Showing <strong>${shown}</strong> of <strong>${total}</strong></span>${clear}
 </div>`;
 }

 function toggleType(key) { typeFilter.has(key) ? typeFilter.delete(key) : typeFilter.add(key); visibleLimit = PAGE_STEP; renderPrograms(); }
 function toggleFlag(key) { flagFilter.has(key) ? flagFilter.delete(key) : flagFilter.add(key); visibleLimit = PAGE_STEP; renderPrograms(); }
 function setPayout(v) { payoutMin = payoutMin === v ? 0 : v; visibleLimit = PAGE_STEP; renderPrograms(); }
 function toggleSpeed(key) { speedFilter.has(key) ? speedFilter.delete(key) : speedFilter.add(key); visibleLimit = PAGE_STEP; renderPrograms(); }
 function togglePaidOnly() { paidOnly = !paidOnly; visibleLimit = PAGE_STEP; renderPrograms(); }
 function clearFacets() {
 typeFilter.clear(); flagFilter.clear(); speedFilter.clear();
 payoutMin = 0; paidOnly = false;
 policyQuery = ''; policyKeys = null;
 const pi = document.getElementById('programs-policy-search');
 if (pi) pi.value = '';
 visibleLimit = PAGE_STEP;
 renderPrograms();
 }
 function showMore(all) { visibleLimit = all ? Infinity : visibleLimit + PAGE_STEP; renderPrograms(); }

 // Policy search runs server-side over the stored policy text (HackerOne
 // ships it with every program listing).
 function onPolicySearch() {
 clearTimeout(policyTimer);
 policyTimer = setTimeout(runPolicySearch, 400);
 }
 async function runPolicySearch() {
 const q = (document.getElementById('programs-policy-search')?.value || '').trim();
 visibleLimit = PAGE_STEP;
 if (q.length < 2) { policyQuery = ''; policyKeys = null; renderPrograms(); return; }
 policyQuery = q; policyBusy = true; renderPrograms();
 try {
 const res = await window.apiFetch('/api/scope/program-policy-search?q=' + encodeURIComponent(q));
 if (policyQuery !== q) return;
 policyKeys = new Set((res.keys || []).map((k) => String(k).replace('|', ':')));
 } catch (e) {
 policyKeys = new Set();
 if (window.showToast) window.showToast('error', 'Policy search failed', e.message || '');
 }
 policyBusy = false;
 renderPrograms();
 }

 function typeBadges(p) {
 const c = typeCountsOf(p);
 const order = ASSET_TYPES.map(([k]) => k).filter((k) => k !== 'web' && Number(c[k] || 0) > 0);
 return order.map((k) => {
 const on = typeFilter.has(k);
 const terms = [];
 if (p.paid_counts) terms.push(`${Number(p.paid_counts[k] || 0)} pay a bounty`);
 if (p.type_max_severity && p.type_max_severity[k]) terms.push(`max severity ${p.type_max_severity[k]}`);
 if (p.type_max_bounty && p.type_max_bounty[k]) terms.push(`up to ${fmtMoney(p.type_max_bounty[k], metricsOf(p).currency || p.currency)}`);
 return `<span title="${esc(String(c[k]))} in-scope ${esc(ASSET_TYPES.find(([x]) => x === k)[1])} asset(s)${esc(terms.length ? ' — ' + terms.join(', ') : '')}" style="display:inline-flex;align-items:center;gap:3px;font-size:10px;padding:1px 5px;border-radius:4px;background:${on ? 'rgba(96,165,250,.18)' : 'var(--bg-raise)'};color:var(--text-secondary);white-space:nowrap;"><span style="width:5px;height:5px;border-radius:50%;background:${TYPE_COLORS[k]};"></span>${TYPE_SHORT[k]} ${c[k]}</span>`;
 }).join('');
 }

 const esc = window.esc || ((v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])));

 // Program URLs come from platforms and aggregators (HackAdvisor "link"):
 // only http(s) may become an href — a javascript: URL survives HTML
 // escaping and runs on click.
 function safeHref(u) {
 try {
 const parsed = new URL(String(u || ''));
 return parsed.protocol === 'http:' || parsed.protocol === 'https:' ? parsed.href : '';
 } catch (e) {
 return '';
 }
 }

 function relativeAge(value) {
 if (!value) return '';
 const then = new Date(value);
 if (Number.isNaN(then.getTime())) return '';
 const diffMs = Date.now() - then.getTime();
 const future = diffMs < 0;
 const abs = Math.abs(diffMs);
 const minute = 60 * 1000;
 const hour = 60 * minute;
 const day = 24 * hour;
 const month = 30 * day;
 const year = 365 * day;
 let count = Math.max(1, Math.floor(abs / minute));
 let unit = 'm';
 if (abs >= year) {
 count = Math.floor(abs / year);
 unit = 'y';
 } else if (abs >= month) {
 count = Math.floor(abs / month);
 unit = 'mo';
 } else if (abs >= day) {
 count = Math.floor(abs / day);
 unit = 'd';
 } else if (abs >= hour) {
 count = Math.floor(abs / hour);
 unit = 'h';
 }
 return future ? `in ${count}${unit}` : `${count}${unit} ago`;
 }

 function truncateText(value, max = 86) {
 const text = String(value || '').replace(/\s+/g, ' ').trim();
 if (text.length <= max) return text;
 return `${text.slice(0, max - 1).trim()}…`;
 }

 function programKey(p) {
 return `${String(p.platform || '').toLowerCase()}:${String(p.handle || '').toLowerCase()}`;
 }

 function decisionForProgram(p) {
 for (const d of decisionsData) {
 if (`${String(d.platform || '').toLowerCase()}:${String(d.program || '').toLowerCase()}` === programKey(p)) return d;
 }
 return null;
 }

 function renderStats(hydrating = false) {
 const statsBar = document.getElementById('programs-stats-bar');
 if (!statsBar) return;
 const h1Count = programsData.filter(p => p.platform === 'h1').length;
 const bcCount = programsData.filter(p => p.platform === 'bc').length;
 const itCount = programsData.filter(p => p.platform === 'it').length;
 const haCount = programsData.filter(p => p.platform === 'ha').length;
 const saCount = programsData.filter(p => p.platform === 'sa').length;
 const scopeCount = programsData.filter(p => p.latest_target || p.scope_targets > 0 || p._scope_loaded).length;
 const scopeStatus = hydrating
 ? `<span style="color:var(--accent-primary);">Latest: <strong>${scopeLoadedCount}/${programsData.length}</strong> checked</span>`
 : scopeCount
 ? `<span style="color:var(--accent-primary);">Latest: <strong>${scopeCount}</strong> ready</span>`
 : '';
 // Cache freshness: when served from the warm cache, show when it was built
 // and an explicit "refresh now" that rebuilds in the background.
 let cacheStatus = '';
 if (cacheWarm && cacheGeneratedAt) {
 const age = relativeAge(cacheGeneratedAt);
 const staleNote = cacheStale ? ' · refreshing…' : '';
 cacheStatus = `<span style="color:var(--text-muted);" title="${esc(cacheGeneratedAt)}">Updated ${esc(age)}${staleNote}</span><a href="#" onclick="window.ProgramsPage.forceRefresh();return false;" style="color:var(--accent-primary);text-decoration:none;">Refresh now</a>`;
 }
 statsBar.innerHTML = `<span>Total: <strong>${programsData.length}</strong> bounty programs</span><span style="color:var(--accent-emerald);">H1: <strong>${h1Count}</strong></span><span style="color:var(--accent-amber);">BC: <strong>${bcCount}</strong></span><span style="color:var(--accent-purple);">IT: <strong>${itCount}</strong></span>${haCount ? `<span style="color:var(--accent-purple);">HA: <strong>${haCount}</strong></span>` : ''}${saCount ? `<span style="color:var(--accent-emerald);" title="bugbounty.sa — imported from the Notion program database">SA: <strong>${saCount}</strong></span>` : ''}${scopeStatus}${cacheStatus}` +
 // Missing-token hints get their own full-width row instead of being
 // squeezed into the counts row as narrow wrapped columns.
 (tokenHints.length ? `<div style="flex-basis:100%;display:flex;flex-wrap:wrap;gap:4px 16px">${tokenHints.join('')}</div>` : '');
 }

 function sortDirectionFor(key) {
 if (sortState.key !== key) return '';
 return sortState.direction === 'asc' ? ' ^' : ' v';
 }

 function sortHeader(label, key, align = 'left') {
 return `<th style="padding:6px 8px;text-align:${align};">
 <button type="button" onclick="window.ProgramsPage.setSort('${key}')" style="appearance:none;background:transparent;border:0;padding:0;color:var(--text-muted);font-size:10px;font-weight:600;text-transform:uppercase;letter-spacing:0;cursor:pointer;">${label}${sortDirectionFor(key)}</button>
 </th>`;
 }

 function sortValue(p, key) {
 switch (key) {
 case 'platform': return p.platform || '';
 case 'name': return p.name || '';
 case 'state': return p.state || '';
 case 'targets': {
 if (typeFilter.size) { const c = typeCountsOf(p); return [...typeFilter].reduce((a, t) => a + Number(c[t] || 0), 0); }
 return assetTotal(p);
 }
 case 'payout': return payoutMax(p);
 case 'speed': {
 const m = metricsOf(p);
 return m.first_response_hours == null ? Number.MAX_SAFE_INTEGER : Number(m.first_response_hours);
 }
 case 'started': {
 const ts = Date.parse(p.started_at || '');
 return Number.isNaN(ts) ? 0 : ts;
 }
 case 'latest': {
 const ts = Date.parse(p.latest_target_updated_at || '');
 return Number.isNaN(ts) ? 0 : ts;
 }
 case 'bounty': return p.currency || '';
 case 'payments': return p.fast_payments ? 1 : 0;
 case 'safe_harbor': return p.safe_harbor ? 1 : 0;
 default: return p.name || '';
 }
 }

 function comparePrograms(a, b) {
 const av = sortValue(a, sortState.key);
 const bv = sortValue(b, sortState.key);
 const dir = sortState.direction === 'asc' ? 1 : -1;
 if (typeof av === 'number' || typeof bv === 'number') {
 if (av === bv) return String(a.name || '').localeCompare(String(b.name || ''));
 return (av - bv) * dir;
 }
 return String(av).localeCompare(String(bv), undefined, { sensitivity: 'base' }) * dir;
 }

 function setSort(key) {
 if (sortState.key === key) {
 sortState.direction = sortState.direction === 'asc' ? 'desc' : 'asc';
 } else {
 sortState = { key, direction: ['latest', 'targets', 'payments', 'safe_harbor', 'started', 'payout'].includes(key) ? 'desc' : 'asc' };
 }
 renderPrograms();
 }

 function mergeScopeSummary(program, summary) {
 program.scope_targets = summary.scope_targets || 0;
 program.latest_target = summary.latest_target || '';
 program.latest_target_updated_at = summary.latest_target_updated_at || '';
 program.latest_target_brief = summary.latest_target_brief || '';
 program._scope_loaded = true;
 program._scope_loading = false;
 }

 async function hydrateScopeSummaries(seq) {
 const batchSize = 40;
 const candidates = programsData.filter(p => p.platform && p.handle);
 scopeLoadedCount = 0;
 for (let i = 0; i < candidates.length; i += batchSize) {
 if (seq !== loadSeq) return;
 const batch = candidates.slice(i, i + batchSize);
 batch.forEach(p => { p._scope_loading = true; });
 renderStats(true);
 renderPrograms();

 try {
 const res = await window.apiPost('/api/scope/program-summaries', {
 programs: batch.map(p => ({ platform: p.platform, handle: p.handle, url: p.url })),
 });
 const summaries = res.summaries || {};
 batch.forEach(p => {
 const summary = summaries[programKey(p)] || summaries[`${p.platform}:${p.handle}`];
 if (summary) mergeScopeSummary(p, summary);
 else {
 p._scope_loaded = true;
 p._scope_loading = false;
 }
 });
 } catch (e) {
 batch.forEach(p => { p._scope_loading = false; });
 }

 scopeLoadedCount = Math.min(candidates.length, i + batch.length);
 renderStats(i + batch.length < candidates.length);
 renderPrograms();
 await new Promise(resolve => setTimeout(resolve, 80));
 }
 renderStats(false);
 }

 function matchesProgram(p, q) {
 return (p.name || '').toLowerCase().includes(q) ||
 (p.handle || '').toLowerCase().includes(q) ||
 (p.latest_target || '').toLowerCase().includes(q) ||
 (p.latest_target_brief || '').toLowerCase().includes(q);
 }

 // When the user searches, the warm program list often carries an empty/rate-limited
 // scope for the match (the background warmer can't enrich ~800 H1 programs without
 // hitting the API rate limit). Fetch the matched programs' scope on demand with
 // force=true so a stale/empty cached value can't keep showing "—".
 let scopeSearchDebounce;
 async function hydrateMatchingScope() {
 const q = (document.getElementById('programs-search')?.value || '').toLowerCase().trim();
 if (q.length < 2) return;
 const need = programsData.filter(p =>
 p.platform && p.handle && !p._scope_loading && !p._scope_fresh &&
 !(Number(p.scope_targets) > 0) && !p.latest_target && matchesProgram(p, q)
 ).slice(0, 25);
 if (!need.length) return;
 const mySeq = loadSeq;
 need.forEach(p => { p._scope_loading = true; });
 renderPrograms();
 try {
 const res = await window.apiPost('/api/scope/program-summaries', {
 programs: need.map(p => ({ platform: p.platform, handle: p.handle, url: p.url })),
 force: true,
 });
 if (mySeq !== loadSeq) return;
 const summaries = res.summaries || {};
 need.forEach(p => {
 const summary = summaries[programKey(p)] || summaries[`${p.platform}:${p.handle}`];
 if (summary) mergeScopeSummary(p, summary);
 p._scope_loading = false;
 p._scope_fresh = true; // attempted a live fetch; don't re-hit on every keystroke
 });
 } catch (e) {
 need.forEach(p => { p._scope_loading = false; });
 }
 renderPrograms();
 }

 // Wired to the search box: filter immediately, then live-fetch scope for matches.
 function onSearch() {
 visibleLimit = PAGE_STEP;
 renderPrograms();
 clearTimeout(scopeSearchDebounce);
 scopeSearchDebounce = setTimeout(hydrateMatchingScope, 350);
 }

 // Credentials merged into the Programs table (admin-only: stored secrets). Groups the per-account
 // credential rows by program so each row shows its status + which accounts hold a
 // set, and the detail drawer lists them with reveal/claim.
 async function loadCredentials() {
 if (!isAdmin()) { credByProgram = {}; return; }
 try {
 const res = await window.apiFetch('/api/credentials');
 const map = {};
 (res.credentials || []).forEach((r) => {
 const key = `${String(r.platform || '').toLowerCase()}:${String(r.program_slug || '').toLowerCase()}`;
 const g = map[key] || (map[key] = { accounts: [], claimed: 0, available: 0, total: 0, rows: [] });
 g.rows.push(r);
 g.total++;
 if (r.status === 'claimed') g.claimed++; else g.available++;
 const al = r.account_label || '';
 if (al && !g.accounts.includes(al)) g.accounts.push(al);
 });
 credByProgram = map;
 const w = document.getElementById('programs-creds-filter');
 if (w) w.style.display = 'inline-block';
 const sc = document.getElementById('programs-scan-creds');
 if (sc) sc.style.display = 'inline-block';
 renderPrograms();
 } catch (e) { credByProgram = {}; }
 }

 function credSummaryFor(p) { return credByProgram[programKey(p)] || null; }
 function setCredsFilter(v) { credsFilter = v || ''; renderPrograms(); }
 // Back-compat for the old checkbox entry point.
 function toggleCredsOnly(on) { setCredsFilter(on ? 'any' : ''); }
 function scanCreds(btn) {
 if (btn) { btn.disabled = true; btn.textContent = 'Syncing…'; }
 window.apiPost('/api/credentials/scan', {}).then(() => {
 if (window.showToast) window.showToast('info', 'Credentials', 'Scan started — refreshing shortly.');
 setTimeout(() => { loadCredentials(); if (btn) { btn.disabled = false; btn.textContent = 'Sync credentials'; } }, 8000);
 }).catch((err) => { if (window.showToast) window.showToast('error', 'Scan failed', (err && err.message) || String(err)); if (btn) { btn.disabled = false; btn.textContent = 'Sync credentials'; } });
 }

 async function loadWatchStatus() {
 if (typeof window.loadScopeAutopilot === 'function') window.loadScopeAutopilot();
 loadDecisions();
 loadIntel();
 loadCredentials();
 try {
 const res = await window.apiFetch('/api/scope/watch-status');
 renderWatchStatus(res || {});
 } catch (e) {
 // Status is a polish surface; failing to load it shouldn't block the Programs page.
 }
 }

 // ── Product validation (program decisions) ─────────────────────────────
 // The chosen/refused/killed record. Kills made here land in the panel as
 // FAILED with their reason; the log is the corpus for "why we pick some
 // programs and refuse others".

 async function loadDecisions() {
 try {
 const res = await window.apiFetch('/api/programs/decisions');
 decisionsData = res.decisions || [];
 decisionReasonCodes = res.reason_codes || [];
 // Product-validation panel removed as noise; decisionsData still drives the
 // compact per-row verdict chip (decisionForProgram).
 } catch (e) {
 const el = document.getElementById('programs-decisions');
 if (el) el.innerHTML = '';
 }
 }

 function decisionBadge(d) {
 const map = {
 killed: { label: 'FAILED', bg: 'rgba(231,76,60,0.15)', fg: '#e74c3c' },
 refused: { label: 'REFUSED', bg: 'rgba(241,196,15,0.15)', fg: '#f1c40f' },
 chosen: { label: 'CHOSEN', bg: 'rgba(46,204,113,0.15)', fg: '#2ecc71' },
 hold: { label: 'HOLD', bg: 'rgba(52,152,219,0.15)', fg: '#3498db' },
 };
 const m = map[d.decision] || { label: String(d.decision || '?').toUpperCase(), bg: 'var(--bg-raise)', fg: 'var(--text-muted)' };
 return `<span style="font-size:10px;font-weight:700;letter-spacing:0.05em;padding:2px 7px;border-radius:4px;background:${m.bg};color:${m.fg};">${m.label}</span>`;
 }

 function renderDecisions() {
 const el = document.getElementById('programs-decisions');
 if (!el) return;
 if (!decisionsData.length) {
 el.innerHTML = '';
 return;
 }
 const counts = {};
 decisionsData.forEach(d => { counts[d.decision] = (counts[d.decision] || 0) + 1; });
 const killedFirst = decisionsData.slice().sort((a, b) => {
 const rank = d => (d.decision === 'killed' ? 0 : d.decision === 'refused' ? 1 : 2);
 return rank(a) - rank(b) || (b.decided_at || 0) - (a.decided_at || 0);
 });
 const rows = killedFirst.slice(0, 30).map(d => `
 <tr style="border-bottom:1px solid var(--bg-raise);">
 <td style="padding:7px 10px;font-size:11px;color:var(--text-muted);">${esc(String(d.platform || '').toUpperCase())}</td>
 <td style="padding:7px 10px;"><span style="font-size:12px;font-weight:600;color:var(--text-primary);">${esc(d.program_name || d.program)}</span><div style="font-size:10px;color:var(--text-faint);">${esc(d.program)}</div></td>
 <td style="padding:7px 10px;">${decisionBadge(d)}${d.reason_code ? `<div style="font-size:10px;color:var(--text-faint);margin-top:3px;">${esc(d.reason_code)}</div>` : ''}</td>
 <td style="padding:7px 10px;font-size:11px;color:var(--text-secondary);max-width:420px;">${esc(truncateText(d.reason || '', 160))}${d.outcome ? ` <span style="color:var(--text-faint);">· outcome: ${esc(d.outcome)}</span>` : ''}</td>
 <td style="padding:7px 10px;font-size:10px;color:var(--text-faint);white-space:nowrap;">${esc(relativeAge(new Date((d.decided_at || 0) * 1000).toISOString()))} · ${esc(d.decided_by || '')}</td>
 </tr>`).join('');
 el.innerHTML = `
 <details style="background:var(--bg-card);border:1px solid var(--border);border-radius:10px;padding:10px 14px;">
 <summary style="cursor:pointer;font-size:12px;font-weight:600;color:var(--text-primary);display:flex;flex-wrap:wrap;gap:12px;align-items:center;">
 <span>Product validation</span>
 <span style="color:#e74c3c;">failed: <strong>${counts.killed || 0}</strong></span>
 <span style="color:#f1c40f;">refused: <strong>${counts.refused || 0}</strong></span>
 <span style="color:#2ecc71;">chosen: <strong>${counts.chosen || 0}</strong></span>
 <span style="color:#3498db;">hold: <strong>${counts.hold || 0}</strong></span>
 <a href="/api/programs/decisions/export" target="_blank" rel="noopener" style="margin-left:auto;font-size:10px;color:var(--accent-primary);text-decoration:none;">export log</a>
 </summary>
 <div style="overflow-x:auto;margin-top:10px;">
 <table style="width:100%;border-collapse:collapse;">
 <thead><tr style="border-bottom:1px solid var(--border);color:var(--text-muted);font-size:10px;text-transform:uppercase;">
 <th style="padding:6px 10px;text-align:left;">Platform</th><th style="padding:6px 10px;text-align:left;">Program</th>
 <th style="padding:6px 10px;text-align:left;">Verdict</th><th style="padding:6px 10px;text-align:left;">Reason</th>
 <th style="padding:6px 10px;text-align:left;">When / By</th>
 </tr></thead>
 <tbody>${rows}</tbody>
 </table>
 </div>
 ${decisionsData.length > 30 ? `<div style="font-size:10px;color:var(--text-faint);margin-top:6px;">showing 30 of ${decisionsData.length} — full log in the export</div>` : ''}
 </details>`;
 }

 // ── Hall of Fame (program intel: labels + notes) ───────────────────────
 // How a program actually behaves on triage. The one label the pipeline reads
 // is accepts-version-only (the zap icon): it lifts the fleet-wide version-only
 // suppression for that program's hosts. Edited per-program in the drawer.

 function intelLabelDef(slug) { return intelLabelDefs.find((d) => d.slug === slug) || null; }
 function intelLabelDisplay(slug) { const d = intelLabelDef(slug); return d ? d.display : slug; }
 function intelLabelMeaning(slug) { const d = intelLabelDef(slug); return d ? d.meaning : 'Custom label.'; }
 function intelLabelDrives(slug) { const d = intelLabelDef(slug); return !!(d && d.drives_pipeline); }

 // A read-only label chip (driver labels get the zap icon and the accent color).
 function intelChipSpan(slug) {
 const drives = intelLabelDrives(slug);
 const bg = drives ? 'rgba(46,204,113,0.15)' : 'var(--bg-raise)';
 const fg = drives ? '#2ecc71' : 'var(--text-secondary)';
 return `<span title="${esc(intelLabelMeaning(slug))}" style="display:inline-flex;align-items:center;gap:3px;font-size:10px;font-weight:600;padding:2px 7px;border-radius:4px;background:${bg};color:${fg};border:1px solid var(--border);">${drives ? window.uiIcon('zap', 11) + ' ' : ''}${esc(intelLabelDisplay(slug))}</span>`;
 }

 async function loadIntel() {
 try {
 const res = await window.apiFetch('/api/programs/intel');
 intelData = res.programs || [];
 intelLabelDefs = res.labels || [];
 renderHallOfFame();
 } catch (e) {
 const el = document.getElementById('programs-halloffame');
 if (el) el.innerHTML = '';
 }
 }

 function renderHallOfFame() {
 const el = document.getElementById('programs-halloffame');
 if (!el) return;
 if (!intelData.length) {
 // Same .ap-card chrome as the two strips around it; it used to be the only
 // one with a dashed border.
 el.innerHTML = `<details class="ap-card"><summary class="ap-head"><span class="ap-chevron" aria-hidden="true">▸</span><span class="ap-title">Hall of Fame</span><span class="ap-sub">empty</span></summary><p style="font-size:11px;color:var(--text-muted);margin:8px 0 0;line-height:1.5;">Label a program to track it here: open any program's card → <b>Hall of Fame — labels &amp; notes</b> → add a label like <b>accepts-version-only</b>, <b>generous</b>, or <b>pays-cve</b>, then Save.</p></details>`;
 return;
 }
 const driverCount = intelData.filter((pi) => (pi.labels || []).includes('accepts-version-only')).length;
 const rows = intelData.slice(0, 50).map((pi) => {
 const labels = (pi.labels || []).map(intelChipSpan).join(' ');
 const ev = (pi.evidence || []).filter((e) => e && (e.url || e.outcome || e.severity));
 const evHTML = ev.length
 ? ev.map((e) => {
 const label = esc([e.outcome, e.severity, e.bounty].filter(Boolean).join(' · ') || 'ref');
 return e.url ? `<a href="${safeHref(e.url)}" target="_blank" rel="noopener" style="color:var(--accent-primary);text-decoration:none;font-size:10px;">${label} ${window.uiIcon('external', 10)}</a>` : `<span style="font-size:10px;color:var(--text-secondary);">${label}</span>`;
 }).join('<br>')
 : '<span style="color:var(--text-faint);">—</span>';
 return `<tr style="border-bottom:1px solid var(--bg-raise);">
 <td style="padding:7px 10px;font-size:11px;color:var(--text-muted);">${esc(String(pi.platform || '').toUpperCase())}</td>
 <td style="padding:7px 10px;"><span style="font-size:12px;font-weight:600;color:var(--text-primary);">${esc(pi.program_name || pi.program)}</span><div style="font-size:10px;color:var(--text-faint);">${esc(pi.program)}</div></td>
 <td style="padding:7px 10px;"><div style="display:flex;flex-wrap:wrap;gap:4px;">${labels || '<span style="color:var(--text-faint);">—</span>'}</div></td>
 <td style="padding:7px 10px;font-size:11px;color:var(--text-secondary);max-width:360px;">${esc(truncateText(pi.note || '', 160))}</td>
 <td style="padding:7px 10px;">${evHTML}</td>
 <td style="padding:7px 10px;font-size:10px;color:var(--text-faint);white-space:nowrap;">${esc(relativeAge(new Date((pi.updated_at || 0) * 1000).toISOString()))}</td>
 </tr>`;
 }).join('');
 el.innerHTML = `
 <details class="ap-card">
 <summary class="ap-head">
 <span class="ap-chevron" aria-hidden="true">▸</span>
 <span class="ap-title">Hall of Fame</span>
 <span class="ap-sub">labeled <strong style="color:var(--text-secondary)">${intelData.length}</strong></span>
 <span class="ap-sub">accepts-version-only <strong style="color:var(--scope-in)">${driverCount}</strong></span>
 <span class="ap-sub" style="margin-left:auto;font-size:10px;color:var(--text-faint)">open a program to edit its labels &amp; notes</span>
 </summary>
 <div style="overflow-x:auto;margin-top:10px;">
 <table style="width:100%;border-collapse:collapse;">
 <thead><tr style="border-bottom:1px solid var(--border);color:var(--text-muted);font-size:10px;text-transform:uppercase;">
 <th style="padding:6px 10px;text-align:left;">Platform</th><th style="padding:6px 10px;text-align:left;">Program</th>
 <th style="padding:6px 10px;text-align:left;">Labels</th><th style="padding:6px 10px;text-align:left;">Note</th>
 <th style="padding:6px 10px;text-align:left;">Evidence</th><th style="padding:6px 10px;text-align:left;">Updated</th>
 </tr></thead>
 <tbody>${rows}</tbody>
 </table>
 </div>
 ${intelData.length > 50 ? `<div style="font-size:10px;color:var(--text-faint);margin-top:6px;">showing 50 of ${intelData.length}</div>` : ''}
 </details>`;
 }

 // killProgram is the per-row Kill action: records a killed decision with a
 // reason, which then shows as FAILED beside the program's name.
 function killProgram(platform, handle, name) {
 const codes = decisionReasonCodes.length ? decisionReasonCodes : ['vdp_no_bounty','scope_mismatch','scope_wildcard_oos','policy_exclusion_class','program_gone','private_no_invite','cve_window','informative_class_version_arm','triage_precedent','waf_blocked','submission_gate','low_value','too_competitive','other'];
 const code = window.prompt(`Kill ${name} (${platform}) — reason code:\n\n${codes.join('\n')}\n\nEnter one code (or leave empty for "other"):`);
 if (code === null) return;
 const reason = window.prompt(`One honest sentence on WHY ${name} is killed:`);
 if (reason === null || !reason.trim()) return;
 window.apiPost('/api/programs/decisions', {
 platform, program: handle, program_name: name,
 decision: 'killed',
 reason_code: codes.includes((code || 'other').trim()) ? (code || 'other').trim() : 'other',
 reason: reason.trim(),
 source: 'ui-kill',
 }).then(() => {
 if (window.showToast) window.showToast('success', 'Kill recorded', `${name} is marked FAILED in the list.`);
 loadDecisions().then(renderPrograms);
 }).catch(e => {
 if (window.showToast) window.showToast('error', 'Kill failed', e?.message || String(e));
 });
 }

 function renderWatchStatus(s) {
 const el = document.getElementById('programs-watch-status');
 if (!el) return;
 // The same state chip the autopilot strip below uses, instead of a
 // hand-rolled glowing dot in three hardcoded dark-theme pastels.
 const state = s.enabled ? 'ok' : (s.webhook_configured ? 'warn' : 'bad');
 const statusLabel = s.enabled ? 'watching' : (s.webhook_configured ? 'disabled (PROGRAM_MONITOR=off)' : 'no webhook');
 const statusChip = `<span class="tri-chip" data-state="${state}"><span class="dot"></span>${esc(statusLabel)}</span>`;
 const freshest = s.freshest_program
 ? `<strong>${esc(s.freshest_program)}</strong>${s.freshest_asset ? ` · <span style="color:var(--text-secondary)">${esc(s.freshest_asset)}</span>` : ''}`
 : '<span style="color:var(--text-muted)">—</span>';
 const watermark = s.watermark_iso
 ? `<span title="${esc(s.watermark_iso)}">${esc(s.watermark_human || s.watermark_iso)}</span>`
 : '<span style="color:var(--text-muted)">not yet baselined</span>';
 const testBtn = s.webhook_configured
 ? `<button type="button" class="btn btn-sm" onclick="window.ProgramsPage.testWatch()">Test webhook</button>`
 : `<span style="color:var(--text-faint);font-size:11px">Set <code>MONITOR_WEBHOOK_URL</code> to enable</span>`;
 // .ap-card / .ap-head is the chrome the autopilot strip below already uses;
 // this one was its own inline box with the facts run together by pipes.
 el.innerHTML = `
 <div class="ap-card">
 <div class="ap-head">
 <span class="ap-title">Scope update watch</span>
 ${statusChip}
 <span class="ap-sub">Freshest update <span style="color:var(--text-secondary)">${freshest}</span></span>
 <span class="ap-sub">Watermark <span style="color:var(--text-secondary)">${watermark}</span></span>
 <span class="ap-sub">Alerts this session <strong style="color:var(--text-secondary)">${Number(s.alerts_this_session) || 0}</strong></span>
 <span style="margin-left:auto">${testBtn}</span>
 </div>
 </div>
 `;
 }

 async function testWatch() {
 try {
 await window.apiPost('/api/scope/watch-test', {});
 if (window.showToast) window.showToast('success', 'Test sent', 'Check your Discord channel for the test message.');
 loadWatchStatus(); // refresh the session counter
 } catch (e) {
 if (window.showToast) window.showToast('error', 'Webhook test failed', e?.message || String(e));
 }
 }

 async function loadPrograms(force = false) {
 if (window.ProgramAssetsPage) window.ProgramAssetsPage.syncAccess();
 if (window.ProgramAssetsPage?.isActive()) return window.ProgramAssetsPage.loadAssets();
 const seq = ++loadSeq;
 const platform = document.getElementById('programs-platform-filter')?.value || 'all';
 const container = document.getElementById('programs-container');
 if (container) container.innerHTML = '<div class="empty-state"><div class="empty-icon">...</div><div class="empty-title">Loading programs…</div></div>';
 loadWatchStatus();

 try {
 const params = new URLSearchParams({ platform, sort: 'name' });
 if (force) params.set('refresh', 'true');
 const data = await window.apiFetch('/api/scope/programs?' + params.toString());
 if (seq !== loadSeq) return;
 programsData = data.programs || [];
 cacheWarm = !!data.warm;
 cacheStale = !!data.stale;
 cacheGeneratedAt = data.generated_at || '';

 tokenHints = [];
 if (!data.has_h1_token) tokenHints.push('<span style="color:var(--text-faint);">H1 token not set — latest scope requires H1 auth</span>');
 if (!data.has_bc_token) tokenHints.push('<span style="color:var(--text-faint);">No Bugcrowd account — add a Bugcrowd API token in Settings to load Bugcrowd programs</span>');
 if (!data.has_it_token) tokenHints.push('<span style="color:var(--text-faint);">Intigriti token not set — set INTIGRITI_TOKEN to load Intigriti programs</span>');
 if (!data.has_ha_token) tokenHints.push('<span style="color:var(--text-faint);">HackAdvisor token not set — set HACKADVISOR_TOKEN for external targets (Immunefi, Standoff365, …)</span>');

 if (data.scope_included) {
 // Warm cache already carries scope counts + latest targets — no per-program
 // hydration needed. The whole table renders fully populated in one shot.
 scopeLoadedCount = programsData.length;
 programsData.forEach(p => { p._scope_loaded = true; });
 renderPrograms();
 renderStats(false);
 } else {
 // Cold path: base list only — fill the scope column progressively.
 scopeLoadedCount = 0;
 renderPrograms();
 renderStats(false);
 hydrateScopeSummaries(seq);
 }
 } catch (e) {
 if (container) container.innerHTML = `<div class="empty-state"><div class="empty-icon">!</div><div class="empty-title">Failed to load</div><div class="empty-sub">${esc(e.message)}</div></div>`;
 tokenHints = [];
 renderStats(false);
 }
 }

 // Navigation AND the top-bar Refresh button both reach refreshNow() through
 // refreshCurrentView(). A forced refresh is a ~20-minute upstream rebuild
 // (1000+ calls on the operator's tokens), so only a real click on Refresh —
 // or the stats-bar "Refresh now" link — may force it; plain navigation
 // reloads the warm cache. The click is seen in the capture phase, before the
 // button's own handler runs.
 let manualRefreshAt = 0;
 document.addEventListener('click', (ev) => {
 if (ev.target && typeof ev.target.closest === 'function' && ev.target.closest('#refresh-btn')) {
 manualRefreshAt = Date.now();
 }
 }, true);

 const FORCE_REFRESH_MIN_GAP_MS = 5 * 60 * 1000; // mirrors the server-side limit
 let lastForcedAt = 0;

 function refreshNow() {
 if (window.ProgramAssetsPage) window.ProgramAssetsPage.syncAccess();
 if (window.ProgramAssetsPage?.isActive()) return window.ProgramAssetsPage.loadAssets();
 const manual = Date.now() - manualRefreshAt < 2000;
 manualRefreshAt = 0;
 if (!manual) {
 loadPrograms(false);
 return;
 }
 forceRefresh();
 }

 // forceRefresh asks the server for a cache rebuild (in the background) and
 // reloads the fresh data once it has likely finished.
 function forceRefresh() {
 if (Date.now() - lastForcedAt < FORCE_REFRESH_MIN_GAP_MS) {
 if (window.showToast) window.showToast('info', 'Rebuild already requested', 'A rebuild was started less than 5 minutes ago — showing the cached catalogue.');
 loadPrograms(false);
 return;
 }
 lastForcedAt = Date.now();
 if (window.showToast) window.showToast('info', 'Refreshing', 'Rebuilding the program cache in the background…');
 // Allow the on-search live scope fetch to re-attempt after a manual refresh.
 programsData.forEach(p => { p._scope_fresh = false; });
 loadPrograms(true);
 setTimeout(() => { if (window.state && window.state.view === 'programs') loadPrograms(false); }, 30000);
 }

 function renderPrograms() {
 const container = document.getElementById('programs-container');
 if (!container) return;

 const filtered = filterPrograms().slice().sort(comparePrograms);
 const shown = filtered.slice(0, visibleLimit);
 renderFacets(filtered.length, programsData.length);

 if (filtered.length === 0) {
 container.innerHTML = window.emptyState('', 'No programs found', 'Try adjusting your filters, or check your API credentials in Settings.');
 return;
 }

 const td = 'padding:5px 8px;vertical-align:middle;';
 const tiny = 'font-size:10px;padding:1px 5px;border-radius:4px;white-space:nowrap;';
 const rows = shown.map(p => {
 const colors = PLATFORM_COLORS[p.platform] || PLATFORM_COLORS.h1;
 const badge = esc(PLATFORM_LABELS[p.platform] || String(p.platform || '').toUpperCase());
 const stateLabel = esc(STATE_LABELS[p.state] || p.state || '?');
 const href = safeHref(p.url);
 const decision = decisionForProgram(p);
 const extLink = href
 ? `<a href="${esc(href)}" target="_blank" rel="noopener noreferrer" aria-label="Open on the platform" title="Open on the platform" onclick="event.stopPropagation()" style="color:var(--text-muted);text-decoration:none;margin-left:4px;vertical-align:-1px;">${window.uiIcon('external', 10)}</a>`
 : '';
 const decisionChip = decision
 ? `<span title="${esc(decision.reason || '')}" style="font-size:9px;font-weight:700;letter-spacing:0.05em;padding:1px 5px;border-radius:4px;background:${decision.decision === 'killed' ? 'rgba(231,76,60,0.15);color:#e74c3c' : decision.decision === 'chosen' ? 'rgba(46,204,113,0.15);color:#2ecc71' : 'rgba(241,196,15,0.15);color:#f1c40f'};">${decision.decision === 'killed' ? 'FAILED' : String(decision.decision || '').toUpperCase()}</span>`
 : '';
 const extChip = p.external_platform ? `<span style="${tiny}background:rgba(244,114,182,0.12);color:#f9a8d4;font-size:9px;">${esc(p.external_platform)}</span>` : '';
 const nameCell = `<div style="display:flex;align-items:baseline;gap:6px;min-width:0;">
 <span style="color:var(--accent-primary);font-weight:600;font-size:12px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:260px;" title="${esc(p.name)} — open details">${esc(p.name)}</span>${extLink}
 <span style="font-size:10px;color:var(--text-faint);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:140px;" title="${esc(p.handle)}">${esc(p.handle)}</span>${extChip}${decisionChip}
 </div>`;
 const killBtn = p.platform && p.handle
 ? `<button type="button" class="btn btn-sm" title="Kill this program — marks it FAILED, with your reason" onclick="event.stopPropagation();window.ProgramsPage.killProgram('${esc(p.platform)}','${esc(p.handle)}','${esc(String(p.name || '').replace(/'/g, ''))}')" style="font-size:10px;padding:1px 7px;">Kill</button>`
 : '';
 const credS = credSummaryFor(p);
 const credCell = credS
 ? `<span style="display:inline-flex;gap:4px;align-items:center;" title="accounts with access: ${esc(credS.accounts.join(', '))}">${credS.claimed ? `<span style="${tiny}font-weight:700;background:rgba(46,204,113,.14);color:#2ecc71;">${window.uiIcon('check', 9)} ${credS.claimed}</span>` : ''}${credS.available ? `<span style="${tiny}font-weight:700;background:rgba(34,211,238,.12);color:#22d3ee;">${credS.available} pending</span>` : ''}</span>`
 : '<span style="color:var(--text-faint);">-</span>';
 const latestAge = relativeAge(p.latest_target_updated_at);
 const latestTitle = [p.latest_target, latestAge, p.latest_target_brief].filter(Boolean).join(' | ');
 const ageChip = latestAge ? `<span style="${tiny}background:var(--bg-raise);color:var(--text-secondary);" title="${esc(p.latest_target_updated_at)}">${esc(latestAge)}</span>` : '';
 const latestCell = p.latest_target
 ? `<div style="display:flex;align-items:center;gap:5px;min-width:0;"><span style="display:inline-block;max-width:210px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:11px;color:var(--text-accent);" title="${esc(latestTitle)}">${esc(p.latest_target)}</span>${ageChip}</div>`
 : p._scope_loading
 ? `<span style="${tiny}background:var(--bg-raise);color:var(--text-muted);">checking…</span>`
 : (ageChip || '<span style="color:var(--text-faint);">-</span>');
 const total = typeFilter.size ? sortValue(p, 'targets') : assetTotal(p);
 const assetsCell = `<div style="display:flex;align-items:center;gap:4px;flex-wrap:wrap;"><strong style="font-size:12px;color:var(--text-primary);min-width:22px;text-align:right;">${total || '-'}</strong>${typeBadges(p)}</div>`;
 const pm = metricsOf(p);
 const cur = pm.currency || p.currency;
 const payoutCell = pm.bounty_max
 ? `<span style="font-size:11px;white-space:nowrap;color:var(--text-primary);font-variant-numeric:tabular-nums;" title="${esc([pm.bounty_min ? 'Min ' + fmtMoney(pm.bounty_min, cur) : '', 'Max ' + fmtMoney(pm.bounty_max, cur), pm.bounty_table ? `Low ${fmtMoney(pm.bounty_table.low, cur) || '-'} · Med ${fmtMoney(pm.bounty_table.medium, cur) || '-'} · High ${fmtMoney(pm.bounty_table.high, cur) || '-'} · Crit ${fmtMoney(pm.bounty_table.critical, cur) || '-'}` : ''].filter(Boolean).join(' | '))}">${pm.bounty_min ? esc(fmtMoney(pm.bounty_min, cur)) + '–' : ''}<strong>${esc(fmtMoney(pm.bounty_max, cur))}</strong></span>`
 : '<span style="color:var(--text-faint);">-</span>';
 const speedBits = [];
 if (pm.response_efficiency != null) speedBits.push(`${Math.round(pm.response_efficiency)}%`);
 if (pm.first_response_hours != null) speedBits.push(fmtHours(pm.first_response_hours));
 const speedTitle = [
 pm.response_efficiency != null ? `Response efficiency ${Math.round(pm.response_efficiency)}%` : '',
 pm.first_response_hours != null ? `First response ${fmtHours(pm.first_response_hours)}` : '',
 pm.triage_hours != null ? `Triage ${fmtHours(pm.triage_hours)}` : '',
 pm.bounty_hours != null ? `Bounty ${fmtHours(pm.bounty_hours)}` : '',
 pm.resolution_hours != null ? `Resolution ${fmtHours(pm.resolution_hours)}` : '',
 pm.reports_7d != null ? `${pm.reports_7d} reports in 7 days` : '',
 ].filter(Boolean).join(' | ');
 const speedCell = speedBits.length || pm.reports_7d != null
 ? `<span style="font-size:11px;white-space:nowrap;color:var(--text-secondary);" title="${esc(speedTitle)}">${esc(speedBits.join(' · ') || `${pm.reports_7d}/7d`)}</span>`
 : '<span style="color:var(--text-faint);">-</span>';
 const perks = [
 p.offers_bounties ? `<span style="${tiny}color:var(--accent-emerald);background:rgba(46,204,113,.12);" title="Offers bounties">${esc(String(p.currency || '$').toUpperCase())}</span>` : '',
 p.fast_payments ? `<span style="${tiny}background:rgba(46,204,113,0.15);color:var(--accent-emerald);" title="Fast payments">Fast</span>` : '',
 p.safe_harbor ? `<span style="${tiny}background:rgba(52,152,219,0.15);color:#3498db;" title="Gold Standard Safe Harbor">SH</span>` : '',
 p.open_scope ? `<span style="${tiny}background:rgba(167,139,250,0.15);color:#a78bfa;" title="Open scope: any owned asset is in scope">Open scope</span>` : '',
 isNewProgram(p) ? `<span style="${tiny}background:rgba(250,204,21,0.15);color:#eab308;" title="Started ${esc(p.started_at)}">New</span>` : '',
 ].filter(Boolean).join('');

 return `
 <tr class="program-row" data-prog-key="${esc(programKey(p))}" title="Click for program details" style="border-bottom:1px solid var(--bg-raise);cursor:pointer;" onmouseenter="this.style.background='var(--bg-raise)'" onmouseleave="this.style.background=''">
 <td style="${td}white-space:nowrap;"><span style="display:inline-block;padding:1px 5px;border-radius:4px;font-size:10px;font-weight:700;background:var(--bg-raise);color:var(--text-secondary);border:1px solid var(--border);"><span style="display:inline-block;width:6px;height:6px;border-radius:50%;margin-right:4px;vertical-align:1px;background:${colors.accent}"></span>${badge}</span></td>
 <td style="${td}max-width:420px;">${nameCell}</td>
 <td style="${td}white-space:nowrap;"><span style="font-size:10px;padding:2px 7px;border-radius:10px;background:${stateColor(p.state)};color:${stateTextColor(p.state)};">${stateLabel}</span>${p.submission_state && p.submission_state !== p.state ? `<span style="font-size:10px;color:var(--text-muted);margin-left:4px;">${esc(p.submission_state)}</span>` : ''}</td>
 <td style="${td}">${assetsCell}</td>
 <td style="${td}max-width:280px;">${latestCell}</td>
 <td style="${td}">${payoutCell}</td>
 <td style="${td}">${speedCell}</td>
 ${isAdmin() ? `<td style="${td}">${credCell}</td>` : ''}
 <td style="${td}"><div style="display:flex;gap:3px;flex-wrap:wrap;">${perks || '<span style="color:var(--text-faint);">-</span>'}</div></td>
 <td style="${td}text-align:right;">${killBtn}</td>
 </tr>`;
 }).join('');

 const more = filtered.length > shown.length
 ? `<div style="display:flex;gap:8px;justify-content:center;align-items:center;padding:10px;font-size:11px;color:var(--text-muted);">${shown.length} of ${filtered.length} shown <button type="button" class="btn btn-ghost btn-sm" onclick="window.ProgramsPage.showMore(false)">Show ${Math.min(PAGE_STEP, filtered.length - shown.length)} more</button><button type="button" class="btn btn-ghost btn-sm" onclick="window.ProgramsPage.showMore(true)">Show all</button></div>`
 : '';
 const th = (label) => `<th style="padding:6px 8px;text-align:left;color:var(--text-muted);font-size:10px;font-weight:600;text-transform:uppercase;">${label}</th>`;
 container.innerHTML = `
 <div style="overflow-x:auto;">
 <table style="width:100%;border-collapse:collapse;">
 <thead>
 <tr style="border-bottom:1px solid var(--border);">
 ${sortHeader('Platform', 'platform')}
 ${sortHeader('Program', 'name')}
 ${sortHeader('State', 'state')}
 ${sortHeader(typeFilter.size ? 'Assets (selected)' : 'Assets', 'targets')}
 ${sortHeader('Latest In-Scope', 'latest')}
 ${sortHeader('Payout', 'payout')}
 ${sortHeader('Speed', 'speed')}
 ${isAdmin() ? th('Creds') : ''}
 ${sortHeader('Perks', 'bounty')}
 ${th('')}
 </tr>
 </thead>
 <tbody>
 ${rows}
 </tbody>
 </table>
 </div>${more}`;
 }

 function stateColor(state) {
 switch (state) {
 case 'public_mode': return 'rgba(46,204,113,0.15)';
 case 'soft_launched': return 'rgba(155,89,182,0.15)';
 case 'open': return 'rgba(46,204,113,0.15)';
 case 'launched': return 'rgba(46,204,113,0.15)';
 case 'closed': return 'rgba(231,76,60,0.15)';
 case 'paused': return 'rgba(241,196,15,0.15)';
 default: return 'var(--bg-raise)';
 }
 }

 // Theme tokens, not flat hex: the old palette was picked for the dark sheet
 // and the green/yellow landed at 1.4-1.9:1 on the light theme's white cards.
 function stateTextColor(state) {
 switch (state) {
 case 'public_mode': return 'var(--scope-in)';
 case 'soft_launched': return 'var(--accent-purple)';
 case 'open': return 'var(--scope-in)';
 case 'launched': return 'var(--scope-in)';
 case 'closed': return 'var(--scope-out)';
 case 'paused': return 'var(--scope-paused)';
 default: return 'var(--text-muted)';
 }
 }

 // ── Program detail drawer ───────────────────────────────────────────────
 // Clicking a program row opens a drawer (same tri-drawer look as the finding
 // detail) with its in-scope assets, its findings, and — for admins — its
 // test-credential status. Fed by GET /api/scope/program-detail.
 const PD_SEV = { critical: '#e74c3c', high: '#e67e22', medium: '#f1c40f', low: '#3498db', info: '#888' };

 // Open one program's drawer by (platform, handle) — used by the credential
 // notifications, which deep-link to the program rather than the retired
 // Credentials tab. Waits for the list if it hasn't loaded yet.
 async function openByHandle(platform, handle) {
 const want = `${String(platform || '').toLowerCase()}:${String(handle || '').toLowerCase()}`;
 for (let i = 0; i < 40; i++) {
 const hit = (programsData || []).find((p) => programKey(p) === want);
 if (hit) { openProgramDetail(hit); return true; }
 await new Promise((r) => setTimeout(r, 250));
 }
 if (window.showToast) window.showToast('info', 'Program not found', `${handle} isn't in the loaded program list.`);
 return false;
 }

 async function openProgramDetail(p) {
 let d;
 try {
 const qs = new URLSearchParams({ platform: p.platform || '', handle: p.handle || '', name: p.name || '' });
 d = await window.apiFetch('/api/scope/program-detail?' + qs.toString());
 } catch (e) {
 if (window.showToast) window.showToast('error', 'Program detail', e.message || String(e));
 return;
 }
 document.getElementById('program-detail-modal')?.remove();
 const admin = isAdmin();
 // Hall-of-Fame editor state: this program's labels, note, evidence.
 const intelState = {
 labels: Array.isArray(d.intel?.labels) ? d.intel.labels.slice() : [],
 note: (d.intel && d.intel.note) || '',
 evidence: Array.isArray(d.intel?.evidence) ? d.intel.evidence.map((e) => ({ ...e })) : [],
 };
 const opener = document.activeElement;
 const href = safeHref(p.url);
 const colors = PLATFORM_COLORS[p.platform] || PLATFORM_COLORS.h1;
 const badge = esc(PLATFORM_LABELS[p.platform] || String(p.platform || '').toUpperCase());
 const decision = decisionForProgram(p);
 const meta = (k, val) => `<div><dt>${k}</dt><dd>${val}</dd></div>`;
 const decisionCell = decision
 ? `<span style="font-weight:700;color:${decision.decision === 'killed' ? '#e74c3c' : decision.decision === 'chosen' ? '#2ecc71' : '#f1c40f'}">${esc(decision.decision === 'killed' ? 'FAILED' : String(decision.decision || '').toUpperCase())}</span>${decision.reason ? ' · ' + esc(decision.reason) : ''}`
 : '—';

 const dm = d.metrics || null;
 const dcur = (dm && dm.currency) || p.currency;
 const kv = (k, v) => v ? `<div><dt>${esc(k)}</dt><dd>${v}</dd></div>` : '';
 let metricsHTML = '';
 if (dm) {
 const bt = dm.bounty_table;
 const tableRow = bt ? `<table style="width:100%;border-collapse:collapse;font-size:11px;margin:4px 0 8px;"><tr>${['Low', 'Medium', 'High', 'Critical'].map((h) => `<th style="text-align:left;padding:3px 6px;color:var(--text-muted);font-weight:600;">${h}</th>`).join('')}</tr><tr>${[bt.low, bt.medium, bt.high, bt.critical].map((v) => `<td style="padding:3px 6px;">${esc(fmtMoney(v, dcur) || '—')}</td>`).join('')}</tr></table>` : '';
 const payout = [
 kv('Range', dm.bounty_max ? esc((dm.bounty_min ? fmtMoney(dm.bounty_min, dcur) + ' – ' : 'up to ') + fmtMoney(dm.bounty_max, dcur)) : ''),
 kv('Average bounty', dm.avg_bounty_high ? esc(fmtMoney(dm.avg_bounty_low, dcur) + ' – ' + fmtMoney(dm.avg_bounty_high, dcur)) : ''),
 kv('Top bounty', dm.top_bounty_high ? esc(fmtMoney(dm.top_bounty_low, dcur) + ' – ' + fmtMoney(dm.top_bounty_high, dcur)) : ''),
 ].join('');
 const speed = [
 kv('Response efficiency', dm.response_efficiency != null ? esc(Math.round(dm.response_efficiency) + '%') : ''),
 kv('First response', esc(fmtHours(dm.first_response_hours))),
 kv('Triage', esc(fmtHours(dm.triage_hours))),
 kv('Bounty paid after', esc(fmtHours(dm.bounty_hours))),
 kv('Resolution', esc(fmtHours(dm.resolution_hours))),
 ].join('');
 const volume = [
 kv('Resolved reports', dm.resolved_reports != null ? esc(String(dm.resolved_reports)) : ''),
 kv('Total reports', dm.total_reports != null ? esc(String(dm.total_reports)) : ''),
 kv('Last 24 h', dm.reports_24h != null ? esc(String(dm.reports_24h)) : ''),
 kv('Last 7 days', dm.reports_7d != null ? esc(String(dm.reports_7d)) : ''),
 kv('This month', dm.reports_month != null ? esc(String(dm.reports_month)) : ''),
 ].join('');
 const fetched = dm.fetched_at ? `<p class="tri-why fx-muted" style="font-size:10px;">From ${esc(dm.source || p.platform)} · ${esc(relativeAge(new Date(dm.fetched_at * 1000).toISOString()) || '')}</p>` : '';
 metricsHTML = `<section class="tri-sec" id="pd-metrics"><h3>Payout, speed &amp; volume</h3>${tableRow}<dl class="tri-meta">${payout}${speed}${volume}</dl>${fetched}</section>`;
 const list = (items) => `<ul style="margin:4px 0 0 16px;padding:0;font-size:11px;line-height:1.5;">${items.map((x) => `<li>${esc(x)}</li>`).join('')}</ul>`;
 const rules = [
 dm.user_agent ? `<div style="margin-bottom:6px;"><div style="font-size:10px;color:var(--text-muted);text-transform:uppercase;font-weight:600;">Required User-Agent</div><code style="font-size:11px;user-select:all;">${esc(dm.user_agent)}</code></div>` : '',
 dm.vpn_required != null ? `<div style="margin-bottom:6px;font-size:11px;"><strong>VPN:</strong> ${dm.vpn_required ? 'required (platform VPN)' : 'not required'}</div>` : '',
 dm.account_access ? `<details style="margin-bottom:6px;"><summary style="font-size:11px;cursor:pointer;">How to get an account</summary><p style="font-size:11px;white-space:pre-wrap;margin:4px 0;">${esc(dm.account_access)}</p></details>` : '',
 (dm.qualifying || []).length ? `<details style="margin-bottom:6px;"><summary style="font-size:11px;cursor:pointer;">Accepted bug classes (${dm.qualifying.length})</summary>${list(dm.qualifying)}</details>` : '',
 (dm.non_qualifying || []).length ? `<details><summary style="font-size:11px;cursor:pointer;">Not accepted (${dm.non_qualifying.length})</summary>${list(dm.non_qualifying)}</details>` : '',
 ].join('');
 if (rules) metricsHTML += `<section class="tri-sec" id="pd-rules"><h3>Testing rules</h3>${rules}</section>`;
 }

 const assets = Array.isArray(d.assets) ? d.assets : [];
 // Rows keep flex-shrink:0: in a height-capped column flex box, an overflow:hidden
 // row's min-height is 0, so a long list (78 assets) shrank every row to nothing.
 const assetsHTML = assets.length
 ? `<div style="max-height:220px;overflow:auto;border:1px solid var(--border);border-radius:8px;padding:8px;display:flex;flex-direction:column;gap:2px;font-family:'JetBrains Mono',ui-monospace,monospace;font-size:12px;">${assets.map((a) => `<div style="flex-shrink:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;color:var(--text-secondary);" title="${esc(a)}">${esc(a)}</div>`).join('')}</div>`
 : '<p class="tri-why fx-muted">No stored scope assets yet — run a scope sync to populate them.</p>';

 const disc = d.discovered || {};
 const discTotal = Number(disc.total) || 0;
 const discRoots = Array.isArray(disc.roots) ? disc.roots : [];
 const discSample = Array.isArray(disc.sample) ? disc.sample : [];
 const discoveredHTML = discTotal
 ? `<div style="font-size:12px;color:var(--text-secondary);margin-bottom:6px;">${discTotal.toLocaleString()} subdomain${discTotal === 1 ? '' : 's'} in your corpus across ${discRoots.length} root${discRoots.length === 1 ? '' : 's'}:</div>
 <div style="display:flex;flex-wrap:wrap;gap:4px;margin-bottom:8px;">${discRoots.map((r) => `<span style="font-size:11px;padding:2px 7px;border-radius:4px;background:var(--bg-raise);color:var(--text-secondary);border:1px solid var(--border);" title="${esc(r.domain)}">${esc(r.domain)} · ${(Number(r.count) || 0).toLocaleString()}</span>`).join('')}</div>
 ${discSample.length ? `<div style="max-height:200px;overflow:auto;border:1px solid var(--border);border-radius:8px;padding:8px;display:flex;flex-direction:column;gap:2px;font-family:'JetBrains Mono',ui-monospace,monospace;font-size:12px;">${discSample.map((s) => `<div style="flex-shrink:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;color:var(--text-secondary);" title="${esc(s)}">${esc(s)}</div>`).join('')}</div><div style="font-size:10px;color:var(--text-muted);margin-top:4px;">Sample of ${discSample.length}${discTotal > discSample.length ? ' of ' + discTotal.toLocaleString() : ''} — open the Subdomains tab for the full list.</div>` : ''}`
 : '<p class="tri-why fx-muted">No discovered subdomains in your corpus for this scope yet.</p>';

 const fd = d.findings || {};
 const recent = Array.isArray(fd.recent) ? fd.recent : [];
 const fcount = Number(fd.count) || 0;
 const findingsHTML = fcount
 ? `<div style="display:flex;flex-direction:column;gap:2px;">${recent.map((f) => {
 const sev = String(f.severity || '').toLowerCase();
 return `<div style="display:flex;align-items:center;gap:8px;padding:4px 0;font-size:12px;border-bottom:1px solid var(--bg-raise);">
 <span style="flex:0 0 auto;font-size:9px;font-weight:700;text-transform:uppercase;padding:1px 6px;border-radius:4px;color:#fff;background:${PD_SEV[sev] || '#888'};">${esc(f.severity || '?')}</span>
 <span style="flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--text-secondary);" title="${esc(f.title || '')}">${esc(f.title || '')}</span>
 <span style="flex:0 0 auto;color:var(--text-muted);font-size:11px;">${esc(window.FindingsPage?.LABELS[f.stage] || '')}</span>
 </div>`;
 }).join('')}
 <button type="button" class="btn btn-secondary" data-act="findings" style="margin-top:10px;align-self:flex-start;">View all ${fcount} in Findings →</button></div>`
 : '<p class="tri-why fx-muted">No findings recorded for this program yet.</p>';

 let credsHTML = '';
 if (admin) {
 const cs = credByProgram[programKey(p)];
 const crows = cs && Array.isArray(cs.rows) ? cs.rows : [];
 const chip = (s) => {
 const m = { claimed: ['#2ecc71', 'rgba(46,204,113,.14)', 'CLAIMED'], available: ['#22d3ee', 'rgba(34,211,238,.12)', 'AVAILABLE'], pool_empty: ['#fbbf24', 'rgba(251,191,36,.14)', 'POOL EMPTY'], blocked: ['var(--text-muted)', 'var(--bg-raise)', 'BLOCKED'], error: ['#f87171', 'rgba(248,113,113,.14)', 'ERROR'] }[s] || ['#a3a3a3', 'rgba(255,255,255,.06)', String(s || '').toUpperCase()];
 return `<span style="font-size:9px;font-weight:700;padding:1px 6px;border-radius:4px;color:${m[0]};background:${m[1]};">${m[2]}</span>`;
 };
 const list = crows.map((r) => {
 const reason = (r.last_error && r.status !== 'claimed') ? `<div style="font-size:10px;color:var(--text-muted);padding:0 0 5px 92px;line-height:1.4;">${esc(r.last_error)}</div>` : '';
 return `<div style="border-bottom:1px solid var(--bg-raise);">
 <div style="display:flex;align-items:center;gap:8px;padding:5px 0;font-size:12px;">
 <span style="flex:0 0 84px;color:var(--text-primary);font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${esc(r.account_label || '')}">${esc(r.account_label || '—')}</span>
 <span style="flex:1;min-width:0;color:var(--text-secondary);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${esc(r.pool_name || '')}">${esc(r.pool_name || '')}</span>
 ${chip(r.status)}
 ${r.has_secret ? `<button type="button" class="btn btn-ghost btn-sm" data-act="reveal" data-cred-id="${r.id}" style="font-size:10px;padding:2px 8px;">Reveal</button>` : ''}
 <button type="button" class="btn btn-ghost btn-sm" data-act="claim" data-cred-id="${r.id}" title="Re-sync / claim this program's credentials for this account" style="font-size:10px;padding:2px 8px;">${r.status === 'claimed' ? 'Re-sync' : 'Claim'}</button>
 </div>${reason}</div>`;
 }).join('');
 const acOn = !!(d.credentials && d.credentials.auto_claim);
 const acToggle = `<label title="When on, the daily sweep claims a credential set for each of your accounts on this program and retries empty pools." style="display:inline-flex;align-items:center;gap:6px;font-size:11px;font-weight:600;color:var(--text-secondary);cursor:pointer;margin-left:auto;white-space:nowrap;"><input type="checkbox" data-cred-watch ${acOn ? 'checked' : ''} style="cursor:pointer;"> Auto-claim daily</label>`;
 const credHead = `<div style="display:flex;align-items:center;gap:8px;"><h3 style="margin:0;" title="Credential sets ${esc(PLATFORM_NAMES[p.platform] || p.platform || 'the platform')} issues for this program">Platform credentials${crows.length ? ` (${crows.length})` : ''}</h3>${acToggle}</div>`;
 // Hand-entered credentials. Most platforms hand these out through an API the
 // sweep claims from; bugbounty.sa has none, and plenty of programs mail a set
 // or post it in a comment. Both end up in the same stored row, so Reveal and
 // the MCP tools treat them identically.
 const mcInp = 'background:var(--bg-raise);border:1px solid var(--border);border-radius:6px;padding:5px 8px;color:var(--text-primary);font-size:11px;box-sizing:border-box;';
 const manualForm = `<details style="margin-top:8px;">
 <summary style="cursor:pointer;font-size:11px;color:var(--text-muted);">Add a credential by hand</summary>
 <div style="display:flex;flex-direction:column;gap:5px;margin-top:6px;">
 <div style="font-size:10px;color:var(--text-muted);line-height:1.45;">For a set the program gave you directly — ${esc(PLATFORM_NAMES[p.platform] || p.platform || 'this platform')} ${p.platform === 'sa' ? 'has no credential API' : 'may still grant some by mail or in a comment'}. Stored like a claimed one; Reveal is audited.</div>
 <input data-mc="pool" placeholder="Which set is this? e.g. admin user — optional" style="${mcInp}">
 <input data-mc="login" placeholder="login / email" style="${mcInp}" autocomplete="off">
 <input data-mc="secret" type="password" placeholder="password / token" style="${mcInp}" autocomplete="new-password">
 <input data-mc="note" placeholder="note — how it was granted, optional" style="${mcInp}">
 <button type="button" class="btn btn-primary btn-sm" data-act="cred-manual" style="align-self:flex-start;font-size:11px;">Store credential</button>
 </div>
 </details>`;
 credsHTML = crows.length
 ? `<section class="tri-sec">${credHead}${list}<div id="pd-cred-reveal" style="margin-top:8px;"></div>${manualForm}</section>`
 : `<section class="tri-sec">${credHead}<p class="tri-why fx-muted">No credentials discovered for this program yet${acOn ? ' — opted into auto-claim; the daily sweep will claim when a set is available' : ''}.${p.platform === 'sa' ? ' bugbounty.sa publishes no credential API — add the set the program gave you below.' : ' Run a credential scan from the Programs header, or set a session in Settings.'}</p><div id="pd-cred-reveal" style="margin-top:8px;"></div>${manualForm}</section>`;
 }

 const overlay = document.createElement('div');
 overlay.id = 'program-detail-modal';
 overlay.className = 'tri-overlay';
 overlay.innerHTML = `
 <div class="tri-drawer" role="dialog" aria-modal="true" aria-label="Program detail">
 <div class="tri-dhead"><div class="tri-dtop">
 <h2 class="tri-dtitle">${esc(p.name || p.handle || 'Program')}</h2>
 <span style="display:inline-block;padding:2px 6px;border-radius:4px;font-size:10px;font-weight:700;background:var(--bg-raise);color:var(--text-secondary);border:1px solid var(--border);"><span style="display:inline-block;width:6px;height:6px;border-radius:50%;margin-right:4px;vertical-align:1px;background:${colors.accent}"></span>${badge}</span>
 ${href ? `<a href="${esc(href)}" target="_blank" rel="noopener noreferrer" class="btn btn-ghost">Open ${window.uiIcon('external')}</a>` : ''}
 <button type="button" class="tri-x" data-act="close" aria-label="Close">×</button>
 </div></div>
 <div class="tri-dbody">
 <dl class="tri-meta">
 ${meta('Platform', esc(PLATFORM_NAMES[p.platform] || PLATFORM_LABELS[p.platform] || p.platform || '—') + (p.external_platform ? ' · ' + esc(p.external_platform) : ''))}
 ${meta('Handle', esc(p.handle || '—'))}
 ${meta('State', esc(STATE_LABELS[p.state] || p.state || '—'))}
 ${meta('Bounty', p.offers_bounties ? ('yes' + (p.currency ? ' · ' + esc(String(p.currency).toUpperCase()) : '')) : 'no')}
 ${meta('Safe harbor', p.safe_harbor ? 'yes' : 'no')}
 ${meta('Scope targets', String(Number(d.scope_targets) || assetTotal(p) || assets.length))}
 ${meta('Assets by type', typeBadges(p) || (Number(typeCountsOf(p).web || 0) ? 'web only' : '—'))}
 ${p.platform === 'h1' ? meta('Open scope', p.open_scope ? 'yes — any owned asset' : 'no') : ''}
 ${p.started_at ? meta('Launched', esc(String(p.started_at).slice(0, 10)) + ' · ' + esc(relativeAge(p.started_at) || '')) : ''}
 ${p.platform === 'h1' && (p.triage_active || p.bounty_splitting) ? meta('H1 extras', [p.triage_active ? 'managed triage' : '', p.bounty_splitting ? 'bounty splitting' : ''].filter(Boolean).join(' · ')) : ''}
 ${meta('Latest scope change', esc(relativeAge(p.latest_target_updated_at) || '—'))}
 ${meta('Decision', decisionCell)}
 </dl>
 <section class="tri-sec"><h3>Scope / assets (${assets.length})</h3>${assetsHTML}</section>
 ${metricsHTML}
 <section class="tri-sec" id="pd-policy"><h3>Policy</h3><p class="tri-why fx-muted"><span class="t-shimmer" data-text="Loading policy…">Loading policy…</span></p></section>
 <section class="tri-sec"><h3>Discovered subdomains${discTotal ? ' (' + discTotal.toLocaleString() + ')' : ''}</h3>${discoveredHTML}</section>
 <section class="tri-sec" id="pd-hunts" hidden></section>
 ${d.findings ? `<section class="tri-sec"><h3>Findings${fcount ? ' (' + fcount + ')' : ''}</h3>${findingsHTML}</section>` : ''}
 ${credsHTML}
 ${admin ? '<section class="tri-sec" id="pd-test-accounts"><h3>Test accounts</h3><p class="tri-why fx-muted">Loading…</p></section>' : ''}
 <section class="tri-sec" id="pd-intel"></section>
 </div>
 </div>`;
 document.body.appendChild(overlay);

 // Policy loads lazily so the drawer opens instantly (the fetch hits the platform).
 (async () => {
 const sec = overlay.querySelector('#pd-policy');
 if (!sec) return;
 try {
 const qp = new URLSearchParams({ platform: p.platform || '', handle: p.handle || '' });
 const pol = await window.apiFetch('/api/scope/program-policy?' + qp.toString());
 const link = pol && pol.url ? `<a href="${safeHref(pol.url)}" target="_blank" rel="noopener" style="color:var(--accent-primary);text-decoration:none;font-size:11px;">View full policy ${window.uiIcon('external')}</a>` : '';
 if (pol && pol.text) {
 sec.innerHTML = `<h3>Policy</h3><div style="max-height:320px;overflow:auto;border:1px solid var(--border);border-radius:8px;padding:10px;font-size:12px;line-height:1.5;color:var(--text-secondary);white-space:pre-wrap;word-break:break-word;">${esc(pol.text)}</div>${link ? `<div style="margin-top:6px;">${link}</div>` : ''}`;
 } else {
 sec.innerHTML = `<h3>Policy</h3><p class="tri-why fx-muted">Policy text isn't available here${link ? ' — ' : '.'}${link}</p>`;
 }
 } catch (e) {
 sec.innerHTML = `<h3>Policy</h3><p class="tri-why fx-muted">Couldn't load policy.</p>`;
 }
 })();

 // Hunts of this program, and a new one with it already chosen.
 // The states read as they do on the hunt's own page.
 const HUNT_STATE = { created: 'Created', queued: 'Queued', running: 'Running', paused: 'Paused', done: 'Completed', failed: 'Failed', timeout: 'Timed out' };
 (async () => {
 const sec = overlay.querySelector('#pd-hunts');
 const hunts = window.HuntEnginePage;
 if (!sec || !hunts) return;
 const st = await hunts.loadStatus();
 if (!st || !st.enabled) return;
 let list = [];
 try {
 const prog = await window.apiFetch(`/api/hunt/engine/programs/${encodeURIComponent(p.platform || '')}/${encodeURIComponent(p.handle || '')}`);
 list = prog.hunts || [];
 } catch (_) { return; } // a program without a scope cannot be hunted
 sec.innerHTML = `<h3>Hunts${list.length ? ` (${list.length})` : ''}</h3>
 ${list.map((h) => `<div style="font-size:12px;padding:3px 0;"><button type="button" class="tri-link" data-act="hunt" data-path="${esc(h.path)}">${esc(h.name || `Hunt ${h.id}`)}</button> <span class="fx-muted">${esc(HUNT_STATE[h.status] || h.status || '')}</span></div>`).join('')}
 <button type="button" class="btn btn-secondary" data-act="hunt" data-path="${esc('/function/tasks/?' + new URLSearchParams({ platform: p.platform || '', handle: p.handle || '' }))}" style="margin-top:8px;">New hunt</button>`;
 sec.hidden = false;
 })();

 // Test accounts load lazily too (admins only: rows hold passwords).
 const loadTestAccounts = async () => {
 const sec = overlay.querySelector('#pd-test-accounts');
 if (!sec) return;
 try {
 const res = await window.apiFetch('/api/test-accounts?program=' + encodeURIComponent(p.handle || ''));
 sec.innerHTML = testAccountsHTML(p, (res && res.rows) || []);
 } catch (e) {
 sec.innerHTML = testAccountsHTML(p, [], (e && e.message) || String(e));
 }
 };
 loadTestAccounts();

 const close = () => { document.removeEventListener('keydown', onKey, true); overlay.remove(); if (opener && opener.focus && document.contains(opener)) opener.focus(); };
 function onKey(e) { if (e.key === 'Escape') { e.stopPropagation(); close(); } }
 document.addEventListener('keydown', onKey, true);
 overlay.addEventListener('click', (e) => {
 if (e.target === overlay) { close(); return; }
 const btn = e.target.closest ? e.target.closest('[data-act]') : null;
 if (!btn) return;
 const act = btn.getAttribute('data-act');
 if (act === 'close') { close(); return; }
 if (act === 'hunt') { close(); window.HuntEnginePage.open(btn.getAttribute('data-path')); return; }
 if (act === 'findings') { close(); if (window.FindingsPage && window.FindingsPage.focusProgram) window.FindingsPage.focusProgram(p.platform, (d.findings && d.findings.program_value) || p.name); else if (window.navigateTo) window.navigateTo('findings'); return; }
 if (act === 'reveal') {
 const id = btn.getAttribute('data-cred-id'); const box = overlay.querySelector('#pd-cred-reveal');
 btn.disabled = true; btn.textContent = '…';
 window.apiFetch('/api/credentials/reveal?id=' + encodeURIComponent(id)).then((rc) => {
 if (box) box.innerHTML = `<div style="font-family:'JetBrains Mono',ui-monospace,monospace;font-size:12px;background:var(--bg-raise);border:1px solid var(--border);border-radius:8px;padding:8px;word-break:break-all;display:flex;flex-direction:column;gap:3px;"><div><span style="color:var(--text-muted);">login:</span> ${esc(rc.login || '—')}</div><div><span style="color:var(--text-muted);">secret:</span> ${esc(rc.secret || '—')}</div></div>`;
 btn.disabled = false; btn.textContent = 'Reveal';
 }).catch((err) => { if (window.showToast) window.showToast('error', 'Reveal failed', (err && err.message) || String(err)); btn.disabled = false; btn.textContent = 'Reveal'; });
 return;
 }
 if (act === 'cred-manual') {
 const val = (k) => { const f = overlay.querySelector(`[data-mc="${k}"]`); return f ? f.value : ''; };
 if (!val('login').trim() && !val('secret')) { if (window.showToast) window.showToast('info', 'Nothing to store', 'Enter a login and/or a secret.'); return; }
 btn.disabled = true; btn.textContent = 'Storing…';
 window.apiPost('/api/credentials/manual', {
 platform: p.platform, program_slug: p.handle, program_title: p.name,
 pool_name: val('pool').trim(), login: val('login').trim(), secret: val('secret'), note: val('note').trim(),
 }).then(() => {
 if (window.showToast) window.showToast('success', 'Credential stored', `${p.handle} — reveal it from this list.`);
 loadCredentials(); close(); openProgramDetail(p);
 }).catch((err) => { if (window.showToast) window.showToast('error', 'Store failed', (err && err.message) || String(err)); btn.disabled = false; btn.textContent = 'Store credential'; });
 return;
 }
 if (act === 'ta-reveal') {
 const id = btn.getAttribute('data-ta-id'); const box = overlay.querySelector('#pd-ta-reveal');
 btn.disabled = true; btn.textContent = '…';
 window.apiFetch('/api/test-accounts/' + encodeURIComponent(id) + '/reveal').then((a) => {
 if (box) box.innerHTML = `<div style="font-family:'JetBrains Mono',ui-monospace,monospace;font-size:12px;background:var(--bg-raise);border:1px solid var(--border);border-radius:8px;padding:8px;word-break:break-all;display:flex;flex-direction:column;gap:3px;"><div><span style="color:var(--text-muted);">host:</span> ${esc(a.host || '—')}</div><div><span style="color:var(--text-muted);">login:</span> ${esc(a.login || '—')}</div><div><span style="color:var(--text-muted);">password:</span> ${esc(a.secret || '—')}</div></div>`;
 btn.disabled = false; btn.textContent = 'Reveal';
 }).catch((err) => { if (window.showToast) window.showToast('error', 'Reveal failed', (err && err.message) || String(err)); btn.disabled = false; btn.textContent = 'Reveal'; });
 return;
 }
 if (act === 'ta-del') {
 const id = btn.getAttribute('data-ta-id');
 const ask = window.uiConfirm ? window.uiConfirm('Delete this test account from AutoAR? The account on the target stays as it is.') : true;
 Promise.resolve(ask).then((ok) => {
 if (!ok) return null;
 btn.disabled = true;
 return window.apiDelete('/api/test-accounts/' + encodeURIComponent(id)).then(() => loadTestAccounts());
 }).catch((err) => { if (window.showToast) window.showToast('error', 'Delete failed', (err && err.message) || String(err)); btn.disabled = false; });
 return;
 }
 if (act === 'ta-add') {
 const val = (k) => { const f = overlay.querySelector(`[data-ta="${k}"]`); return f ? f.value : ''; };
 const host = val('host').trim(); const login = val('login').trim();
 if (!host || !login) { if (window.showToast) window.showToast('info', 'Host and login needed', 'Enter the host the account lives on and its login.'); return; }
 btn.disabled = true; btn.textContent = 'Saving…';
 window.apiPost('/api/test-accounts', {
 host, login, secret: val('secret'), role: val('role'),
 login_url: val('login_url').trim(), note: val('note').trim(), program: p.handle, platform: p.platform,
 }).then((res) => {
 if (window.showToast) window.showToast('success', res && res.created ? 'Test account saved' : 'Test account updated', `${login} on ${host}`);
 return loadTestAccounts();
 }).catch((err) => { if (window.showToast) window.showToast('error', 'Save failed', (err && err.message) || String(err)); btn.disabled = false; btn.textContent = 'Save account'; });
 return;
 }
 if (act === 'claim') {
 const id = btn.getAttribute('data-cred-id');
 btn.disabled = true; btn.textContent = '…';
 window.apiPost('/api/credentials/claim', { id: Number(id) }).then((res) => {
 const o = res && res.outcome;
 if (window.showToast) window.showToast((o && o.level) || 'success', 'Credentials', (o && o.message) || 'Synced for this program.');
 loadCredentials(); close(); openProgramDetail(p);
 }).catch((err) => { if (window.showToast) window.showToast('error', 'Claim failed', (err && err.message) || String(err)); btn.disabled = false; btn.textContent = 'Claim'; });
 return;
 }
 });

 // Auto-claim opt-in toggle (admins only): opt this program into the daily
 // credential sweep. Keyed on (platform, handle) — the same key the sweep and
 // program-detail use. A 'change' listener (not the click handler above) so the
 // checkbox's new state is read reliably.
 overlay.addEventListener('change', (e) => {
 const cb = e.target && e.target.closest ? e.target.closest('[data-cred-watch]') : null;
 if (!cb) return;
 const on = cb.checked;
 cb.disabled = true;
 window.apiPost('/api/credentials/watch', { platform: p.platform, program_slug: p.handle, auto_claim: on })
 .then(() => { if (window.showToast) window.showToast('success', on ? 'Auto-claim on' : 'Auto-claim off', on ? `${p.handle} — the daily sweep will claim for every account.` : `${p.handle} — removed from the sweep.`); cb.disabled = false; })
 .catch((err) => { if (window.showToast) window.showToast('error', 'Update failed', (err && err.message) || String(err)); cb.checked = !on; cb.disabled = false; });
 });

 // Hall-of-Fame labels & notes editor. The section element
 // persists across re-renders; only its innerHTML is swapped, so the
 // delegated click handler below survives.
 const intelSec = overlay.querySelector('#pd-intel');
 if (intelSec) {
 const intelSyncFromDOM = () => { const n = intelSec.querySelector('#pd-intel-note'); if (n) intelState.note = n.value; };
 const curatedSlugs = intelLabelDefs.map((x) => x.slug);
 const intelEditorHTML = () => {
 const curated = intelLabelDefs.map((def) => {
 const active = intelState.labels.includes(def.slug);
 const drives = def.drives_pipeline;
 const bg = active ? (drives ? 'rgba(46,204,113,0.2)' : 'var(--accent-primary)') : 'var(--bg-raise)';
 const fg = active ? (drives ? '#2ecc71' : '#fff') : 'var(--text-secondary)';
 const bd = active && drives ? '#2ecc71' : 'var(--border)';
 return `<button type="button" data-intel="toggle" data-label="${esc(def.slug)}" aria-pressed="${active ? 'true' : 'false'}" title="${esc(def.meaning)}" style="cursor:pointer;font-size:11px;font-weight:600;padding:3px 9px;border-radius:5px;background:${bg};color:${fg};border:1px solid ${bd};">${drives ? window.uiIcon('zap', 11) + ' ' : ''}${esc(def.display)}${active ? ' ' + window.uiIcon('check', 11) : ''}</button>`;
 }).join(' ');
 const custom = intelState.labels.filter((l) => !curatedSlugs.includes(l)).map((l) =>
 `<span style="display:inline-flex;align-items:center;gap:4px;font-size:11px;padding:3px 7px;border-radius:5px;background:var(--bg-raise);color:var(--text-secondary);border:1px solid var(--border);">${esc(l)} <button type="button" data-intel="rmlabel" data-label="${esc(l)}" title="remove" style="background:none;border:none;color:var(--text-faint);cursor:pointer;padding:0;font-size:13px;line-height:1;">×</button></span>`).join(' ');
 const evRows = intelState.evidence.map((e, i) => {
 const meta = [e.outcome, e.severity, e.bounty].filter(Boolean).map(esc).join(' · ');
 const link = e.url ? `<a href="${safeHref(e.url)}" target="_blank" rel="noopener" style="color:var(--accent-primary);text-decoration:none;">${esc(e.url)}</a>` : '';
 return `<div style="display:flex;gap:6px;align-items:center;margin-bottom:4px;">
 <span style="flex:1;min-width:0;font-size:11px;color:var(--text-secondary);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${link}${link && meta ? ' — ' : ''}${meta}</span>
 <button type="button" data-intel="rmev" data-i="${i}" style="flex:0 0 auto;background:none;border:1px solid var(--border);border-radius:4px;color:var(--text-faint);cursor:pointer;font-size:10px;padding:1px 6px;">remove</button>
 </div>`;
 }).join('');
 const inStyle = 'background:var(--bg-raise);border:1px solid var(--border);border-radius:6px;padding:5px 9px;color:var(--text-primary);font-size:11px;';
 return `<h3>Hall of Fame — labels &amp; notes</h3>
 <p class="tri-why"><strong>${window.uiIcon('zap', 12)} accepts-version-only</strong> drives the pipeline: version-only High/Critical CVE templates run a targeted pass against this program's scope hosts. The rest are intelligence for you.</p>
 <div style="display:flex;flex-wrap:wrap;gap:5px;margin-bottom:8px;">${curated}</div>
 ${custom ? `<div style="display:flex;flex-wrap:wrap;gap:5px;margin-bottom:8px;">${custom}</div>` : ''}
 <div style="display:flex;gap:6px;margin-bottom:10px;">
 <input type="text" id="pd-intel-newlabel" placeholder="custom-label" style="flex:1;${inStyle}" />
 <button type="button" data-intel="addlabel" class="btn btn-ghost">Add label</button>
 </div>
 <textarea id="pd-intel-note" rows="3" placeholder="Why — e.g. 'Paid High for PHP 8.4.26 version + reachability on a same-day CVE.'" style="width:100%;box-sizing:border-box;${inStyle}resize:vertical;margin-bottom:10px;">${esc(intelState.note)}</textarea>
 <div style="font-size:11px;color:var(--text-muted);margin-bottom:4px;">Evidence — back a label with a real outcome:</div>
 ${evRows}
 <div style="display:flex;flex-wrap:wrap;gap:4px;align-items:center;margin-bottom:10px;">
 <input type="text" id="pd-ev-url" placeholder="report URL" style="flex:2;min-width:130px;${inStyle}" />
 <input type="text" id="pd-ev-sev" placeholder="severity" style="flex:1;min-width:70px;${inStyle}" />
 <input type="text" id="pd-ev-out" placeholder="outcome" style="flex:1;min-width:80px;${inStyle}" />
 <button type="button" data-intel="addev" class="btn btn-ghost">Add</button>
 </div>
 <button type="button" data-intel="save" class="btn btn-primary">Save labels &amp; notes</button>`;
 };
 const rerenderIntel = () => { intelSec.innerHTML = intelEditorHTML(); };
 rerenderIntel();
 intelSec.addEventListener('click', (e) => {
 const btn = e.target.closest ? e.target.closest('[data-intel]') : null;
 if (!btn) return;
 const iact = btn.getAttribute('data-intel');
 intelSyncFromDOM();
 if (iact === 'toggle') { const l = btn.getAttribute('data-label'); const i = intelState.labels.indexOf(l); if (i >= 0) intelState.labels.splice(i, 1); else intelState.labels.push(l); rerenderIntel(); return; }
 if (iact === 'rmlabel') { const l = btn.getAttribute('data-label'); intelState.labels = intelState.labels.filter((x) => x !== l); rerenderIntel(); return; }
 if (iact === 'addlabel') { const inp = intelSec.querySelector('#pd-intel-newlabel'); const v = (inp && inp.value || '').trim().toLowerCase(); if (v && !intelState.labels.includes(v)) intelState.labels.push(v); rerenderIntel(); return; }
 if (iact === 'rmev') { const i = parseInt(btn.getAttribute('data-i'), 10); if (!isNaN(i)) intelState.evidence.splice(i, 1); rerenderIntel(); return; }
 if (iact === 'addev') {
 const url = (intelSec.querySelector('#pd-ev-url')?.value || '').trim();
 const sev = (intelSec.querySelector('#pd-ev-sev')?.value || '').trim();
 const out = (intelSec.querySelector('#pd-ev-out')?.value || '').trim();
 if (url || sev || out) intelState.evidence.push({ url, severity: sev, outcome: out });
 rerenderIntel(); return;
 }
 if (iact === 'save') {
 window.apiPost('/api/programs/intel', {
 platform: p.platform, program: p.handle, program_name: p.name || p.handle,
 labels: intelState.labels, note: intelState.note, evidence: intelState.evidence,
 }).then(() => {
 if (window.showToast) window.showToast('success', 'Saved', `${p.name || p.handle} — labels & notes updated.`);
 loadIntel();
 }).catch((err) => { if (window.showToast) window.showToast('error', 'Save failed', err?.message || String(err)); });
 return;
 }
 });
 }
 const x = overlay.querySelector('[data-act="close"]'); if (x) x.focus();
 }

 // Row click opens the detail drawer — but not when the click lands on the name
 // link or an action button (Kill), which keep their own behavior.
 document.addEventListener('click', (ev) => {
 const t = ev.target;
 if (!t || typeof t.closest !== 'function') return;
 const row = t.closest('.program-row');
 if (!row || t.closest('a, button')) return;
 const key = row.getAttribute('data-prog-key');
 const p = key && programsData.find((x) => programKey(x) === key);
 if (p) openProgramDetail(p);
 });

 // ── Test accounts (per host) ───────────────────────────────────────────────
 // The logins you or a hunting agent hold on this program's hosts (attacker /
 // victim / admin). A separate store from the platform credentials above: the
 // agent saves and reads them over MCP (test_accounts), and this lists, adds,
 // reveals and deletes the same rows. The list never carries a password.
 const TA_ROLES = ['attacker', 'victim', 'admin', 'user', 'other'];
 const TA_ROLE_COLORS = { attacker: '#f87171', victim: '#22d3ee', admin: '#a78bfa' };
 function testAccountsHTML(p, rows, error) {
 const inp = 'background:var(--bg-raise);border:1px solid var(--border);border-radius:6px;padding:5px 8px;color:var(--text-primary);font-size:11px;box-sizing:border-box;';
 const list = (rows || []).map((r) => {
 const role = TA_ROLES.includes(r.role) ? r.role : 'other';
 const color = TA_ROLE_COLORS[role] || 'var(--text-muted)';
 const id = Number(r.id) || 0;
 const note = r.note || r.agent ? `<div style="font-size:10px;color:var(--text-muted);padding:0 0 5px 0;line-height:1.4;">${esc(r.note || '')}${r.agent ? (r.note ? ' · ' : '') + 'by ' + esc(r.agent) : ''}</div>` : '';
 return `<div style="border-bottom:1px solid var(--bg-raise);">
 <div style="display:flex;align-items:center;gap:8px;padding:5px 0;font-size:12px;">
 <span style="flex:0 0 auto;font-size:9px;font-weight:700;padding:1px 6px;border-radius:4px;color:${color};background:var(--bg-raise);text-transform:uppercase;">${esc(role)}</span>
 <span style="flex:0 1 40%;min-width:0;color:var(--text-secondary);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${esc(r.host || '')}">${esc(r.host || '')}</span>
 <span style="flex:1;min-width:0;color:var(--text-primary);font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${esc(r.login || '')}">${esc(r.login || '')}</span>
 ${r.has_password ? `<button type="button" class="btn btn-ghost btn-sm" data-act="ta-reveal" data-ta-id="${id}" style="font-size:10px;padding:2px 8px;">Reveal</button>` : '<span style="font-size:10px;color:var(--text-muted);">no password</span>'}
 <button type="button" class="btn btn-ghost btn-sm" data-act="ta-del" data-ta-id="${id}" title="Delete from AutoAR" style="font-size:10px;padding:2px 8px;color:var(--danger);">Delete</button>
 </div>${note}</div>`;
 }).join('');
 const roleOpts = TA_ROLES.map((r) => `<option value="${r}"${r === 'attacker' ? ' selected' : ''}>${r}</option>`).join('');
 const form = `<details style="margin-top:8px;">
 <summary style="cursor:pointer;font-size:11px;color:var(--text-muted);">Add a test account</summary>
 <div style="display:flex;flex-direction:column;gap:5px;margin-top:6px;">
 <input data-ta="host" placeholder="host, e.g. app.example.com" style="${inp}" autocomplete="off">
 <input data-ta="login" placeholder="login / email" style="${inp}" autocomplete="off">
 <input data-ta="secret" type="password" placeholder="password (blank keeps the stored one)" style="${inp}" autocomplete="new-password">
 <select data-ta="role" style="${inp}">${roleOpts}</select>
 <input data-ta="login_url" placeholder="login URL, optional" style="${inp}" autocomplete="off">
 <input data-ta="note" placeholder="note — org id, plan, 2FA, which inbox, optional" style="${inp}">
 <button type="button" class="btn btn-primary btn-sm" data-act="ta-add" style="align-self:flex-start;font-size:11px;">Save account</button>
 </div>
 </details>`;
 const head = `<h3 style="margin:0 0 4px;">Test accounts${rows && rows.length ? ` (${rows.length})` : ''}</h3>
 <div style="font-size:10px;color:var(--text-muted);line-height:1.45;margin-bottom:6px;">Accounts you or a hunting agent registered on ${esc(p.name || p.handle || 'this program')}'s hosts — not the platform credentials above. Agents save and read them over MCP (<code>test_accounts</code>); Reveal is audited.</div>`;
 const body = error
 ? `<p class="tri-why fx-muted">Couldn't load test accounts: ${esc(error)}</p>`
 : (list || '<p class="tri-why fx-muted">No test accounts saved for this program yet.</p>');
 return `${head}${body}<div id="pd-ta-reveal" style="margin-top:8px;"></div>${form}`;
 }

 window.ProgramsPage = { testAccountsHTML, loadPrograms, renderPrograms, onSearch, onPolicySearch, toggleType, toggleFlag, setPayout, toggleSpeed, togglePaidOnly, clearFacets, showMore, setSort, refreshNow, forceRefresh, testWatch, killProgram, loadDecisions, loadIntel, loadCredentials, toggleCredsOnly, setCredsFilter, scanCreds, openProgramDetail, openByHandle };
})();
