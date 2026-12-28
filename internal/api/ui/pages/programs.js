// Programs: the first tab of Assets, and the drawer a program opens in. The list comes from
// the platforms (/api/scope/programs) and is searched, filtered and sorted here; what our
// own database knows of a program is added to it: domains, subdomains, live hosts.
(() => {
 const { NONE, count, icon, td, tag, amount, chips, programPage, onPlatform, ofProgram } = window.AssetsPage.cells;
 const { words } = window.AssetsPage;

 const PLATFORM_COLORS = { h1: '#2ecc71', bc: '#e67e22', it: '#9b8cff', ha: '#f472b6', sa: '#34d399', manual: '#93c5fd', ext: '#fbbf24' };
 const PLATFORM_LABELS = { h1: 'H1', bc: 'BC', it: 'IT', ha: 'HA', sa: 'SA', manual: 'IMP', ext: 'EXT' };
 // Spelled out wherever there is room: "SA" on its own says nothing.
 const PLATFORM_NAMES = { h1: 'HackerOne', bc: 'Bugcrowd', it: 'Intigriti', ha: 'HackAdvisor', ywh: 'YesWeHack', bizone: 'BI.ZONE', sa: 'bugbounty.sa', cantina: 'Cantina', manual: 'Imported', ext: 'External' };
 const STATE_LABELS = {
 public_mode: 'Public',
 soft_launched: 'Private',
 open: 'Open',
 closed: 'Closed',
 paused: 'Paused',
 launched: 'Launched',
 };

 // The stored credentials of the programs are the admin's.
 function isAdmin() { const me = window.state && window.state._me; return !me || me.role === 'admin'; }

 let list = null; // the promise of the list; null: nobody has asked for it yet
 let listed = []; // what the platforms answered
 let stored = []; // the programs of our database, with what it has of them
 let storedAt = 0;
 let storing = null; // the promise of them
 let moment = null; // how long the list waits for the platforms
 let programsData = []; // the two together
 let answer = {}; // what came with the list: which platforms gave nothing, how old it is
 let checked = -1; // how many programs the newest asset was asked for; -1: it came with the list
 let decisionsData = [];
 let decisionReasonCodes = [];
 // Hall of Fame: per-program labels + notes (how a program behaves on triage).
 let intelData = [];
 let intelLabelDefs = [];
 // Test credentials: "platform:slug" -> {accounts:[labels], claimed, available, rows:[]}.
 let credByProgram = {};
 let credentials = null; // the promise of them
 let policy = { q: '', keys: null }; // the last search in the policies: "platform:handle" of those with the words
 let loadSeq = 0;

 // Asset types come from the normalized scope inventory (type_counts on each
 // program); a program matches when it has ANY selected type.
 const ASSET_TYPES = [
 ['web', 'Web'], ['api', 'API'], ['ios', 'iOS'], ['android', 'Android'], ['desktop', 'Desktop'],
 ['source_code', 'Source code'], ['hardware', 'Hardware'], ['smart_contract', 'Smart contract'],
 ['ai_model', 'AI model'], ['ip_range', 'IP / CIDR'], ['other', 'Other'],
 ];
 const TYPE_NAMES = Object.fromEntries(ASSET_TYPES);
 const FLAGS = [
 ['bounty', 'Pays bounties', ''],
 ['open', 'Accepts reports', 'Submissions are open (not paused or closed)'],
 ['open_scope', 'Open scope', 'HackerOne open scope: any asset the company owns is in scope'],
 ['safe_harbor', 'Safe harbor', 'Gold Standard Safe Harbor'],
 ['fast', 'Fast payments', ''],
 ['new', 'New in the last 90 days', 'Started accepting reports in the last 90 days (HackerOne)'],
 ];
 const PAYOUT_STEPS = [[1000, '1k or more'], [5000, '5k or more'], [10000, '10k or more'], [25000, '25k or more']];
 const SPEED_FLAGS = [
 ['responsive', 'Answers 90% or more', 'HackerOne response efficiency of 90% or more'],
 ['fast_first', 'First reply in a day', 'HackerOne average time to first response is a day or less'],
 ['fast_bounty', 'Bounty in 30 days', 'HackerOne average time to bounty is 30 days or less'],
 ];
 const CREDS = [['', 'All programs'], ['any', 'Has credentials'], ['claimed', 'Claimed, usable now'], ['pending', 'Requested, pending']];

 // With "only assets that pay" on, a type counts only those: the platform's
 // per-asset terms when published (H1 eligible_for_bounty, YWH value tier),
 // else every asset of a bounty program.
 function typeCountsOf(p, paid) {
 if (!paid) return p.type_counts || {};
 if (p.paid_counts) return p.paid_counts;
 return p.offers_bounties ? p.type_counts || {} : {};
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
 function assetTotal(p, paid) {
 const sum = Object.values(typeCountsOf(p, paid)).reduce((a, b) => a + Number(b || 0), 0);
 return sum || (paid ? 0 : Number(p.scope_targets || 0));
 }
 function isAccepting(p) {
 const s = String(p.submission_state || p.state || '').toLowerCase();
 return !!s && !['closed', 'paused', 'disabled', 'inactive'].includes(s);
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
 function matchesProgram(p, q) {
 return [p.name, p.handle, p.latest_target, p.latest_target_brief].some((v) => String(v || '').toLowerCase().includes(q));
 }
 function matchesCreds(p, f) {
 const cs = credByProgram[programKey(p)];
 if (!cs) return false;
 if (f === 'claimed') return cs.claimed > 0;
 if (f === 'pending') return cs.claimed === 0 && cs.available > 0;
 return true;
 }

 // matching gives the programs of a search and its filters. skip names one filter to
 // leave out, so that its choices can say how many programs each would give.
 function matching({ q, f }, skip = '') {
 const search = q.toLowerCase().trim();
 const on = (key) => (skip === key ? [] : words(f[key]));
 const types = on('type');
 const flags = on('flag');
 const speed = on('speed');
 const least = Number(on('payout')[0] || 0);
 return programsData.filter((p) => (!search || matchesProgram(p, search))
 && (!f.platform || skip === 'platform' || p.platform === f.platform)
 && (!f.creds || !isAdmin() || matchesCreds(p, f.creds))
 && (!f.policy || policy.q !== f.policy || policy.keys.has(programKey(p)))
 && flags.every((x) => flagMatches(p, x))
 && speed.every((x) => speedMatches(p, x))
 && (!least || payoutMax(p) >= least)
 && (!types.length || types.some((t) => Number(typeCountsOf(p, f.paid)[t] || 0) > 0)));
 }

 // Policy search runs server-side over the stored policy text (HackerOne
 // ships it with every program listing).
 async function searchPolicies(q) {
 if (policy.q === q || q.trim().length < 2) return; // the server wants two letters
 const res = await window.apiFetch('/api/scope/program-policy-search?q=' + encodeURIComponent(q));
 policy = { q, keys: new Set((res.keys || []).map((k) => String(k).replace('|', ':'))) };
 }

 function sortValue(p, key, f) {
 const date = (v) => Date.parse(v || '') || 0;
 switch (key) {
 case 'name': return String(p.name || p.handle || '');
 case 'state': return stateOf(p);
 case 'assets': return words(f.type).length ? words(f.type).reduce((a, t) => a + Number(typeCountsOf(p, f.paid)[t] || 0), 0) : assetTotal(p, f.paid);
 case 'payout': return payoutMax(p);
 case 'speed': return Number(metricsOf(p).first_response_hours ?? Number.MAX_SAFE_INTEGER);
 case 'latest': return date(p.latest_target_updated_at);
 default: return Number(p[key]) || 0; // domains, subdomains, live
 }
 }
 function sorted(programs, f) {
 const by = f.sort || '-latest';
 const key = by.replace('-', '');
 const way = by[0] === '-' ? -1 : 1;
 return programs.map((p) => [sortValue(p, key, f), p]).sort(([a, p], [b, q]) => {
 const d = typeof a === 'number' ? a - b : a.localeCompare(b, undefined, { sensitivity: 'base' });
 return d * way || String(p.name || '').localeCompare(String(q.name || ''));
 }).map(([, p]) => p);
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

 function programKey(p) {
 return `${String(p.platform || '').toLowerCase()}:${String(p.handle || p.program || '').toLowerCase()}`;
 }
 function decisionForProgram(p) { return decisionsData.find((d) => programKey(d) === programKey(p)) || null; }

 // ── The list ────────────────────────────────────────────────────────────
 // Several answers come in one after the other: one drawing for all of them.
 let drawing = 0;
 function update() {
 clearTimeout(drawing);
 drawing = setTimeout(() => window.AssetsPage.update('programs'), 60);
 }

 function load(force) {
 const seq = ++loadSeq;
 const params = new URLSearchParams({ platform: 'all', sort: 'name', ...(force && { refresh: 'true' }) });
 const asked = window.apiFetch('/api/scope/programs?' + params).then((data) => {
 if (seq !== loadSeq) return;
 listed = data.programs || [];
 answer = data;
 checked = -1;
 merge();
 if (!data.scope_included) hydrateScopeSummaries(seq);
 });
 storing = loadStored(seq, force);
 // The platforms can take long: after a moment our own programs are shown until they answer.
 moment = new Promise((resolve) => { setTimeout(resolve, 1500); }).then(() => storing);
 // Without the platforms, the programs of our database are still there.
 list = asked.then(update, async (e) => {
 if (seq === loadSeq) answer = { problem: `The platforms could not be read: ${(e && e.message) || e}.` };
 await storing;
 if (!stored.length) throw e;
 });
 list.catch(() => { /* rows and openByHandle say so */ });
 loadDecisions();
 loadIntel();
 credentials = loadCredentials();
 return list;
 }

 // The programs of our database come 200 at a time. Among them are some whose
 // platform gives none right now. They are read again after ten minutes.
 async function loadStored(seq, force) {
 if (!force && Date.now() - storedAt < 10 * 60000) return;
 const rows = [];
 try {
 for (let page = 1, total = 1; rows.length < total; page++) {
 const d = await window.apiFetch(`/api/assets?tab=programs&size=200&page=${page}`);
 if (seq !== loadSeq || !d.items.length) break;
 rows.push(...d.items);
 total = d.total;
 if (rows.length > stored.length) { stored = rows.slice(); merge(); update(); }
 }
 } catch (e) { return; } // the list does without
 if (seq === loadSeq) { stored = rows; storedAt = Date.now(); merge(); update(); }
 }

 function merge() {
 const own = new Map(stored.map((r) => [programKey(r), r]));
 for (const p of listed) {
 const r = own.get(programKey(p));
 if (r) Object.assign(p, { domains: r.domains, subdomains: r.subdomains, live: r.live });
 own.delete(programKey(p));
 }
 programsData = [...listed, ...[...own.values()].map((r) => ({ platform: r.platform, handle: r.handle, name: r.name, scope_targets: r.scope_total, domains: r.domains, subdomains: r.subdomains, live: r.live }))];
 }

 function mergeScopeSummary(program, summary) {
 program.scope_targets = summary.scope_targets || 0;
 program.latest_target = summary.latest_target || '';
 program.latest_target_updated_at = summary.latest_target_updated_at || '';
 program.latest_target_brief = summary.latest_target_brief || '';
 }
 async function summaries(programs, force) {
 const res = await window.apiPost('/api/scope/program-summaries', {
 programs: programs.map((p) => ({ platform: p.platform, handle: p.handle, url: p.url })), ...(force && { force }),
 });
 const found = res.summaries || {};
 programs.forEach((p) => {
 const summary = found[programKey(p)] || found[`${p.platform}:${p.handle}`];
 if (summary) mergeScopeSummary(p, summary);
 });
 }

 // A list that did not come out of the server's cache has no newest assets yet: they are asked for 40 at a time.
 async function hydrateScopeSummaries(seq) {
 const candidates = listed.filter((p) => p.platform && p.handle);
 for (checked = 0; checked < candidates.length;) {
 const batch = candidates.slice(checked, checked + 40);
 try { await summaries(batch); } catch (e) { /* those stay without */ }
 if (seq !== loadSeq) return;
 checked += batch.length;
 update();
 await new Promise((resolve) => setTimeout(resolve, 80));
 }
 checked = -1;
 update();
 }

 // The warm list often carries an empty scope for what somebody searches (the background
 // warmer cannot read ~800 H1 programs without hitting the API's limit). Those are read
 // now, each once, with force so that a stale empty value cannot stay.
 async function hydrateMatchingScope(q) {
 if (q.length < 2) return;
 const need = listed.filter((p) => p.platform && p.handle && !p._scope_fresh &&
 !(Number(p.scope_targets) > 0) && !p.latest_target && matchesProgram(p, q.toLowerCase())).slice(0, 25);
 if (!need.length) return;
 need.forEach((p) => { p._scope_fresh = true; });
 try { await summaries(need, true); update(); } catch (e) { /* the row says "—" */ }
 }

 // Credentials (admin-only: stored secrets), the rows of all accounts under their program.
 async function loadCredentials() {
 credByProgram = {};
 if (!isAdmin()) return;
 try {
 const res = await window.apiFetch('/api/credentials');
 (res.credentials || []).forEach((r) => {
 const key = `${String(r.platform || '').toLowerCase()}:${String(r.program_slug || '').toLowerCase()}`;
 const g = credByProgram[key] || (credByProgram[key] = { accounts: [], claimed: 0, available: 0, rows: [] });
 g.rows.push(r);
 if (r.status === 'claimed') g.claimed++; else g.available++;
 if (r.account_label && !g.accounts.includes(r.account_label)) g.accounts.push(r.account_label);
 });
 update();
 } catch (e) { /* the list does without */ }
 }

 // The chosen/refused/killed record: a tag beside the program's name, the reason in its drawer.
 async function loadDecisions() {
 try {
 const res = await window.apiFetch('/api/programs/decisions');
 decisionsData = res.decisions || [];
 decisionReasonCodes = res.reason_codes || [];
 update();
 } catch (e) { /* the list does without */ }
 }

 // A forced refresh is a ~20-minute upstream rebuild (1000+ calls on the
 // operator's tokens), so only a real click on Refresh may ask for it; opening
 // the page reads the warm cache. The click is seen in the capture phase, before
 // the button's own handler runs.
 let refreshAt = 0;
 document.addEventListener('click', (ev) => {
 if (ev.target && typeof ev.target.closest === 'function' && ev.target.closest('#refresh-btn, #view-assets [data-as="refresh"]')) refreshAt = Date.now();
 }, true);

 const FORCE_REFRESH_MIN_GAP_MS = 5 * 60 * 1000; // mirrors the server-side limit
 let lastForcedAt = 0;
 function refresh() {
 const clicked = Date.now() - refreshAt < 2000;
 refreshAt = 0;
 if (!clicked) return load(false);
 if (Date.now() - lastForcedAt < FORCE_REFRESH_MIN_GAP_MS) {
 window.showToast('info', 'Rebuild already requested', 'It was started less than 5 minutes ago. This is the list so far.');
 return load(false);
 }
 lastForcedAt = Date.now();
 window.showToast('info', 'Refreshing', 'The list is rebuilt in the background.');
 setTimeout(() => { if (window.state.view === 'assets') load(false); }, 30000);
 return load(true);
 }

 async function rows(state, again) {
 const { q, f, page, size } = state;
 if (again || !list) refresh();
 await Promise.race([list, moment]);
 if (f.creds) await credentials;
 if (f.policy) await searchPolicies(f.policy);
 hydrateMatchingScope(q);
 const found = matching(state);
 return { items: sorted(found, f).slice((page - 1) * size, page * size), total: found.length };
 }

 // failures says which of the chosen platforms gave no programs, and why.
 function failures(platform) {
 return Object.entries(answer.failed || {}).filter(([p]) => !platform || p === platform)
 .map(([p, how]) => `${PLATFORM_NAMES[p] || p} ${how === 'timeout' ? 'did not answer in time.' : 'could not be read.'}`);
 }
 function note({ f }) {
 const now = checked >= 0 ? `Newest assets: ${count(checked)} of ${count(listed.length)} programs checked`
 : answer.warm && answer.generated_at ? `Updated ${relativeAge(answer.generated_at)}${answer.stale ? ', refreshing' : ''}` : '';
 const without = Object.entries({ h1: answer.has_h1_token, bc: answer.has_bc_token, it: answer.has_it_token })
 .filter(([p, has]) => has === false && (!f.platform || p === f.platform)).map(([p]) => PLATFORM_NAMES[p]);
 return [answer.problem, ...failures(f.platform), without.length && `No account: ${without.join(', ')}.`, now].filter(Boolean).join(' ');
 }
 function nothing() {
 const failed = failures();
 if (failed.length) return ['No programs loaded', `${failed.join(' ')} Try again in a few minutes.`, ''];
 return isAdmin() ? ['No programs yet', 'They come from your accounts on the platforms.', 'Open Settings', 'settings']
 : ['No programs yet', 'They come from the accounts on the platforms, which an admin adds.', ''];
 }

 function platforms(state) {
 const n = {};
 matching(state, 'platform').forEach((p) => { n[p.platform] = (n[p.platform] || 0) + 1; });
 const known = [...new Set(programsData.map((p) => p.platform))].filter(Boolean);
 return known.map((p) => [p, PLATFORM_NAMES[p] || p, n[p] || 0]).sort((a, b) => a[1].localeCompare(b[1]));
 }
 function filters(state) {
 const { f } = state;
 const facet = (key, choices, test) => {
 const found = matching(state, key);
 return choices.map(([v, name, title]) => [String(v), name, found.filter((p) => test(p, v)).length, title]);
 };
 return [
 { key: 'type', name: 'Assets', many: facet('type', ASSET_TYPES, (p, t) => Number(typeCountsOf(p, f.paid)[t] || 0) > 0) },
 { key: 'flag', name: 'Program', many: facet('flag', FLAGS, flagMatches) },
 { key: 'speed', name: 'Speed', many: facet('speed', SPEED_FLAGS, speedMatches) },
 { key: 'paid', name: 'Count', many: [['1', 'Only assets that pay', undefined, 'Per-asset terms from HackerOne and YesWeHack; elsewhere all assets of a bounty program']] },
 { key: 'payout', name: 'Top bounty', one: [['', 'Any'], ...facet('payout', PAYOUT_STEPS, (p, v) => payoutMax(p) >= v)] },
 { key: 'policy', name: 'Words in the policy', text: 'e.g. no scanners' },
 ...(isAdmin() ? [{ key: 'creds', name: 'Test credentials', one: CREDS }] : []),
 ];
 }

 // ── Its columns ─────────────────────────────────────────────────────────
 const stateOf = (p) => (p.submission_state && !isAccepting(p) ? STATE_LABELS[p.submission_state] || p.submission_state : STATE_LABELS[p.state] || p.state || '');
 // Theme tokens, not flat hex: they have to be readable on white cards too.
 const stateColor = (p) => ({ Paused: 'var(--scope-paused)', Closed: 'var(--scope-out)', Private: 'var(--accent-purple)', Public: 'var(--scope-in)', Open: 'var(--scope-in)', Launched: 'var(--scope-in)' })[stateOf(p)] || 'inherit';
 const DECISIONS = { killed: 'Failed', refused: 'Refused', chosen: 'Chosen', hold: 'Hold' };

 function nameCell(p) {
 const d = decisionForProgram(p);
 const cs = credByProgram[programKey(p)];
 return td(`<span class="as-chips">${programPage(p, `<b class="as-name">${esc(p.name || p.handle)}</b>`)}
 ${onPlatform(p.url)}
 ${tag(PLATFORM_LABELS[p.platform] || String(p.platform || '').toUpperCase(), [PLATFORM_NAMES[p.platform] || p.platform, p.external_platform].filter(Boolean).join(', '))}
 ${d ? tag(DECISIONS[d.decision] || d.decision, d.reason || d.decision) : ''}${isNewProgram(p) ? tag('New', `Started ${String(p.started_at).slice(0, 10)}`) : ''}
 ${cs ? tag(`${cs.claimed || cs.available} ${cs.claimed ? 'creds' : 'pending'}`, `Test credentials of ${cs.accounts.join(', ')}`) : ''}</span>`, `${p.name || ''} (${p.handle})`);
 }
 function typeTags(p) {
 const c = typeCountsOf(p);
 return ASSET_TYPES.map(([k]) => k).filter((k) => k !== 'web' && Number(c[k] || 0) > 0).map((k) => {
 const terms = [];
 if (p.paid_counts) terms.push(`${Number(p.paid_counts[k] || 0)} pay a bounty`);
 if (p.type_max_severity && p.type_max_severity[k]) terms.push(`max severity ${p.type_max_severity[k]}`);
 if (p.type_max_bounty && p.type_max_bounty[k]) terms.push(`up to ${fmtMoney(p.type_max_bounty[k], metricsOf(p).currency || p.currency)}`);
 return tag(`${TYPE_NAMES[k]} ${c[k]}`, `${c[k]} ${TYPE_NAMES[k]} in scope${terms.length ? `: ${terms.join(', ')}` : ''}`);
 });
 }
 function latestCell(p) {
 const age = relativeAge(p.latest_target_updated_at);
 return td((p.latest_target || age) && `${age ? `<span class="fx-muted">${esc(age)}</span> ` : ''}${esc(p.latest_target)}`, [p.latest_target, age, p.latest_target_brief].filter(Boolean).join(' | '));
 }
 function payoutCell(p) {
 const m = metricsOf(p);
 if (!m.bounty_max) return td(p.offers_bounties ? 'Yes' : '', p.offers_bounties ? 'Pays bounties; the platform does not say how much' : '');
 const money = (v) => fmtMoney(v, m.currency || p.currency);
 const t = m.bounty_table;
 return td(`${m.bounty_min ? `${esc(money(m.bounty_min))}–` : ''}<b>${esc(money(m.bounty_max))}</b>`, t ? ['low', 'medium', 'high', 'critical'].map((s) => `${s} ${money(t[s]) || '—'}`).join(', ') : '');
 }
 function speedCell(p) {
 const m = metricsOf(p);
 const bits = [m.response_efficiency != null && `${Math.round(m.response_efficiency)}%`, fmtHours(m.first_response_hours)].filter(Boolean);
 const title = [
 m.response_efficiency != null && `Response efficiency ${Math.round(m.response_efficiency)}%`, ...[['First response', m.first_response_hours], ['Triage', m.triage_hours], ['Bounty', m.bounty_hours], ['Resolution', m.resolution_hours]].map(([name, h]) => fmtHours(h) && `${name} ${fmtHours(h)}`),
 m.reports_7d != null && `${m.reports_7d} reports in 7 days`,
 ].filter(Boolean).join(', ');
 return td(esc(bits.join(' · ')), title);
 }
 const own = (tab, key, live) => (p) => (p[key] === undefined ? td('') : amount(tab, ofProgram(p), p[key], live));

 window.AssetsPage.add('programs', {
 name: 'Programs', one: 'program', width: 1120, find: 'Search programs and their newest assets',
 keys: ['platform', 'type', 'flag', 'speed', 'paid', 'payout', 'policy', 'creds', 'sort'], adminKeys: ['creds'], sort: '-latest',
 rows, note, platforms, filters, nothing, open: (p) => openProgramDetail(p), count: () => programsData.length,
 names: (state) => sorted(matching(state), state.f).map((p) => p.handle),
 main: ['Add program', () => window.OwnProgramPage.open()],
 actions: () => [
 ['lookup', 'Find a program', () => window.ProgramLookup.open()], ['catalog', 'Sync catalog', () => window.ProgramLookup.sync()],
 ...(isAdmin() ? [['creds', 'Scan credentials', scanCreds]] : []),
 ['watch', 'Scope watch', openWatch], ['autopilot', 'Scope autopilot', () => window.ScopeAutopilot.open()], ['fame', 'Hall of Fame', openHallOfFame],
 ],
 cols: [
 ['Program', 22, nameCell, 'name'],
 ['State', 7, (p) => td(stateOf(p) && `<span style="color:${stateColor(p)}">${esc(stateOf(p))}</span>`, p.submission_state), 'state'],
 ['Assets', 18, (p) => chips(typeTags(p), undefined, null, 2, assetTotal(p) ? `<span class="as-n">${count(assetTotal(p))}</span>` : ''), '-assets'],
 ['Domains', 7, own('domains', 'domains'), '-domains'],
 ['Subdomains', 9, own('subdomains', 'subdomains'), '-subdomains'],
 ['Live', 5, own('subdomains', 'live', true), '-live'],
 ['Newest asset', 14, latestCell, '-latest'],
 ['Payout', 10, payoutCell, '-payout'],
 ['Speed', 8, speedCell, 'speed'],
 ],
 });

 // ── The tools of the tab ────────────────────────────────────────────────
 function scanCreds() {
 window.apiPost('/api/credentials/scan', {}).then(() => {
 window.showToast('info', 'Credentials', 'Scan started — refreshing shortly.');
 setTimeout(loadCredentials, 8000);
 }).catch((err) => { window.showToast('error', 'Scan failed', (err && err.message) || String(err)); });
 }

 // ── Hall of Fame (program intel: labels + notes) ───────────────────────
 // How a program actually behaves on triage. The one label the pipeline reads
 // is accepts-version-only (the zap icon): it lifts the fleet-wide version-only
 // suppression for that program's hosts. Edited per-program in the drawer.
 function labelChip(slug) {
 const def = intelLabelDefs.find((d) => d.slug === slug) || { display: slug, meaning: 'Custom label.' };
 return `<span class="eg-tag" title="${esc(def.meaning)}">${def.drives_pipeline ? `${icon('zap', 11)} ` : ''}${esc(def.display)}</span>`;
 }

 async function loadIntel() {
 try {
 const res = await window.apiFetch('/api/programs/intel');
 intelData = res.programs || [];
 intelLabelDefs = res.labels || [];
 } catch (e) { /* the drawer does without */ }
 }

 async function openHallOfFame() {
 const box = window.AssetsPage.dialog('Hall of Fame');
 box.innerHTML = '<p class="fx-muted">Loading…</p>';
 await loadIntel();
 if (!intelData.length) {
 box.innerHTML = '<p>No program has a label yet. Open a program in the list: its labels and notes are at the end.</p>';
 return;
 }
 const evidence = (e) => {
 const name = esc([e.outcome, e.severity, e.bounty].filter(Boolean).join(' · ') || 'Report');
 return safeHref(e.url) ? `<a href="${esc(safeHref(e.url))}" target="_blank" rel="noopener noreferrer">${name}</a>` : name;
 };
 box.innerHTML = `<table class="eg-tbl as-tbl as-wrap" style="min-width:620px"><thead><tr>${[['Program', 20], ['Labels', 18], ['Note', 34], ['Evidence', 16], ['Updated', 12]].map(([h, w]) => `<th scope="col" class="eg-th" style="width:${w}%">${h}</th>`).join('')}</tr></thead>
 <tbody>${intelData.map((pi) => `<tr><td>${programPage({ platform: pi.platform, handle: pi.program }, esc(pi.program_name || pi.program))} ${tag(PLATFORM_LABELS[pi.platform] || String(pi.platform || '').toUpperCase())}</td>
 <td>${(pi.labels || []).map(labelChip).join(' ') || NONE}</td><td>${esc(pi.note) || NONE}</td>
 <td>${(pi.evidence || []).filter((e) => e && (e.url || e.outcome || e.severity)).map(evidence).join('<br>') || NONE}</td>
 <td>${esc(relativeAge(new Date((pi.updated_at || 0) * 1000)))}</td></tr>`).join('')}</tbody></table>`;
 box.onclick = (e) => {
 const a = e.target.closest('a[href^="/assets?"]');
 if (!a || e.metaKey || e.ctrlKey || e.shiftKey) return;
 e.preventDefault();
 const at = new URLSearchParams(a.getAttribute('href').split('?')[1]);
 box.close();
 openByHandle(at.get('platform'), at.get('handle'));
 };
 }

 // ── Scope watch: news in the scopes, told on Discord ─────────────────────
 async function openWatch() {
 const box = window.AssetsPage.dialog('Scope watch');
 const draw = async () => {
 let s;
 try { s = await window.apiFetch('/api/scope/watch-status'); } catch (e) { box.innerHTML = `<p>The state could not be read: ${esc(e.message)}</p>`; return; }
 const state = s.enabled ? ['ok', 'Watching'] : s.webhook_configured ? ['warn', 'Off (PROGRAM_MONITOR=off)'] : ['bad', 'No channel'];
 box.innerHTML = `<p><span class="tri-chip" data-state="${state[0]}"><span class="dot"></span>${state[1]}</span></p>
 <dl class="tri-meta"><div><dt>Newest change</dt><dd>${[s.freshest_program, s.freshest_asset].filter(Boolean).map(esc).join(' · ') || NONE}</dd></div>
 <div><dt>Told up to</dt><dd title="${esc(s.watermark_iso)}">${esc(s.watermark_human || s.watermark_iso) || 'Nothing yet'}</dd></div>
 <div><dt>Alerts since the start</dt><dd>${Number(s.alerts_this_session) || 0}</dd></div></dl>
 ${s.webhook_configured ? '<button type="button" class="btn btn-ghost btn-sm" data-watch-test>Send a test</button>' : '<p class="fx-muted">It needs a Discord channel, which an admin chooses in Settings, Notifications.</p>'}`;
 };
 box.onclick = async (e) => {
 if (!e.target.closest('[data-watch-test]')) return;
 try {
 await window.apiPost('/api/scope/watch-test', {});
 window.showToast('success', 'Test sent', 'Check your Discord channel for the test message.');
 draw();
 } catch (err) { window.showToast('error', 'Test failed', (err && err.message) || String(err)); }
 };
 box.innerHTML = '<p class="fx-muted">Loading…</p>';
 await draw();
 }

 // ── Program detail drawer ───────────────────────────────────────────────
 // Clicking a program row opens a drawer (same tri-drawer look as the finding
 // detail) with its in-scope assets, its findings, and — for admins — its
 // test-credential status. Fed by GET /api/scope/program-detail.
 const PD_STAGE = { not_reviewed: 'Pending', reportable: 'Confirmed', reported: 'Reported', not_reportable: 'Not reportable' };
 const PD_SEV = { critical: '#e74c3c', high: '#e67e22', medium: '#f1c40f', low: '#3498db', info: '#888' };

 // openByHandle opens the program a link names: one of this page, or one of the bell.
 async function openByHandle(platform, handle) {
 const key = programKey({ platform, handle });
 const find = () => programsData.find((x) => programKey(x) === key);
 if (!list) load(false);
 // Not every platform has to answer first: ours are there after a moment.
 for (const ready of [null, Promise.race([list, moment]), storing, list]) {
 try { await ready; } catch (e) { /* the next one may know it */ }
 if (window.state.view !== 'assets') return;
 if (find()) { await openProgramDetail(find()); return; }
 }
 window.showToast('info', 'Program not found', `${handle} is not in the list of programs.`);
 }

 // metricRows is what the platform publishes of payout, speed and volume, as text.
 function metricRows(m, cur) {
 const span = (low, high, none) => (high ? (low ? `${fmtMoney(low, cur)} – ` : none) + fmtMoney(high, cur) : '');
 const count = (n) => (n != null ? String(n) : '');
 return [
 ['Range', span(m.bounty_min, m.bounty_max, 'up to ')],
 ['Average bounty', span(m.avg_bounty_low, m.avg_bounty_high, '')],
 ['Top bounty', span(m.top_bounty_low, m.top_bounty_high, '')],
 ['Response efficiency', m.response_efficiency != null ? `${Math.round(m.response_efficiency)}%` : ''],
 ['First response', fmtHours(m.first_response_hours)],
 ['Triage', fmtHours(m.triage_hours)],
 ['Bounty paid after', fmtHours(m.bounty_hours)],
 ['Resolution', fmtHours(m.resolution_hours)],
 ['Resolved reports', count(m.resolved_reports)],
 ['Total reports', count(m.total_reports)],
 ['Last 24 h', count(m.reports_24h)],
 ['Last 7 days', count(m.reports_7d)],
 ['This month', count(m.reports_month)],
 ].filter(([, v]) => v);
 }

 // programText is the drawer as text, for Copy all. Credentials, test accounts and hunts stay out:
 // the text is for pasting somewhere else. policy is the answer for it, null when there was none.
 function programText(p, d, policy) {
 const m = d.metrics || {};
 const cur = m.currency || p.currency;
 const facts = (rows) => rows.filter(([, v]) => v).map(([k, v]) => `- ${k}: ${v}`);
 const items = (list) => (list || []).map((x) => `- ${x}`);
 const part = (title, lines) => (lines.length ? `\n## ${title}\n${lines.join('\n')}\n` : '');
 const decision = decisionForProgram(p);
 const types = typeCountsOf(p);
 const bt = m.bounty_table;
 const scope = Array.isArray(d.assets) ? d.assets : [];
 const out = Array.isArray(d.out_of_scope) ? d.out_of_scope : [];
 const disc = d.discovered || {};
 const found = d.findings || {};
 const intel = d.intel || {};
 const evidence = (intel.evidence || []).map((e) => [e.url, e.outcome, e.severity, e.bounty].filter(Boolean).join(' · '));
 return [
 `# ${p.name || p.handle}\n`,
 `${facts([
 ['Platform', [PLATFORM_NAMES[p.platform] || p.platform, p.external_platform].filter(Boolean).join(' · ')],
 ['Handle', p.handle],
 ['Address', safeHref(p.url)],
 ['State', STATE_LABELS[p.state] || p.state],
 ['Bounty', p.offers_bounties ? ['yes', p.currency && String(p.currency).toUpperCase()].filter(Boolean).join(' · ') : 'no'],
 ['Safe harbor', p.safe_harbor ? 'yes' : 'no'],
 ['Fast payments', p.fast_payments && 'yes'],
 ['Assets by type', ASSET_TYPES.filter(([k]) => Number(types[k] || 0) > 0).map(([k, name]) => `${name} ${types[k]}`).join(', ')],
 ['Open scope', p.platform === 'h1' && (p.open_scope ? 'yes, any owned asset' : 'no')],
 ['Launched', p.started_at && String(p.started_at).slice(0, 10)],
 ['Latest scope change', p.latest_target_updated_at && String(p.latest_target_updated_at).slice(0, 10)],
 ['Decision', decision && [DECISIONS[decision.decision] || decision.decision, decision.reason].filter(Boolean).join(' · ')],
 ]).join('\n')}\n`,
 part(`In scope (${scope.length})`, items(scope)),
 part(`Out of scope (${out.length})`, items(out)),
 part('Payout, speed & volume', facts([
 ...['low', 'medium', 'high', 'critical'].map((k) => [k[0].toUpperCase() + k.slice(1), bt && fmtMoney(bt[k], cur)]),
 ...metricRows(m, cur),
 ])),
 part('Testing rules', facts([
 ['Required User-Agent', m.user_agent],
 ['VPN', m.vpn_required != null && (m.vpn_required ? 'required (platform VPN)' : 'not required')],
 ['How to get an account', m.account_access],
 ])),
 part('Accepted bug classes', items(m.qualifying)),
 part('Not accepted', items(m.non_qualifying)),
 part('Policy', [policy && safeHref(policy.url), policy ? policy.text || policy.note : 'It could not be loaded.'].filter(Boolean)),
 part(`Discovered subdomains (${(Number(disc.total) || 0).toLocaleString()})`, items((disc.roots || []).map((r) => `${r.domain}: ${(Number(r.count) || 0).toLocaleString()}`))),
 part(`Findings (${Number(found.count) || 0}${found.count > (found.recent || []).length ? `, the newest ${(found.recent || []).length}` : ''})`,
 items((found.recent || []).map((f) => [f.severity, f.title, PD_STAGE[f.stage]].filter(Boolean).join(' · ')))),
 part('Labels & notes', [...((intel.labels || []).length ? [`Labels: ${intel.labels.join(', ')}`] : []), ...(intel.note ? [intel.note] : []), ...items(evidence)]),
 ].join('');
 }

 let closeDrawer = null; // closes the drawer that is open
 // The drawer opens with the click and says that it loads: the answer can take seconds.
 function openDrawer(p) {
 const opener = document.activeElement;
 const opened = Date.now();
 const href = safeHref(p.url);
 const badge = esc(PLATFORM_LABELS[p.platform] || String(p.platform || '').toUpperCase());
 const overlay = document.createElement('div');
 overlay.id = 'program-detail-modal';
 overlay.className = 'tri-overlay';
 overlay.innerHTML = `
 <div class="tri-drawer" role="dialog" aria-modal="true" aria-label="Program detail">
 <div class="tri-dhead"><div class="tri-dtop">
 <h2 class="tri-dtitle">${esc(p.name || p.handle || 'Program')}</h2>
 <span style="display:inline-block;padding:2px 6px;border-radius:4px;font-size:10px;font-weight:700;background:var(--bg-raise);color:var(--text-secondary);border:1px solid var(--border);"><span style="display:inline-block;width:6px;height:6px;border-radius:50%;margin-right:4px;vertical-align:1px;background:${PLATFORM_COLORS[p.platform] || PLATFORM_COLORS.h1}"></span>${badge}</span>
 ${href ? `<a href="${esc(href)}" target="_blank" rel="noopener noreferrer" class="btn btn-ghost">Open ${window.uiIcon('external')}</a>` : ''}
 ${p.platform === 'manual' ? '<button type="button" class="btn btn-ghost" data-act="edit">Edit</button>' : ''}
 ${p.platform === 'ext' ? '<button type="button" class="btn btn-primary" data-act="take" title="Check its scope and its rules and add it: then it can be hunted" disabled>Add program</button>' : ''}
 <button type="button" class="btn btn-ghost" data-act="copy" title="Copy the scope, the policy and the rest as text" disabled>${window.uiIcon('copy')} Copy all</button>
 <button type="button" class="tri-x" data-act="close" aria-label="Close">×</button>
 </div></div>
 <div class="tri-dbody"><p class="tri-why fx-muted" role="status">Loading…</p></div>
 </div>`;
 const close = () => {
 if (closeDrawer === close) closeDrawer = null;
 document.removeEventListener('keydown', onKey, true);
 window.removeEventListener('popstate', close);
 overlay.remove();
 if (opener && opener.focus && document.contains(opener)) opener.focus();
 };
 function onKey(e) { if (e.key === 'Escape') { e.stopPropagation(); close(); } }
 overlay.addEventListener('click', (e) => {
 // The second click of a double click on the row lands beside the drawer: it must not close it.
 if (e.target === overlay ? Date.now() - opened > 500 : e.target.closest('[data-act="close"]')) close();
 });
 overlay.querySelector('[data-act="edit"]')?.addEventListener('click', () => { close(); window.OwnProgramPage.open(p.handle); });
 document.addEventListener('keydown', onKey, true);
 window.addEventListener('popstate', close); // Back leaves the page it belongs to
 if (closeDrawer) closeDrawer();
 closeDrawer = close;
 document.body.appendChild(overlay);
 return { overlay, close, open: () => closeDrawer === close };
 }

 // Whatever goes wrong is said in the drawer: it never stays on "Loading…".
 async function openProgramDetail(p) {
 const drawer = openDrawer(p);
 try {
 const qs = new URLSearchParams({ platform: p.platform || '', handle: p.handle || '', name: p.name || '' });
 const d = await window.apiFetch('/api/scope/program-detail?' + qs.toString());
 if (drawer.open()) drawProgram(p, d, drawer); // not closed, and no other program was opened meanwhile
 } catch (e) {
 if (!drawer.open()) return;
 console.error('[programs] detail', e);
 const box = drawer.overlay.querySelector('.tri-dbody');
 box.innerHTML = `<p class="tri-why" role="alert">This program could not be shown: ${esc((e && e.message) || String(e))}</p><button type="button" class="btn btn-secondary btn-sm" style="align-self:flex-start" data-pd-again>Try again</button>`;
 box.addEventListener('click', (ev) => { if (ev.target.closest('[data-pd-again]')) openProgramDetail(p); });
 }
 }

 function drawProgram(p, d, { overlay, close }) {
 const admin = isAdmin();
 // Hall-of-Fame editor state: this program's labels, note, evidence.
 const intelState = {
 labels: Array.isArray(d.intel?.labels) ? d.intel.labels.slice() : [],
 note: (d.intel && d.intel.note) || '',
 evidence: Array.isArray(d.intel?.evidence) ? d.intel.evidence.map((e) => ({ ...e })) : [],
 };
 const decision = decisionForProgram(p);
 const meta = (k, val) => `<div><dt>${k}</dt><dd>${val}</dd></div>`;
 const decisionCell = `${decision ? `<b>${esc(DECISIONS[decision.decision] || decision.decision)}</b>${decision.reason ? ' · ' + esc(decision.reason) : ''}` : '—'}
 ${p.platform && p.handle ? '<br><button type="button" class="tri-link" data-act="kill" aria-expanded="false">Kill this program</button>' : ''}`;

 const dm = d.metrics || null;
 const dcur = (dm && dm.currency) || p.currency;
 const kv = (k, v) => v ? `<div><dt>${esc(k)}</dt><dd>${v}</dd></div>` : '';
 let metricsHTML = '';
 if (dm) {
 const bt = dm.bounty_table;
 const tableRow = bt ? `<table style="width:100%;border-collapse:collapse;font-size:11px;margin:4px 0 8px;"><tr>${['Low', 'Medium', 'High', 'Critical'].map((h) => `<th style="text-align:left;padding:3px 6px;color:var(--text-muted);font-weight:600;">${h}</th>`).join('')}</tr><tr>${[bt.low, bt.medium, bt.high, bt.critical].map((v) => `<td style="padding:3px 6px;">${esc(fmtMoney(v, dcur) || '—')}</td>`).join('')}</tr></table>` : '';
 const rows = metricRows(dm, dcur).map(([k, v]) => kv(k, esc(v))).join('');
 const fetched = dm.fetched_at ? `<p class="tri-why fx-muted" style="font-size:10px;">From ${esc(dm.source || p.platform)} · ${esc(relativeAge(new Date(dm.fetched_at * 1000).toISOString()) || '')}</p>` : '';
 metricsHTML = `<section class="tri-sec" id="pd-metrics"><h3>Payout, speed &amp; volume</h3>${tableRow}<dl class="tri-meta">${rows}</dl>${fetched}</section>`;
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
 : `<p class="tri-why fx-muted">${p.platform === 'ext' ? 'The list of external programs names no scope for it.' : 'No stored scope assets yet — run a scope sync to populate them.'}</p>`;

 const disc = d.discovered || {};
 const discTotal = Number(disc.total) || 0;
 const discRoots = Array.isArray(disc.roots) ? disc.roots : [];
 const discSample = Array.isArray(disc.sample) ? disc.sample : [];
 const discoveredHTML = discTotal
 ? `<div style="font-size:12px;color:var(--text-secondary);margin-bottom:6px;">${discTotal.toLocaleString()} subdomain${discTotal === 1 ? '' : 's'} in your corpus across ${discRoots.length} root${discRoots.length === 1 ? '' : 's'}:</div>
 <div style="display:flex;flex-wrap:wrap;gap:4px;margin-bottom:8px;">${discRoots.map((r) => `<span style="font-size:11px;padding:2px 7px;border-radius:4px;background:var(--bg-raise);color:var(--text-secondary);border:1px solid var(--border);" title="${esc(r.domain)}">${esc(r.domain)} · ${(Number(r.count) || 0).toLocaleString()}</span>`).join('')}</div>
 ${discSample.length ? `<div style="max-height:200px;overflow:auto;border:1px solid var(--border);border-radius:8px;padding:8px;display:flex;flex-direction:column;gap:2px;font-family:'JetBrains Mono',ui-monospace,monospace;font-size:12px;">${discSample.map((s) => `<div style="flex-shrink:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;color:var(--text-secondary);" title="${esc(s)}">${esc(s)}</div>`).join('')}</div><div style="font-size:10px;color:var(--text-muted);margin-top:4px;">Sample of ${discSample.length}${discTotal > discSample.length ? ' of ' + discTotal.toLocaleString() : ''} — <a href="/assets?tab=subdomains&amp;live=0&amp;q=${encodeURIComponent(`program==${p.handle}`)}" style="color:var(--text-accent)">see them all</a></div>` : ''}`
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
 <span style="flex:0 0 auto;color:var(--text-muted);font-size:11px;">${esc(PD_STAGE[f.stage] || '')}</span>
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
 : `<section class="tri-sec">${credHead}<p class="tri-why fx-muted">No credentials discovered for this program yet${acOn ? ' — opted into auto-claim; the daily sweep will claim when a set is available' : ''}.${p.platform === 'sa' ? ' bugbounty.sa publishes no credential API — add the set the program gave you below.' : ' Run Actions, Scan credentials on the Programs tab, or set a session in Settings.'}</p><div id="pd-cred-reveal" style="margin-top:8px;"></div>${manualForm}</section>`;
 }

 overlay.querySelector('.tri-dbody').innerHTML = `
 <dl class="tri-meta">
 ${meta('Platform', esc(PLATFORM_NAMES[p.platform] || PLATFORM_LABELS[p.platform] || p.platform || '—') + (p.external_platform ? ' · ' + esc(p.external_platform) : ''))}
 ${meta('Handle', esc(p.handle || '—'))}
 ${meta('State', esc(STATE_LABELS[p.state] || p.state || '—'))}
 ${meta('Bounty', p.offers_bounties ? ('yes' + (p.currency ? ' · ' + esc(String(p.currency).toUpperCase()) : '')) : 'no')}
 ${meta('Safe harbor', p.safe_harbor ? 'yes' : 'no')}
 ${p.fast_payments ? meta('Fast payments', 'yes') : ''}
 ${meta('Scope targets', String(Number(d.scope_targets) || assetTotal(p) || assets.length))}
 ${meta('Assets by type', typeTags(p).join('') || (Number(typeCountsOf(p).web || 0) ? 'web only' : '—'))}
 ${p.platform === 'h1' ? meta('Open scope', p.open_scope ? 'yes — any owned asset' : 'no') : ''}
 ${p.started_at ? meta('Launched', esc(String(p.started_at).slice(0, 10)) + ' · ' + esc(relativeAge(p.started_at) || '')) : ''}
 ${p.platform === 'h1' && (p.triage_active || p.bounty_splitting) ? meta('H1 extras', [p.triage_active ? 'managed triage' : '', p.bounty_splitting ? 'bounty splitting' : ''].filter(Boolean).join(' · ')) : ''}
 ${meta('Latest scope change', esc(relativeAge(p.latest_target_updated_at) || '—'))}
 ${meta('Decision', decisionCell)}
 </dl>
 <form class="tri-sec" id="pd-kill" hidden><h3>Kill this program</h3>
 <div class="as-kill"><select name="code" aria-label="Reason">${(decisionReasonCodes.length ? decisionReasonCodes : ['other']).map((c) => `<option value="${esc(c)}"${c === 'other' ? ' selected' : ''}>${esc(c.replace(/_/g, ' '))}</option>`).join('')}</select>
 <input name="reason" required placeholder="Why, in one honest sentence" autocomplete="off"><button type="submit" class="btn btn-danger btn-sm">Kill</button></div></form>
 <section class="tri-sec"><h3>Scope / assets (${assets.length})</h3>${assetsHTML}</section>
 ${metricsHTML}
 <section class="tri-sec" id="pd-policy"><h3>Policy</h3><p class="tri-why fx-muted"><span class="t-shimmer" data-text="Loading policy…">Loading policy…</span></p></section>
 <section class="tri-sec"><h3>Discovered subdomains${discTotal ? ' (' + discTotal.toLocaleString() + ')' : ''}</h3>${discoveredHTML}</section>
 <section class="tri-sec" id="pd-hunts" hidden></section>
 ${d.findings ? `<section class="tri-sec"><h3>Findings${fcount ? ' (' + fcount + ')' : ''}</h3>${findingsHTML}</section>` : ''}
 ${credsHTML}
 <section class="tri-sec"><h3>Test accounts</h3><p class="tri-why"><button type="button" class="tri-link" data-act="test-accounts">Accounts saved for this program</button></p></section>
 <section class="tri-sec" id="pd-intel"></section>`;

 // Policy loads lazily so the drawer opens instantly (the fetch hits the platform).
 const policy = window.apiFetch('/api/scope/program-policy?' + new URLSearchParams({ platform: p.platform || '', handle: p.handle || '' }));
 const copy = overlay.querySelector('[data-act="copy"]');
 copy.disabled = false;
 const take = overlay.querySelector('[data-act="take"]');
 if (take) take.disabled = false;
 (async () => {
 const sec = overlay.querySelector('#pd-policy');
 if (!sec) return;
 try {
 const pol = await policy;
 const link = pol && pol.url ? `<a href="${safeHref(pol.url)}" target="_blank" rel="noopener" style="color:var(--accent-primary);text-decoration:none;font-size:11px;">View full policy ${window.uiIcon('external')}</a>` : '';
 if (pol && pol.text) {
 sec.innerHTML = `<h3>Policy</h3><div style="max-height:320px;overflow:auto;border:1px solid var(--border);border-radius:8px;padding:10px;font-size:12px;line-height:1.5;color:var(--text-secondary);white-space:pre-wrap;word-break:break-word;">${esc(pol.text)}</div>${link ? `<div style="margin-top:6px;">${link}</div>` : ''}`;
 } else {
 sec.innerHTML = `<h3>Policy</h3><p class="tri-why fx-muted">${esc((pol && pol.note) || "Policy text isn't available here.")} ${link}</p>`;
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

 // Kill records a killed decision with its reason: the list and this drawer say Failed from then on.
 const killForm = overlay.querySelector('#pd-kill');
 killForm.addEventListener('submit', async (e) => {
 e.preventDefault();
 try {
 await window.apiPost('/api/programs/decisions', {
 platform: p.platform, program: p.handle, program_name: p.name, decision: 'killed',
 reason_code: killForm.elements.code.value, reason: killForm.elements.reason.value.trim(), source: 'ui-kill',
 });
 window.showToast('success', 'Kill recorded', `${p.name || p.handle} is marked Failed in the list.`);
 close();
 loadDecisions();
 } catch (err) { window.showToast('error', 'Kill failed', (err && err.message) || String(err)); }
 });
 overlay.addEventListener('click', (e) => {
 const link = e.target.closest('a[href^="/assets?"]');
 if (link && !(e.metaKey || e.ctrlKey || e.shiftKey)) { e.preventDefault(); close(); window.AssetsPage.open(link.getAttribute('href')); return; }
 const btn = e.target.closest('[data-act]');
 if (!btn) return;
 const act = btn.getAttribute('data-act');
 if (act === 'copy') {
 // The promise goes to the clipboard: Safari refuses what comes long after the click.
 let whole = true;
 const text = policy.catch(() => { whole = false; return null; }).then((pol) => programText(p, d, pol));
 window.copyToClipboard(text).then(
 () => window.showToast('success', 'Copied', `${p.name || p.handle}: scope, ${whole ? 'policy and the rest' : 'rules and the rest. The policy could not be loaded'}.`),
 (err) => window.showToast('error', 'Not copied', (err && err.message) || String(err)));
 return;
 }
 // An external program is only shown. The form of our own programs opens with what is known of it.
 if (act === 'take') {
 btn.disabled = true;
 policy.catch(() => null).then((pol) => {
 close();
 window.OwnProgramPage.open('', { name: p.name, platform: p.external_platform, url: p.url, in_scope: assets.join('\n'), out_of_scope: (d.out_of_scope || []).join('\n'), rules: (pol && pol.text) || '' });
 });
 return;
 }
 if (act === 'kill') { killForm.hidden = !killForm.hidden; btn.setAttribute('aria-expanded', String(!killForm.hidden)); if (!killForm.hidden) killForm.elements.reason.focus(); return; }
 if (act === 'hunt') { close(); window.HuntEnginePage.open(btn.getAttribute('data-path')); return; }
 if (act === 'test-accounts') { close(); window.TestAccountsPage.open(p.platform, p.handle); return; }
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

 // reload reads the list again after a program of our own was saved or deleted. One that was
 // saved is shown at once: the list can take as long as the slowest platform.
 async function reload(saved) {
 storedAt = 0;
 load(false).catch(() => { /* rows says so */ });
 if (!saved) return;
 let p = programsData.find((x) => programKey(x) === programKey(saved));
 if (!p) listed.push(p = { platform: saved.platform, handle: saved.handle, state: 'imported', submission_state: 'open', offers_bounties: true });
 Object.assign(p, { name: saved.name, url: saved.url, scope_targets: saved.in_scope });
 merge();
 update();
 await openProgramDetail(p);
 }

 window.ProgramsPage = {
 openByHandle, reload,
 // clearSessionState forgets the programs when somebody signs out: the next one may see fewer.
 clearSessionState() {
 loadSeq++;
 list = null;
 credentials = null;
 storedAt = 0;
 listed = []; stored = []; programsData = []; decisionsData = []; intelData = [];
 credByProgram = {};
 answer = {};
 },
 };
})();
