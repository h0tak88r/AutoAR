(() => {
 function escValue(v) {
 return typeof window.esc === 'function' ? window.esc(v) : String(v ?? '');
 }

 // Provider health, keyed by env var. A key count alone cannot distinguish a
 // working provider from a revoked one, a credential subfinder could not parse,
 // or a source subfinder no longer ships — all three render as "1 key". The
 // server derives this from subfinder's own run statistics plus its source
 // registry, and from a live check (subfinder's own source code run with each
 // key) right after a key is saved — see internal/scanner/subdomains/source_probe.go.
 let providerHealth = { byEnv: {}, available: [], loaded: false };

 async function loadProviderHealth() {
 try {
 const data = await window.apiFetch('/api/settings/provider-health');
 const byEnv = {};
 (data.providers || []).forEach((row) => {
 // One source can be fed by several variables (FOFA_EMAIL + FOFA_KEY), so
 // the verdict is attached to each of them rather than to the source name.
 (row.envs || []).forEach((env) => { byEnv[env] = row; });
 });
 providerHealth = { byEnv, available: data.available || [], loaded: true };
 } catch (e) {
 // Non-admins get a 403 here and that is fine — the panel degrades to the
 // key counts it always showed rather than erroring the whole page.
 providerHealth = { byEnv: {}, available: [], loaded: false };
 }
 showProviderHealth();
 }

 // showProviderHealth puts the verdicts into the page as it stands. Drawing the whole
 // page again would empty what was typed since it opened.
 function showProviderHealth() {
 document.querySelectorAll('[data-key-health]').forEach((el) => { el.innerHTML = healthBadge(providerHealth.byEnv[el.dataset.keyHealth]); });
 document.querySelectorAll('[data-key-check]').forEach((el) => { el.innerHTML = keyCheckLine(providerHealth.byEnv[el.dataset.keyCheck]); });
 document.querySelectorAll('[data-key-why]').forEach((el) => { el.innerHTML = keyWhy(el.dataset.keyWhy); });
 const panel = document.getElementById('provider-health');
 if (panel) panel.innerHTML = renderProviderHealthPanel();
 }

 // keyCheckLine shows the latest live check under a field: one line per key,
 // with the vendor's answer for a rejected key.
 function keyCheckLine(row) {
 const chk = row && row.check;
 if (!chk || !(chk.keys || []).length) return '';
 const kind = { valid: 'ok', rejected: 'bad' };
 const when = chk.at ? new Date(chk.at).toLocaleTimeString() : '';
 return chk.keys.map((k) => `<div><code>${escValue(k.key)}</code> ${chip(escValue(CHECK_STATUS[k.status] || k.status), kind[k.status])} ${k.status === 'valid' ? `${Number(k.results) || 0} subdomains of ${escValue(chk.domain)}` : escValue(k.detail || '')}</div>`).join('') + (when ? `<div>checked ${escValue(when)}</div>` : '');
 }

 // healthBadge turns one verdict into a chip. Only states that need the
 // operator's attention get a colour; "working" stays quiet so the problems
 // are what the eye lands on.
 function healthBadge(row) {
 if (!row || !row.health) return '';
 const map = {
 working: ['ok', 'working'],
 failing: ['bad', 'failing'],
 refused: ['bad', 'refused'],
 limited: ['warn', 'limit used up'],
 down: ['', 'service down'],
 missing: ['bad', 'not a subfinder source'],
 skipped: ['bad', 'skipped'],
 quiet: ['', 'no results yet'],
 unknown: ['', 'not run yet'],
 unverified: ['', 'not verifiable'],
 checking: ['', 'checking…'],
 };
 const [cls, text] = map[row.health] || ['', ''];
 if (!text) return '';
 const perKey = (row.check && row.check.keys || []).map((k) => `\n${k.key}: ${k.status}${k.detail ? ', ' + k.detail : ''}`).join('');
 const title = (row.detail || '') + (row.runs ? ` · ${row.results_total} subdomain(s) in ${row.runs} run(s)` : '') + perKey;
 return `<span class="st-chip ${cls}" title="${escValue(title)}">${text}</span>`;
 }

 // ── The parts of the page ──────────────────────────────────────────────────
 // A setting is a row: what it is, a chip that says how it stands, its buttons at the
 // right. Edit opens the editor below the row, and an editor ends with its Save.
 // Switches and lists to choose from are saved at once.
 const icon = (name, size) => (typeof window.uiIcon === 'function' ? window.uiIcon(name, size || 17) : '');
 const chip = (text, kind) => `<span class="st-chip ${kind || ''}">${text}</span>`;
 const setChip = (isSet, text) => (isSet ? chip(text || 'Set', 'ok') : chip('Not set'));
 const button = (text, run, cls = 'btn-ghost') => `<button type="button" class="btn ${cls} btn-sm" onclick="window.SettingsPage.${run}">${text}</button>`;
 const saveButton = (run, text = 'Save') => button(text, run, 'btn-primary');
 const editButton = (key, text = 'Edit', cls = 'btn-ghost') => `<button type="button" class="btn ${cls} btn-sm" data-edit="${key}" aria-expanded="false" aria-controls="edit-${key}">${text}</button>`;
 const editor = (key, html) => `<div class="st-edit" id="edit-${key}" hidden>${html}</div>`;
 const link = (url, text) => `<a href="${url}" target="_blank" rel="noopener noreferrer">${text}</a>`;
 const switchBox = (label, on, run, more = '') => `<input type="checkbox" role="switch" class="st-switch" aria-label="${label}" ${on ? 'checked' : ''} onchange="window.SettingsPage.${run}" ${more}>`;
 const checkBox = (id, label, on) => `<label class="st-check"><input type="checkbox" id="${id}" ${on ? 'checked' : ''}> ${label}</label>`;

 // field is one input of an editor. secret: never filled in, says that one is saved.
 // copy is what its Copy button runs; after is what else stands in its line.
 function field({ id, label, value = '', hint = '', secret, saved, type, lines, copy, after = '', auto = 'off' }) {
 const text = secret && saved ? 'Saved, type to replace' : hint;
 const attrs = `id="${id}" placeholder="${escValue(text)}" autocomplete="${auto}" class="form-control premium-input"`;
 const input = lines ? `<textarea ${attrs} rows="${lines}"></textarea>` : `<input type="${type || (secret ? 'password' : 'text')}" value="${escValue(value)}" ${attrs}>`;
 return `<div class="st-field"><label for="${id}">${label}</label><div class="st-in">${input}${copy ? button('Copy', copy) : ''}${after}</div></div>`;
 }
 const copyEnv = (key, isSet) => (isSet ? `copyEnvSecret('${key}', this)` : '');

 // row puts them together. act stands before the Edit button, end after it. open is the text
 // of that button, and cls its look. below holds the rows that belong to this one.
 function row({ key, tile, name, chips = '', about = '', act = '', end = '', edit, open, cls, below = '' }) {
 return `<div class="st-item"><div class="st-row">${tile ? `<div class="st-ico">${tile}</div>` : ''}
 <div class="st-main"><div class="st-name">${name} ${chips}</div>${about ? `<div class="st-desc">${about}</div>` : ''}</div>
 <div class="st-act">${act}${edit ? editButton(key, open, cls) : ''}${end}</div></div>${edit ? editor(key, edit) : ''}${below}</div>`;
 }
 const card = (html, cls = '') => `<div class="st-card ${cls}">${html}</div>`;
 const fields = (...html) => `<div class="st-fields">${html.join('')}</div>`;
 const actions = (...html) => `<div class="st-save">${html.join('')}</div>`;
 const note = (html) => `<p class="st-note">${html}</p>`;
 const group = (title, html, { act = '', about = '' } = {}) => `<div data-group><div class="st-bar" data-title><h2 class="st-h">${title}</h2>${act}</div>${about ? note(about) : ''}${html}</div>`;
 const section = (tab, title, about, html, act = '') => `
 <div class="settings-section" data-tab="${tab}">
 <div class="st-head"><div><h1 class="view-title">${title}</h1>${about}</div>${act}</div>
 ${html}
 </div>`;
 const about = (text) => `<p class="st-about">${text}</p>`;

 // What the user is in the middle of: the open editors and the text typed into them. A save
 // draws the page again, and restore puts them back.
 const openEditors = new Set();
 const typed = new Map();
 // box is missing while its list loads or when that failed.
 const fieldsOf = (box) => (box ? Array.from(box.querySelectorAll('input[id], textarea[id], select[id]')) : []);

 function draw(host, html) {
 host.innerHTML = html;
 restore();
 }

 function restore() {
 openEditors.forEach((key) => showEditor(key, true));
 typed.forEach((value, id) => {
 const el = document.getElementById(id);
 if (el && el.type === 'checkbox') el.checked = value;
 else if (el) el.value = value;
 });
 }

 function showEditor(key, on) {
 const box = document.getElementById('edit-' + key);
 const btn = document.querySelector(`[data-edit="${key}"]`);
 if (!box || !btn) return;
 box.hidden = !on;
 btn.dataset.text = btn.dataset.text || btn.textContent;
 btn.textContent = on ? 'Close' : btn.dataset.text;
 btn.dataset.look = btn.dataset.look || btn.className;
 btn.className = on ? 'btn btn-ghost btn-sm' : btn.dataset.look;
 btn.setAttribute('aria-expanded', String(on));
 }

 function toggleEditor(key) {
 if (openEditors.has(key)) {
 const box = document.getElementById('edit-' + key);
 fieldsOf(box).forEach((el) => {
 if (el.type === 'checkbox') el.checked = el.defaultChecked;
 else if (el.tagName === 'SELECT') el.selectedIndex = Math.max(0, Array.from(el.options).findIndex((o) => o.defaultSelected));
 else el.value = el.defaultValue;
 });
 forget(box);
 openEditors.delete(key);
 showEditor(key, false);
 return;
 }
 openEditors.add(key);
 showEditor(key, true);
 const first = document.querySelector(`#edit-${key} :is(input, textarea, select)`);
 if (first) first.focus();
 }

 // The next user must not find what this one typed.
 function clearSessionState() { openEditors.clear(); typed.clear(); if (window.DiscordSettings) window.DiscordSettings.clear(); if (window.ServerSettings) window.ServerSettings.clear(); }

 const forget = (box) => fieldsOf(box).forEach((el) => typed.delete(el.id));

 // saved closes the editor of a field that was saved.
 function saved(id) {
 const el = document.getElementById(id);
 const box = el && el.closest && el.closest('.st-edit[id], .st-nums');
 if (!box) return;
 forget(box);
 if (box.id) { openEditors.delete(box.id.slice(5)); showEditor(box.id.slice(5), false); }
 }

 // Bound once on the container, so that what is drawn later is covered too.
 function wireEditors(root) {
 if (root.dataset.wired) return;
 root.dataset.wired = '1';
 root.addEventListener('click', (e) => {
 const btn = e.target.closest('[data-edit]');
 if (btn) toggleEditor(btn.dataset.edit);
 });
 const keep = (e) => {
 const el = e.target;
 if (el.id && el.closest('.st-edit[id], .st-nums')) typed.set(el.id, el.type === 'checkbox' ? el.checked : el.value);
 };
 root.addEventListener('input', keep);
 root.addEventListener('change', keep);
 }

 async function loadConfig() {
 try {
 window.state.config = await window.apiFetch('/api/config');
 if (window.state.view === 'settings') renderSettings();
 // Health is a second call so a slow or failing one never blocks the page.
 // It is for the admin only; at the start of the app the role is not known yet.
 if (window.state._me && window.state._me.role !== 'member') loadProviderHealth();
 // Update status dot if it exists
 if (typeof window.updateStatusDot === 'function') window.updateStatusDot();
 } catch (e) {
 window.showToast('error', 'Config Error', e.message);
 throw e;
 }
 }

 // The report templates (pages/report-templates.js fills the list).
 const reportTemplatesSection = section('templates', 'Report templates', about('Markdown for your reports.'), `
 <div class="st-tools">
 <input type="search" class="form-control premium-input" id="report-templates-search" placeholder="Search templates" aria-label="Search templates" autocomplete="off" oninput="renderReportTemplates(this.value.trim())">
 <button type="button" class="btn btn-ghost btn-sm" onclick="exportReportTemplates()">Export</button>
 <button type="button" class="btn btn-ghost btn-sm" onclick="triggerImportReportTemplates()">Import</button>
 <button type="button" class="btn btn-primary btn-sm" onclick="openReportTemplateModal()">Add template</button>
 <input id="report-templates-import-file" type="file" accept="application/json,.json" hidden onchange="handleImportReportTemplatesFile(event)">
 </div>
 <div class="st-card" id="report-templates-container"></div>`);

 const TAB_ICONS = { platforms: 'user', keys: 'key', ai: 'zap', notifications: 'bell', timeouts: 'sliders', templates: 'file', users: 'users', status: 'server', mcp: 'code', integrations: 'link', hunts: 'target' };

 function exchangeRow(cfg, id, name, url, permission) {
 const keySet = cfg[`${id}_key_set`], secretSet = cfg[`${id}_secret_set`];
 const env = id.toUpperCase();
 return row({
 key: id, tile: icon('money'), name, about: 'Balances for the Money page, read-only.',
 chips: keySet && secretSet ? chip('Set', 'ok') : keySet || secretSet ? chip(keySet ? 'Secret missing' : 'Key missing', 'warn') : chip('Not set'),
 edit: fields(
 field({ id: `${id}-key-input`, label: 'API key', secret: true, saved: keySet, copy: copyEnv(`${env}_API_KEY`, keySet) }),
 field({ id: `${id}-secret-input`, label: 'API secret', secret: true, saved: secretSet, copy: copyEnv(`${env}_API_SECRET`, secretSet) }))
 + note(`Make the key in ${link(url, `${name} API management`)} with <b>${permission}</b> only: no trading, no withdrawals. ${name} blocks the server's network: the Mac relay does the daily sync, and this key serves a sync by hand from a network it accepts.`)
 + actions(saveButton(id === 'binance' ? 'saveBinanceKeys()' : 'saveBybitKeys()')),
 });
 }

 // The settings pages of the hunt engine, by the end of their address, and what each is for.
 const HUNT_PAGES = {
 '/system/llm/': 'The model profiles behind AI Providers.',
 '/system/notify/': 'Slack, Teams, Telegram, mail or a webhook, for news of an AutoAi run.',
 '/system/chat-bridge/': 'Talk to the AutoAi runs from Telegram.',
 '/system/logs/': 'What the AutoAi engine did, and its errors.',
 '/system/settings/': 'Workers, pace, traffic capture and how long AutoAi run data stays.',
 };
 const huntRows = () => (window.HuntEnginePage ? window.HuntEnginePage.pages() : []).filter((p) => p.group === 'Settings')
 .map((p) => row({ name: escValue(p.title), about: HUNT_PAGES[p.url.replace(/^\/hunts/, '')] || '', act: `<a class="btn btn-ghost btn-sm" href="${escValue(p.url)}" data-hunt-link aria-label="Open ${escValue(p.title)}">Open</a>` })).join('');

 // keyWhy is what is wrong with the keys of a source, in the words of its last check.
 const keyWhy = (env) => escValue((providerHealth.byEnv[env] || {}).why || '');

 // Both stand in the page before the verdicts arrive, see showProviderHealth.
 const keyHealth = (env) => ` <span data-key-health="${env}">${healthBadge(providerHealth.byEnv[env])}</span>`;
 const keyReason = (env) => `<span data-key-why="${env}">${keyWhy(env)}</span>`;

 // One subfinder source. Most take several keys; a login or a host is one value.
 function subfinderRow(cfg, p) {
 const n = (cfg.subfinder_key_counts || {})[p.env] || 0;
 return row({
 key: `sf-row-${p.env}`, name: p.label,
 chips: `${setChip(n > 0, p.single ? 'Set' : `${n} key${n > 1 ? 's' : ''}`)}${keyHealth(p.env)}`,
 about: n > 0 && !p.part ? keyReason(p.env) : '',
 edit: fields(field({ id: `sf-${p.env}`, label: p.hint || (p.single ? 'Value' : n > 0 ? 'Another key' : 'Key'), secret: true, saved: p.single && n > 0, copy: copyEnv(p.env, n > 0) }))
 + `<div class="st-note" data-key-check="${p.env}">${keyCheckLine(providerHealth.byEnv[p.env])}</div>`
 + actions(
 p.single ? saveButton(`setSubfinderKey('${p.env}')`) : saveButton(`addSubfinderKey('${p.env}')`, 'Add'),
 !p.single && n > 0 ? button('Replace all', `setSubfinderKey('${p.env}')`) : '',
 !p.single && n > 0 ? button('Remove all', `clearSubfinderKey('${p.env}')`, 'btn-ghost is-danger') : ''),
 });
 }

 const number = (id, label, value, unit, limits = 'min="0"') => `<label class="st-num" data-row><span>${label}</span><input id="${id}" type="number" ${limits} class="form-control premium-input" value="${escValue(String(value))}"><em>${unit}</em></label>`;

 function renderSettings() {
 const cfg = window.state.config;
 const el = document.getElementById('settings-container');
 if (!el || !cfg) return;
 // The templates were a page of their own.
 if (/^(\/ui)?\/report-templates\/?$/.test(window.location.pathname)) {
 window.state._settingsTab = 'templates';
 window.history.replaceState(null, '', '/settings');
 }
 // A member has every section but Keys, Users and MCP Server. The backups are left out too:
 // whoever has a backup has all that those three and the Money page hold.
 const adminOnly = (html) => (isAdmin() ? html : '');

 const pdKeys = Number(cfg.pd_keys_count) || 0;
 const shodanKeys = cfg.shodan_keys_set ? Number(cfg.shodan_keys_count) || 1 : 0;
 const keysChip = (n) => setChip(n > 0, `${n} key${n === 1 ? '' : 's'}`);

 // One entry of the list at the left.
 const navBtn = (tab, label, sub) => `
 <button class="settings-tab" data-tab="${tab}" role="tab" title="${sub}" onclick="window.SettingsPage.settingsTab('${tab}')">${icon(TAB_ICONS[tab], 15)}<span>${label}</span></button>`;

 draw(el, `
 <div class="settings-shell">
 <aside class="settings-side">
 <input type="search" id="settings-search" class="form-control premium-input" placeholder="Search settings"
 autocomplete="off" spellcheck="false" aria-label="Search all settings"
 oninput="window.SettingsPage.settingsSearch(this.value)">
 <nav class="settings-nav" role="tablist" aria-label="Settings sections">
 ${navBtn('platforms', 'Platforms', 'Your bug bounty accounts')}
 ${adminOnly(navBtn('keys', 'Keys', 'Recon sources and exchanges'))}
 ${navBtn('ai', 'AI Providers', 'Keys &amp; models')}
 ${navBtn('notifications', 'Notifications', 'Discord channels')}
 ${navBtn('timeouts', 'Scans &amp; Timeouts', 'Limits, CVE runs, watchers, proxies')}
 ${navBtn('hunts', 'AutoAi', 'Hosts, limits, workers, messages, logs')}
 ${navBtn('templates', 'Report Templates', 'Markdown for your reports')}
 ${adminOnly(navBtn('users', 'Users', 'Accounts, password, activity'))}
 ${navBtn('status', 'System', isAdmin() ? 'Health &amp; backups' : 'Health')}
 ${adminOnly(navBtn('mcp', 'MCP Server', 'AI control surface token'))}
 ${navBtn('integrations', 'Integrations', 'Gmail and your browser')}
 </nav>
 </aside>
 <div class="settings-panes">
 <div class="settings-search-empty" id="settings-search-empty" hidden></div>
 ${adminOnly(section('mcp', 'MCP server', about('Your AI programs work AutoAR through <code>POST /mcp</code>: findings, scans, AutoAi runs, settings and monitors. They never submit a report.'), `
 ${card(`${row({
 key: 'mcp-token', tile: icon('key'), name: 'Admin token', chips: '<span id="mcp-status-chip"></span>', about: '<span id="mcp-status-line">Loading…</span>',
 act: button('Rotate', 'rotateMCP()'),
 })}
 <div class="st-item" id="mcp-token-new" hidden><div class="st-edit">${fields(`<div class="st-field"><label for="mcp-token-out">New admin token. Copy it now, it is not shown again.</label><div class="st-in"><input type="text" id="mcp-token-out" readonly class="form-control premium-input is-mono">${button('Copy', 'copyMCPToken()')}</div></div>`)}</div></div>`)}
 ${group('Member tokens', card(`
 ${editor('mcp-member', fields(field({ id: 'mcp-member-label', label: 'Who or what uses it' })) + actions(saveButton('createMCPMember()', 'Create')))}
 <div class="st-item" id="mcp-member-new" hidden><div class="st-edit">${fields(`<div class="st-field"><label for="mcp-member-token-out">New member token. Copy it now, it is not shown again.</label><div class="st-in"><input type="text" id="mcp-member-token-out" readonly class="form-control premium-input is-mono">${button('Copy', 'copyMCPMemberToken()')}</div></div>`)}</div></div>
 <div id="mcp-member-list"></div>`), { act: editButton('mcp-member', 'Create token'), about: 'For another agent or a teammate: all but Users, MCP Server, Keys and Money. It reads logins and changes settings. It can start AutoAi runs, approve what they wait for and delete them. It can delete findings, but none of a private scan.' })}`))}
 ${section('integrations', 'Integrations', about('What AutoAi runs may use of yours: the mailboxes for their test accounts.'), `
 <div class="st-card" id="gmail-card">${note('Loading…')}</div>`)}
 ${section('status', 'System', about(isAdmin() ? 'How this server is doing, and the backups of its database.' : 'How this server is doing.'), `
 <div id="settings-health-panel">${card(note('Checking…'))}</div>
 ${adminOnly(group('Backups', card(`
 <div id="backup-card"></div>
 ${row({
 key: 'r2', name: 'Storage account', chips: cfg.r2_enabled ? chip('Connected', 'ok') : chip('Not connected', 'warn'), about: 'Cloudflare R2, where the backups go.',
 edit: fields(
 field({ id: 'r2-account-id-input', label: 'Account ID', value: cfg.r2_account_id || '', hint: 'Cloudflare account ID' }),
 field({ id: 'r2-access-key-input', label: 'Access key ID', secret: true, saved: cfg.r2_access_key_set, copy: copyEnv('R2_ACCESS_KEY_ID', cfg.r2_access_key_set) }),
 field({ id: 'r2-secret-key-input', label: 'Secret access key', secret: true, saved: cfg.r2_secret_key_set, copy: copyEnv('R2_SECRET_KEY', cfg.r2_secret_key_set) }))
 + checkBox('r2-enabled-input', 'Use this account', cfg.r2_enabled)
 + note('Enter the key ID and the secret together.')
 + actions(saveButton('saveR2Settings()')),
 })}`), { about: 'A copy of the whole database, with every secret in it. Give it a bucket of its own, with Public Access off.' }))}
 <div id="menu-settings">${card(note('Loading…'))}</div>`)}

 ${section('ai', 'AI providers', about('One provider answers every AI feature. The fallbacks step in when it fails.'), `
 <div id="ai-providers-panel">${card(note('Loading…'))}</div>`)}

 ${section('platforms', 'Platforms', about('Every account that is on is asked for its programs and their scope.'), `
 <div id="settings-accounts-manager">${card(note('Loading…'))}</div>`, button('Test all', 'checkAllAccounts()'))}

 ${adminOnly(section('keys', 'Keys', about('A saved key is not shown again. Copy puts it on the clipboard.'), `
 ${group('Recon', card(`
 ${row({
 key: 'pd', tile: icon('key'), name: 'ProjectDiscovery', chips: keysChip(pdKeys) + keyHealth('CHAOS_API_KEY'), about: `Chaos lookups, subfinder and the watch for new nuclei templates. ${keyReason('CHAOS_API_KEY')}`,
 edit: fields(field({ id: 'pd-keys-input', label: `Keys from ${link('https://cloud.projectdiscovery.io', 'cloud.projectdiscovery.io')}`, secret: true, lines: 2, saved: pdKeys > 0, hint: 'key1, key2', copy: copyEnv('CHAOS_API_KEY', pdKeys > 0) }))
 + note('Several keys with commas or one per line. Saving replaces the whole list. AutoAR changes to the next key when one is refused or at its limit.')
 + '<div id="pd-keys-test" class="st-note" aria-live="polite"></div>'
 + actions(saveButton('savePDKeys()'), pdKeys > 0 ? button('Test', 'testPDKeys(this)') + button('Remove all', 'clearPDKeys()', 'btn-ghost is-danger') : ''),
 })}
 ${row({
 key: 'shodan', tile: icon('key'), name: 'Shodan', chips: keysChip(shodanKeys) + keyHealth('SHODAN_API_KEY'), about: `Subdomains, through subfinder. ${keyReason('SHODAN_API_KEY')}`,
 edit: fields(field({ id: 'shodan-keys-input', label: 'Keys', secret: true, lines: 2, saved: shodanKeys > 0, hint: 'key1, key2', copy: copyEnv('SHODAN_API_KEYS', shodanKeys > 0) }))
 + note('Several keys with commas or one per line. Saving replaces the whole list.')
 + actions(saveButton('saveShodanKeys()'), shodanKeys > 0 ? button('Remove all', 'clearShodanKeys()', 'btn-ghost is-danger') : ''),
 })}
 ${row({
 key: 'hackadvisor', tile: icon('key'), name: 'HackAdvisor', chips: setChip(cfg.ha_token_set), about: 'More programs: Immunefi, Standoff365, BI.ZONE, YesWeHack and self-hosted ones.',
 edit: fields(field({ id: 'ha-token-input', label: `Token from ${link('https://hackadvisor.io/api-docs', 'hackadvisor.io/api-docs')}`, secret: true, saved: cfg.ha_token_set, hint: 'ha_…', copy: copyEnv('HACKADVISOR_TOKEN', cfg.ha_token_set) }))
 + checkBox('ha-include-native-input', 'Also its HackerOne, Bugcrowd and Intigriti programs (they can come up twice)', cfg.ha_include_native)
 + actions(saveButton('saveHackAdvisorCreds()')),
 })}
 ${row({
 key: 'dockerhub', tile: icon('key'), name: 'Docker Hub', chips: setChip(cfg.dockerhub_token_set), about: 'Pulls images for the Docker exposure scan. Without it their limit stops the scan early.',
 edit: fields(
 field({ id: 'dockerhub-username-input', label: 'Username', value: cfg.dockerhub_username || '' }),
 field({ id: 'dockerhub-token-input', label: `${link('https://app.docker.com/settings/personal-access-tokens', 'Access token')}, Public Repo Read-only`, secret: true, saved: cfg.dockerhub_token_set, hint: 'dckr_pat_…', copy: copyEnv('DOCKERHUB_TOKEN', cfg.dockerhub_token_set) }))
 + actions(saveButton('saveDockerHub()')),
 })}`))}
 ${group('Subfinder sources', `${card(SUBFINDER_PROVIDERS.map((p) => subfinderRow(cfg, p)).join(''), 'is-grid')}
 <div id="provider-health">${renderProviderHealthPanel()}</div>`, { act: button('Check all', 'checkSubfinderEnvs([])') })}
 ${group('Exchanges', card(
 exchangeRow(cfg, 'binance', 'Binance', 'https://www.binance.com/en/my/settings/api-management', 'Read Info')
 + exchangeRow(cfg, 'bybit', 'Bybit', 'https://www.bybit.com/app/user/api-management', 'Read-Only')))}`))}

 ${section('timeouts', 'Scans &amp; timeouts', about('How much runs at once, how long it may take, what runs by itself, and how the traffic goes out.'), `
 ${card(`<div class="st-nums">
 ${number('parallel-scans-input', 'Parallel scans', cfg.max_concurrent_scans ?? 8, '1 to 50', 'min="1" max="50" step="1"')}
 ${number('nuclei-threads-input', 'Nuclei threads', cfg.nuclei_threads ?? 150, '10 to 250', 'min="10" max="250"')}
 ${number('timeout-scan-ceiling-input', 'Whole scan', cfg.scan_timeout_hours ?? 24, 'hours')}
 ${number('timeout-pipeline-input', 'Pipeline', cfg.pipeline_timeout_hours ?? 24, 'hours')}
 ${number('timeout-zerodays-input', 'Zerodays', cfg.timeout_zerodays ?? 600, 'seconds')}
 ${number('timeout-nuclei-input', 'Nuclei', cfg.timeout_nuclei ?? 1200, 'seconds')}
 ${number('timeout-backup-input', 'Backup files (fuzzuli)', cfg.timeout_backup ?? 600, 'seconds')}
 ${number('timeout-misconfig-input', 'Misconfig', cfg.timeout_misconfig ?? 1800, 'seconds')}
 ${number('timeout-katana-input', 'Katana crawler', cfg.timeout_katana ?? 600, 'seconds')}
 ${number('timeout-xss-input', 'Dalfox XSS', cfg.timeout_xss ?? 1200, 'seconds')}
 <div class="st-save"><button type="button" class="btn btn-primary btn-sm" id="timeout-save-btn" onclick="window.SettingsPage.saveTimeoutSettings()">Save</button>
 <span class="st-note">0 is no limit; for the whole scan and the pipeline it is 24 hours.</span></div>
 </div>`)}
 <div id="run-settings">${card(note('Loading…'))}</div>
 ${group('Traffic', card(row({
 key: 'hunter-id', tile: icon('user'), name: 'Hunter ID', chips: cfg.bb_hunter_id ? chip(escValue(cfg.bb_hunter_id), 'ok') : chip('Not set'),
 about: 'Sent as <code>X-Bug-Bounty-Hunter</code> with every scan request, so that a program knows who tests.',
 edit: fields(field({ id: 'bb-hunter-id-input', label: 'Your name at the platforms', hint: cfg.bb_hunter_id || 'e.g. your HackerOne handle' })) + actions(saveButton('saveBBHunterID()')),
 })))}
 ${group('Proxies', `<div id="proxy-pool-panel">${card(note('Loading…'))}</div>`, { act: button('Add proxy', 'showProxyForm()'), about: 'SOCKS5 or HTTP. Checked every 5 minutes; Discord gets a message when none is left.' })}
 ${group('Scan Nodes', scanNodesSection(), { act: button('Add node', 'showScanNodeForm()'), about: 'Other servers that run your scans. While one is on, every scan runs there and none on this server. AutoAi runs are not affected. A full scan needs about 1 GB of memory and half a processor core: give a small server one.' })}`)}

 ${section('hunts', 'AutoAi', about('What every AutoAi run may use, and the settings of the AutoAi engine.'), `<div id="hunt-settings">${card(note('Loading…'))}</div>
 ${group('AutoAi engine', card(huntRows()))}`)}

 ${section('notifications', 'Notifications', about('What AutoAR posts on Discord, and where. These switches do not change the bell in the app: it has every message, and the news of a report for the people on it (their names are in Users).'), `<div id="discord-settings">${card(note('Loading…'))}</div>`)}

 ${adminOnly(section('users', 'Users', '<p class="st-about" id="settings-me-label"></p>', `
 <div id="settings-users-manager">${card(note('Loading…'))}</div>
 ${group('My password', card(row({
 key: 'password', tile: icon('key'), name: 'Password', about: 'Changing it signs out your other sessions.', open: 'Change',
 edit: fields(
 field({ id: 'chpw-old', label: 'Current password', type: 'password', auto: 'current-password' }),
 field({ id: 'chpw-new', label: 'New password, at least 8 characters', type: 'password', auto: 'new-password' }))
 + actions(saveButton('changeMyPassword()')),
 })))}
 ${group('Activity', `<div id="settings-audit-log">${card(note('Loading…'))}</div>`)}`, editButton('newuser', 'Add user')))}

 ${reportTemplatesSection}
 </div>
 </div>`);

 wireEditors(el);
 // The section that was open last, or the one Google sent the browser back to.
 settingsTab(window.state._settingsTab || (gmailBack ? 'integrations' : 'platforms'));
 // What comes with requests of its own is filled in when it is there.
 loadSettingsAccounts();
 loadProxyPool();
 if (window.DiscordSettings) window.DiscordSettings.load();
 if (window.ServerSettings) window.ServerSettings.load();
 loadGmail();
 window.renderReportTemplates();
 loadAIProviders();
 loadScanNodes();
 loadHealthPanel();
 if (!isAdmin()) return;
 if (window.BackupUI) window.BackupUI.renderCard('backup-card');
 loadMCPStatus();
 loadUsersPanel();
 loadAuditLog();
 }

 // ── Accounts at the platforms ─────────────────────────────────────────────
 // Lets the user store several credentials per platform. Every enabled account
 // is queried when fetching programs/scope (see accounts.For on the server) and
 // the results are merged — so one dashboard pulls from all your accounts.
 const ACCT_PLATFORMS = [
 { id: 'h1', name: 'HackerOne', fields: ['username', 'token', 'email', 'password', 'totp_secret'],
 labels: { token: 'API token' },
 help: 'The API token reads programs and reports. The web session is optional: only credential discovery and claims use it. HackerOne’s sign-in sits behind a Cloudflare challenge, so paste the session by hand; the stored 2FA secret gives you the code (2FA code button).' },
 { id: 'bc', name: 'Bugcrowd', fields: ['token', 'email', 'password', 'totp_secret'],
 labels: { token: 'API token' },
 help: 'Paste a Hacker API token from Bugcrowd (Settings, API tokens; permissions “Read engagement list” and “Read submissions”, the whole “Token id:secret” value). Programs, scope and your reports are read through the Bugcrowd API with it, and nothing signs in: email and password can stay empty. Without a token, email, password and the 2FA secret sign in to the website instead, and a pasted _bugcrowd_session cookie also works, but then your reports are not read.' },
 { id: 'it', name: 'Intigriti', fields: ['token'] },
 { id: 'ywh', name: 'YesWeHack', fields: ['token', 'email', 'password', 'totp_secret'],
 labels: { token: 'Token (optional)' },
 help: 'With email, password (and the 2FA secret if 2FA is on) AutoAR refreshes the short-lived JWT automatically. Leave Token blank to use email and password.' },
 { id: 'bizone', name: 'BI.ZONE', fields: ['token'],
 labels: { token: 'Session cookie (the sessionid value)' },
 help: 'BI.ZONE has no public API. Sign in at bugbounty.bi.zone, copy the sessionid cookie’s value from your browser, and paste it here. Re-paste when it expires.' },
 { id: 'sa', name: 'bugbounty.sa', fields: ['email', 'password', 'totp_secret'],
 help: 'Your portal login, kept here so it is with your other accounts. Nothing is fetched with it: the programs are added through the ASM MCP programs tool.' },
 { id: 'cantina', name: 'Cantina', fields: ['token'],
 labels: { token: 'API key (Bearer)' },
 help: 'Paste a Cantina API key (cantina.xyz → Settings → API keys). AutoAR reads the findings you submitted in each contest/bounty you review, with their status and reward. Cantina has no program-list API, so only that uses this key.' },
    { id: 'jb', name: 'JetBrains', fields: ['token'],
      labels: { token: 'YouTrack token' },
      help: 'JetBrains takes reports in YouTrack (youtrack.jetbrains.com). There, open your profile, Account Security, Tokens, make a token with the scope YouTrack, and paste it here. Every issue this account reported is read every 15 minutes; a new state or a new comment is a notification. Nothing is written there. Add one entry for each of your accounts.' },
 ];
 const ACCT_FIELD_LABELS = {
 username: 'Username', token: 'Token', email: 'Email', password: 'Password',
 totp_secret: '2FA secret (optional)',
 };
 const ACCT_SECRETS = ['password', 'token', 'totp_secret'];

 function acctFieldLabel(p, f) {
 return (p.labels && p.labels[f]) || ACCT_FIELD_LABELS[f] || (f.charAt(0).toUpperCase() + f.slice(1));
 }

 // The second line of an account row: who it is and how it authenticates.
 function acctSubline(a) {
 const parts = [];
 if (a.username) parts.push(escValue(a.username));
 if (a.email) parts.push(escValue(a.email));
 const bcAPI = a.platform === 'bc' && a.token_kind === 'api';
 const tokenWord = a.platform !== 'bc' ? 'token ' : (bcAPI ? 'API token ' : 'session ');
 parts.push(a.token_set ? tokenWord + escValue(a.token_mask || '••••') : (a.platform === 'bc' ? 'no API token' : 'no token'));
 if (a.password_set && !bcAPI && (a.platform === 'bc' || a.platform === 'ywh')) parts.push(a.totp_set ? 'auto sign-in · 2FA' : 'auto sign-in');
 else if (a.platform === 'h1' && a.totp_set) parts.push('2FA code ready');
 const share = acctMoneyShare(a);
 if (a.platform === 'ywh' && share !== 100) parts.push(share === 0 ? 'not counted in Money' : `Money ${share}%`);
 return parts.join(' · ');
 }

 // acctMoneyShare is the percentage of an account's bounties counted in Money
 // (100 own, 50 shared, 0 someone else's). Older servers omit it: treat as 100.
 function acctMoneyShare(a) {
 const n = Number(a && a.money_share);
 return Number.isFinite(n) ? Math.min(100, Math.max(0, Math.round(n))) : 100;
 }

 // Money share picker for YesWeHack rows (the only multi-account Money source).
 function acctMoneyShareControl(a) {
 if (a.platform !== 'ywh') return '';
 const share = acctMoneyShare(a);
 const presets = [100, 75, 50, 25, 0];
 if (!presets.includes(share)) presets.push(share);
 const opts = presets.sort((x, y) => y - x)
 .map((v) => `<option value="${v}"${v === share ? ' selected' : ''}>${v === 0 ? 'Money 0% (not mine)' : `Money ${v}%`}</option>`)
 .join('');
 return `<div class="st-field"><label for="acct-share-${a.id}">Your share of its bounties</label><div class="st-in"><select id="acct-share-${a.id}" onchange="window.SettingsPage.setAccountMoneyShare(${a.id}, this.value, this)">${opts}</select></div></div>`;
 }

 // HackerOne web session, in the editor of each HackerOne account that is on. The
 // session is optional: only credential discovery and claims use it, the API token
 // does everything else.
 function h1SessionStrip(a, s) {
 const sess = s || {};
 const has = !!sess.has_session;
 const expired = has && sess.status === 'expired';
 const state = has ? (expired ? ['expired', 'Expired'] : ['active', 'Active']) : ['none', 'Not set'];
 const notes = [];
 if (!has) notes.push('optional, only credential claims use it');
 else {
 if (sess.updated_at && window.UIHelpers && window.UIHelpers.timeAgo) notes.push(`checked ${escValue(window.UIHelpers.timeAgo(sess.updated_at * 1000))}`);
 if (sess.effective_cred_email) notes.push(`claims use ${escValue(sess.effective_cred_email)}`);
 }
 const id = Number(a.id);
 const accountEmail = a.email ? escValue(a.email) : 'the account email';
 return `
 <div class="acct-session">
 <span class="acct-session-name">Web session</span>
 <span class="acct-session-state ${state[0]}">${state[1]}</span>
 <span class="acct-session-note">${notes.join(' · ')}</span>
 <button type="button" class="btn btn-ghost btn-sm" data-h1s-edit="${id}" aria-controls="h1sform-${id}">${has ? 'Update' : 'Add session'}</button>
 ${has ? `<button type="button" class="btn btn-ghost btn-sm" data-h1s-clear="${id}">Clear</button>` : ''}
 <div class="acct-session-form" id="h1sform-${id}" hidden>
 <textarea data-h1s-cookie rows="2" class="form-control premium-input" aria-label="HackerOne session" placeholder="Paste “Copy as cURL” of any hackerone.com/graphql request (or just the __Host-session value)"></textarea>
 <input data-h1s-csrf class="form-control premium-input" aria-label="x-csrf-token" placeholder="x-csrf-token (not needed with a full cURL paste)">
 <input data-h1s-email class="form-control premium-input" aria-label="Claims email" value="${escValue(sess.cred_email || '')}" placeholder="Claims email (optional, defaults to ${accountEmail})">
 <button type="button" class="btn btn-primary btn-sm" data-h1s-save="${id}">Save session</button>
 </div>
 </div>`;
 }

 // A fetch that never reached the server (offline, connection dropped) rejects
 // with a TypeError whose text is browser-specific ("Load failed" in Safari);
 // say plainly that nothing was saved.
 function saveErrorMessage(e) {
 if (e && e.name === 'TypeError') return 'Could not reach ASM, so nothing was saved. Check the connection and try again.';
 return (e && e.message) || String(e);
 }

 // One delegated handler for the session controls, on the persistent accounts
 // container (row re-renders replace its children, not the container).
 function wireH1SessionsOnce(host) {
 if (!host || host._h1sWired) return;
 host._h1sWired = true;
 host.addEventListener('click', async (e) => {
 const ed = e.target.closest('[data-h1s-edit]');
 if (ed) {
 const f = document.getElementById('h1sform-' + ed.getAttribute('data-h1s-edit'));
 if (f) { f.hidden = !f.hidden; ed.setAttribute('aria-expanded', String(!f.hidden)); }
 return;
 }
 const sv = e.target.closest('[data-h1s-save]');
 if (sv) {
 const id = Number(sv.getAttribute('data-h1s-save'));
 const f = document.getElementById('h1sform-' + id);
 const cookie = f.querySelector('[data-h1s-cookie]').value.trim();
 const csrf = f.querySelector('[data-h1s-csrf]').value.trim();
 const email = f.querySelector('[data-h1s-email]').value.trim();
 // A full "Copy as cURL" paste carries the csrf header, so the server can read
 // both from the cookie box — only require the csrf field when it can't.
 if (!cookie) { window.showToast('error', 'Missing session', 'Paste the session cookie, or the whole "Copy as cURL" of a graphql request.'); return; }
 if (!csrf && !/x-csrf-token/i.test(cookie)) { window.showToast('error', 'Missing CSRF token', 'Add the x-csrf-token, or paste the full "Copy as cURL" which includes it.'); return; }
 sv.disabled = true; sv.textContent = 'Saving…';
 try {
 await window.apiPost('/api/credentials/h1-session', { account_id: id, session_cookie: cookie, csrf_token: csrf, cred_email: email });
 window.showToast('success', 'Session saved', 'Used for credential discovery and claims.');
 await loadSettingsAccounts();
 } catch (err) {
 window.showToast('error', 'Save failed', saveErrorMessage(err));
 sv.disabled = false; sv.textContent = 'Save session';
 }
 return;
 }
 const cl = e.target.closest('[data-h1s-clear]');
 if (cl) {
 const ask = 'Clear this web session? Credential claims for this account stop until you add a new one.';
 const ok = window.uiConfirm ? await window.uiConfirm(ask) : window.confirm(ask);
 if (!ok) return;
 try {
 await window.apiPost('/api/credentials/h1-session/delete', { account_id: Number(cl.getAttribute('data-h1s-clear')) });
 await loadSettingsAccounts();
 } catch (err) { window.showToast('error', 'Clear failed', saveErrorMessage(err)); }
 }
 });
 }

 async function loadSettingsAccounts() {
 const host = document.getElementById('settings-accounts-manager');
 if (!host) return;
 wireH1SessionsOnce(host);
 let accts = [];
 // Sessions are a best-effort extra: the account list renders without them.
 const sessionsReq = window.apiFetch('/api/credentials/h1-sessions').catch(() => null);
 try {
 const data = await window.apiFetch('/api/accounts'); // "" platform = all
 accts = data.accounts || [];
 } catch (e) {
 host.innerHTML = card(note(`Failed to load accounts: ${escValue(e.message || String(e))}`));
 return;
 }
 const sessions = {};
 const sd = await sessionsReq;
 for (const row of (sd && sd.sessions) || []) sessions[row.account_id] = row;
 window.state._h1Sessions = sessions;
 window.state._accounts = accts;
 renderSettingsAccounts(host, accts);
 }

 // Status-tag presentation for a credential-validity state.
 function acctStatusMeta(status) {
 switch (status) {
 case 'valid': return { cls: 'ok', label: 'Valid' };
 case 'invalid': return { cls: 'bad', label: 'Invalid' };
 case 'blocked': return { cls: 'warn', label: 'Blocked' };
 case 'checking': return { cls: '', label: 'Checking…' };
 case 'error': return { cls: 'warn', label: 'Error' };
 case 'unsupported': return { cls: '', label: 'N/A' };
 default: return { cls: '', label: 'Untested' };
 }
 }

 // ── Copy-to-clipboard for stored secrets ────────────────────────────────
 // Clipboard API requires a secure context (https / localhost); fall back to
 // a hidden textarea + execCommand so plain-HTTP dashboard access still works.
 function copyToClipboard(text) {
 if (navigator.clipboard && window.isSecureContext) return navigator.clipboard.writeText(text);
 return new Promise((resolve, reject) => {
 const ta = document.createElement('textarea');
 ta.value = text;
 ta.style.position = 'fixed';
 ta.style.opacity = '0';
 document.body.appendChild(ta);
 ta.select();
 try { document.execCommand('copy') ? resolve() : reject(new Error('copy blocked')); }
 catch (e) { reject(e); } finally { ta.remove(); }
 });
 }

 function flashBtn(btn, label) {
 if (!btn) return;
 const old = btn.textContent;
 btn.textContent = label;
 btn.disabled = true;
 setTimeout(() => { btn.textContent = old; btn.disabled = false; }, 1200);
 }

 // Copy one allowlisted env/DB secret (server gates the key list).
 async function copyEnvSecret(key, btn) {
 try {
 const d = await window.apiFetch('/api/config/reveal?key=' + encodeURIComponent(key));
 if (!d || !d.set) { window.showToast('error', 'Nothing to copy', key + ' is not set.'); return; }
 await copyToClipboard(d.value);
 flashBtn(btn, 'Copied');
 window.showToast('success', 'Copied', key + ' copied to clipboard.');
 } catch (e) {
 window.showToast('error', 'Copy failed', e.message || String(e));
 }
 }

 // Copy one field of a stored platform account (token/password).
 async function copyAccountField(id, field, btn) {
 try {
 const a = await window.apiFetch('/api/accounts/' + id + '/reveal');
 const v = a ? (a[field] || '') : '';
 if (!v) { window.showToast('error', 'Nothing to copy', 'No ' + field.replace('_', ' ') + ' stored.'); return; }
 await copyToClipboard(v);
 flashBtn(btn, 'Copied');
 window.showToast('success', 'Copied', field.replace('_', ' ') + ' copied to clipboard.');
 } catch (e) {
 window.showToast('error', 'Copy failed', e.message || String(e));
 }
 }

 // Generate the current 2FA code from the account's stored TOTP seed and copy it.
 // The seed never leaves the server — only the 6-digit code does. Used for the
 // manual HackerOne sign-in (its login can't be automated past Cloudflare).
 async function copyAccountTOTP(id, btn) {
 try {
 const r = await window.apiFetch('/api/accounts/' + id + '/totp');
 if (!r || !r.code) { window.showToast('error', 'No code', 'Could not generate a 2FA code.'); return; }
 await copyToClipboard(r.code);
 flashBtn(btn, 'Copied');
 window.showToast('success', `Code ${r.code}`, `Copied. It is valid for ${r.expires_in} seconds.`);
 } catch (e) {
 window.showToast('error', '2FA code failed', e.message || String(e));
 }
 }

 function renderSettingsAccounts(host, accts) {
 const byPlatform = {};
 for (const a of accts) (byPlatform[a.platform] = byPlatform[a.platform] || []).push(a);
 const statuses = window.state._acctStatus || {};

 draw(host, ACCT_PLATFORMS.map((p) => `<div class="st-card" data-group>${row({
 key: `acct-${p.id}`, tile: p.id.slice(0, 2).toUpperCase(), name: `<span data-title>${escValue(p.name)}</span>`, open: 'Add account',
 edit: (p.help ? note(escValue(p.help)) : '')
 + fields(field({ id: `acct-${p.id}-label`, label: 'Name', hint: 'e.g. main' }), ...p.fields.map((f) => field({ id: `acct-${p.id}-${f}`, label: acctFieldLabel(p, f), secret: ACCT_SECRETS.includes(f) })))
 + actions(saveButton(`addAccount('${p.id}')`)),
 })}${(byPlatform[p.id] || []).map((a) => accountRow(p, a, statuses[a.id])).join('')}</div>`).join(''));

 // Auto-test any account we haven't checked yet this session (first load and
 // newly-added accounts). Already-checked accounts keep their cached tag so a
 // re-render (toggle/add) doesn't re-hit the platforms.
 const untested = accts.map((a) => a.id).filter((id) => !statuses[id]);
 untested.forEach((id) => checkAccount(id));
 }

 // A stored account. The name is its identity on the server, so it cannot be edited; a
 // secret left empty stays as it is.
 function accountRow(p, a, st) {
 const isSet = { token: a.token_set, password: a.password_set, totp_secret: a.totp_set };
 const m = acctStatusMeta(st ? st.status : 'untested');
 const session = p.id === 'h1' && a.enabled ? (window.state._h1Sessions || {})[a.id] || {} : null;
 return row({
 key: `acct-${a.id}`, tile: icon('user'), name: escValue(a.label), about: acctSubline(a),
 chips: `<span class="st-chip ${m.cls}" data-acct="${a.id}" title="${escValue(st ? st.detail : 'Not yet tested')}">${m.label}</span>${a.enabled ? '' : chip('Off')}${session && session.has_session && session.status === 'expired' ? chip('Web session expired', 'warn') : ''}`,
 act: (a.totp_set ? button('2FA code', `copyAccountTOTP(${a.id}, this)`) : '') + button('Test', `checkAccount(${a.id}, true)`),
 end: switchBox(`Use ${escValue(a.label)}`, a.enabled, `toggleAccount(${a.id}, this.checked)`),
 edit: fields(
 ...p.fields.map((f) => field({
 id: `acct-edit-${a.id}-${f}`, label: acctFieldLabel(p, f), secret: ACCT_SECRETS.includes(f), saved: isSet[f], value: ACCT_SECRETS.includes(f) ? '' : a[f] || '',
 copy: isSet[f] && f !== 'totp_secret' ? `copyAccountField(${a.id}, '${f}', this)` : '',
 })),
 isAdmin() ? acctMoneyShareControl(a) : '')
 + actions(saveButton(`saveEditAccount(${a.id})`), button('Delete account', `deleteAccount(${a.id})`, 'btn-ghost is-danger'))
 + (session ? h1SessionStrip(a, session) : ''),
 });
 }

 // force (the Test buttons) retries a Bugcrowd sign-in that failed lately;
 // the automatic check on load doesn't, so a wrong password isn't retried on
 // every visit.
 async function checkAccount(id, force) {
 setAcctStatus(id, 'checking', 'testing…');
 try {
 const r = await window.apiFetch(`/api/accounts/${id}/check${force ? '?force=1' : ''}`);
 setAcctStatus(id, r.status || (r.valid ? 'valid' : 'invalid'), r.detail || '');
 if (r.refreshed) await loadSettingsAccounts(); // a new session was saved
 } catch (e) {
 setAcctStatus(id, 'error', e.message || String(e));
 }
 }

 function setAcctStatus(id, status, detail) {
 window.state._acctStatus = window.state._acctStatus || {};
 window.state._acctStatus[id] = { status, detail: detail || '' };
 const el = document.querySelector(`[data-acct="${id}"]`);
 if (el) {
 const m = acctStatusMeta(status);
 el.className = `st-chip ${m.cls}`;
 el.textContent = m.label;
 el.title = detail || '';
 }
 }

 async function checkAllAccounts() {
 const ids = (window.state._accounts || []).map((a) => a.id);
 await Promise.all(ids.map((id) => checkAccount(id, true)));
 }

 async function addAccount(platformId) {
 const p = ACCT_PLATFORMS.find((x) => x.id === platformId);
 if (!p) return;
 const label = (document.getElementById(`acct-${platformId}-label`)?.value || '').trim();
 if (!label) { window.showToast('warning', 'Label required', 'Give the account a label (e.g. main, alt).'); return; }
 const body = { platform: platformId, label, enabled: true };
 for (const f of p.fields) body[f] = (document.getElementById(`acct-${platformId}-${f}`)?.value || '').trim();
 try {
 await window.apiPost('/api/accounts', body);
 saved(`acct-${platformId}-label`);
 window.showToast('success', 'Account added', `${label} saved. Its programs load in the background.`);
 await loadSettingsAccounts();
 } catch (e) {
 window.showToast('error', 'Add failed', saveErrorMessage(e));
 }
 }

 async function saveEditAccount(id) {
 const a = (window.state._accounts || []).find((x) => x.id === id);
 if (!a) return;
 const p = ACCT_PLATFORMS.find((x) => x.id === a.platform);
 if (!p) return;
 // Keep the label (identity); submit updated fields. Blank secrets are preserved
 // server-side, so only non-empty values overwrite what's stored.
 const body = { platform: a.platform, label: a.label, enabled: a.enabled };
 for (const f of p.fields) body[f] = (document.getElementById(`acct-edit-${id}-${f}`)?.value || '').trim();
 try {
 await window.apiPost('/api/accounts', body);
 saved(`acct-edit-${id}-${p.fields[0]}`);
 window.showToast('success', 'Account updated', `${a.label} saved.`);
 // Drop the cached test status so the edited credential re-tests on reload.
 if (window.state._acctStatus) delete window.state._acctStatus[id];
 await loadSettingsAccounts();
 } catch (e) {
 window.showToast('error', 'Update failed', e.message);
 }
 }

 async function toggleAccount(id, enabled) {
 try {
 await window.apiPost(`/api/accounts/${id}/toggle`, { enabled });
 await loadSettingsAccounts();
 } catch (e) {
 window.showToast('error', 'Toggle failed', e.message);
 await loadSettingsAccounts(); // the switch shows what is saved
 }
 }

 async function setAccountMoneyShare(id, value, el) {
 const share = Math.min(100, Math.max(0, parseInt(value, 10)));
 if (Number.isNaN(share)) return;
 if (el) el.disabled = true;
 // It saves at once: the redraw shows what the server has, not what was picked.
 typed.delete(`acct-share-${id}`);
 try {
 await window.apiPost(`/api/accounts/${id}/money-share`, { money_share: share });
 window.showToast('success', 'Money share saved', share === 0
 ? 'This account is no longer counted in Money. The ledger follows with the next daily sync.'
 : `${share}% of this account's bounties count in Money. The ledger follows with the next daily sync.`);
 await loadSettingsAccounts();
 } catch (e) {
 window.showToast('error', 'Money share failed', e.message);
 // Re-render from the server so the picker never shows an unsaved share.
 await loadSettingsAccounts();
 }
 }

 async function deleteAccount(id) {
 if (!await window.uiConfirm('Delete this account?')) return;
 try {
 await window.apiDelete(`/api/accounts/${id}`);
 window.showToast('success', 'Deleted', 'Account removed.');
 await loadSettingsAccounts();
 } catch (e) {
 window.showToast('error', 'Delete failed', e.message);
 }
 }

 // Show only the section that was chosen, and mark it in the list.
 // The sections that members do not have.
 const CLOSED_TABS = ['keys', 'users', 'mcp'];
 const isAdmin = () => !!(window.state._me && window.state._me.role === 'admin');

 function settingsTab(id) {
 const root = document.getElementById('settings-container');
 if (CLOSED_TABS.includes(id) && !isAdmin()) id = 'platforms'; // a link to one that members do not have
 window.state._settingsTab = id;
 if (!root) return;
 // Picking a section ends a search: what it hid comes back.
 const search = root.querySelector('#settings-search');
 if (search) search.value = '';
 const empty = root.querySelector('#settings-search-empty');
 if (empty) empty.hidden = true;
 root.querySelectorAll('.st-miss').forEach((r) => r.classList.remove('st-miss'));
 root.querySelectorAll('.settings-tab').forEach((b) => {
 const on = b.dataset.tab === id;
 b.classList.toggle('active', on);
 b.setAttribute('aria-selected', String(on));
 // On a phone the list is a line that scrolls.
 if (on && b.parentElement.scrollWidth > b.parentElement.clientWidth) b.parentElement.scrollLeft = b.offsetLeft - 40;
 });
 root.querySelectorAll('.settings-section[data-tab]').forEach((s) => { s.style.display = s.dataset.tab === id ? '' : 'none'; });
 }

 // Search goes through every section at once: one knows the name of a setting ("mute",
 // "backup"), not where it is. A title that matches shows all that is under it.
 function settingsSearch(raw) {
 const root = document.getElementById('settings-container');
 if (!root) return;
 const q = (raw || '').trim().toLowerCase();
 if (!q) { settingsTab(window.state._settingsTab || 'platforms'); return; }
 const has = (el) => !!el && el.textContent.toLowerCase().includes(q);
 const named = (el) => { const g = el.closest('[data-group]'); return !!g && has(g.querySelector('[data-title]')); };
 const rows = '.st-item:not(.st-below .st-item), [data-row]'; // what belongs to a row is shown with it
 let hits = 0;
 root.querySelectorAll('.settings-tab').forEach((b) => b.classList.remove('active'));
 root.querySelectorAll('.settings-section[data-tab]').forEach((sec) => {
 const all = has(sec.querySelector('.view-title'));
 let found = all;
 sec.querySelectorAll(rows).forEach((r) => {
 const show = all || has(r) || named(r);
 r.classList.toggle('st-miss', !show);
 found = found || show;
 });
 sec.querySelectorAll('[data-group], .st-card').forEach((g) => { // none stays without a row
 const show = all || named(g) || (g.querySelector(rows) ? Array.from(g.querySelectorAll(rows)).some((r) => !r.classList.contains('st-miss')) : has(g));
 g.classList.toggle('st-miss', !show);
 const head = show && g.querySelector('.st-item [data-title]'); // an account needs the name of its platform
 if (head) head.closest('.st-item').classList.remove('st-miss');
 found = found || show;
 });
 sec.style.display = found ? '' : 'none';
 if (found) hits++;
 });
 const empty = root.querySelector('#settings-search-empty');
 if (empty) {
 empty.hidden = hits > 0;
 empty.textContent = hits > 0 ? '' : `No setting matches “${raw.trim()}”.`;
 }
 }

 // ── System health (Settings ▸ System) ─────────────────────────────────────
 function fmtUptimeShort(secs) {
 const s = Math.max(0, Number(secs) || 0);
 const d = Math.floor(s / 86400);
 const h = Math.floor((s % 86400) / 3600);
 const m = Math.floor((s % 3600) / 60);
 if (d > 0) return `${d}d ${h}h`;
 if (h > 0) return `${h}h ${m}m`;
 return `${m}m`;
 }

 async function loadHealthPanel() {
 const host = document.getElementById('settings-health-panel');
 if (!host) return;
 const cfg = window.state.config || {};
 let h = {}, problem = '';
 try {
 h = await window.apiFetch('/api/health/detailed') || {};
 } catch (e) {
 problem = `Health check unavailable: ${(e && e.message) || String(e)}`;
 }
 const state = String(h.status || 'unknown');
 const warns = Array.isArray(h.warnings) ? h.warnings : [];
 const free = Number(h.disk_free_gb || 0), total = Number(h.disk_total_gb || 0), memory = Number(h.memory_used_pct || 0);
 const fact = (label, value, bad) => `<div class="st-fact" data-row><span>${label}</span><b${bad ? ' class="is-bad"' : ''}>${escValue(value || '—')}</b></div>`;
 host.innerHTML = card(row({
 key: 'health', tile: icon('server'), name: 'Server', chips: chip(escValue(state), state === 'healthy' ? 'ok' : state === 'degraded' ? 'warn' : 'bad'),
 about: escValue(problem || warns.join('; ') || 'All checks pass. Discord gets a message when the database, the disk or the memory is in trouble.'),
 act: button('Check again', 'refreshHealth()'),
 }) + `<div class="st-facts">${[
 fact('Database', h.db_connected ? 'connected' : 'unreachable', !h.db_connected),
 fact('Database type', cfg.db_type),
 fact('Disk free', `${free.toFixed(1)}${total ? ` of ${total.toFixed(1)}` : ''} GB`, free < 1),
 fact('Memory used', `${memory.toFixed(1)}%`, memory > 90),
 fact('Uptime', fmtUptimeShort(h.uptime_seconds)),
 fact('Checked', h.checked_at ? new Date(h.checked_at).toLocaleTimeString() : ''),
 fact('Version', h.version || cfg.version),
 fact('Mode', cfg.mode),
 fact('Sign-in', cfg.auth_enabled ? 'required' : 'off, open to everyone', !cfg.auth_enabled),
 fact('API', window.location.origin + '/api'),
 fact('Health address', window.location.origin + '/health'),
 ].join('')}</div>`);
 }

 function refreshHealth() { loadHealthPanel(); }

 // ── AI providers ──────────────────────────────────────────────────────────
 // Rendered from GET /api/ai/providers. Exactly one provider is
 // active (DeepSeek by default); each provider has a masked key and a model.
 // Handlers are bound via data-* attributes, never interpolated into onclick.
 const AI_MODEL_FIELD = { deepseek: 'deepseek_model', opencode: 'opencode_model', 'opencode-go': 'opencode_go_model', commandcode: 'commandcode_model', openscale: 'openscale_model', vercel: 'vercel_model', '100millionseek': 'millionseek_model', openrouter: 'openrouter_model', zai: 'zai_model', gemini: 'gemini_model', anthropic: 'anthropic_model', claudecode: 'claude_code_model' };

 async function loadAIProviders() {
 const host = document.getElementById('ai-providers-panel');
 if (!host) return;
 try {
 const data = await window.apiFetch('/api/ai/providers');
 renderAIProviders(host, data || {});
 renderHuntModels(host, data || {});
 } catch (e) {
 host.innerHTML = card(note(`Could not load AI providers: ${escValue(e.message || String(e))}`));
 }
 }

 // Why hunts leave a provider alone, with what the provider said.
 const OUTAGES = { credit: 'no credit', key: 'key refused', limit: 'limit reached', down: 'not answering' };
 function outageTag(p) {
 const o = p.hunt_outage;
 if (!o) return '';
 const next = new Date(o.until) > new Date() ? `at ${new Date(o.until).toLocaleString()}` : 'with the next call';
 return `<span class="st-chip bad" id="ai-out-${escValue(p.id)}" title="${escValue(`${o.reason}. AutoAi runs try it again ${next}, or at once after a successful Test.`)}">${OUTAGES[o.kind] || OUTAGES.down}</span>`;
 }

 // What is left at a provider, for each key. It comes after the list, so a slow provider holds up
 // nothing; what was read last stays on the page until then.
 const quotaShown = new Map();
 async function loadQuota(id, fresh) {
 let html;
 try {
 html = quotaHTML(await window.apiFetch(`/api/ai/quota?provider=${encodeURIComponent(id)}&tz=${new Date().getTimezoneOffset()}${fresh ? '&refresh=1' : ''}`));
 } catch (e) {
 html = `<div class="is-bad">Quota not read: ${escValue(e.message || String(e))}</div>`;
 }
 quotaShown.set(id, html);
 const box = document.getElementById(`ai-quota-${id}`);
 if (box) box.innerHTML = html;
 }

 // One line for each key: a circle for a limit, the amount for a balance. What they are is in
 // the hint, which a touch opens too.
 function quotaHTML(q) {
 const keys = (q && q.keys) || [];
 return keys.map((k) => `<div class="ai-line">${keys.length > 1 ? keyName(k) : ''}${(k.parts || []).map((part) => quotaPart(part, k)).join('')}${k.parts ? '' : quotaMissing(q, k)}</div>`).join('');
 }

 // hinted is something small with a hint of several lines.
 const hinted = (cls, lines, html) => {
 const text = lines.filter(Boolean);
 return `<span class="ai-hint ${cls}" tabindex="0" role="img" aria-label="${escValue(text.join(', '))}" data-hint="${escValue(text.join('\n'))}">${html}</span>`;
 };

 function keyName(k) {
 const rest = k.rest && `${OUTAGES[k.rest.kind] || OUTAGES.down} until ${new Date(k.rest.until).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}`;
 return hinted(`ai-who${rest ? ' is-low' : k.in_use ? ' is-used' : ''}`, [`Key ${Number(k.n)}`, rest || (k.in_use ? 'In use now' : 'Next when the one in use fails')], escValue(k.mask));
 }

 function quotaPart(q, k) {
 const when = q.resets_at * 1000 > Date.now() ? `Resets ${window.AIUsagePage.resets(q.resets_at)}` : '';
 const old = Date.now() / 1000 - k.at > 300 ? `As of ${new Date(k.at * 1000).toLocaleString([], { weekday: 'short', hour: '2-digit', minute: '2-digit' })}` : '';
 const plan = k.plan ? `Plan ${k.plan}` : '';
 if (q.used === undefined) return hinted(`ai-sum${q.out ? ' is-out' : ''}`, [q.name, q.text, q.note, plan, old], escValue(String(q.text).replace(/ left$/, '')));
 const used = Math.min(100, Math.max(0, Number(q.used) || 0));
 return hinted(`ai-ring${q.out ? ' is-out' : used >= 80 ? ' is-low' : ''}`, [q.name, `${Math.round(used)}% used`, q.text, when, plan, old],
 `<i><svg viewBox="0 0 36 36" aria-hidden="true"><circle cx="18" cy="18" r="15.9155"/><circle cx="18" cy="18" r="15.9155" stroke-dasharray="${used} 100"/></svg>${Math.round(used)}</i>`);
 }

 function quotaMissing(q, k) {
 if (k.waiting) return hinted('ai-ring is-none', ['Quota comes with the next answer', 'Test asks for one'], '–');
 if (!k.none) return hinted('ai-ring is-none is-out', ['Quota not read', k.error || 'No answer'], '!');
 const t = q.today || {}, page = window.AIUsagePage;
 const used = t.calls ? `${Number(t.calls)} call${t.calls === 1 ? '' : 's'}, ${page.compact(t.prompt_tokens + t.completion_tokens)} tokens${t.cost_usd ? `, ${page.usd(t.cost_usd)}` : ''}` : 'nothing';
 return hinted('ai-ring is-none', ['It does not tell what is left', `AutoAR used today: ${used}`], '–');
 }

 // ── The keys and the plans for Claude: everybody can add their own, each with a label ──
 const CLAUDE = {
 anthropic: { path: '/api/anthropic-keys', rows: 'keys', field: 'key', one: 'key', label: 'API key', hint: 'sk-ant-…' },
 claudecode: { path: '/api/claude-plans', rows: 'plans', field: 'token', one: 'plan', label: 'Token', hint: 'From: claude setup-token' },
 };
 const claudeRows = {}; // what was read last, by provider

 function claudeAccounts(p) {
 const id = p.id, t = CLAUDE[id];
 const main = id === 'claudecode' && (p.keys || []).length; // saved before there was a list, and used first
 return `<div class="st-list ai-accounts" id="ai-accounts-${id}">${claudeList(id)}</div>
 ${fields(
 field({ id: `ai-label-${id}`, label: 'Label', hint: id === 'claudecode' ? 'e.g. My plan' : 'e.g. My credits' }),
 field({ id: `ai-key-${id}`, label: `${t.label} · ${link(escValue(p.key_url), `get ${t.field}`)}`, type: 'password', hint: t.hint,
 after: button(`Add ${t.one}`, `addClaudeAccount('${id}', this)`, 'btn-primary') }))}
 ${main ? fields(field({ id: 'ai-key-main', label: 'Main token', type: 'password', hint: 'Saved, type to replace', after: button('Save', 'saveMainToken(this)', 'btn-primary') }))
 + note('Claude is asked with the main token. The plans in the list are used when there is none.') : ''}
 ${id === 'anthropic' ? aiKeyList(p) : ''}`;
 }

 function claudeList(id) {
 const rows = claudeRows[id], t = CLAUDE[id];
 if (!rows) return note('Loading…');
 if (!rows.length) return note(`No ${t.one} in the list yet.`);
 return rows.map((a) => listRow(a.label, (a.owner ? chip(escValue(a.owner)) : '') + chip(a.enabled ? 'On' : 'Off', a.enabled ? 'ok' : ''), lastUsed(a.last_used_at), [
 [a.enabled ? 'Turn off' : 'Turn on', `switchClaudeAccount('${id}', ${Number(a.id)}, ${!a.enabled})`],
 ['Remove', `removeClaudeAccount('${id}', ${Number(a.id)})`, 'btn-ghost is-danger']])).join('');
 }

 async function loadClaudeAccounts(id) {
 const box = document.getElementById(`ai-accounts-${id}`);
 if (!box) return;
 try {
 claudeRows[id] = ((await window.apiFetch(CLAUDE[id].path)) || {})[CLAUDE[id].rows] || [];
 box.innerHTML = claudeList(id);
 } catch (e) {
 box.innerHTML = note(`Could not load the list: ${escValue(e.message || String(e))}`);
 }
 }

 async function addClaudeAccount(id, btn) {
 const t = CLAUDE[id];
 const name = document.getElementById(`ai-label-${id}`), secret = document.getElementById(`ai-key-${id}`);
 const label = name.value.trim(), value = secret.value.trim();
 if (!label || !value) { window.showToast('error', 'Missing', `Fill in the label and the ${t.field}.`); return; }
 try {
 await withBusy(btn, 'Adding…', () => window.apiPost(t.path, { label, [t.field]: value }));
 [name, secret].forEach((el) => { typed.delete(el.id); el.value = ''; }); // no key stays in the page
 window.showToast('success', 'Added', `${label} is in the list.`);
 await loadAIProviders();
 } catch (e) {
 window.showToast('error', 'Not added', e.message || String(e));
 }
 }

 async function switchClaudeAccount(id, n, enabled) {
 try {
 await window.apiPost(`${CLAUDE[id].path}/${n}/toggle`, { enabled });
 await loadAIProviders();
 } catch (e) {
 window.showToast('error', 'Not changed', e.message || String(e));
 }
 }

 async function removeClaudeAccount(id, n) {
 const { label } = (claudeRows[id] || []).find((a) => a.id === n) || {};
 if (!await window.uiConfirm(`Remove "${label}"? AutoAR stops using it at once.`, { confirmLabel: 'Remove', danger: true })) return;
 try {
 await window.apiDelete(`${CLAUDE[id].path}/${n}`);
 window.showToast('success', 'Removed', `${label} is no longer used.`);
 await loadAIProviders();
 } catch (e) {
 window.showToast('error', 'Not removed', e.message || String(e));
 }
 }

 async function saveMainToken(btn) {
 const token = document.getElementById('ai-key-main').value.trim();
 if (!token) { window.showToast('error', 'Empty token', 'Paste the token before saving.'); return; }
 try {
 await withBusy(btn, 'Saving…', async () => {
 await saveAISetting({ claude_code_token: token });
 typed.delete('ai-key-main');
 });
 document.getElementById('ai-key-main').value = '';
 window.showToast('success', 'Saved', 'The main token is replaced.');
 } catch (e) {
 window.showToast('error', 'Save failed', e.message || String(e));
 }
 }

 // The saved keys of a provider: which one is in use, and why another one rests.
 function aiKeyList(p) {
 const keys = Array.isArray(p.keys) ? p.keys : [];
 if (!keys.length) return '';
 const many = keys.length > 1;
 return `<div class="ai-keys">${keys.map((k) => {
 const until = k.rest && new Date(k.rest.until).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
 const state = k.rest ? `${OUTAGES[k.rest.kind] || OUTAGES.down} until ${until}` : (many && k.in_use ? 'in use' : '');
 return `<span class="ai-key${k.rest ? ' is-resting' : ''}"${k.rest ? ` title="${escValue(k.rest.reason)}"` : ''}>${many ? `${Number(k.n)}. ` : ''}${escValue(k.mask)}${state ? ` <em>${escValue(state)}</em>` : ''}<button type="button" title="Remove this key" aria-label="Remove key ${Number(k.n)} of ${escValue(p.name)}" data-ai-remove-key="${escValue(p.id)}" data-n="${Number(k.n)}" data-mask="${escValue(k.mask)}">×</button></span>`;
 }).join('')}</div>`;
 }

 function renderAIProviders(host, data) {
 const list = Array.isArray(data.providers) ? data.providers : [];
 // Admin-only providers (Claude Code on the admin's own plan) serve only AI
 // calls an admin starts, so they are never offered as active or fallback.
 const shared = list.filter((p) => !p.admin_only);
 const free = list.find((p) => p.free);
 const options = shared.map((p) => `<option value="${escValue(p.id)}" ${p.active ? 'selected' : ''}>${escValue(p.name)}${p.key_set ? '' : ' (no key)'}</option>`).join('');
 const fallbackIds = String(data.fallback || '').split(',').filter(Boolean);
 const nameOf = (id) => (list.find((p) => p.id === id) || { name: id }).name;

 const only = !!data.only_active;
 const activeName = escValue(nameOf(data.active));
 const inChain = (p) => `${p.active ? chip(only ? 'only this one' : 'active', 'ok') : ''} ${p.fallback ? chip(`fallback ${fallbackIds.indexOf(p.id) + 1}`) : ''}`;
 const rows = list.filter((p) => !p.free).map((p) => {
 const id = escValue(p.id);
 const whose = 'For AI that an admin starts. Members, MCP and background jobs use the other providers.';
 const team = CLAUDE[p.id]; // everybody adds their own to these two
 const add = `<button class="ai-add" type="button" title="${team ? `Add a ${team.one}` : p.key_set ? 'Add another API key' : 'Add an API key'}" aria-label="Add a key of ${escValue(p.name)}" data-ai-add="${id}">+</button>`;
 return row({
 key: `ai-${id}`, tile: escValue(p.name.slice(0, 1)), name: escValue(p.name),
 chips: [
 inChain(p),
 p.admin_only ? `<span class="st-chip" title="${whose}">admin only</span>` : '',
 p.key_set ? '' : chip('no key'),
 p.moat ? chip('MOAT') : '',
 outageTag(p),
 ].join(' '),
 about: escValue(p.model),
 act: `<div class="ai-quota" id="ai-quota-${id}">${p.key_set ? quotaShown.get(p.id) || '' : ''}</div>${add}<button class="btn btn-ghost btn-sm" type="button" data-ai-test="${id}">Test</button>`,
 edit: (team ? claudeAccounts(p) : '') + fields(
 team ? '' : `<div class="ai-prov-keys">${field({
 id: `ai-key-${id}`, label: `API key${p.key_url ? ` · ${link(escValue(p.key_url), 'get key')}` : ''}`,
 type: 'password', hint: p.key_set ? 'Add another key' : '',
 copy: p.key_env ? copyEnv(p.key_env, p.key_set) : '',
 after: `<button class="btn btn-primary btn-sm" type="button" data-ai-save-key="${id}">Add</button>`,
 })}${aiKeyList(p)}${note('AutoAR changes to the next key when one is refused or at its limit.')}</div>`,
 `<div class="st-field"><label for="ai-model-${id}">Model</label><div class="st-in">
 <input type="text" id="ai-model-${id}" list="ai-models-${id}" value="${escValue(p.model === p.default_model ? '' : p.model)}" placeholder="${escValue(p.default_model)}" autocomplete="off" class="form-control premium-input">
 <datalist id="ai-models-${id}"></datalist>
 ${p.lists_models ? `<button class="btn btn-ghost btn-sm" type="button" title="Load the provider's model list" data-ai-load-models="${id}">List</button>` : ''}
 <button class="btn btn-primary btn-sm" type="button" data-ai-save-model="${id}">Save</button></div></div>`)
 // Only a provider with a MOAT API has the field. The switch has no id: it is saved at once,
 // so it is no text to put back when the page is drawn again.
 + (p.moat === undefined ? '' : `<label class="ai-switch"><input type="checkbox" role="switch" class="st-switch" data-ai-moat="${id}" ${p.moat ? 'checked' : ''}><span>Use the MOAT API<small>Pays from your credits at MOAT prices, never from the plan's allowance.</small></span></label>`),
 });
 }).join('');

 draw(host, `${card(`${row({
 key: 'ai-active', tile: icon('zap'), name: 'Active provider', chips: data.available ? '' : chip('no key', 'warn'), about: 'The AutoAR Agent, reports, CVE Radar and monitor suggestions.',
 act: `<select id="ai-provider-select" aria-label="Active provider">${options}</select>`,
 })}${row({
 key: 'ai-fallback', tile: icon('link'), name: 'Fallback', chips: fallbackIds.length && !only ? '' : chip('Off'), about: only ? 'Not used while only the active provider answers.' : escValue(fallbackIds.map(nameOf).join(', then ')),
 edit: fields(field({ id: 'ai-fallback-input', label: 'Provider IDs in the order to try', value: data.fallback || '', hint: shared.filter((p) => !p.active).map((p) => p.id).slice(0, 2).join(',') }))
 + `<p class="st-note"><span>IDs: ${shared.map((p) => `<code>${escValue(p.id)}</code>`).join(' ')}</span>. Empty: no fallback. One without a key is left out.</p>`
 + actions('<button class="btn btn-primary btn-sm" type="button" data-ai-save-fallback="1">Save</button>'),
 })}${row({
 key: 'ai-only', tile: icon('target'), name: `Use only ${activeName}`, chips: only && !data.active_runs ? chip('AutoAi cannot run', 'warn') : '',
 about: only && !data.active_runs ? `${activeName} cannot run AutoAi's agents. Choose another active provider, or the runs wait.`
 : `Every AI call goes to ${activeName}, those of AutoAi runs and of admins too. No fallback, no Claude plan. When it does not answer, nothing else does.`,
 end: `<input type="checkbox" role="switch" class="st-switch" id="ai-only-active" aria-label="Use only the active provider" ${only ? 'checked' : ''}>`,
 })}${free ? row({
 key: 'ai-free', tile: icon('gem'), name: 'Free models', chips: inChain(free),
 about: free.key_set ? '<span id="ai-free-now">Switches to the next one when a model fails.</span>' : 'Needs a key of OpenCode, Command Code or OpenRouter.',
 act: free.key_set ? '<button class="btn btn-ghost btn-sm" type="button" data-ai-test="free">Test</button>' : '',
 edit: free.key_set ? '<div id="ai-free-list"></div>' : '', open: 'Models',
 }) : ''}`)}
 ${group('Providers', card(rows, 'has-hints'), { act: '<button class="btn btn-ghost btn-sm" type="button" title="Read the quota of every key again" data-ai-quota="1">Refresh</button>' })}`);
 const loadQuotas = (fresh) => Promise.all(list.filter((p) => p.key_set).map((p) => loadQuota(p.id, fresh)));
 loadQuotas();
 Object.keys(CLAUDE).forEach(loadClaudeAccounts);
 if (free && free.key_set) loadFreeModels();
 const again = host.querySelector('[data-ai-quota]');
 if (again) again.addEventListener('click', () => withBusy(again, 'Reading…', () => loadQuotas(true)));

 host.querySelectorAll('[data-ai-add]').forEach((b) => b.addEventListener('click', () => {
 const key = `ai-${b.dataset.aiAdd}`;
 if (!openEditors.has(key)) toggleEditor(key);
 document.getElementById(`${CLAUDE[b.dataset.aiAdd] ? 'ai-label' : 'ai-key'}-${b.dataset.aiAdd}`)?.focus();
 }));
 host.querySelectorAll('[data-ai-save-key]').forEach((b) => b.addEventListener('click', () => saveAIKey(b.dataset.aiSaveKey, b)));
 host.querySelectorAll('[data-ai-remove-key]').forEach((b) => b.addEventListener('click', () => removeAIKey(b.dataset)));
 // A field of one line drops the line breaks of a pasted list and would join its keys.
 host.querySelectorAll('.ai-prov-keys input').forEach((el) => el.addEventListener('paste', (e) => {
 const lines = (e.clipboardData ? e.clipboardData.getData('text') : '').trim().split(/\s*[\r\n]+\s*/);
 if (lines.length < 2) return;
 e.preventDefault();
 el.setRangeText(lines.join(','), el.selectionStart, el.selectionEnd, 'end');
 }));
 host.querySelectorAll('[data-ai-save-model]').forEach((b) => b.addEventListener('click', () => saveAIModel(b.dataset.aiSaveModel, b)));
 host.querySelectorAll('[data-ai-load-models]').forEach((b) => b.addEventListener('click', () => loadAIModels(b.dataset.aiLoadModels, b)));
 host.querySelectorAll('[data-ai-test]').forEach((b) => b.addEventListener('click', () => testAIProvider(b.dataset.aiTest, b)));
 host.querySelectorAll('[data-ai-moat]').forEach((box) => box.addEventListener('change', () => saveMOAT(box)));
 const active = host.querySelector('#ai-provider-select');
 if (active) active.addEventListener('change', () => activateAIProvider(active));
 const sole = host.querySelector('#ai-only-active');
 if (sole) sole.addEventListener('change', () => saveOnlyActive(sole, nameOf(data.active)));
 const fb = host.querySelector('[data-ai-save-fallback]');
 if (fb) fb.addEventListener('click', () => saveAIFallback(fb));
 }

 // The free models of all providers, in the order they are asked. The one in use is green.
 async function loadFreeModels() {
 let html, now = '';
 try {
 const d = await window.apiFetch('/api/ai/free');
 const all = (d && d.models) || [], used = all.filter((m) => d.training || !m.trains);
 const next = used.find((m) => m.in_use);
 now = next ? `Now ${next.model}, then the next one when it fails.` : used.length ? 'All of them are resting.' : 'None that keeps your data private.';
 const names = [...new Set(used.map((m) => m.provider_name))];
 const others = all.length - used.length;
 html = names.map((name) => `<div class="ai-free"><span>${escValue(name)}</span><div class="ai-keys">${used.filter((m) => m.provider_name === name).map(freeTag).join('')}</div></div>`).join('')
 + `<label class="ai-switch"><input type="checkbox" role="switch" class="st-switch" id="ai-free-training" ${d.training ? 'checked' : ''}><span>Also use models that train on what you send${others ? ` <b>${others} more</b>` : ''}<small>Your reports with their requests, tokens and program names become training data.</small></span></label>`;
 } catch (e) {
 html = note(`Could not read the free models: ${escValue(e.message || String(e))}`);
 }
 const box = document.getElementById('ai-free-list'), line = document.getElementById('ai-free-now');
 if (box) box.innerHTML = html;
 if (line && now) line.textContent = now;
 const train = document.getElementById('ai-free-training');
 if (train) train.addEventListener('change', () => saveFreeTraining(train));
 }

 const RESTS = { limit: 'At its limit', credit: 'Not free for this account', key: 'Key refused', gone: 'Retired or not offered to you', refused: 'Refused the task', paid: 'Costs money now', down: 'No answer' };
 function freeTag(m) {
 const until = m.rest && new Date(m.rest.until).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
 const lines = m.rest ? [`${RESTS[m.rest.kind] || RESTS.down}, tried again at ${until}`, m.rest.reason] : [m.in_use ? 'In use now' : 'Ready', m.trains ? 'Trains on what you send' : ''];
 return hinted(`ai-who${m.rest ? ' is-low' : m.in_use ? ' is-used' : ''}`, lines, escValue(m.model));
 }

 async function saveFreeTraining(box) {
 const on = box.checked;
 box.disabled = true;
 try {
 await saveAISetting({ ai_free_training: on });
 window.showToast('success', 'Saved', on ? 'Models that train on what you send are used too.' : 'Only models that do not train on what you send are used.');
 } catch (e) {
 box.checked = !on;
 box.disabled = false;
 window.showToast('error', 'Save failed', e.message || String(e));
 }
 }

 async function saveOnlyActive(box, name) {
 const on = box.checked;
 box.disabled = true;
 try {
 await saveAISetting({ ai_only_active: on });
 window.showToast('success', 'Saved', on ? `Only ${name} answers now, also in the AutoAi runs under way.` : 'The fallback, your Claude plan and the other providers answer again.');
 } catch (e) {
 box.checked = !on;
 box.disabled = false;
 window.showToast('error', 'Save failed', e.message || String(e));
 }
 }

 async function saveMOAT(box) {
 const on = box.checked;
 box.disabled = true;
 try {
 await saveAISetting({ commandcode_moat: on });
 window.showToast('success', 'Saved', on ? 'Paid from your credits at MOAT prices now.' : 'Paid from your plan first again, then from your credits.');
 await loadQuota(box.dataset.aiMoat, true); // the server keeps an answer for a minute, and that one is from before
 } catch (e) {
 box.checked = !on;
 box.disabled = false;
 window.showToast('error', 'Save failed', e.message || String(e));
 }
 }

 // The model of each agent is chosen on the Agents page, next to its prompt.
 const AGENTS_PAGE = '<a href="/hunts/system/agents/" data-hunt-link>Agents page</a>';
 // The plans that hunts may use, and their limit on the Claude plan, appended under the providers.
 // One of these plans runs the agents that are on Automatic, with all of its keys. Those that are
 // on are asked in this order (workerChain in internal/huntllm).
 const HUNT_PLANS = {
 hunt_opencode_go: ['opencode-go', 'OpenCode Go', ` OpenCode made the plan for ${link('https://opencode.ai/docs/console/go', 'coding agents')}, so this is your decision.`],
 hunt_millionseek: ['100millionseek', '100millionseek', ' 100millionseek keeps every request for up to 90 days and may share it as training data, with the passwords, cookies and bugs in it. Its Scale plan takes 40 calls a minute, enough for 5 workers.'],
 hunt_vercel: ['vercel', 'Vercel', ' Make its key with "Restrict to Token Pass only". With any other key your Vercel credits pay once the plan is used up.'],
 hunt_commandcode: ['commandcode', 'Command Code', ''],
 };
 const askedInTurn = (fields) => fields.map((f) => HUNT_PLANS[f][1]).join(', then ').replace(', then ', ' first, then ');
 function renderHuntModels(host, data) {
 const saved = Object.fromEntries((Array.isArray(data.hunt_models) ? data.hunt_models : []).map((m) => [m.field, m]));
 const limit = saved.hunt_planner_max_calls;
 if (!limit) return;
 const usual = (field) => String((saved[field] || {}).model || '');
 const worker = usual('hunt_worker_model');
 const on = Object.keys(HUNT_PLANS).filter((f) => data[f]);
 const part = document.createElement('div');
 part.id = 'ai-hunt-models';
 part.innerHTML = group('AutoAi models', card(`${Object.entries(HUNT_PLANS).map(([field, [id, name, more]]) => {
 const p = (data.providers || []).find((x) => x.id === id) || {};
 const keys = (p.keys || []).length;
 return row({
 key: `ai-${field}`, name: `Use my ${name} plan`, chips: chip(keys ? `${keys} key${keys === 1 ? '' : 's'}` : 'no key', keys || !data[field] ? '' : 'warn'),
 about: `Agents on Automatic run DeepSeek V4.1 Flash on it instead of your Claude plan.${more}`,
 end: `<input type="checkbox" role="switch" class="st-switch" id="ai-${field.replace(/_/g, '-')}" data-hunt-plan="${field}" aria-label="Use my ${name} plan" ${data[field] ? 'checked' : ''}>`,
 });
 }).join('')}${row({
 key: 'ai-hunt_planner_max_calls', name: 'Planning calls per AutoAi run', chips: chip(escValue(limit.model)),
 about: 'How often the planner and the Dreamer of one AutoAi run may ask your Claude plan. After that they use DeepSeek, and the run says so. 0 is no limit.',
 edit: fields(`<div class="st-in"><input type="text" inputmode="numeric" id="ai-hunt_planner_max_calls" aria-label="Planning calls per AutoAi run" value="${escValue(limit.model === limit.default_model ? '' : limit.model)}" placeholder="${escValue(limit.default_model)}" autocomplete="off" class="form-control premium-input"></div>`)
 + actions('<button class="btn btn-primary btn-sm" type="button" id="ai-hunt-calls-save">Save</button>'),
 })}`), { about: `You choose the provider and the model of each agent on the ${AGENTS_PAGE}. ${data.only_active
 ? 'Now all of them run on the active provider alone, whatever is chosen there. Only a model that you added on the page LLM still answers by itself.'
 : on.length
 ? `The agents on Automatic run on ${on.length > 1 ? `your plans: AutoAi runs ask ${askedInTurn(on)}` : `your ${HUNT_PLANS[on[0]][1]} plan`}. When a key is at its limit, the next one goes on. When none is left, your other providers do.`
 : `On Automatic, the planner runs <code>${escValue(usual('hunt_planner_model'))}</code>, the Dreamer <code>${escValue(usual('hunt_brainstorm_model'))}</code> and the others ${worker.startsWith('claude-') ? `<code>${escValue(worker)}</code>` : 'DeepSeek V4.1 Flash'}. Claude models use your Claude plan, only in AutoAi runs an admin started. DeepSeek runs on the first of Command Code, OpenScale, Vercel, OpenRouter, OpenCode and DeepSeek with a working key. A run waits up to 2 minutes while an Unlimited plan of OpenScale is busy, before the next one answers.`}` });
 host.appendChild(part);
 restore();
 part.querySelectorAll('[data-hunt-plan]').forEach((box) => box.addEventListener('change', () => saveHuntPlan(box, on, (id) => (data.providers || []).some((p) => p.id === id && (p.keys || []).length))));
 part.querySelector('#ai-hunt-calls-save')?.addEventListener('click', (e) => saveHuntCalls(e.currentTarget));
 }

 async function saveHuntCalls(btn) {
 const input = document.getElementById('ai-hunt_planner_max_calls');
 if (!input) return;
 const calls = input.value.trim();
 try {
 await withBusy(btn, 'Saving…', () => saveAISetting({ hunt_planner_max_calls: calls }, 'ai-hunt_planner_max_calls'));
 window.showToast('success', 'Saved', calls === '0' ? 'An AutoAi run may plan on your Claude plan without a limit.' : `An AutoAi run may ask your Claude plan ${calls || 'the usual number of'} times.`);
 } catch (e) {
 window.showToast('error', 'Save failed', e.message || String(e));
 }
 }

 async function saveHuntPlan(box, before, hasKey) {
 const field = box.dataset.huntPlan, on = box.checked;
 const [id, name] = HUNT_PLANS[field];
 const left = before.filter((f) => f !== field);
 box.disabled = true;
 try {
 await saveAISetting({ [field]: on });
 if (on && !hasKey(id)) window.showToast('warning', 'Saved', `${name} has no key yet. Until you add one above, your other providers answer.`);
 else window.showToast('success', 'Saved', on ? (left.length ? `AutoAi runs ask ${askedInTurn(Object.keys(HUNT_PLANS).filter((f) => f === field || left.includes(f)))}, also those under way.` : `AutoAi runs use ${name} now, also those under way.`)
 : left.length > 1 ? `AutoAi runs ask ${askedInTurn(left)}.` : left.length ? `AutoAi runs use ${HUNT_PLANS[left[0]][1]}. Your other providers go on when its keys are at their limit.` : 'The planner and the Dreamer are on your Claude plan again, and the others use your providers in turn.');
 } catch (e) {
 box.checked = !on;
 box.disabled = false;
 window.showToast('error', 'Save failed', e.message || String(e));
 }
 }

 // Run fn with the button disabled, then re-enable it.
 async function withBusy(btn, label, fn) {
 const orig = btn ? btn.textContent : '';
 if (btn) { btn.disabled = true; btn.textContent = label; }
 try { return await fn(); } finally { if (btn) { btn.disabled = false; btn.textContent = orig; } }
 }

 // /api/settings answers 200 even when it refused a value: a credential that
 // looks like two tokens pasted together is skipped and named in `warnings`.
 // Callers used to toast "Saved" while the old key stayed in place.
 function settingsRefused(body) {
 const w = body && Array.isArray(body.warnings) ? body.warnings.filter(Boolean) : [];
 return w.length ? w.join('; ') : '';
 }

 async function saveAISetting(payload, inputId) {
 const res = await window.apiPost('/api/settings', payload);
 const refused = settingsRefused(res);
 if (refused) throw new Error(refused);
 saved(inputId);
 await reloadAI();
 }

 async function reloadAI() {
 try { window.state.config = await window.apiFetch('/api/config'); } catch (_) { /* non-fatal */ }
 await loadAIProviders();
 }

 async function saveAIKey(id, btn) {
 const input = document.getElementById(`ai-key-${id}`);
 if (!input) return;
 const key = input.value.trim();
 if (!key) { window.showToast('error', 'Empty key', 'Paste an API key before saving.'); return; }
 try {
 await withBusy(btn, 'Saving…', async () => {
 await window.apiPost('/api/ai/keys', { provider: id, add: key });
 typed.delete(`ai-key-${id}`); // the editor stays open: there can be another key to add
 await reloadAI();
 });
 window.showToast('success', 'Saved', 'API key stored in the database.');
 } catch (e) {
 window.showToast('error', 'Save failed', e.message || String(e));
 }
 }

 async function removeAIKey({ aiRemoveKey: provider, n, mask }) {
 if (!await window.uiConfirm(`Remove the key ${mask}? AutoAR stops using it at once.`)) return;
 try {
 await window.apiPost('/api/ai/keys', { provider, remove: Number(n), mask });
 window.showToast('success', 'Removed', `The key ${mask} is no longer used.`);
 } catch (e) {
 window.showToast('error', 'Not removed', e.message || String(e));
 }
 await reloadAI();
 }

 async function saveAIModel(id, btn) {
 const input = document.getElementById(`ai-model-${id}`);
 const field = AI_MODEL_FIELD[id];
 if (!input || !field) return;
 const model = input.value.trim();
 try {
 await withBusy(btn, 'Saving…', () => saveAISetting({ [field]: model }, `ai-model-${id}`));
 window.showToast('success', 'Saved', model ? `Model set to "${model}".` : 'Model reset to the default.');
 } catch (e) {
 window.showToast('error', 'Save failed', e.message || String(e));
 }
 }

 async function activateAIProvider(sel) {
 sel.disabled = true;
 try {
 await saveAISetting({ ai_provider: sel.value });
 window.showToast('success', 'Saved', 'Active AI provider updated.');
 } catch (e) {
 await loadAIProviders(); // the list shows what is saved
 window.showToast('error', 'Save failed', e.message || String(e));
 }
 }

 async function saveAIFallback(btn) {
 const input = document.getElementById('ai-fallback-input');
 if (!input) return;
 const value = input.value.trim();
 try {
 await withBusy(btn, 'Saving…', () => saveAISetting({ ai_fallback: value }, 'ai-fallback-input'));
 window.showToast('success', 'Saved', value ? `Fallback order: ${value}.` : 'Fallback turned off.');
 } catch (e) {
 window.showToast('error', 'Save failed', e.message || String(e));
 }
 }

 async function loadAIModels(id, btn) {
 const dl = document.getElementById(`ai-models-${id}`);
 if (!dl) return;
 try {
 const res = await withBusy(btn, 'Loading…', () => window.apiFetch(`/api/ai/models?provider=${encodeURIComponent(id)}`));
 const models = (res && res.models) || [];
 dl.innerHTML = models.map((m) => `<option value="${escValue(m)}"></option>`).join('');
 window.showToast('success', 'Models loaded', `${models.length} model(s). Pick one from the suggestions of the model field.`);
 } catch (e) {
 window.showToast('error', 'Could not list models', e.message || String(e));
 }
 }

 async function testAIProvider(id, btn) {
 try {
 const res = await withBusy(btn, 'Testing…', () => window.apiPost('/api/ai/test', { provider: id }));
 const r = (res && res.result) || {}, name = r.name || id;
 const hunts = res && res.hunts; // the hunts' own model at this provider
 const ok = !!(res && res.ok), forHunts = hunts ? hunts.ok : ok;
 if (forHunts) document.getElementById(`ai-out-${id}`)?.remove(); // hunts use it again too
 const title = ok === forHunts ? `${name} ${ok ? 'works' : 'failed'}` : `${name} works${ok ? ', but not for the AutoAi runs' : ' for the AutoAi runs only'}`;
 const dot = (text) => String(text || 'Unknown error').replace(/\.?\s*$/, '.');
 const keys = (res && res.keys) || [], dead = keys.filter((k) => !k.ok); // set when there are several
 const count = keys.length ? `${keys.length - dead.length} of ${keys.length} keys work. ` : '';
 const why = dead.map((k) => ` Key ${k.n}: ${dot(k.error)}`).join('');
 const own = count + (ok ? `${r.model} replied in ${r.latency_ms} ms: "${r.reply}".${why}` : why.trim() || dot(res && res.error));
 const theirs = hunts ? ` AutoAi runs use ${hunts.model}: ${hunts.ok ? 'it replied.' : dot(hunts.error)}` : '';
 window.showToast(ok && forHunts && !dead.length ? 'success' : ok || forHunts ? 'warning' : 'error', title, own + theirs);
 if (id === 'free') await loadFreeModels();
 else if (keys.length) await loadAIProviders(); // a key that failed rests now, one that works is free again
 else await loadQuota(id); // Claude's comes with an answer
 } catch (e) {
 window.showToast('error', 'Test failed', e.message || String(e));
 }
 }

 async function saveTimeoutSettings() {
 const scInput = document.getElementById('timeout-scan-ceiling-input');
 const plInput = document.getElementById('timeout-pipeline-input');
 const zdInput = document.getElementById('timeout-zerodays-input');
 const nuInput = document.getElementById('timeout-nuclei-input');
 const buInput = document.getElementById('timeout-backup-input');
 const mcInput = document.getElementById('timeout-misconfig-input');
 const kaInput = document.getElementById('timeout-katana-input');
 const xsInput = document.getElementById('timeout-xss-input');
 const thInput = document.getElementById('nuclei-threads-input');
 const psInput = document.getElementById('parallel-scans-input');
 const btn = document.getElementById('timeout-save-btn');
 if (!scInput || !plInput || !zdInput || !nuInput || !buInput || !mcInput || !kaInput || !xsInput) return;
 const scVal = parseInt(scInput.value, 10);
 const plVal = parseInt(plInput.value, 10);
 const zdVal = parseInt(zdInput.value, 10);
 const nuVal = parseInt(nuInput.value, 10);
 const buVal = parseInt(buInput.value, 10);
 const mcVal = parseInt(mcInput.value, 10);
 const kaVal = parseInt(kaInput.value, 10);
 const xsVal = parseInt(xsInput.value, 10);
 if ([scVal, plVal, zdVal, nuVal, buVal, mcVal, kaVal, xsVal].some(v => isNaN(v) || v < 0)) {
 window.showToast('error', 'Invalid value', 'Timeouts must be 0 or a positive integer.');
 return;
 }
 const psVal = psInput ? Number(psInput.value) : NaN;
 if (psInput && (!Number.isInteger(psVal) || psVal < 1 || psVal > 50)) {
 window.showToast('error', 'Invalid value', 'Parallel scans must be a whole number from 1 to 50.');
 return;
 }
 let thVal = thInput ? parseInt(thInput.value, 10) : NaN;
 if (isNaN(thVal)) thVal = 150;
 if (thVal < 10) thVal = 10;
 if (thVal > 250) thVal = 250;
 if (btn) { btn.disabled = true; btn.textContent = 'Saving…'; }
 try {
 const headers = await window.buildAuthHeaders({ 'Content-Type': 'application/json' });
 const res = await fetch('/api/settings', {
 method: 'POST',
 headers,
 body: JSON.stringify({
 scan_timeout_hours: scVal,
 pipeline_timeout_hours: plVal,
 timeout_zerodays: zdVal,
 timeout_nuclei: nuVal,
 timeout_backup: buVal,
 timeout_misconfig: mcVal,
 timeout_katana: kaVal,
 timeout_xss: xsVal,
 nuclei_threads: thVal,
 ...(psInput ? { max_concurrent_scans: psVal } : {}),
 })
 });
 if (!res.ok) throw new Error('Failed to update timeout settings');
 window.showToast('success', 'Saved!', `${psInput ? `Parallel scans ${psVal} · ` : ''}Ceilings: scan ${scVal}h · pipeline ${plVal}h · Phases: ZD ${zdVal}s · Nuclei ${nuVal}s · Backup ${buVal}s · Misconfig ${mcVal}s · Katana ${kaVal}s · XSS ${xsVal}s · Threads ${thVal}`);
 saved('timeout-save-btn');
 try { window.state.config = await window.apiFetch('/api/config'); } catch(_) {}
 } catch (e) {
 window.showToast('error', 'Error', e.message);
 }
 if (btn) { btn.disabled = false; btn.textContent = 'Save'; }
 }

 // Save the Cloudflare R2 account the backups use. Non-secret fields are always sent
 // (set/clear); the two API keys are sent only when non-blank so a blank submit
 // keeps the stored secret. The server persists everything to the DB and reloads
 // the R2 client so the change applies without a redeploy.
 async function saveR2Settings() {
 const val = (id) => (document.getElementById(id)?.value || '').trim();
 const payload = {
 use_r2: !!document.getElementById('r2-enabled-input')?.checked,
 r2_account_id: val('r2-account-id-input'),
 r2_access_key: val('r2-access-key-input'),
 r2_secret_key: val('r2-secret-key-input'),
 };
 try {
 await postSettings(payload, 'Backup storage saved.', 'r2-account-id-input');
 } catch (e) {
 window.showToast('error', 'Error', e.message);
 }
 }

 // postSettings sends a partial settings body; on success it closes the editor of the
 // field and reloads the config.
 async function postSettings(payload, successMsg, inputId) {
 const headers = await window.buildAuthHeaders({ 'Content-Type': 'application/json' });
 const res = await fetch('/api/settings', { method: 'POST', headers, body: JSON.stringify(payload) });
 const body = await res.json().catch(() => null);
 if (!res.ok) throw new Error((body && body.error) || 'Failed to update server config');
 const refused = settingsRefused(body);
 if (refused) throw new Error(refused);
 window.showToast('success', 'Saved!', successMsg);
 saved(inputId);
 try { window.state.config = await window.apiFetch('/api/config'); renderSettings(); } catch (_) {}
 }

 // Subfinder passive-source providers exposed in Settings. env must match the
 // provider-key names in the backend allowlist (subfinderProviderKeys).
 // env must match the backend allowlist (subfinderProviderKeys). single:true marks
 // credential/username fields that hold ONE value — appending to them would create a
 // bogus "old,new" list, so those replace instead of append. part:true is a second value of a
 // source whose key has a row of its own, and that one says what is wrong.
 const SUBFINDER_PROVIDERS = [
 { env: 'VIRUSTOTAL_API_KEY', label: 'VirusTotal' },
 { env: 'SECURITYTRAILS_API_KEY', label: 'SecurityTrails' },
 { env: 'GITHUB_TOKEN', label: 'GitHub token' },
 { env: 'BEVIGIL_API_KEY', label: 'BeVigil' },
 { env: 'CERTSPOTTER_API_KEY', label: 'CertSpotter' },
 { env: 'FULLHUNT_API_KEY', label: 'FullHunt' },
 { env: 'INTELX_API_KEY', label: 'IntelX' },
 // IntelX keys are only valid on the instance that issued them; blank means the
 // free one (free.intelx.io). Paid accounts put their instance host here.
 { env: 'INTELX_HOST', label: 'IntelX host', hint: 'Host of a paid account. Empty is free.intelx.io.', single: true, part: true },
 { env: 'URLSCAN_API_KEY', label: 'urlscan.io' },
 { env: 'WHOISXMLAPI_API_KEY', label: 'WhoisXML API' },
 { env: 'THREATBOOK_API_KEY', label: 'ThreatBook' },
 { env: 'FOFA_EMAIL', label: 'FOFA email', single: true, part: true },
 { env: 'FOFA_KEY', label: 'FOFA key', single: true },
 { env: 'ZOOMEYEAPI_API_KEY', label: 'ZoomEye API' },
 { env: 'QUAKE_API_KEY', label: 'Quake' },
 ];

 // renderProviderHealthPanel surfaces the two questions the key list cannot
 // answer on its own: which configured providers are not actually producing
 // anything, and what else subfinder could use that has no field here.
 function renderProviderHealthPanel() {
 if (!providerHealth.loaded) return '';
 const rows = Object.values(providerHealth.byEnv);
 // Several envs map to one source, so de-duplicate before counting.
 const bySource = {};
 rows.forEach((r) => { bySource[r.source] = r; });
 const all = Object.values(bySource);
 const problems = all.filter((r) => ['failing', 'refused', 'limited', 'down', 'missing', 'skipped', 'quiet'].indexOf(r.health) !== -1);
 const working = all.filter((r) => r.health === 'working');

 const untold = problems.filter((r) => !r.why); // the others say it in their own row
 const problemList = untold.length
 ? `<ul>` +
 untold.map((r) => `<li><strong>${escValue(r.source)}</strong> (${escValue(r.detail)})</li>`).join('') +
 `</ul>`
 : '';

 const avail = providerHealth.available.length
 ? `<details><summary>${providerHealth.available.length} more sources of subfinder have no field here</summary>
 ${providerHealth.available.map((a) => `<code>${a.source}</code>`).join(' ')}</details>`
 : '';

 return `<div class="st-note">In scans so far: ${working.length} working${problems.length ? `, ${problems.length} without results` : ''}.${problemList}${avail}</div>`;
 }

 // Append one list-provider's key without replacing its existing list.
 async function addSubfinderKey(env) {
 const el = document.getElementById('sf-' + env);
 const v = el ? el.value.trim() : '';
 if (!v) { window.showToast('info', 'Nothing to add', 'Enter a key first.'); return; }
 try {
 await postSettings({ subfinder_keys_append: { [env]: v } }, `Key added to ${env}.`, 'sf-' + env);
 checkSubfinderEnvs([env]);
 } catch (e) { window.showToast('error', 'Error', e.message); }
 }

 // Replace what is stored: a login or a host, or every key of a list.
 async function setSubfinderKey(env) {
 const el = document.getElementById('sf-' + env);
 const v = el ? el.value.trim() : '';
 if (!v) { window.showToast('info', 'Nothing to set', 'Enter a value first.'); return; }
 try {
 await postSettings({ subfinder_keys: { [env]: v } }, `${env} set.`, 'sf-' + env);
 checkSubfinderEnvs([env]);
 } catch (e) { window.showToast('error', 'Error', e.message); }
 }

 // Remove every stored key for one provider. Needed for rotation: a blank value
 // in subfinder_keys means "keep", so clearing goes through its own field.
 async function clearSubfinderKey(env) {
  const provider = SUBFINDER_PROVIDERS.find((p) => p.env === env);
  const label = provider ? provider.label : env;
  if (!window.confirm(`Remove every stored ${label} key? Subfinder will stop using this provider until you add one.`)) return;
  try {
  await postSettings({ subfinder_keys_clear: [env] }, `${label} keys removed.`, 'sf-' + env);
 loadProviderHealth();
  } catch (e) { window.showToast('error', 'Error', e.message); }
 }

 // Live key check: runs subfinder's own source with each stored key against one
 // domain and reports per key (valid / rejected + the vendor's answer). Called
 // right after a save so the verdict is immediate, not after the next scan.
 const CHECK_STATUS = { valid: 'valid', rejected: 'refused', limited: 'limit used up', down: 'service down', failed: 'failed', no_results: 'no results', unverified: 'not verifiable' };
 async function checkSubfinderEnvs(envs) {
 const all = !envs || envs.length === 0;
 // Show "checking…" on the affected rows while the check runs.
 Object.values(providerHealth.byEnv).forEach((row) => {
 if (all || (row.envs || []).some((e) => envs.indexOf(e) !== -1)) { row._prev = row.health; row.health = 'checking'; row.why = ''; }
 });
 showProviderHealth();
 try {
 const r = await window.apiPost('/api/settings/subfinder-keys/check', all ? {} : { envs });
 const lines = (r.checks || []).map((c) => {
 const keys = (c.keys || []).map((k) => `${k.key} ${CHECK_STATUS[k.status] || k.status}${k.status === 'valid' ? ` (${Number(k.results) || 0})` : ''}`).join(', ');
 return `${c.source}: ${[keys, c.cut ? 'took too long, try again' : ''].filter(Boolean).join(', ') || 'no key'}`;
 });
 const has = (...status) => (r.checks || []).some((c) => (c.keys || []).some((k) => status.includes(k.status)));
 const cut = (r.checks || []).some((c) => c.cut);
 window.showToast(has('rejected', 'failed') ? 'error' : cut || has('limited', 'down') ? 'warning' : 'success', 'Key check', lines.join(' · ') || 'Nothing to check.');
 } catch (e) {
 window.showToast('error', 'Key check failed', e.message || String(e));
 }
 await loadProviderHealth();
 }

 // ProjectDiscovery key list (Chaos + PDCP): the textarea replaces the list.
 async function savePDKeys() {
 const input = document.getElementById('pd-keys-input');
 if (!input) return;
 const val = input.value.trim();
 if (!val) { window.showToast('info', 'No change', 'Paste one or more ProjectDiscovery keys (comma-separated or one per line), or use Clear all.'); return; }
 try { await postSettings({ pd_keys: val }, 'ProjectDiscovery API keys saved.', 'pd-keys-input'); checkSubfinderEnvs(['CHAOS_API_KEY']); } catch (e) { window.showToast('error', 'Error', e.message); }
 }
 async function clearPDKeys() {
 if (!await window.uiConfirm('Remove every stored ProjectDiscovery API key? Chaos lookups and the nuclei template watch stop until you add one.')) return;
 try { await postSettings({ pd_keys: '' }, 'ProjectDiscovery API keys cleared.', 'pd-keys-input'); loadProviderHealth(); } catch (e) { window.showToast('error', 'Error', e.message); }
 }
 const PD_STATUS = {
 valid: ['ok', 'valid'], invalid: ['bad', 'invalid'], rate_limited: ['warn', 'rate limited'],
 unreachable: ['bad', 'unreachable'], error: ['bad', 'error'],
 };
 async function testPDKeys(btn) {
 const out = document.getElementById('pd-keys-test');
 if (btn) btn.disabled = true;
 if (out) out.textContent = 'Testing…';
 try {
 const r = await window.apiPost('/api/settings/pd-keys/test', {});
 const rows = (r.keys || []).map((k) => {
 const [cls, label] = PD_STATUS[k.status] || PD_STATUS.error;
 return `<div><code>${escValue(k.key)}</code> ${chip(escValue(label) + (k.code ? ' ' + (Number(k.code) || 0) : ''), cls)} ${escValue(k.error || '')}</div>`;
 });
 if (out) out.innerHTML = `${(Number(r.valid) || 0)} of ${(Number(r.total) || 0)} key${(Number(r.total) || 0) === 1 ? '' : 's'} valid${rows.join('')}`;
 } catch (e) {
 if (out) out.textContent = '';
 window.showToast('error', 'Key test failed', e.message || String(e));
 } finally { if (btn) btn.disabled = false; }
 }
 async function saveBinanceKeys() {
 const keyInput = document.getElementById('binance-key-input');
 const secretInput = document.getElementById('binance-secret-input');
 const body = {};
 if (keyInput && keyInput.value.trim()) body.binance_key = keyInput.value.trim();
 if (secretInput && secretInput.value.trim()) body.binance_secret = secretInput.value.trim();
 if (!Object.keys(body).length) { window.showToast('info', 'No change', 'Enter at least one value.'); return; }
 try { await postSettings(body, 'Binance API keys saved.', 'binance-key-input'); } catch (e) { window.showToast('error', 'Error', e.message); }
 }
 async function saveBybitKeys() {
 const keyInput = document.getElementById('bybit-key-input');
 const secretInput = document.getElementById('bybit-secret-input');
 const body = {};
 if (keyInput && keyInput.value.trim()) body.bybit_key = keyInput.value.trim();
 if (secretInput && secretInput.value.trim()) body.bybit_secret = secretInput.value.trim();
 if (!Object.keys(body).length) { window.showToast('info', 'No change', 'Enter at least one value.'); return; }
 try { await postSettings(body, 'Bybit API keys saved.', 'bybit-key-input'); } catch (e) { window.showToast('error', 'Error', e.message); }
 }

 // Docker Hub account for the docker exposure scan. The username is sent as
 // typed (empty clears it); a blank token field keeps the stored token.
 async function saveDockerHub() {
 const u = document.getElementById('dockerhub-username-input');
 const t = document.getElementById('dockerhub-token-input');
 const body = { dockerhub_username: u ? u.value.trim() : '' };
 const token = t ? t.value.trim() : '';
 if (token) body.dockerhub_token = token;
 try { await postSettings(body, 'Docker Hub account saved.', 'dockerhub-token-input'); } catch (e) { window.showToast('error', 'Error', e.message); }
 }

 // Shodan multi-key list — the whole textarea replaces the stored list
 // (server normalizes comma/newline-separated input).
 async function saveShodanKeys() {
 const input = document.getElementById('shodan-keys-input');
 if (!input) return;
 const val = input.value.trim();
 if (!val) { window.showToast('info', 'No change', 'Paste one or more Shodan keys (comma-separated or one per line), or use Clear all.'); return; }
 try {
 await postSettings({ shodan_keys: val }, 'Shodan API keys saved.', 'shodan-keys-input');
 checkSubfinderEnvs(['SHODAN_API_KEYS']);
 } catch (e) { window.showToast('error', 'Error', e.message); }
 }

 async function clearShodanKeys() {
 if (!await window.uiConfirm('Remove all stored Shodan API keys?')) return;
 try {
 await postSettings({ shodan_keys: '' }, 'Shodan API keys cleared.', 'shodan-keys-input');
 loadProviderHealth();
 } catch (e) { window.showToast('error', 'Error', e.message); }
 }

 async function saveBBHunterID() {
 const el = document.getElementById('bb-hunter-id-input');
 const val = el ? el.value.trim() : '';
 if (!val) { window.showToast('info', 'No change', 'Enter your hunter ID.'); return; }
 try {
 await postSettings({ bb_hunter_id: val }, 'Hunter ID saved. AutoAR now sends X-Bug-Bounty-Hunter: ' + val, 'bb-hunter-id-input');
 } catch (e) { window.showToast('error', 'Error', e.message); }
 }

 // ── Proxy Pool ──────────────────────────────────────────────────────────────
 let _proxyEditId = null;

 async function loadProxyPool() {
 const panel = document.getElementById('proxy-pool-panel');
 if (!panel) return;
 try {
 const res = await fetch('/api/proxies', { headers: await window.buildAuthHeaders() });
 if (!res.ok) throw new Error(await res.text());
 const proxies = await res.json();
 renderProxyPool(panel, proxies);
 } catch (e) {
 panel.innerHTML = card(note(`Failed to load proxies: ${escValue(e.message)}`));
 }
 }

 function renderProxyPool(panel, proxies) {
 const ago = (ts) => {
 if (!ts) return 'never checked';
 const d = Math.floor((Date.now() / 1000 - ts) / 60);
 if (d < 1) return 'checked just now';
 return `checked ${d < 60 ? d + 'm' : Math.floor(d / 60) + 'h'} ago`;
 };
 panel.innerHTML = card(`<div id="proxy-form-slot"></div>${proxies.map((p) => row({
 key: `proxy-${escValue(p.id)}`, tile: icon('globe'), name: escValue(p.label || p.url),
 chips: chip(escValue(p.status), p.status === 'healthy' ? 'ok' : p.status === 'dead' ? 'bad' : '') + (p.enabled ? '' : chip('Off')),
 about: [`<code>${escValue(p.url)}</code>`, escValue(p.region), p.latency_ms ? `${Number(p.latency_ms)} ms` : '', ago(p.last_check)].filter(Boolean).join(' · '),
 act: button('Test', `testProxyItem('${p.id}', this)`) + button('Edit', `editProxyItem('${p.id}')`) + button('Delete', `deleteProxyItem('${p.id}')`, 'btn-ghost is-danger'),
 })).join('') || note('None: scans go out from the address of this server.')}`);
 }

 // The one form for a new proxy and for a saved one, at the top of the list.
 function showProxyForm(editData) {
 const slot = document.getElementById('proxy-form-slot');
 if (!slot) return;
 _proxyEditId = editData ? editData.id : null;
 slot.innerHTML = `<div class="st-edit">${fields(
 field({ id: 'proxy-url', label: 'Address', value: editData?.url || '', hint: 'socks5://user:pass@host:port' }),
 field({ id: 'proxy-label', label: 'Name', value: editData?.label || '', hint: 'US residential' }),
 field({ id: 'proxy-region', label: 'Region', value: editData?.region || '', hint: 'us, eu, asia…' }))
 }${checkBox('proxy-enabled', 'Use it for scans', editData?.enabled !== false)
 }${actions(saveButton('saveProxyForm()'), button('Close', 'closeProxyForm()'))}</div>`;
 document.getElementById('proxy-url')?.focus();
 }

 function closeProxyForm() {
 const slot = document.getElementById('proxy-form-slot');
 if (slot) slot.innerHTML = '';
 }

 async function saveProxyForm() {
 const label = (document.getElementById('proxy-label')?.value || '').trim();
 const url = (document.getElementById('proxy-url')?.value || '').trim();
 const region = (document.getElementById('proxy-region')?.value || '').trim();
 const enabled = document.getElementById('proxy-enabled')?.checked ?? true;
 if (!url) { window.showToast('error', 'Error', 'Proxy URL is required.'); return; }
 const method = _proxyEditId ? 'PATCH' : 'POST';
 const endpoint = _proxyEditId ? `/api/proxies/${_proxyEditId}` : '/api/proxies';
 try {
 const res = await fetch(endpoint, { method, headers: await window.buildAuthHeaders({ 'Content-Type': 'application/json' }), body: JSON.stringify({ label, url, region, enabled }) });
 if (!res.ok) throw new Error((await res.json()).error || 'Failed');
 window.showToast('success', 'Saved', _proxyEditId ? 'Proxy updated.' : 'Proxy added.');
 _proxyEditId = null;
 loadProxyPool();
 } catch (e) { window.showToast('error', 'Error', e.message); }
 }

 async function editProxyItem(id) {
 try {
 const res = await fetch('/api/proxies', { headers: await window.buildAuthHeaders() });
 const proxies = await res.json();
 const p = proxies.find(x => x.id === id);
 if (p) showProxyForm(p);
 } catch (e) { window.showToast('error', 'Error', e.message); }
 }

 async function deleteProxyItem(id) {
 if (!confirm('Delete this proxy?')) return;
 try {
 const res = await fetch(`/api/proxies/${id}`, { method: 'DELETE', headers: await window.buildAuthHeaders() });
 if (!res.ok) throw new Error('Failed to delete');
 window.showToast('success', 'Deleted', 'Proxy removed.');
 loadProxyPool();
 } catch (e) { window.showToast('error', 'Error', e.message); }
 }

 async function testProxyItem(id, btn) {
 const orig = btn.textContent;
 btn.textContent = '…';
 btn.disabled = true;
 try {
 const res = await fetch(`/api/proxies/${id}/test`, { method: 'POST', headers: await window.buildAuthHeaders() });
 const data = await res.json();
 if (data.status === 'healthy') window.showToast('success', 'Healthy', `${data.latency_ms}ms`);
 else window.showToast('error', data.status, data.error || 'Probe failed');
 loadProxyPool();
 } catch (e) { window.showToast('error', 'Error', e.message); }
 finally { btn.textContent = orig; btn.disabled = false; }
 }

 async function saveHackAdvisorCreds() {
 const t = document.getElementById('ha-token-input');
 const n = document.getElementById('ha-include-native-input');
 const token = t ? t.value.trim() : '';
 const body = {};
 if (token) body.ha_token = token;
 if (n) body.ha_include_native = n.checked; // bool always sent so the toggle persists
 if (!token && !n) { window.showToast('info', 'No change', 'Enter a HackAdvisor token.'); return; }
 try {
 await postSettings(body, 'HackAdvisor saved. External targets load at the next refresh of Programs.', 'ha-token-input');
 } catch (e) { window.showToast('error', 'Error', e.message); }
 }

 // ── Dashboard users (multi-user auth) ─────────────────────────────────────
 async function loadUsersPanel() {
 let me = null;
 try { me = await window.apiFetch('/api/auth/me'); } catch (e) { /* not signed in / no auth */ }
 // Keep a previously known identity on a transient failure; unknown viewer.
 me = me || window.state._me || { username: '', role: 'member', is_admin: false, auth_enforced: true };
 window.state._me = me;

 if (me.role !== 'admin') { renderSettings(); return; } // the account became a member's while the page was open

 const label = document.getElementById('settings-me-label');
 if (label) {
 if (me.username) {
 label.innerHTML = `Signed in as <strong>${escValue(me.username)}</strong>, ${escValue(me.role || 'user')}.`;
 } else {
 label.textContent = me.auth_enforced ? '' : 'Anyone can open AutoAR without a login. Add a user below, or set DASHBOARD_USER and DASHBOARD_PASSWORD.';
 }
 }

 const host = document.getElementById('settings-users-manager');
 if (!host) return;
 let users = [];
 try {
 const data = await window.apiFetch('/api/users');
 users = data.users || [];
 } catch (e) {
 host.innerHTML = card(note(`Failed to load users: ${escValue(e.message || String(e))}`));
 return;
 }
 window.state._users = users;
 renderUsersManager(host, users, me);
 }

 function userNameById(id) {
 const u = (window.state._users || []).find((x) => String(x.id) === String(id));
 return u ? u.username : `user #${id}`;
 }

 // Row controls carry only the numeric user id in data-* attributes and are
 // wired with addEventListener — a username never lands inside an inline JS
 // handler (HTML-escaping alone doesn't make that safe).
 function renderUsersManager(host, users, me) {
 // With no users yet the first account must be an admin (the server forces it).
 const noUsers = !(users || []).length;
 const roles = (role) => `<option value="member" ${role === 'admin' ? '' : 'selected'}>member</option><option value="admin" ${role === 'admin' ? 'selected' : ''}>admin</option>`;
 draw(host, card(`${editor('newuser', fields(
 field({ id: 'newuser-name', label: 'Username', hint: 'letters, digits, . _ @ -' }),
 field({ id: 'newuser-pass', label: 'Password, 8 to 72 characters', type: 'password', auto: 'new-password' }),
 `<div class="st-field"><label for="newuser-role">Role</label><div class="st-in"><select id="newuser-role">${roles(noUsers ? 'admin' : 'member')}</select></div></div>`)
 + actions('<button type="button" class="btn btn-primary btn-sm" data-user-action="add">Save</button>'))}${(users || []).map((u) => {
 const id = Number(u.id) || 0;
 const last = u.last_login_at ? new Date(u.last_login_at).toLocaleString() : 'never';
 const names = u.platform_names || [];
 const act = (action, text, cls = '') => `<button type="button" class="btn btn-ghost btn-sm ${cls}" data-user-action="${action}" data-user-id="${id}" data-user-disabled="${u.disabled ? '1' : '0'}">${text}</button>`;
 return row({
 key: `user-${id}`, tile: icon('user'), name: escValue(u.username),
 chips: (me && u.username === me.username ? chip('you') : '') + (u.disabled ? chip('disabled', 'warn') : ''),
 about: `Last sign-in: ${escValue(last)}${names.length ? ` · On the platforms: ${escValue(names.join(', '))}` : ''}`,
 act: `<select aria-label="Role of ${escValue(u.username)}" data-user-action="role" data-user-id="${id}">${roles(u.role)}</select>`,
 edit: fields(field({ id: `user-names-${id}`, label: 'Usernames on the platforms, with commas between them', value: names.join(', '), hint: 'e.g. the HackerOne handle', after: act('names', 'Save') }))
  + note('News of a report goes to the bell of the people on it: whoever sent it and the collaborators, by these names or the AutoAR username. Reports of nobody here go to the admins.')
  + actions(act('reset', 'Reset password'), act('toggle', u.disabled ? 'Enable' : 'Disable'), act('delete', 'Delete', 'is-danger')),
 });
 }).join('') || note('Nobody yet. The first user becomes an admin and turns on sign-in.')}`));

 host.querySelectorAll('[data-user-action]').forEach((el) => {
 const action = el.dataset.userAction;
 const id = Number(el.dataset.userId) || 0;
 if (action === 'role') el.addEventListener('change', () => setUserRole(id, el.value));
 else if (action === 'toggle') el.addEventListener('click', () => toggleUserDisabled(id, el.dataset.userDisabled !== '1'));
 else if (action === 'reset') el.addEventListener('click', () => resetUserPassword(id));
 else if (action === 'names') el.addEventListener('click', () => saveUserNames(id));
 else if (action === 'delete') el.addEventListener('click', () => deleteUser(id));
 else if (action === 'add') el.addEventListener('click', () => addUser());
 });
 }

 async function addUser() {
 const name = ((document.getElementById('newuser-name') || {}).value || '').trim();
 const pass = (document.getElementById('newuser-pass') || {}).value || '';
 const role = (document.getElementById('newuser-role') || {}).value || 'member';
 if (!name) { window.showToast('error', 'Missing username', 'Enter a username.'); return; }
 if (!/^[A-Za-z0-9._@-]{1,64}$/.test(name)) { window.showToast('error', 'Invalid username', 'Use letters, digits, . _ @ - (max 64).'); return; }
 if (pass.length < 8) { window.showToast('error', 'Weak password', 'Password must be at least 8 characters.'); return; }
 try {
 const created = await window.apiPost('/api/users', { username: name, password: pass, role });
 const finalRole = (created && created.role) || role;
 const forced = created && created.role_forced ? ' (made admin, because there was no other one)' : '';
 window.showToast('success', 'User created', `${name} added as ${finalRole}${forced}.`);
 saved('newuser-name');
 loadUsersPanel();
 } catch (e) { window.showToast('error', 'Create failed', e.message || String(e)); }
 }

 async function setUserRole(id, role) {
 try {
 await window.apiPut(`/api/users/${Number(id)}`, { role });
 window.showToast('success', 'Role updated', `Set to ${role}.`);
 loadUsersPanel();
 } catch (e) { window.showToast('error', 'Update failed', e.message || String(e)); loadUsersPanel(); }
 }

 async function toggleUserDisabled(id, disabled) {
 try {
 await window.apiPut(`/api/users/${Number(id)}`, { disabled });
 window.showToast('success', disabled ? 'User disabled' : 'User enabled', '');
 loadUsersPanel();
 } catch (e) { window.showToast('error', 'Update failed', e.message || String(e)); loadUsersPanel(); }
 }

 async function resetUserPassword(id) {
 const name = userNameById(id);
 const pass = await window.uiPrompt(`New password for ${name}`, { type: 'password', help: 'At least 8 characters.', okLabel: 'Set password' });
 if (pass === null) return;
 if (pass.length < 8) { window.showToast('error', 'Weak password', 'Password must be at least 8 characters.'); return; }
 try {
 await window.apiPut(`/api/users/${Number(id)}`, { password: pass });
 window.showToast('success', 'Password reset', `${name}'s password changed. They are signed out everywhere.`);
 } catch (e) { window.showToast('error', 'Reset failed', e.message || String(e)); }
 }

 async function saveUserNames(id) {
  const box = document.getElementById(`user-names-${Number(id)}`);
  if (!box) return;
  try {
   await window.apiPut(`/api/users/${Number(id)}`, { platform_names: box.value.split(',').map((n) => n.trim()).filter(Boolean) });
   window.showToast('success', 'Names saved', `${userNameById(id)} sees the news of the reports with them.`);
   saved(box.id);
   loadUsersPanel();
  } catch (e) { window.showToast('error', 'Not saved', e.message || String(e)); }
 }

 async function deleteUser(id) {
 const name = userNameById(id);
 if (!await window.uiConfirm(`Delete user ${name}? This cannot be undone.`)) return;
 try {
 await window.apiDelete(`/api/users/${Number(id)}`);
 window.showToast('success', 'User deleted', `${name} removed.`);
 loadUsersPanel();
 } catch (e) { window.showToast('error', 'Delete failed', e.message || String(e)); }
 }

 async function changeMyPassword() {
 const oldp = (document.getElementById('chpw-old') || {}).value || '';
 const newp = (document.getElementById('chpw-new') || {}).value || '';
 if (newp.length < 8) { window.showToast('error', 'Weak password', 'New password must be at least 8 characters.'); return; }
 try {
 const res = await window.apiPost('/api/auth/change-password', { old_password: oldp, new_password: newp });
 // The change ended every existing session (including this one); the
 // response carries a fresh token so this tab stays signed in.
 if (res && res.token) {
 window.state._authAccessToken = res.token;
 window.localTokenSet(res.token);
 if (typeof window.clearAuditorTokenCookies === 'function') window.clearAuditorTokenCookies();
 window.showToast('success', 'Password changed', 'Your other sessions were signed out.');
 } else {
 window.showToast('success', 'Password changed', 'Sign in again with your new password.');
 }
 for (const id of ['chpw-old', 'chpw-new']) { const el = document.getElementById(id); if (el) el.value = ''; }
 saved('chpw-old');
 } catch (e) { window.showToast('error', 'Change failed', e.message || String(e)); }
 }

 // ── Audit activity log (admin only) ───────────────────────────────────────
 const AUDIT_ACTION_LABELS = {
 'scan.launch': 'launched scan', 'scan.delete': 'deleted scan', 'scan.bulk_delete': 'bulk-deleted scans',
 'settings.update': 'updated settings', 'settings.discord': 'changed the Discord settings', 'notifications.test': 'sent a Discord test', 'user.create': 'created user', 'user.update': 'updated user',
 'user.delete': 'deleted user', 'auth.login': 'signed in', 'auth.login_failed': 'failed sign-in', 'auth.logout': 'signed out',
 'auth.token': 'made a token for another program', 'auth.change_password': 'changed password', 'auth.change_password_failed': 'failed password change',
 'account.upsert': 'saved platform account', 'account.toggle': 'toggled platform account', 'account.delete': 'deleted platform account',
 'account.reveal': 'revealed account secret', 'secret.reveal': 'revealed setting secret',
 'scan.clear_all': 'cleared all scans', 'r2.delete': 'deleted R2 objects', 'domain.delete': 'deleted domain',
 'monitor.clear_changes': 'cleared monitor changes',
 'gmail.connect': 'connected a Gmail', 'gmail.disconnect': 'disconnected a Gmail', 'gmail.ended': 'lost the connection to a Gmail', 'gmail.aliases': 'changed the researcher addresses', 'gmail.all_mail': 'switched all mail for AutoAi runs',
 'hunt.mcp': 'changed AutoAi runs over MCP', 'hunt.signups.allow': 'let an AutoAi run sign up', 'hunt.signups.more': 'let an AutoAi run sign up more often', 'hunt.signups.address': 'gave an AutoAi run an address', 'hunt.signups.mails': 'showed an AutoAi run the mails to its address', 'hunt.signups.all_mail': 'showed an AutoAi run other mails', 'hunt.signups.refused': 'refused an AutoAi run a sign-up',
 'found_secret.add': 'stored a leaked key', 'found_secret.reveal': 'revealed a leaked key', 'found_secret.update': 'edited a leaked key', 'found_secret.delete': 'deleted a leaked key',
 };

 async function loadAuditLog() {
 const host = document.getElementById('settings-audit-log');
 if (!host) return;
 // Gate on the identity loaded by loadUsersPanel; fall back to a probe.
 let me = window.state._me;
 if (me === undefined || me === null) {
 try { me = await window.apiFetch('/api/auth/me'); window.state._me = me; } catch (e) { me = null; }
 }
 if (!me || !me.is_admin) {
 host.innerHTML = card(note('The activity log is visible to admins only.'));
 return;
 }
 let events = [];
 try {
 const data = await window.apiFetch('/api/audit?limit=200');
 events = data.events || [];
 } catch (e) {
 host.innerHTML = card(note(`Failed to load activity: ${escValue(e.message || String(e))}`));
 return;
 }
 if (!events.length) {
 host.innerHTML = card(note('No activity recorded yet.'));
 return;
 }
 const rows = events.map((ev) => {
 const when = ev.timestamp ? new Date(ev.timestamp).toLocaleString() : '';
 const action = AUDIT_ACTION_LABELS[ev.action] || ev.action;
 const failed = ev.action === 'auth.login_failed';
 const detail = [ev.target, ev.detail].filter(Boolean).map(escValue).join(' · ');
 return `<tr><td>${escValue(when)}</td><td><b>${escValue(ev.actor || '—')}</b></td><td${failed ? ' class="is-bad"' : ''}>${escValue(action)}</td><td>${detail || ''}</td><td>${escValue(ev.ip || '')}</td></tr>`;
 }).join('');
 host.innerHTML = `${card(`<table class="st-log"><thead><tr><th>When</th><th>Who</th><th>Action</th><th>Detail</th><th>IP</th></tr></thead><tbody>${rows}</tbody></table>`)}
 ${note(`The last ${events.length} events.`)}`;
 }

 window.SettingsPage = {
 // What the cards of the backups (pages/backup-ui.js), of Discord (pages/discord-settings.js) and of what
 // AutoAR does by itself (pages/server-settings.js) are made of.
 parts: { row, field, fields, checkBox, chip, actions, card, group, note, draw, saved },
 clearSessionState,
 loadConfig,
 loadProviderHealth,
 renderSettings,
 settingsTab,
 loadSettingsAccounts,
 addAccount,
 saveEditAccount,
 toggleAccount,
 setAccountMoneyShare,
 deleteAccount,
 checkAccount,
 checkAllAccounts,
 copyEnvSecret,
 copyAccountField,
 copyAccountTOTP,
 h1SessionStrip,
 saveErrorMessage,
 ACCT_PLATFORMS,
 loadAIProviders,
 saveTimeoutSettings,
 saveR2Settings,
 saveBBHunterID,
 loadProxyPool,
 showProxyForm,
 saveProxyForm,
 closeProxyForm,
 editProxyItem,
 deleteProxyItem,
 testProxyItem,
 saveHackAdvisorCreds,
 savePDKeys,
 clearPDKeys,
 testPDKeys,
 checkSubfinderEnvs,
 saveBinanceKeys,
 saveBybitKeys,
 saveShodanKeys,
 saveDockerHub,
 clearShodanKeys,
 addSubfinderKey,
 setSubfinderKey,
 clearSubfinderKey,
 SUBFINDER_PROVIDERS,
 loadUsersPanel,
 addUser,
 setUserRole,
 toggleUserDisabled,
 resetUserPassword,
 deleteUser,
 changeMyPassword,
 loadAuditLog,
 settingsSearch,
 refreshHealth,
 // The MCP handlers are declared below; function declarations hoist, so listing
 // them here is what actually puts them on window.SettingsPage. They were left
 // outside the IIFE and unexported, which made the Rotate button a no-op.
 loadMCPStatus,
 rotateMCP,
 copyMCPToken,
 loadMCPMembers,
 createMCPMember,
 revokeMCPMember,
 copyMCPMemberToken,
 loadGmail,
 gmailCard,
 connectGmail,
 disconnectGmail,
 saveGmailAliases,
 saveGmailAllMail,
 copyGmailRedirect,
 addClaudeAccount,
 switchClaudeAccount,
 removeClaudeAccount,
 saveMainToken,
 showScanNodeForm,
 saveScanNode,
 toggleScanNode,
 setScanNodeFullScans,
 deleteScanNode,
 checkScanNode,
 };

 // ── MCP server (admin-only) ──────────────────────────────────────────────
 async function loadMCPStatus() {
 const line = document.getElementById('mcp-status-line');
 if (!line || !isAdmin()) return;
 try {
 const st = await window.apiFetch('/api/mcp/status');
 const last = st.last_used && st.last_used !== '1970-01-01T00:00:00Z' ? new Date(st.last_used).toLocaleString() : 'never';
 line.textContent = `${st.tools} tools${st.member_tools != null ? `, ${st.member_tools} of them with a member token` : ''}. Last used: ${last}.`;
 const state = document.getElementById('mcp-status-chip');
 if (state) state.innerHTML = st.enabled ? chip('Active', 'ok') : chip('None');
 loadMCPMembers();
 } catch (e) {
 line.textContent = 'status unavailable: ' + e.message;
 }
 }

 async function rotateMCP() {
 const out = document.getElementById('mcp-token-out');
 if (!out) return;
 if (!await window.uiConfirm('Rotate the MCP token? The previous token stops working immediately.')) return;
 try {
 const r = await window.apiPost('/api/mcp/rotate-token', {});
 out.value = r.token || '';
 document.getElementById('mcp-token-new').hidden = false;
 out.focus();
 out.select(); // so ⌘C works straight away, not only the Copy button
 window.showToast('success', 'Rotated', 'Copy the new token now. It is shown only here.');
 loadMCPStatus();
 } catch (e) {
 window.showToast('error', 'Error', e.message);
 }
 }

 // Copies what is in the box — the token just issued. There is deliberately no
 // way to read an existing token back out of the server.
 async function copyMCPToken() {
 const out = document.getElementById('mcp-token-out');
 const token = out && out.value.trim();
 if (!token) {
 window.showToast('error', 'Nothing to copy', 'Rotate the token first. An existing token cannot be shown again.');
 return;
 }
 try {
 await window.ClipboardUtilsPage.copyToClipboard(token);
 window.showToast('success', 'Copied', 'MCP token copied. Paste it into your client now.');
 } catch (e) {
 out.select();
 window.showToast('error', 'Copy blocked', 'The browser refused to copy. The token is selected: press ⌘C / Ctrl+C.');
 }
 }

 // ── MCP member tokens (admin-only) ────────────────────────────────────────
 function mcpWhen(ts) {
 return ts ? new Date(ts * 1000).toLocaleString() : 'never';
 }

 async function loadMCPMembers() {
 const box = document.getElementById('mcp-member-list');
 if (!box) return;
 try {
 const r = await window.apiFetch('/api/mcp/member-tokens');
 box.innerHTML = (r.tokens || []).map((m) => row({
 key: `mcp-${escValue(m.id)}`, tile: icon('key'), name: escValue(m.label),
 about: escValue(`Last used: ${mcpWhen(m.last_used)}. Created ${mcpWhen(m.created)}${m.created_by ? ' by ' + m.created_by : ''}.`),
 act: `<button type="button" class="btn btn-ghost btn-sm is-danger" data-mcp-revoke="${escValue(m.id)}">Revoke</button>`,
 })).join('') || note('None yet.');
 box.querySelectorAll('[data-mcp-revoke]').forEach(b => b.addEventListener('click', () => revokeMCPMember(b.getAttribute('data-mcp-revoke'))));
 } catch (e) {
 box.textContent = 'member tokens unavailable: ' + e.message;
 }
 }

 async function createMCPMember() {
 const input = document.getElementById('mcp-member-label');
 const label = input ? input.value.trim() : '';
 if (!label) {
 window.showToast('error', 'Label needed', 'Name who or what will use this token.');
 return;
 }
 try {
 const r = await window.apiPost('/api/mcp/member-tokens', { label });
 const wrap = document.getElementById('mcp-member-new');
 const out = document.getElementById('mcp-member-token-out');
 if (wrap) wrap.hidden = false;
 if (out) { out.value = r.token || ''; out.focus(); out.select(); }
 if (input) input.value = '';
 saved('mcp-member-label');
 window.showToast('success', 'Member token created', 'Copy it now. It is shown only here.');
 loadMCPStatus();
 } catch (e) {
 window.showToast('error', 'Error', e.message);
 }
 }

 async function revokeMCPMember(id) {
 if (!id || !await window.uiConfirm('Revoke this member token? Clients using it stop working immediately.')) return;
 try {
 await window.apiDelete('/api/mcp/member-tokens/' + encodeURIComponent(id));
 window.showToast('success', 'Revoked', 'Member token revoked');
 loadMCPStatus();
 } catch (e) {
 window.showToast('error', 'Error', e.message);
 }
 }

 async function copyMCPMemberToken() {
 const out = document.getElementById('mcp-member-token-out');
 const token = out && out.value.trim();
 if (!token) return;
 try {
 await window.ClipboardUtilsPage.copyToClipboard(token);
 window.showToast('success', 'Copied', 'Member token copied.');
 } catch (e) {
 out.select();
 window.showToast('error', 'Copy blocked', 'The token is selected, press ⌘C / Ctrl+C.');
 }
 }

 // ── Integrations: the Gmail accounts for sign-ups ──

 // Google sends the browser back to this page with a state and a code. They leave the
 // address at once, so that no history and no bookmark keeps them.
 let gmailBack = (() => {
   const at = window.location;
   if (!at || at.pathname !== '/settings' || !at.search) return null;
   const q = new URLSearchParams(at.search);
   const back = { state: q.get('state') || '', code: q.get('code') || '', error: q.get('error') || '' };
   if (!back.state || !(back.code || back.error)) return null;
   window.history.replaceState(window.history.state, '', at.pathname);
   return back;
 })();
 let gmailFinished = null; // resolves to what went wrong with it, or to nothing

 const gmailRedirect = () => window.location.origin + '/settings';
 // Whether Google takes that address (gmailRedirectOK in gmail_api.go).
 const gmailRedirectOK = () => {
   const [, scheme, host] = window.location.origin.match(/^(https?):\/\/(.*?)(?::\d+)?$/) || [];
   return ['localhost', '127.0.0.1', '[::1]'].includes(host) || (scheme === 'https' && host.includes('.') && !/^\[|^[\d.]+$/.test(host));
 };

 let gmailShown = null; // what the card shows, for its buttons

 // The OAuth client Google wants. It is asked for once, before the first account.
 function gmailClientForm(s) {
 const google = (path, text) => link(`https://console.cloud.google.com/${path}`, text);
 return `<div class="st-name">Once for this AutoAR</div>
 ${note('Google wants every site that reads Gmail registered by its owner. After this, each account is one click.')}
 <ol class="st-steps">
 <li>Open ${google('auth/overview/personal', "Google's page for a personal app")}, or ${google('auth/clients', 'Clients')} in a project of the user type "External", and make a client of the type "Web application" with the redirect address below. A personal app takes only the Google account that made it, and no other (Google says client_user_mismatch); "External" takes them all.</li>
 <li>Enable the ${google('apis/library/gmail.googleapis.com', 'Gmail API')} in the same project. If its user type is "External", set it to "In production" under ${google('auth/audience', 'Audience')} too: in "Testing" Google ends every account after 7 days.</li>
 <li>Paste the client ID and secret here. Google shows the secret only once. If it warns later that the app is not verified, go on: it is your own.</li>
 </ol>
 <div class="st-field"><label for="gmail-redirect">Redirect address</label><div class="st-in"><input type="text" id="gmail-redirect" class="form-control premium-input" readonly value="${escValue(gmailRedirect())}">${button('Copy', 'copyGmailRedirect()')}</div></div>
 ${fields(field({ id: 'gmail-client-id', label: 'Client ID', value: s.client_id }), field({ id: 'gmail-client-secret', label: 'Client secret', secret: true, saved: s.client_set }))}
 ${actions(saveButton('connectGmail(true)', 'Save and connect'))}`;
 }

 function gmailCard(s, problem) {
 const alert = (html, kind) => `<p class="st-note is-${kind}" role="alert">${html}</p>`;
 const gmail = (r) => row({ key: 'gmail', tile: icon('mail'), name: 'Gmail', ...r });
 if (!s.engine) return gmail({ about: 'The AutoAi engine is not set up, so no run can sign up anywhere.' });
 const here = gmailRedirectOK();
 const production = `set it to "In production" under ${link('https://console.cloud.google.com/auth/audience', 'Audience')}`;
 const connect = s.accounts.length ? 'Add another' : 'Connect with Google';
 let out = [problem, s.error, s.warning].filter(Boolean).map((t) => alert(escValue(t), 'bad')).join('');
 if (!s.allowed) out += alert('Sign-ups are switched off on the server (AUTOAR_HUNT_ALLOW_SENSITIVE).', 'warn');
 if (!here) out += alert('Google sends a browser back only to an https address with a domain name, or to localhost. Open AutoAR there to connect.', 'warn');
 out += gmail({
 about: `AutoAi runs sign up with addresses of these mailboxes, and ${s.all_mail ? 'may read all mail in them' : 'read only the mails to those addresses'}.`,
 ...(here && { edit: gmailClientForm(s), ...(s.client_set ? { act: button(connect, 'connectGmail()', 'btn-primary'), open: 'Change Google app' } : { open: connect, cls: 'btn-primary' }) }),
 });
 const aliases = s.aliases || [];
 const names = row({
 key: 'researcher', name: 'Researcher addresses', open: aliases.length ? 'Edit' : 'Add',
 about: aliases.length ? escValue(aliases.join(', ')) : 'AutoAi runs on HackerOne, Bugcrowd and Intigriti can sign up with your address there.',
 edit: fields(field({ id: 'gmail-aliases', label: 'Your addresses at the platforms', value: aliases.join(', '), hint: 'you@wearehackerone.com, you@bugcrowdninja.com, you@intigriti.me' }))
 + note('With several at one platform, an AutoAi run uses the first, or the one chosen in New AutoAi run. The platform has to forward them to one of the mailboxes above, or runs never see the confirmation mails.') + actions(saveButton('saveGmailAliases()', 'Save')),
 });
 // One that is on can always be switched off, also with no account left.
 const allMail = !s.accounts.length && !s.all_mail ? '' : row({
 key: 'all-mail', name: 'AutoAi runs may read all mail', open: 'Details',
 about: s.all_mail ? 'Every mail, also login codes and password resets of other accounts.' : 'Only mails to addresses AutoAR gave them.',
 edit: note('<b>On:</b> every AutoAi run with Email inbox can read every mail in the connected mailboxes, also login codes and password resets of other accounts. What it reads goes to the AI models and stays in the run. Members can open runs and tell them what to do, so they can read all this mail too. Mails from the bounty platforms and from Google stay hidden.')
 + note('<b>Off:</b> an AutoAi run reads only mails to addresses AutoAR gave it.'),
 end: switchBox('AutoAi runs may read all mail', s.all_mail, 'saveGmailAllMail(this)'),
 });
 return out + s.accounts.map((a, i) => row({
 name: escValue(a.address), chips: a.ended ? chip('Ended', 'bad') : chip('Connected', 'ok'),
 about: a.ended ? `If this happens every 7 days, the Google app is in "Testing": ${production}.`
 : a.ends_at ? `Google ends this on ${escValue(new Date(a.ends_at * 1000).toLocaleDateString())}. A Google app in "Testing" loses its accounts after 7 days: ${production}, then connect again.` : '',
 act: a.ended && here && s.client_set ? button('Connect again', 'connectGmail()') : '',
 end: button(a.ended ? 'Remove' : 'Disconnect', `disconnectGmail(${i})`),
 })).join('') + allMail + (s.accounts.length || aliases.length ? names : '');
 }

 function showGmail(s, problem) {
   gmailShown = s;
   const card = document.getElementById('gmail-card');
   if (card) draw(card, gmailCard(s, problem));
 }

 // The page is drawn more than once while it loads: each time waits for the one answer,
 // and writes to the card that is there by then.
 async function loadGmail() {
   if (!document.getElementById('gmail-card')) return;
   if (gmailBack) {
     gmailFinished = window.apiPost('/api/settings/gmail/finish', gmailBack).then(s => ({ warning: s.warning }), e => ({ problem: 'Not connected. ' + e.message }));
     gmailBack = null;
   }
   try {
     const { warning, problem } = await gmailFinished || {};
     showGmail({ warning, ...await window.apiFetch('/api/settings/gmail') }, problem);
   } catch (e) {
     const card = document.getElementById('gmail-card');
     if (card) draw(card, `<p class="st-note is-bad" role="alert">Failed to load: ${escValue(e.message)}</p>`);
   }
 }

 // connectGmail goes to Google. With form it saves the client typed there first.
 async function connectGmail(form) {
   const value = id => document.getElementById(id).value.trim();
   const client = form ? { client_id: value('gmail-client-id'), client_secret: value('gmail-client-secret') } : {};
   try {
     const r = await window.apiPost('/api/settings/gmail/connect', { ...client, redirect: gmailRedirect() });
     if (form) { // the browser can come back to this very page with its Back button
       saved('gmail-client-id');
       showGmail({ ...gmailShown, client_set: true, client_id: client.client_id });
     }
     window.location.assign(r.url);
   } catch (e) {
     window.showToast('error', 'Not connected', e.message);
   }
 }

 async function saveGmailAliases() {
   try {
     const s = await window.apiPost('/api/settings/gmail/aliases', { aliases: document.getElementById('gmail-aliases').value });
     saved('gmail-aliases');
     showGmail(s);
     window.showToast('success', 'Saved', 'New AutoAi runs sign up with them.');
   } catch (e) {
     window.showToast('error', 'Not saved', e.message);
   }
 }

 async function saveGmailAllMail(box) {
   const on = box.checked;
   box.disabled = true;
   try {
     showGmail(await window.apiPost('/api/settings/gmail/all-mail', { on }));
     window.showToast('success', 'Saved', on ? 'AutoAi runs with Email inbox may read all mail.' : 'AutoAi runs read only mails to addresses AutoAR gave them.');
   } catch (e) {
     box.checked = !on;
     box.disabled = false;
     window.showToast('error', 'Not saved', e.message);
   }
 }

 async function disconnectGmail(i) {
   const { address, ended } = gmailShown.accounts[i];
   if (!ended && !await window.uiConfirm(`Disconnect ${address}? AutoAi runs can no longer read the mails to its addresses.`, { confirmLabel: 'Disconnect', danger: true })) return;
   try {
     showGmail(await window.apiDelete('/api/settings/gmail?address=' + encodeURIComponent(address)));
   } catch (e) {
     window.showToast('error', 'Not disconnected', e.message);
   }
 }

 async function copyGmailRedirect() {
   try {
     await window.copyToClipboard(gmailRedirect());
     window.showToast('success', 'Copied', 'Redirect address copied.');
   } catch (e) {
     document.getElementById('gmail-redirect').select();
     window.showToast('error', 'Copy blocked', 'The address is selected, press ⌘C / Ctrl+C.');
   }
 }

 // ── Lists with a form to add one ──
 const showForm = (id, on) => `document.getElementById('${id}').hidden=${!on}`;
 const plainButton = (text, js) => `<button type="button" class="btn btn-ghost btn-sm" onclick="${js}">${text}</button>`;
 const addForm = (id, save, more, ...inputs) => `<div class="st-item" id="${id}" hidden><div class="st-edit">${fields(...inputs)}${more}
   ${actions(saveButton(`${save}()`), plainButton('Cancel', showForm(id, false)))}</div></div>`;
 // closeForm empties a form whose entry was saved, so that no key stays in the page.
 function closeForm(id) {
   const form = document.getElementById(id);
   forget(form);
   fieldsOf(form).forEach((el) => { el.value = el.defaultValue; });
   form.hidden = true;
 }
 // name and about are the user's own words, act are the calls of its buttons.
 const listRow = (name, chips, about, act, bad = '') => row({ name: escValue(name), chips,
   about: escValue(about) + (bad ? `<div class="is-bad" role="alert">${escValue(bad)}</div>` : ''),
   act: act.map((a) => (typeof a === 'string' ? a : button(...a))).join('') });
 const lastUsed = (at) => (at ? `Last used ${new Date(at).toLocaleString()}` : 'Never used');

 // ── Scan nodes: other servers that run the scans ────────────────────────────

 let scanNodes = [];
 let scanNodesTimer = null;

 function scanNodesSection() {
   return `<div class="st-card">
     ${addForm('scan-node-form', 'saveScanNode', note('The server needs Docker and about 5 GB of free disk. Use a key without a passphrase, made for scan nodes only.'),
       field({ id: 'sn-label', label: 'Label', hint: 'e.g. scanner-1' }), field({ id: 'sn-host', label: 'Host', hint: '203.0.113.10' }),
       field({ id: 'sn-port', label: 'SSH port', type: 'number', value: '22' }), field({ id: 'sn-user', label: 'SSH user', value: 'root' }),
       field({ id: 'sn-key', label: 'SSH private key', lines: 4, hint: '-----BEGIN OPENSSH PRIVATE KEY-----' }))}
     <div class="st-list" id="scan-nodes-panel">${note('Loading…')}</div>
   </div>`;
 }

 // The node added last: a new one can use its key.
 const lastScanNode = () => scanNodes.reduce((a, b) => (a && a.id > b.id ? a : b), null);

 function showScanNodeForm() {
   const form = document.getElementById('scan-node-form');
   form.hidden = !form.hidden;
   const last = lastScanNode();
   if (form.hidden || !last) return;
   document.getElementById('sn-key').placeholder = `Leave empty to use the key of "${last.label}"`;
   document.getElementById('sn-user').value = last.user;
 }

 // What a node is doing: [text, class of the chip].
 function scanNodeState(n) {
   if (!n.enabled) return ['Off', ''];
   if (n.now) return [n.now === 'checking' ? 'Checking…' : 'Downloading AutoAR…', ''];
   if (n.last_check_error) return ['Does not work', 'warn'];
   if (!n.last_check_at) return ['Not checked yet', ''];
   if (n.running) return [n.running === 1 ? 'Running 1 scan' : `Running ${n.running} scans`, 'ok'];
   return ['Ready', 'ok'];
 }

 function scanNodeRow(n) {
   const checked = n.last_check_at ? ` · checked ${new Date(n.last_check_at).toLocaleString()}` : '';
   const places = [1, 2, 3, 4].map(i => `<option value="${i}" ${i === n.full_scans ? 'selected' : ''}>${i} full scan${i > 1 ? 's' : ''} at once</option>`).join('');
   return listRow(n.label, chip(...scanNodeState(n)), `${n.user}@${n.host}:${n.port}${checked}`, [
     `<select aria-label="Full scans at once on ${escValue(n.label)}" onchange="window.SettingsPage.setScanNodeFullScans(${Number(n.id)}, this.value)">${places}</select>`,
     ['Check', `checkScanNode(${Number(n.id)})`],
     [n.enabled ? 'Disable' : 'Enable', `toggleScanNode(${Number(n.id)})`],
     ['Remove', `deleteScanNode(${Number(n.id)})`, 'btn-ghost is-danger']], n.last_check_error);
 }

 async function loadScanNodes() {
   const panel = document.getElementById('scan-nodes-panel');
   if (!panel) return;
   clearTimeout(scanNodesTimer);
   try {
     const data = await window.apiFetch('/api/scan-nodes');
     scanNodes = (data && data.nodes) || [];
     panel.innerHTML = scanNodes.length ? scanNodes.map(scanNodeRow).join('') : note('No scan nodes: scans run on this server.');
     if (scanNodes.some(n => n.now)) scanNodesTimer = setTimeout(loadScanNodes, 4000);
   } catch (e) {
     panel.innerHTML = note(`Could not load scan nodes: ${escValue(e.message || String(e))}`);
   }
 }

 async function saveScanNode() {
   const label = document.getElementById('sn-label').value.trim();
   const host = document.getElementById('sn-host').value.trim();
   const port = parseInt(document.getElementById('sn-port').value, 10) || 22;
   const user = document.getElementById('sn-user').value.trim() || 'root';
   const ssh_key = document.getElementById('sn-key').value.trim();
   if (!label || !host) { window.showToast('error', 'Missing', 'Label and host are required.'); return; }
   if (!ssh_key && !lastScanNode()) { window.showToast('error', 'Missing', 'The first node needs an SSH key.'); return; }
   try {
     await window.apiPost('/api/scan-nodes', { label, host, port, user, ssh_key });
     closeForm('scan-node-form');
     window.showToast('success', 'Saved', `Scans run on "${label}" from now on. It downloads AutoAR first.`);
     setTimeout(loadScanNodes, 500);
   } catch (e) {
     window.showToast('error', 'Not saved', e.message || String(e));
   }
 }

 async function setScanNodeFullScans(id, value) {
   try {
     await window.apiPost(`/api/scan-nodes/${id}/full-scans`, { full_scans: Number(value) });
     window.showToast('success', 'Saved', 'Waiting full scans start by themselves when there is room.');
   } catch (e) {
     window.showToast('error', 'Not saved', e.message || String(e));
   }
   loadScanNodes();
 }

 async function toggleScanNode(id) {
   const last = scanNodes.filter(n => n.enabled);
   if (last.length === 1 && last[0].id === id &&
     !await window.uiConfirm('This is the only node that is on. Without it, new scans run on this server again.', { confirmLabel: 'Disable' })) return;
   try {
     await window.apiPost(`/api/scan-nodes/${id}/toggle`);
     setTimeout(loadScanNodes, 300);
   } catch (e) {
     window.showToast('error', 'Not changed', e.message || String(e));
   }
 }

 async function checkScanNode(id) {
   try {
     await window.apiPost(`/api/scan-nodes/${id}/check`);
     setTimeout(loadScanNodes, 300);
   } catch (e) {
     window.showToast('error', 'Not checked', e.message || String(e));
   }
 }

 async function deleteScanNode(id) {
   const node = scanNodes.find(n => n.id === id);
   if (!node) return;
   const others = scanNodes.some(n => n.enabled && n.id !== id);
   const then = others ? 'New scans run on the other nodes.' : 'Without another node, new scans run on this server again.';
   if (!await window.uiConfirm(`Remove "${node.label}"? ${then}`, { confirmLabel: 'Remove', danger: true })) return;
   try {
     await window.apiDelete(`/api/scan-nodes/${id}`);
     loadScanNodes();
   } catch (e) {
     window.showToast('error', 'Not removed', e.message || String(e));
   }
 }

})();
