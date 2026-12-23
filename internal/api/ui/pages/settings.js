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
 const panel = document.getElementById('provider-health');
 if (panel) panel.innerHTML = renderProviderHealthPanel();
 }

 // keyCheckLine shows the latest live check under a field: one line per key,
 // with the vendor's answer for a rejected key.
 function keyCheckLine(row) {
 const chk = row && row.check;
 if (!chk || !(chk.keys || []).length) return '';
 const color = { valid: 'var(--accent-emerald)', rejected: 'var(--accent-red, #e5484d)' };
 const label = { valid: 'valid', rejected: 'rejected', no_results: 'no results', unverified: 'not verifiable' };
 const when = chk.at ? new Date(chk.at).toLocaleTimeString() : '';
 return `<div style="font-size:11px;margin-top:4px;line-height:1.5;color:var(--text-muted)">${chk.keys.map((k) => `<div><code>${escValue(k.key)}</code> <strong style="color:${color[k.status] || 'inherit'}">${escValue(label[k.status] || k.status)}</strong>${k.status === 'valid' ? ` — ${Number(k.results) || 0} subdomains of ${escValue(chk.domain)}` : (k.detail ? ' — ' + escValue(k.detail) : '')}</div>`).join('')}${when ? `<div>checked ${escValue(when)}</div>` : ''}</div>`;
 }

 // healthBadge turns one verdict into a chip. Only states that need the
 // operator's attention get a colour; "working" stays quiet so the problems
 // are what the eye lands on.
 function healthBadge(row) {
 if (!row || !row.health) return '';
 const map = {
 working: ['badge-done', 'working'],
 failing: ['badge-failed', 'failing'],
 missing: ['badge-failed', 'not a subfinder source'],
 skipped: ['badge-failed', 'skipped'],
 quiet: ['badge-muted', 'no results yet'],
 unknown: ['badge-muted', 'not run yet'],
 unverified: ['badge-muted', 'not verifiable'],
 checking: ['badge-starting', 'checking…'],
 unconfigured: ['', ''],
 };
 const [cls, text] = map[row.health] || ['', ''];
 if (!text) return '';
 const perKey = (row.check && row.check.keys || []).map((k) => `\n${k.key}: ${k.status}${k.detail ? ' — ' + k.detail : ''}`).join('');
 const title = (row.detail || '') + (row.runs ? ` — ${row.results_total} subdomain(s) over ${row.runs} run(s)` : '') + perKey;
 return `<span class="badge ${cls}" title="${title.replace(/"/g, '&quot;')}">${text}</span>`;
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

 // whBadge renders a purpose webhook's state: muted (silenced, no fallback) wins
 // over the configured/fallback distinction so a muted channel reads clearly.
 function whBadge(muted, isSet) {
 if (muted) return '<span class="badge badge-muted">muted</span>';
 return isSet ? '<span class="badge badge-done">configured</span>' : '<span class="badge badge-failed">fallback monitor</span>';
 }

 function renderSettings() {
 const cfg = window.state.config;
 const isAdmin = !!(window.state._me && window.state._me.role === 'admin');
 const el = document.getElementById('settings-container');
 if (!el || !cfg) return;

 const item = (label, value, hint = '', cls = '') => `
 <div class="settings-item">
 <div class="settings-label">
 <div class="settings-title">${label}</div>
 ${hint ? `<div class="settings-hint">${hint}</div>` : ''}
 </div>
 <div class="settings-value ${cls}">${escValue(String(value ?? '—'))}</div>
 </div>`;

 // Masked secret-token row: password input (never pre-filled), placeholder shows
 // whether a value is already saved, Save button calls the given handler.
 const tokenRow = (title, hint, inputId, saveFn, placeholder, isSet) => `
 <div class="settings-item">
 <div class="settings-label">
 <div class="settings-title">${title}</div>
 <div class="settings-hint">${hint} ${isSet ? '<span class="badge badge-done">configured</span>' : '<span class="badge badge-failed">not set</span>'}</div>
 </div>
 <div class="settings-control">
 <input type="password" id="${inputId}" value="" placeholder="${isSet ? '••••••• (saved)' : escValue(placeholder)}" class="form-control premium-input">
 <button class="btn btn-primary" onclick="${saveFn}">Save</button>
 </div>
 </div>`;

 // One side-nav entry. Keeps the .settings-tab class and data-tab attribute so
 // settingsTab() and anything else keyed on them works unchanged.
 const navBtn = (tab, label, sub) => `
 <button class="settings-tab" data-tab="${tab}" role="tab" onclick="window.SettingsPage.settingsTab('${tab}')">
 <span class="settings-tab-label">${label}</span>
 <span class="settings-tab-sub">${sub}</span>
 </button>`;

 el.innerHTML = `
 <div class="settings-container-premium settings-shell">
 <aside class="settings-side">
 <div class="settings-search-row">
 <input type="search" id="settings-search" class="settings-search" placeholder="Search settings…"
 autocomplete="off" spellcheck="false" aria-label="Search all settings"
 oninput="window.SettingsPage.settingsSearch(this.value)">
 <div class="settings-toolbar">
 <button type="button" class="settings-tool" id="settings-expand-all" onclick="window.SettingsPage.expandAllSections()" title="Open every section on this page">Expand all</button>
 <button type="button" class="settings-tool" id="settings-collapse-all" onclick="window.SettingsPage.collapseAllSections()" title="Collapse every section">Collapse</button>
 <button type="button" class="settings-tool" id="settings-advanced-toggle" aria-pressed="false" onclick="window.SettingsPage.toggleAdvanced()" title="Show rarely-used and risky settings">Advanced</button>
 </div>
 </div>
 <nav class="settings-nav" role="tablist" aria-label="Settings sections">
 ${navBtn('platforms', 'Platforms &amp; Keys', 'Accounts, recon &amp; provider keys')}
 ${navBtn('ai', 'AI Providers', 'Keys &amp; models')}
 ${navBtn('notifications', 'Notifications', 'Discord channels &amp; mute')}
 ${navBtn('timeouts', 'Scans & Timeouts', 'Parallel scans, phase ceilings')}
 ${navBtn('users', 'Users', 'Dashboard accounts &amp; password')}
 ${navBtn('status', 'System', 'Version, storage &amp; backups')}
 ${navBtn('audit', 'Audit', 'Activity log')}
 ${isAdmin ? navBtn('mcp', 'MCP Server', 'AI control surface token') : ''}
 ${isAdmin ? navBtn('connectors', 'Hunt Connectors', 'MCPs, browser, interceptor, SMS') : ''}
 ${isAdmin ? navBtn('gmail', 'Gmail for sign-ups', 'Addresses for test accounts') : ''}
 </nav>
 </aside>
 <div class="settings-panes">
 <div class="settings-search-empty" id="settings-search-empty" hidden></div>
 ${isAdmin ? `
 <div class="settings-section" data-tab="mcp">
 <div class="settings-section-header"> MCP Server</div>
 <div class="settings-section-body">
 <div class="settings-item">
 <div class="settings-label">
 <div class="settings-title">AI control surface</div>
 <div class="settings-hint">External AI clients drive AutoAR through POST /mcp (findings, scans, settings, monitors — never submissions). Token is admin-only and shown once at rotation.</div>
 </div>
 <div class="settings-value" id="mcp-status-line">loading…</div>
 </div>
 <div class="settings-item">
 <div class="settings-label">
 <div class="settings-title">MCP token</div>
 <div class="settings-hint">Rotating immediately revokes the previous token. The dashboard <strong>never shows an existing token again</strong> — copy it here before you leave the page, otherwise rotate a fresh one and update your clients.</div>
 </div>
 <div class="settings-control">
 <input type="text" id="mcp-token-out" readonly class="form-control premium-input" placeholder="rotate to issue a new token" style="font-family:var(--font-mono);font-size:12px">
 <button class="btn btn-secondary" id="mcp-token-copy" title="Copy the new token to the clipboard" onclick="window.SettingsPage.copyMCPToken()" disabled>Copy</button>
 <button class="btn btn-primary" onclick="window.SettingsPage.rotateMCP()">Rotate</button>
 </div>
 </div>
 <div class="settings-item">
 <div class="settings-label">
 <div class="settings-title">Member tokens</div>
 <div class="settings-hint">Limited MCP access for another agent or a teammate: findings, scans, programs, recon, CVEs and coverage only. A member token <strong>cannot</strong> list, read or change settings, API keys, platform accounts, test credentials, leaked secrets or money. It can delete findings, but none of a private scan. Each token is shown once, stored hashed, and can be revoked on its own.</div>
 </div>
 <div class="settings-control">
 <input type="text" id="mcp-member-label" data-no-dirty="1" maxlength="64" class="form-control premium-input" placeholder="label — who or what uses it">
 <button class="btn btn-primary" onclick="window.SettingsPage.createMCPMember()">Create</button>
 </div>
 </div>
 <div class="settings-item" id="mcp-member-new" hidden>
 <div class="settings-label">
 <div class="settings-title">New member token</div>
 <div class="settings-hint">Copy it now — it is never shown again.</div>
 </div>
 <div class="settings-control">
 <input type="text" id="mcp-member-token-out" readonly class="form-control premium-input" style="font-family:var(--font-mono);font-size:12px">
 <button class="btn btn-secondary" onclick="window.SettingsPage.copyMCPMemberToken()">Copy</button>
 </div>
 </div>
 <div class="settings-item">
 <div class="settings-value" id="mcp-member-list" style="width:100%">loading…</div>
 </div>
 </div>
 </div>` : ''}
 ${isAdmin ? `
 <div class="settings-section" data-tab="connectors">
 <div class="settings-section-header">Hunt Connectors</div>
 <div class="settings-section-description">
 MCP servers the hunt agents may use, each with its token: your proxy (Caido, Burp), a browser, an SMS or mail service. Every hunt gets them.
 </div>
 <div class="settings-section-body">
 <div class="settings-item">
 <div class="settings-label"><div class="settings-title" id="conn-form-title">Add Connector</div></div>
 <div class="settings-value">
 <select id="conn-kind" aria-labelledby="conn-form-title" class="form-control premium-input" data-no-dirty="1" style="max-width:200px">
   <option value="">Select type…</option>
   <option value="mcp_server">MCP Server</option>
 </select>
 </div>
 </div>
 <div id="conn-form" style="display:none">
 <div class="settings-item">
   <div class="settings-label"><div class="settings-title">Label</div><div class="settings-hint">A short name for this connector</div></div>
   <div class="settings-value"><input type="text" id="conn-label" class="form-control premium-input" data-no-dirty="1" placeholder="e.g. My Caido proxy"></div>
 </div>
 <div class="settings-item" id="conn-endpoint-row">
   <div class="settings-label"><div class="settings-title">Endpoint / URL</div><div class="settings-hint">Server address or connection URL</div></div>
   <div class="settings-value"><input type="text" id="conn-endpoint" class="form-control premium-input" data-no-dirty="1" placeholder="e.g. http://localhost:8080"></div>
 </div>
 <div class="settings-item" id="conn-token-row">
   <div class="settings-label"><div class="settings-title">Auth Token / API Key</div><div class="settings-hint" id="conn-token-hint">Authentication credential (stored encrypted)</div></div>
   <div class="settings-value"><input type="password" id="conn-token" class="form-control premium-input" data-no-dirty="1" placeholder="Token or API key"></div>
 </div>
 <div class="settings-item">
   <div class="settings-label"><div class="settings-title">Sensitive</div><div class="settings-hint">Tick this for phone numbers, mailboxes, account creation or payments. Hunts get it only when AutoAR runs with AUTOAR_HUNT_ALLOW_SENSITIVE=1, and every call waits for an approval.</div></div>
   <div class="settings-value"><input type="checkbox" id="conn-sensitive" data-no-dirty="1" aria-label="Sensitive"></div>
 </div>
 <div class="settings-item">
   <div class="settings-value">
     <button class="btn btn-primary" onclick="window.SettingsPage.saveConnector()">Save Connector</button>
     <button class="btn btn-ghost" id="conn-test" onclick="window.SettingsPage.testConnectorForm()">Test</button>
     <button class="btn btn-ghost" onclick="window.SettingsPage.closeConnectorForm()">Cancel</button>
     <div id="conn-test-result" class="settings-hint" role="status" style="margin-top:8px"></div>
   </div>
 </div>
 </div>
 <div class="settings-item" style="display:block">
 <div class="settings-label"><div class="settings-title">Configured Connectors</div></div>
 <div id="conn-list" style="width:100%;font-size:13px">Loading…</div>
 </div>
 </div>
 </div>` : ''}
 ${isAdmin ? `
 <div class="settings-section" data-tab="gmail">
 <div class="settings-section-header">Gmail for sign-ups</div>
 <div class="settings-section-description">
 A hunt with your permission signs up on its target with addresses of your Gmail (name+something@gmail.com), at most 5. It reads the mails to those addresses and no other mail.
 </div>
 <div class="settings-section-body" id="gmail-card"><div class="settings-loose settings-hint">Loading…</div></div>
 </div>` : ''}
 <div class="settings-section" data-tab="status">
 <div class="settings-section-header"> System Health</div>
 <div class="settings-section-description">
 Live self-check: database reachability, free disk and memory pressure, sampled every few minutes by the server. The server alerts Discord (at most once an hour) when the database is unreachable, disk drops under 1&nbsp;GB, or memory passes 90%.
 </div>
 <div class="settings-section-body">
 <div id="settings-health-panel">
 <div class="settings-hint" style="padding:12px">Loading health…</div>
 </div>
 </div>
 </div>

 <div class="settings-section" data-tab="status">
 <div class="settings-section-header"> System Status</div>
 <div class="settings-section-body">
 ${item('Version', cfg.version)}
 ${item('Deployment Mode', cfg.mode, 'Current operational profile')}
 ${item('Database Type', cfg.db_type, 'Backend persistence engine')}
 <div class="settings-item">
 <div class="settings-label">
 <div class="settings-title">Authentication</div>
 <div class="settings-hint">Dashboard API security status</div>
 </div>
 <div class="settings-value">
 <span class="badge ${cfg.auth_enabled ? 'badge-done' : 'badge-failed'}">
 ${cfg.auth_enabled ? ' Active' : ' Public (Warning)'}
 </span>
 </div>
 </div>
 </div>
 </div>

 <div class="settings-section" data-tab="ai">
 <div class="settings-section-header"> AI Providers</div>
 <div class="settings-section-description">
 One provider handles every AI feature (the AI agent, reports, CVE Radar, monitor suggestions).
 The official <strong>DeepSeek API</strong> is the default; the others are optional alternatives.
 Keys are stored in the database; only the copy button brings one back.
 </div>
 <div class="settings-section-body" id="ai-providers-panel">
 <div class="settings-hint" style="padding:12px">Loading AI providers…</div>
 </div>
 </div>

 <div class="settings-section" data-tab="platforms">
 <div class="settings-section-header"> Scanner Identity</div>
 <div class="settings-section-description">
 Sent as <code>X-Bug-Bounty-Hunter</code> on every outgoing scan request so target providers know the traffic is authorized testing.
 </div>
 <div class="settings-section-body">
 <div class="settings-item">
 <div class="settings-label">
 <div class="settings-title">Hunter ID</div>
 <div class="settings-hint">Your platform username (e.g. your HackerOne handle). ${cfg.bb_hunter_id ? '<span class="badge badge-done">' + escValue(cfg.bb_hunter_id) + '</span>' : '<span class="badge badge-failed">not set</span>'}</div>
 </div>
 <div class="settings-control">
 <input type="text" id="bb-hunter-id-input" value="" placeholder="${cfg.bb_hunter_id ? escValue(cfg.bb_hunter_id) : 'e.g. 0x88'}" class="form-control premium-input">
 <button class="btn btn-primary" onclick="window.SettingsPage.saveBBHunterID()">Save</button>
 </div>
 </div>
 </div>
 </div>

 <div class="settings-section" data-tab="platforms">
 <div class="settings-section-header"> Proxy Pool</div>
 <div class="settings-section-description">
 Route scan traffic through SOCKS5/HTTP proxies to bypass geo-restrictions and IP bans.
 Proxies are health-checked every 5 minutes; a Discord alert fires when all enabled proxies die.
 </div>
 <div class="settings-section-body">
 <div id="proxy-pool-panel" style="padding:8px 24px 16px;">
 <div style="color:var(--text-muted);font-size:13px;">Loading proxies…</div>
 </div>
 </div>
 </div>

 <div class="settings-section" data-tab="platforms">
 <div class="settings-section-header"> Bug Bounty Platform Accounts</div>
 <div class="settings-section-description">
 Every platform login in one place, stored in the database. Add one or more accounts per
 platform: every <strong>enabled</strong> account is queried and its programs and scope are
 merged. Each account shows a live <strong>validity</strong> tag, and each platform says what
 its login is used for. Secrets are never shown; leave a secret blank when editing to keep it.
 </div>
 <div class="settings-section-body">
 <div id="settings-accounts-manager" style="padding:8px 24px 16px;">
 <div style="color:var(--text-muted);font-size:13px;">Loading accounts…</div>
 </div>
 </div>
 </div>

 <div class="settings-section" data-tab="platforms">
 <div class="settings-section-header"> External Aggregators &amp; Recon Keys</div>
 <div class="settings-section-description">
 Single-value service keys (not per-account) — an aggregator that pulls extra external
 programs, and a recon dataset key. Saved to the database; leave a field blank to keep
 the current value.
 </div>
 <div class="settings-section-body">
 <div class="settings-item">
 <div class="settings-label">
 <div class="settings-title">HackAdvisor <span style="font-size:10px;color:var(--accent-purple);font-weight:600;">external targets</span></div>
 <div class="settings-hint">Bearer token from <a href="https://hackadvisor.io/api-docs" target="_blank" rel="noopener">hackadvisor.io/api-docs</a> — adds Immunefi, Standoff365, BI.ZONE, YesWeHack &amp; self-hosted programs. ${cfg.ha_token_set ? '<span class="badge badge-done">configured</span>' : '<span class="badge badge-failed">not set</span>'}</div>
 </div>
 <div class="settings-control" style="flex-direction:column;align-items:stretch;gap:6px;">
 <div style="display:flex;gap:8px;">
 <input type="password" id="ha-token-input" value="" placeholder="${cfg.ha_token_set ? '••••••• (saved)' : 'ha_...'}" class="form-control premium-input" style="flex:1;">
 <button class="btn btn-primary" onclick="window.SettingsPage.saveHackAdvisorCreds()">Save</button>
 </div>
 <label style="font-size:11px;color:var(--text-muted);display:flex;align-items:center;gap:6px;cursor:pointer;">
 <input type="checkbox" id="ha-include-native-input" ${cfg.ha_include_native ? 'checked' : ''}> Also include its HackerOne/Bugcrowd/Intigriti listings (off = external only, avoids duplicates)
 </label>
 </div>
 </div>
 <div class="settings-item">
 <div class="settings-label">
 <div class="settings-title">ProjectDiscovery API Keys <span style="font-size:11px;color:var(--text-muted);font-weight:500">Chaos + PDCP</span></div>
 <div class="settings-hint">One ProjectDiscovery Cloud key works for the <strong>Chaos</strong> lookup, subfinder's chaos source and the <strong>nuclei template watch</strong>. Add several, comma-separated or one per line: AutoAR rotates through them and skips a key that is refused or rate-limited. Get keys at <a href="https://cloud.projectdiscovery.io" target="_blank" rel="noopener">cloud.projectdiscovery.io</a>. ${(Number(cfg.pd_keys_count) || 0) > 0 ? `<span class="badge badge-done">${(Number(cfg.pd_keys_count) || 0)} key${(Number(cfg.pd_keys_count) || 0) === 1 ? '' : 's'} configured</span>` : '<span class="badge badge-failed">not set</span>'}</div>
 </div>
 <div class="settings-control" style="flex-direction:column;align-items:stretch;gap:6px;">
 <textarea id="pd-keys-input" rows="3" placeholder="${(Number(cfg.pd_keys_count) || 0) > 0 ? '••••••• (saved — paste keys to replace the whole list)' : 'key1, key2, key3'}" class="form-control premium-input" style="resize:vertical;font-family:var(--font-mono);"></textarea>
 <div style="display:flex;gap:8px;flex-wrap:wrap;">
 <button class="btn btn-primary" onclick="window.SettingsPage.savePDKeys()">Save</button>
 ${(Number(cfg.pd_keys_count) || 0) > 0 ? '<button class="btn btn-secondary" id="pd-keys-test-btn" onclick="window.SettingsPage.testPDKeys()">Test keys</button><button class="btn btn-secondary" onclick="window.SettingsPage.clearPDKeys()">Clear all</button>' : ''}
 </div>
 <div id="pd-keys-test" class="pd-keys-test" aria-live="polite"></div>
 </div>
 </div>
 <div class="settings-item">
 <div class="settings-label">
 <div class="settings-title">Docker Hub</div>
 <div class="settings-hint">Used by the Docker exposure scan to pull public images for layer scanning. Without it pulls are anonymous and Docker Hub's per-IP pull limit stops the scan early. Create a <strong>Public Repo Read-only</strong> personal access token at <a href="https://app.docker.com/settings/personal-access-tokens" target="_blank" rel="noopener">Docker account settings</a>. ${cfg.dockerhub_token_set ? '<span class="badge badge-done">token set</span>' : '<span class="badge badge-failed">not set</span>'}</div>
 </div>
 <div class="settings-control" style="flex-direction:column;align-items:stretch;gap:6px;">
 <input id="dockerhub-username-input" class="form-control premium-input" style="flex:none" placeholder="Docker Hub username" value="${escValue(cfg.dockerhub_username || '')}" />
 <input id="dockerhub-token-input" type="password" autocomplete="off" class="form-control premium-input" style="flex:none" placeholder="${cfg.dockerhub_token_set ? '••••••• (saved — enter a new token to replace it)' : 'dckr_pat_…'}" />
 <div style="display:flex;gap:8px;">
 <button class="btn btn-primary" onclick="window.SettingsPage.saveDockerHub()">Save</button>
 </div>
 </div>
 </div>
 <div class="settings-item">
 <div class="settings-label">
 <div class="settings-title">Shodan API Keys</div>
 <div class="settings-hint">One or more Shodan keys — comma-separated or one per line. All keys are passed to subfinder for subdomain enumeration. Stored in the database. ${cfg.shodan_keys_set ? `<span class="badge badge-done">${cfg.shodan_keys_count} key(s) configured</span>` : '<span class="badge badge-failed">not set</span>'}</div>
 </div>
 <div class="settings-control" style="flex-direction:column;align-items:stretch;gap:6px;">
 <textarea id="shodan-keys-input" rows="3" placeholder="${cfg.shodan_keys_set ? '••••••• (saved — paste new keys to replace all)' : 'key1, key2, key3'}" class="form-control premium-input" style="resize:vertical;font-family:var(--font-mono);"></textarea>
 <div style="display:flex;gap:8px;">
 <button class="btn btn-primary" onclick="window.SettingsPage.saveShodanKeys()">Save</button>
 ${cfg.shodan_keys_set ? '<button class="btn btn-secondary" onclick="window.SettingsPage.clearShodanKeys()">Clear all</button>' : ''}
 </div>
 </div>
 </div>
 </div>
 </div>

 <div class="settings-section" data-tab="platforms">
 <div class="settings-section-header">${window.uiIcon('money', 16)} Money Management — Exchange APIs</div>
 <div class="settings-section-description">
 Read-only API keys for the <a href="/money">Money Management</a> page. Create them with
 read permissions only (no trading, no withdrawals):
 <a href="https://www.binance.com/en/my/settings/api-management" target="_blank" rel="noopener">Binance API Management</a>
 (<strong>Read Info</strong>) and
 <a href="https://www.bybit.com/app/user/api-management" target="_blank" rel="noopener">Bybit API Management</a>
 (<strong>Read-Only</strong>). Both exchanges block the server's network, so the Mac relay
 does the daily sync; the keys here serve manual syncs from a network they accept.
 </div>
 <div class="settings-section-body">
 ${tokenRow('Binance API Key', 'The API key (not the secret). Enable Read Info permission only.', 'binance-key-input', 'window.SettingsPage.saveBinanceKeys()', 'your api key', cfg.binance_key_set)}
 ${tokenRow('Binance API Secret', 'The HMAC secret for signing requests.', 'binance-secret-input', 'window.SettingsPage.saveBinanceKeys()', 'your api secret', cfg.binance_secret_set)}
 ${tokenRow('Bybit API Key', 'The API key from Bybit API Management.', 'bybit-key-input', 'window.SettingsPage.saveBybitKeys()', 'your api key', cfg.bybit_key_set)}
 ${tokenRow('Bybit API Secret', 'The HMAC secret for signing requests.', 'bybit-secret-input', 'window.SettingsPage.saveBybitKeys()', 'your api secret', cfg.bybit_secret_set)}
 </div>
 </div>

 <div class="settings-section" data-tab="platforms" data-advanced="1">
 <div class="settings-section-header"> Subfinder Provider Keys</div>
 <div class="settings-section-description">
 Passive-source API keys for subdomain enumeration. Saved to the database and used
 by subfinder on its next run — a stored key overrides the container env of the same
 name; leave a field blank to keep the current value. Chaos and Shodan are configured above.
 </div>
 <div class="settings-section-body">
 <div class="settings-timeout-grid">
 ${SUBFINDER_PROVIDERS.map((p) => {
 const n = (cfg.subfinder_key_counts || {})[p.env] || 0;
 // Single-valued fields (credential pairs, usernames) are set/replaced,
 // not appended — appending would make a bogus "old,new" 2-item list.
 const badge = p.single
 ? (n > 0 ? '<span class="badge badge-done">set</span>' : '')
 : (n > 0 ? `<span class="badge badge-done">${n} key${n > 1 ? 's' : ''}</span>` : '');
 // List providers need all three: + adds, Replace swaps the whole list (what a
 // rotation needs — the burned key must not survive next to the new one), close unsets.
 const btn = p.single
 ? `<button class="btn btn-secondary" title="Set this value (replaces)"
 onclick="window.SettingsPage.setSubfinderKey('${p.env}')">Set</button>`
 : `<button class="btn btn-secondary" title="Add this key, keeping the stored one(s)"
 onclick="window.SettingsPage.addSubfinderKey('${p.env}')">+</button>
 <button class="btn btn-secondary" title="Replace every stored key with this one"
 onclick="window.SettingsPage.setSubfinderKey('${p.env}')">Replace</button>` +
 (n > 0 ? `<button class="btn btn-secondary" aria-label="Remove every stored key for this provider" title="Remove every stored key for this provider"
 onclick="window.SettingsPage.clearSubfinderKey('${p.env}')">${window.uiIcon('close', 12)}</button>` : '');
 return `<div class="timeout-field">
 <label>${p.label} ${badge} <span data-key-health="${p.env}">${healthBadge(providerHealth.byEnv[p.env])}</span></label>
 <div style="display:flex;gap:6px;">
 <input type="password" id="sf-${p.env}" data-sf-env="${p.env}" data-sf-single="${p.single ? 1 : 0}" value=""
 placeholder="${n > 0 ? (p.single ? '••••••• (saved)' : 'add another key') : (p.ph || p.env)}"
 class="form-control premium-input" autocomplete="off" style="flex:1;" />
 ${btn}
 </div>
 <div data-key-check="${p.env}">${keyCheckLine(providerHealth.byEnv[p.env])}</div>
 </div>`;
 }).join('')}
 </div>
 <div class="settings-loose" style="display:flex;flex-wrap:wrap;gap:8px;align-items:center;">
 <button class="btn btn-primary" onclick="window.SettingsPage.saveSubfinderKeys()">Save all filled fields</button>
 <button class="btn btn-secondary" title="Run every stored key through subfinder now, against one domain" onclick="window.SettingsPage.checkSubfinderEnvs([])">Check all keys now</button>
 <span style="font-size:11px;color:var(--text-muted);">+ adds a key and keeps the stored ones; <strong>Replace</strong> swaps the whole list (use this when rotating — it drops the old key); the remove button clears every key. Credential/username fields always replace (Set). "Save all filled fields" appends for list providers.</span>
 </div>
 <div id="provider-health">${renderProviderHealthPanel()}</div>
 </div>
 </div>

 <div class="settings-section" data-tab="timeouts">
 <div class="settings-section-header"> Scans &amp; Timeouts</div>
 <div class="settings-section-description">
 <strong>Parallel scans</strong> is how many scans run at the same time; the rest wait in the queue and start in order as slots free up. A change applies at once, no restart: raising it starts queued scans now, lowering it lets running scans finish.
 For the timeouts, set <strong>0</strong> for unlimited.
 Stored in DB, persists across redeployments.
 </div>
 <div class="settings-section-body">
 <div class="settings-timeout-grid">
 <div class="timeout-field">
 <label for="parallel-scans-input"> Parallel scans</label>
 <input id="parallel-scans-input" type="number" min="1" max="50" step="1" class="form-control premium-input" value="${escValue(String(cfg.max_concurrent_scans ?? 8))}" />
 <span>scans at once (1–50, default 8)</span>
 </div>
 <div class="timeout-field">
 <label> Global Scan Ceiling</label>
 <input id="timeout-scan-ceiling-input" type="number" min="0" class="form-control premium-input" value="${escValue(String(cfg.scan_timeout_hours ?? 24))}" />
 <span>hours (0 = 24h default)</span>
 </div>
 <div class="timeout-field">
 <label> Pipeline Ceiling</label>
 <input id="timeout-pipeline-input" type="number" min="0" class="form-control premium-input" value="${escValue(String(cfg.pipeline_timeout_hours ?? 24))}" />
 <span>hours (0 = 24h default)</span>
 </div>
 <div class="timeout-field">
 <label> Zerodays</label>
 <input id="timeout-zerodays-input" type="number" min="0" class="form-control premium-input" value="${escValue(String(cfg.timeout_zerodays ?? 600))}" />
 <span>seconds</span>
 </div>
 <div class="timeout-field">
 <label> Nuclei</label>
 <input id="timeout-nuclei-input" type="number" min="0" class="form-control premium-input" value="${escValue(String(cfg.timeout_nuclei ?? 1200))}" />
 <span>seconds</span>
 </div>
 <div class="timeout-field">
 <label> Backup / Fuzzuli</label>
 <input id="timeout-backup-input" type="number" min="0" class="form-control premium-input" value="${escValue(String(cfg.timeout_backup ?? 600))}" />
 <span>seconds</span>
 </div>
 <div class="timeout-field">
 <label> Misconfig</label>
 <input id="timeout-misconfig-input" type="number" min="0" class="form-control premium-input" value="${escValue(String(cfg.timeout_misconfig ?? 1800))}" />
 <span>seconds</span>
 </div>
 <div class="timeout-field">
 <label> Katana Crawler</label>
 <input id="timeout-katana-input" type="number" min="0" class="form-control premium-input" value="${escValue(String(cfg.timeout_katana ?? 600))}" />
 <span>seconds</span>
 </div>
 <div class="timeout-field">
 <label> Dalfox XSS</label>
 <input id="timeout-xss-input" type="number" min="0" class="form-control premium-input" value="${escValue(String(cfg.timeout_xss ?? 1200))}" />
 <span>seconds</span>
 </div>
 <div class="timeout-field">
 <label> Nuclei Threads</label>
 <input id="nuclei-threads-input" type="number" min="10" max="250" class="form-control premium-input" value="${escValue(String(cfg.nuclei_threads ?? 150))}" />
 <span>host concurrency (10-250; higher = faster sweeps)</span>
 </div>
 </div>
 <div class="settings-loose" style="display: flex; align-items: center; gap: 15px;">
 <button class="btn btn-primary" onclick="window.SettingsPage.saveTimeoutSettings()" id="timeout-save-btn"> Save</button>
 <div id="timeout-save-note" style="font-size:11px; color:var(--text-muted);"></div>
 </div>
 </div>
 </div>

 <div class="settings-section" data-tab="notifications">
 <div class="settings-section-header"> Notifications</div>
 <div class="settings-section-description">
 Route alerts to separate Discord channels: scans &amp; hits, monitoring, new scopes, and findings. Each falls back to the Monitor Webhook below when unset. Tick <strong>Mute</strong> to silence a channel completely — no posts, and no fallback.
 </div>
 <div class="settings-section-body">
 ${cfg.webhook_mute_all ? `
 <div class="settings-callout settings-callout-warn">
 <strong>Everything is muted.</strong> Nothing is posted to any Discord channel, and the
 per-channel switches below are inactive until you turn <em>Mute all</em> off. Their saved
 settings are untouched and take over again the moment you do.
 </div>` : ''}
 <div class="settings-item" id="notify-mute-all-item">
 <div class="settings-label">
 <div class="settings-title">Mute all notifications ${cfg.webhook_mute_all ? '<span class="badge badge-muted">all muted</span>' : ''}</div>
 <div class="settings-hint">Kill switch for every Discord channel at once — nothing is posted anywhere while this is on. Per-channel settings below are kept and take over again when you turn it off.</div>
 </div>
 <div class="settings-control"><label class="mute-toggle" title="Silence every channel"><input type="checkbox" ${cfg.webhook_mute_all ? 'checked' : ''} onchange="window.SettingsPage.saveWebhookMute('webhook_mute_all', this.checked, 'All notifications')"> Mute all</label></div>
 </div>
 <div class="settings-subgroup">Channel routing</div>
 <div class="settings-item">
 <div class="settings-label">
 <div class="settings-title"> New Scopes Webhook</div>
 <div class="settings-hint">New programs &amp; scope-watch announcements. ${whBadge(cfg.webhook_new_scopes_muted || cfg.webhook_mute_all, cfg.webhook_new_scopes_set)}</div>
 </div>
 <div class="settings-control">
 <label class="mute-toggle" title="${cfg.webhook_mute_all ? 'Global mute is on — all channels are silenced' : 'Silence this channel completely'}" style="${cfg.webhook_mute_all ? 'opacity:.5' : ''}"><input type="checkbox" ${cfg.webhook_new_scopes_muted ? 'checked' : ''} ${cfg.webhook_mute_all ? 'disabled' : ''} onchange="window.SettingsPage.saveWebhookMute('webhook_new_scopes_muted', this.checked, 'New-scopes')"> Mute</label>
 <input type="text" id="webhook-new-scopes-input" value="" placeholder="${cfg.webhook_new_scopes_set ? 'Configured — enter a new URL to replace it' : 'https://discord.com/api/webhooks/...'}" class="form-control premium-input">
 <button class="btn btn-primary" onclick="window.SettingsPage.saveWebhookField('webhook_new_scopes', 'webhook-new-scopes-input', 'New-scopes webhook')">Save</button>
 <button class="btn btn-ghost" title="Send a test message to this channel now (bypasses mute)" onclick="window.SettingsPage.sendWebhookTest('new_scopes', 'New-scopes', this)">Test</button>
 </div>
 </div>
 <div class="settings-item">
 <div class="settings-label">
 <div class="settings-title"> Scans &amp; Hits Webhook</div>
 <div class="settings-hint">Scan start/finish events, live nuclei hits, Blind XSS fires, and unauth API-audit summaries. ${whBadge(cfg.webhook_scans_muted || cfg.webhook_mute_all, cfg.webhook_scans_set)}</div>
 </div>
 <div class="settings-control">
 <label class="mute-toggle" title="${cfg.webhook_mute_all ? 'Global mute is on — all channels are silenced' : 'Silence this channel completely'}" style="${cfg.webhook_mute_all ? 'opacity:.5' : ''}"><input type="checkbox" ${cfg.webhook_scans_muted ? 'checked' : ''} ${cfg.webhook_mute_all ? 'disabled' : ''} onchange="window.SettingsPage.saveWebhookMute('webhook_scans_muted', this.checked, 'Scans &amp; hits')"> Mute</label>
 <input type="text" id="webhook-scans-input" value="" placeholder="${cfg.webhook_scans_set ? 'Configured — enter a new URL to replace it' : 'https://discord.com/api/webhooks/...'}" class="form-control premium-input">
 <button class="btn btn-primary" onclick="window.SettingsPage.saveWebhookField('webhook_scans', 'webhook-scans-input', 'Scans &amp; hits webhook')">Save</button>
 <button class="btn btn-ghost" title="Send a test message to this channel now (bypasses mute)" onclick="window.SettingsPage.sendWebhookTest('scans', 'Scans &amp; hits', this)">Test</button>
 </div>
 </div>
 <div class="settings-item">
 <div class="settings-label">
 <div class="settings-title"> Monitoring Webhook</div>
 <div class="settings-hint">All monitoring purposes: hunter/subdomain/URL/JS monitors, template-watch announcements. ${whBadge(cfg.webhook_monitoring_muted || cfg.webhook_mute_all, cfg.webhook_monitoring_set)}</div>
 </div>
 <div class="settings-control">
 <label class="mute-toggle" title="${cfg.webhook_mute_all ? 'Global mute is on — all channels are silenced' : 'Silence this channel completely'}" style="${cfg.webhook_mute_all ? 'opacity:.5' : ''}"><input type="checkbox" ${cfg.webhook_monitoring_muted ? 'checked' : ''} ${cfg.webhook_mute_all ? 'disabled' : ''} onchange="window.SettingsPage.saveWebhookMute('webhook_monitoring_muted', this.checked, 'Monitoring')"> Mute</label>
 <input type="text" id="webhook-monitoring-input" value="" placeholder="${cfg.webhook_monitoring_set ? 'Configured — enter a new URL to replace it' : 'https://discord.com/api/webhooks/...'}" class="form-control premium-input">
 <button class="btn btn-primary" onclick="window.SettingsPage.saveWebhookField('webhook_monitoring', 'webhook-monitoring-input', 'Monitoring webhook')">Save</button>
 <button class="btn btn-ghost" title="Send a test message to this channel now (bypasses mute)" onclick="window.SettingsPage.sendWebhookTest('monitoring', 'Monitoring', this)">Test</button>
 </div>
 </div>
 <div class="settings-item">
 <div class="settings-label">
 <div class="settings-title"> Findings Webhook</div>
 <div class="settings-hint">One message per finished scan with its new findings of medium severity and up, reminders, and the findings you send yourself. ${whBadge(cfg.webhook_findings_muted || cfg.webhook_mute_all, cfg.webhook_findings_set)}</div>
 </div>
 <div class="settings-control">
 <label class="mute-toggle" title="${cfg.webhook_mute_all ? 'Global mute is on — all channels are silenced' : 'Silence this channel completely'}" style="${cfg.webhook_mute_all ? 'opacity:.5' : ''}"><input type="checkbox" ${cfg.webhook_findings_muted ? 'checked' : ''} ${cfg.webhook_mute_all ? 'disabled' : ''} onchange="window.SettingsPage.saveWebhookMute('webhook_findings_muted', this.checked, 'Findings')"> Mute</label>
 <input type="text" id="webhook-findings-input" value="" placeholder="${cfg.webhook_findings_set ? 'Configured — enter a new URL to replace it' : 'https://discord.com/api/webhooks/...'}" class="form-control premium-input">
 <button class="btn btn-primary" onclick="window.SettingsPage.saveWebhookField('webhook_findings', 'webhook-findings-input', 'Findings webhook')">Save</button>
 <button class="btn btn-ghost" title="Send a test message to this channel now (bypasses mute)" onclick="window.SettingsPage.sendWebhookTest('findings', 'Findings', this)">Test</button>
 </div>
 </div>
 <div class="settings-item">
 <div class="settings-label">
 <div class="settings-title"> Test Credentials Webhook</div>
 <div class="settings-hint">Claimed / revoked program test credentials and expired HackerOne sessions. ${whBadge(cfg.webhook_credentials_muted || cfg.webhook_mute_all, cfg.webhook_credentials_set)}</div>
 </div>
 <div class="settings-control">
 <label class="mute-toggle" title="${cfg.webhook_mute_all ? 'Global mute is on — all channels are silenced' : 'Silence this channel completely'}" style="${cfg.webhook_mute_all ? 'opacity:.5' : ''}"><input type="checkbox" ${cfg.webhook_credentials_muted ? 'checked' : ''} ${cfg.webhook_mute_all ? 'disabled' : ''} onchange="window.SettingsPage.saveWebhookMute('webhook_credentials_muted', this.checked, 'Test-credentials')"> Mute</label>
 <input type="text" id="webhook-credentials-input" value="" placeholder="${cfg.webhook_credentials_set ? 'Configured — enter a new URL to replace it' : 'https://discord.com/api/webhooks/...'}" class="form-control premium-input">
 <button class="btn btn-primary" onclick="window.SettingsPage.saveWebhookField('webhook_credentials', 'webhook-credentials-input', 'Test-credentials webhook')">Save</button>
 <button class="btn btn-ghost" title="Send a test message to this channel now (bypasses mute)" onclick="window.SettingsPage.sendWebhookTest('credentials', 'Test-credentials', this)">Test</button>
 </div>
 </div>
 <div class="settings-subgroup">Fallback</div>
 <div class="settings-item">
 <div class="settings-label">
 <div class="settings-title">Monitor Webhook (fallback)</div>
 <div class="settings-hint">Where alerts are sent when a purpose channel above is unset. Discord webhook URLs work out of the box. Stored in the database and survives redeploys — no <code>MONITOR_WEBHOOK_URL</code> env var required. ${cfg.monitor_webhook_set ? '<span class="badge badge-done">configured</span>' : '<span class="badge badge-failed">not set</span>'}</div>
 </div>
 <div class="settings-control">
 <input type="text" id="monitor-webhook-input" value="" placeholder="${cfg.monitor_webhook_set ? 'Configured — enter a new URL to replace it' : 'https://discord.com/api/webhooks/...'}" class="form-control premium-input">
 <button class="btn btn-primary" onclick="window.SettingsPage.saveWebhookSettings()">Save</button>
 </div>
 </div>
 </div>
 </div>

 <div class="settings-section" data-tab="status">
 <div class="settings-section-header"> Cloudflare R2 Storage</div>
 <div class="settings-section-body">
 <div class="settings-item">
 <div class="settings-label">
 <div class="settings-title">Enable R2 storage</div>
 <div class="settings-hint">Store scan artifacts in Cloudflare R2. All fields below are stored in the database and survive redeploys — no R2 env vars required. ${cfg.r2_enabled ? '<span class="badge badge-done">connected</span>' : '<span class="badge badge-failed">not configured</span>'}</div>
 </div>
 <div class="settings-control">
 <label style="display:flex;align-items:center;gap:8px;font-size:13px;color:var(--text-secondary);cursor:pointer;user-select:none"><input type="checkbox" id="r2-enabled-input" ${cfg.r2_enabled ? 'checked' : ''}/> Use R2</label>
 </div>
 </div>
 <div class="settings-item">
 <div class="settings-label"><div class="settings-title">Account ID</div><div class="settings-hint">Cloudflare account ID — used to build the R2 endpoint.</div></div>
 <div class="settings-control"><input type="text" id="r2-account-id-input" value="${escValue(cfg.r2_account_id || '')}" placeholder="Cloudflare account ID" class="form-control premium-input"></div>
 </div>
 <div class="settings-item">
 <div class="settings-label"><div class="settings-title">Access Key ID</div><div class="settings-hint">R2 API token access key. ${cfg.r2_access_key_set ? '<span class="badge badge-done">set</span>' : '<span class="badge badge-failed">not set</span>'}</div></div>
 <div class="settings-control"><input type="password" id="r2-access-key-input" value="" placeholder="${cfg.r2_access_key_set ? 'Leave blank to keep current' : 'R2 access key ID'}" class="form-control premium-input"></div>
 </div>
 <div class="settings-item">
 <div class="settings-label"><div class="settings-title">Secret Access Key</div><div class="settings-hint">R2 API token secret. ${cfg.r2_secret_key_set ? '<span class="badge badge-done">set</span>' : '<span class="badge badge-failed">not set</span>'}</div></div>
 <div class="settings-control"><input type="password" id="r2-secret-key-input" value="" placeholder="${cfg.r2_secret_key_set ? 'Leave blank to keep current' : 'R2 secret access key'}" class="form-control premium-input"></div>
 </div>
 <div class="settings-item">
 <div class="settings-label"><div class="settings-title">Bucket</div><div class="settings-hint">Target R2 bucket name.</div></div>
 <div class="settings-control"><input type="text" id="r2-bucket-input" value="${escValue(cfg.r2_bucket || '')}" placeholder="autoar" class="form-control premium-input"></div>
 </div>
 <div class="settings-item">
 <div class="settings-label"><div class="settings-title">Public URL</div><div class="settings-hint">Base public URL for served artifacts (r2.dev or a custom domain).</div></div>
 <div class="settings-control"><input type="text" id="r2-public-url-input" value="${escValue(cfg.r2_public_url || '')}" placeholder="https://pub-....r2.dev" class="form-control premium-input"></div>
 </div>
 <div class="settings-item">
 <div class="settings-label"><div class="settings-hint">Enter the Access Key ID and Secret together when first setting up or rotating. Changes apply immediately — no redeploy.</div></div>
 <div class="settings-control"><button class="btn btn-primary" onclick="window.SettingsPage.saveR2Settings()">Save R2 settings</button></div>
 </div>
 </div>
 </div>

 <div class="settings-section" data-tab="status">
 <div class="settings-section-header"> Database Backups</div>
 <div class="settings-section-description">
 AutoAR keeps off-box copies of its whole database (findings, scans, settings, accounts) in a <strong>private</strong> R2 bucket, so losing the server means a restore, not data loss. Use a bucket that is <strong>not</strong> the public artifact bucket above: a backup contains every secret AutoAR stores. Backups use the R2 keys above.
 </div>
 <div class="settings-section-body" id="backup-card"></div>
 </div>

 <div class="settings-section" data-tab="status" data-advanced="1">
 <div class="settings-section-header"> API Endpoints</div>
 <div class="settings-section-body">
 ${item('API Gateway', window.location.origin + '/api', 'Base endpoint for all requests')}
 ${item('Health Check', window.location.origin + '/health', 'Service status monitor')}
 </div>
 </div>

 <div class="settings-section" data-tab="users">
 <div class="settings-section-header"> Dashboard Users</div>
 <div class="settings-section-body">
 <div id="settings-users-manager">
 <div class="settings-loose" style="color:var(--text-secondary);font-size:13px;">Loading users…</div>
 </div>
 </div>
 <div class="settings-section-header"> Change My Password</div>
 <div class="settings-section-body">
 <div class="settings-hint settings-loose" id="settings-me-label"></div>
 <div class="settings-item">
 <div class="settings-label"><div class="settings-title">Current password</div></div>
 <div class="settings-control"><input type="password" id="chpw-old" class="form-control premium-input" placeholder="Current password"></div>
 </div>
 <div class="settings-item">
 <div class="settings-label"><div class="settings-title">New password</div><div class="settings-hint">At least 8 characters</div></div>
 <div class="settings-control">
 <input type="password" id="chpw-new" class="form-control premium-input" placeholder="New password">
 <button class="btn btn-primary" onclick="window.SettingsPage.changeMyPassword()">Update</button>
 </div>
 </div>
 </div>
 </div>

 <div class="settings-section" data-tab="audit">
 <div class="settings-section-header"> Activity Log</div>
 <div class="settings-section-body">
 <div id="settings-audit-log">
 <div class="settings-loose" style="color:var(--text-secondary);font-size:13px;">Loading activity…</div>
 </div>
 </div>
 </div>
 </div>
 <div class="settings-dirty-bar" id="settings-dirty-bar" hidden role="status">
 <div class="settings-dirty-text">
 <strong id="settings-dirty-count"></strong>
 <span id="settings-dirty-note" class="settings-dirty-note"></span>
 </div>
 <button class="btn btn-ghost" onclick="window.SettingsPage.discardDirty()">Discard</button>
 <button class="btn btn-primary" id="settings-dirty-save" onclick="window.SettingsPage.saveAllDirty()">Save all</button>
 </div>
 </div>`;

 // Wire the disclosure headers / summaries / advanced gate before the first
 // tab is selected, so the initial paint is already collapsed.
 enhanceSections(el);
 // Restore last-active tab (default: Platforms & Keys — the most-used surface, or
 // the one Google sent the browser back to).
 settingsTab(window.state._settingsTab || (gmailBack ? 'gmail' : 'platforms'));
 // ⧉ copy buttons for every stored key field on this page.
 attachCopyButtons();
 // Track typed-but-unsaved rows and show the bar at the bottom.
 wireDirtyTracking();
 updateDirtyBar();
 // Populate the multi-account manager (async — fills the placeholder in-place).
 loadSettingsAccounts();
 loadProxyPool();
 if (window.BackupUI && isAdmin) window.BackupUI.renderCard('backup-card');
 loadMCPStatus();
 loadConnectors();
 wireConnectorForm();
 loadGmail();
 // Populate the Users tab (identity + admin-only user manager), async.
 loadUsersPanel();
 // Populate the admin-only Audit activity log, async.
 loadAuditLog();
 // Populate the AI Providers tab (admin-only provider registry), async.
 loadAIProviders();
 // Live system health (System tab) — its own call so a slow probe never blocks.
 loadHealthPanel();
 }

 // ── Multi-account manager (Platforms & Keys tab) ──────────────────────────
 // Lets the user store several credentials per platform. Every enabled account
 // is queried when fetching programs/scope (see accounts.For on the server) and
 // the results are merged — so one dashboard pulls from all your accounts.
 const ACCT_PLATFORMS = [
 { id: 'h1', name: 'HackerOne', fields: ['username', 'token', 'email', 'password', 'totp_secret'],
 labels: { token: 'API token' },
 help: 'The API token reads programs and reports. The web session is optional: only credential discovery and claims use it. HackerOne’s sign-in sits behind a Cloudflare challenge, so paste the session by hand; the stored 2FA secret gives you the code (2FA code button).' },
 { id: 'bc', name: 'Bugcrowd', fields: ['token', 'email', 'password', 'totp_secret'],
 labels: { token: 'API token' },
 help: 'Paste a Hacker API token from Bugcrowd (Settings, API tokens; permission “Read engagement list”, the whole “Token id:secret” value). Programs and scope are read through the Bugcrowd API with it, and nothing signs in. Without a token, email, password and the 2FA secret sign in to the website instead, and a pasted _bugcrowd_session cookie also works.' },
 { id: 'it', name: 'Intigriti', fields: ['token'] },
 { id: 'ywh', name: 'YesWeHack', fields: ['token', 'email', 'password', 'totp_secret'],
 labels: { token: 'Token (optional)' },
 help: 'With email, password (and the 2FA secret if 2FA is on) AutoAR refreshes the short-lived JWT automatically. Leave Token blank to use email and password.' },
 { id: 'bizone', name: 'BI.ZONE', fields: ['token'],
 labels: { token: 'Session cookie — the sessionid value' },
 help: 'BI.ZONE has no public API. Sign in at bugbounty.bi.zone, copy the sessionid cookie’s value from your browser, and paste it here. Re-paste when it expires.' },
 { id: 'sa', name: 'bugbounty.sa', fields: ['email', 'password', 'totp_secret'],
 help: 'Your portal login, kept here so it is with your other accounts. Nothing is fetched with it: the programs are added through the ASM MCP programs tool.' },
 { id: 'cantina', name: 'Cantina', fields: ['token'],
 labels: { token: 'API key (Bearer)' },
 help: 'Paste a Cantina API key (cantina.xyz → Settings → API keys). Sync reports pulls the findings you submitted in each contest/bounty you review, with their status and reward. Cantina has no program-list API, so only report sync uses this key.' },
 ];
 // Friendly placeholders for account fields. Kept short: a long placeholder is
 // cut off in the narrow add-form inputs (the "optional" used to be hidden).
 const ACCT_FIELD_LABELS = {
 username: 'Username', token: 'Token', email: 'Email', password: 'Password',
 totp_secret: '2FA secret (optional)',
 };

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
 return `<select class="acct-share" aria-label="Share of ${escValue(a.label)} bounties counted in Money" title="Share of this account's bounties counted in Money: 100% own, 50% shared, 0% someone else's" onchange="window.SettingsPage.setAccountMoneyShare(${a.id}, this.value, this)">${opts}</select>`;
 }

 // HackerOne web session, shown inside each enabled HackerOne account row (it
 // used to be a second list repeating the same accounts). The session is
 // optional: only credential discovery and claims use it, the API token does
 // everything else. Reuses /api/credentials/h1-session*.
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
 <button type="button" class="acct-test" data-h1s-edit="${id}" aria-controls="h1sform-${id}">${has ? 'Update' : 'Add session'}</button>
 ${has ? `<button type="button" class="acct-test" data-h1s-clear="${id}">Clear</button>` : ''}
 <div class="acct-session-form" id="h1sform-${id}" hidden>
 <textarea data-h1s-cookie rows="2" class="form-control premium-input" aria-label="HackerOne session" placeholder="Paste “Copy as cURL” of any hackerone.com/graphql request (or just the __Host-session value)"></textarea>
 <input data-h1s-csrf class="form-control premium-input" aria-label="x-csrf-token" placeholder="x-csrf-token (not needed with a full cURL paste)">
 <input data-h1s-email class="form-control premium-input" aria-label="Claims email" value="${escValue(sess.cred_email || '')}" placeholder="Claims email (optional, defaults to ${accountEmail})">
 <button type="button" class="btn btn-primary acct-add-btn" data-h1s-save="${id}">Save session</button>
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
 host.innerHTML = `<div style="color:var(--accent-amber);font-size:13px;">Failed to load accounts: ${escValue(e.message || String(e))}</div>`;
 return;
 }
 const sessions = {};
 const sd = await sessionsReq;
 for (const row of (sd && sd.sessions) || []) sessions[row.account_id] = row;
 window.state._h1Sessions = sessions;
 // Cache for in-place re-render (e.g. entering/leaving edit mode) without refetch.
 window.state._accounts = accts;
 renderSettingsAccounts(host, accts);
 }

 // Re-render the accounts manager from the cached list (used when toggling a row
 // into/out of edit mode, so we don't refetch or lose cached test statuses).
 function rerenderAccounts() {
 const host = document.getElementById('settings-accounts-manager');
 if (host) renderSettingsAccounts(host, window.state._accounts || []);
 }

 // Status-tag presentation for a credential-validity state.
 function acctStatusMeta(status) {
 switch (status) {
 case 'valid': return { cls: 'valid', label: 'Valid' };
 case 'invalid': return { cls: 'invalid', label: 'Invalid' };
 case 'blocked': return { cls: 'blocked', label: 'Blocked' };
 case 'checking': return { cls: 'checking', label: 'Checking…' };
 case 'error': return { cls: 'error', label: 'Error' };
 case 'unsupported': return { cls: 'muted', label: 'N/A' };
 default: return { cls: 'muted', label: 'Untested' };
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
 flashBtn(btn, '');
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
 flashBtn(btn, '');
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
 flashBtn(btn, '');
 window.showToast('success', `Code ${r.code}`, `Copied — valid for ${r.expires_in}s.`);
 } catch (e) {
 window.showToast('error', '2FA code failed', e.message || String(e));
 }
 }

 // Input IDs on this page whose stored secret can be revealed server-side.
 const REVEAL_INPUTS = {
 'ai-key-deepseek': 'DEEPSEEK_API_KEY',
 'ai-key-opencode': 'OPENCODE_API_KEY',
 'ai-key-opencode-go': 'OPENCODE_GO_API_KEY',
 'ai-key-commandcode': 'COMMANDCODE_API_KEY',
 'ai-key-openrouter': 'OPENROUTER_API_KEY',
 'ai-key-zai': 'ZHIPU_API_KEY',
 'ai-key-gemini': 'GEMINI_API_KEY',
 'ha-token-input': 'HACKADVISOR_TOKEN',
 'pd-keys-input': 'CHAOS_API_KEY',
 'r2-access-key-input': 'R2_ACCESS_KEY_ID',
 'r2-secret-key-input': 'R2_SECRET_KEY',
 'shodan-keys-input': 'SHODAN_API_KEYS',
 'dockerhub-token-input': 'DOCKERHUB_TOKEN',
 'h1-token-input': 'H1_TOKEN',
 'bc-token-input': 'BUGCROWD_TOKEN',
 'it-token-input': 'INTIGRITI_TOKEN',
 'ywh-token-input': 'YWH_TOKEN',
 'binance-key-input': 'BINANCE_API_KEY',
 'binance-secret-input': 'BINANCE_API_SECRET',
 'bybit-key-input': 'BYBIT_API_KEY',
 'bybit-secret-input': 'BYBIT_API_SECRET',
 };

 // Attach a small ⧉ copy button next to every revealable key input
 // (idempotent — safe on every re-render).
 function attachCopyButtons() {
 document.querySelectorAll('input[id], textarea[id]').forEach((el) => {
 const key = REVEAL_INPUTS[el.id] || (el.id && el.id.indexOf('sf-') === 0 ? el.id.slice(3) : null);
 if (!key || el.dataset.copyBtn) return;
 el.dataset.copyBtn = '1';
 const btn = document.createElement('button');
 btn.className = 'btn btn-secondary';
 btn.type = 'button';
 btn.title = 'Copy stored value to clipboard';
 btn.textContent = '⧉';
 btn.style.padding = '4px 10px';
 btn.onclick = () => copyEnvSecret(key, btn);
 // Fields one below the other: the button joins the row of Save, on its own it is as wide as they are.
 const row = el.nextElementSibling;
 if (row && row.tagName === 'DIV') row.appendChild(btn);
 else el.after(btn);
 });
 }

 function renderSettingsAccounts(host, accts) {
 const byPlatform = {};
 for (const a of accts) (byPlatform[a.platform] = byPlatform[a.platform] || []).push(a);
 const statuses = window.state._acctStatus || {};

 const platformsHTML = ACCT_PLATFORMS.map((p) => {
 const list = byPlatform[p.id] || [];
 const rows = list.length
 ? list.map((a) => {
 if (window.state._editingAcct === a.id) return renderAccountEditForm(p, a);
 const st = statuses[a.id];
 const m = acctStatusMeta(st ? st.status : 'untested');
 return `
 <div class="acct-row">
 <div class="acct-meta">
 <div class="acct-label">${escValue(a.label)}${a.enabled ? '' : ' <span class="acct-disabled">(disabled)</span>'}</div>
 <div class="acct-sub">${acctSubline(a)}</div>
 </div>
 <span class="acct-status ${m.cls}" data-acct="${a.id}" title="${escValue(st ? st.detail : 'Not yet tested')}">${m.label}</span>
 <button class="acct-edit" onclick="window.SettingsPage.editAccount(${a.id})" title="Edit this account">Edit</button>
 <button class="acct-test" onclick="window.SettingsPage.checkAccount(${a.id}, true)" title="Test this credential${a.platform === 'bc' && a.password_set && a.token_kind !== 'api' ? ' (signs in again if the session expired)' : ''}">Test</button>
 ${a.token_set
 ? `<button class="acct-copy" onclick="window.SettingsPage.copyAccountField(${a.id}, 'token', this)" title="Copy token to clipboard">⧉ Token</button>`
 : (a.password_set
 ? `<button class="acct-copy" onclick="window.SettingsPage.copyAccountField(${a.id}, 'password', this)" title="Copy password to clipboard">⧉ Pass</button>`
 : '')}
 ${a.totp_set ? `<button class="acct-copy" onclick="window.SettingsPage.copyAccountTOTP(${a.id}, this)" title="Generate the current 2FA code and copy it">⧉ 2FA code</button>` : ''}
 ${acctMoneyShareControl(a)}
 <button class="acct-toggle ${a.enabled ? 'on' : 'off'}" onclick="window.SettingsPage.toggleAccount(${a.id}, ${a.enabled ? 'false' : 'true'})">${a.enabled ? 'On' : 'Off'}</button>
 <button class="acct-del" title="Delete" onclick="window.SettingsPage.deleteAccount(${a.id})">Del</button>
 ${p.id === 'h1' && a.enabled ? h1SessionStrip(a, (window.state._h1Sessions || {})[a.id]) : ''}
 </div>`;
 }).join('')
 : `<div class="acct-empty">No account yet.</div>`;
 const addFields = p.fields.map((f) => {
 const isSecret = f === 'password' || f === 'token' || f === 'totp_secret';
 const ph = acctFieldLabel(p, f);
 return `<input id="acct-${p.id}-${f}" type="${isSecret ? 'password' : 'text'}" placeholder="${ph}" class="form-control premium-input acct-input">`;
 }).join('');
 return `
 <div class="acct-platform">
 <div class="acct-platform-head">${escValue(p.name)}${list.length ? ` <span class="acct-count">${list.length}</span>` : ''}</div>
 ${p.help ? `<div class="acct-help">${escValue(p.help)}</div>` : ''}
 <div class="acct-list">${rows}</div>
 <details class="acct-add-wrap"${list.length ? '' : ' open'}>
 <summary class="acct-add-toggle">Add ${escValue(p.name)} account</summary>
 <div class="acct-add">
 <input id="acct-${p.id}-label" type="text" placeholder="Label (e.g. main, alt)" class="form-control premium-input acct-input">
 ${addFields}
 <button class="btn btn-primary acct-add-btn" onclick="window.SettingsPage.addAccount('${p.id}')">Add</button>
 </div>
 </details>
 </div>`;
 }).join('');

 const anyAccounts = accts.length > 0;
 host.innerHTML = `
 ${anyAccounts ? `<div class="acct-toolbar"><button class="acct-testall" onclick="window.SettingsPage.checkAllAccounts()"> Test all credentials</button></div>` : ''}
 ${platformsHTML}`;

 // Auto-test any account we haven't checked yet this session (first load and
 // newly-added accounts). Already-checked accounts keep their cached tag so a
 // re-render (toggle/add) doesn't re-hit the platforms.
 const untested = accts.map((a) => a.id).filter((id) => !statuses[id]);
 untested.forEach((id) => checkAccount(id));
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
 const el = document.querySelector(`.acct-status[data-acct="${id}"]`);
 if (el) {
 const m = acctStatusMeta(status);
 el.className = `acct-status ${m.cls}`;
 el.textContent = m.label;
 el.title = detail || '';
 }
 }

 async function checkAllAccounts() {
 const ids = Array.from(document.querySelectorAll('.acct-status[data-acct]'))
 .map((e) => parseInt(e.dataset.acct, 10))
 .filter((n) => !Number.isNaN(n));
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
 window.showToast('success', 'Account added', `${label} saved — programs will refresh in the background.`);
 await loadSettingsAccounts();
 } catch (e) {
 window.showToast('error', 'Add failed', saveErrorMessage(e));
 }
 }

 // Inline edit form for one stored account. The label is the account's identity
 // (accounts are keyed by platform+label on the server), so it's read-only here —
 // rename by delete + re-add. Secret fields render empty with a "keep current"
 // hint: the server preserves a stored secret when the field is submitted blank,
 // so editing a username/email never wipes the token.
 function renderAccountEditForm(p, a) {
 const inputs = p.fields.map((f) => {
 const isSecret = f === 'password' || f === 'token' || f === 'totp_secret';
 const setFlag = f === 'token' ? a.token_set : f === 'password' ? a.password_set : f === 'totp_secret' ? a.totp_set : false;
 const baseLabel = acctFieldLabel(p, f);
 const ph = isSecret ? (setFlag ? 'Leave blank to keep current' : baseLabel) : baseLabel;
 const val = isSecret ? '' : escValue(a[f] || '');
 return `<input id="acct-edit-${a.id}-${f}" type="${isSecret ? 'password' : 'text'}" value="${val}" placeholder="${ph}" class="form-control premium-input acct-input">`;
 }).join('');
 return `
 <div class="acct-row">
 <div class="acct-edit-form">
 <input type="text" value="${escValue(a.label)}" readonly title="Label is the account's identity — delete & re-add to rename" class="form-control premium-input acct-input acct-input-readonly">
 ${inputs}
 <button class="btn btn-primary acct-add-btn" onclick="window.SettingsPage.saveEditAccount(${a.id})">Save</button>
 <button class="acct-test" onclick="window.SettingsPage.cancelEditAccount()">Cancel</button>
 </div>
 </div>`;
 }

 function editAccount(id) {
 window.state._editingAcct = id;
 rerenderAccounts();
 }

 function cancelEditAccount() {
 window.state._editingAcct = null;
 rerenderAccounts();
 }

 async function saveEditAccount(id) {
 const a = (window.state._accounts || []).find((x) => x.id === id);
 if (!a) { window.state._editingAcct = null; rerenderAccounts(); return; }
 const p = ACCT_PLATFORMS.find((x) => x.id === a.platform);
 if (!p) return;
 // Keep the label (identity); submit updated fields. Blank secrets are preserved
 // server-side, so only non-empty values overwrite what's stored.
 const body = { platform: a.platform, label: a.label, enabled: a.enabled };
 for (const f of p.fields) {
 body[f] = (document.getElementById(`acct-edit-${id}-${f}`)?.value || '').trim();
 }
 try {
 await window.apiPost('/api/accounts', body);
 window.state._editingAcct = null;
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
 }
 }

 async function setAccountMoneyShare(id, value, el) {
 const share = Math.min(100, Math.max(0, parseInt(value, 10)));
 if (Number.isNaN(share)) return;
 if (el) el.disabled = true;
 try {
 await window.apiPost(`/api/accounts/${id}/money-share`, { money_share: share });
 window.showToast('success', 'Money share saved', share === 0
 ? 'This account is no longer counted in Money. Sync YWH to update the ledger.'
 : `${share}% of this account's bounties count in Money. Sync YWH to update the ledger.`);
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

 // Show only the sections belonging to the chosen tab; highlight the active pill.
 function settingsTab(id) {
 window.state._settingsTab = id;
 const root = document.getElementById('settings-container');
 if (!root) return;
 // Picking a section leaves search mode, so the rows search hid come back.
 const search = root.querySelector('#settings-search');
 if (search && search.value) search.value = '';
 root.classList.remove('settings-searching');
 const empty = root.querySelector('#settings-search-empty');
 if (empty) empty.hidden = true;
 root.querySelectorAll('.settings-item').forEach((r) => { r.style.display = ''; });
 root.querySelectorAll('.settings-tab').forEach((b) => {
 b.classList.toggle('active', b.dataset.tab === id);
 });
 const own = Array.from(root.querySelectorAll('.settings-section[data-tab]')).filter((s) => {
 s.style.display = s.dataset.tab === id ? '' : 'none';
 return s.dataset.tab === id;
 });
 // Expand, collapse and Advanced have nothing to act on beside a single section.
 const tools = root.querySelector('.settings-toolbar');
 if (tools) tools.style.display = own.length > 1 ? '' : 'none';
 // Re-apply the collapse/advanced state to the sections just revealed.
 applySectionState();
 }

 // Search spans every section at once, which is the point: the operator knows
 // the setting's name ("mute", "R2", "timeout"), not which tab it lives under.
 // A section whose header matches shows in full, including the panels that are
 // filled asynchronously (users, audit, AI) and hold no .settings-item rows.
 function settingsSearch(raw) {
 const root = document.getElementById('settings-container');
 if (!root) return;
 const q = (raw || '').trim().toLowerCase();
 const empty = root.querySelector('#settings-search-empty');
 if (!q) {
 root.classList.remove('settings-searching');
 if (empty) empty.hidden = true;
 root.querySelectorAll('.settings-item').forEach((r) => { r.style.display = ''; });
 settingsTab(window.state._settingsTab || 'platforms');
 return;
 }
 root.classList.add('settings-searching');
 let hits = 0;
 root.querySelectorAll('.settings-section[data-tab]').forEach((sec) => {
 const header = (sec.querySelector('.settings-section-header') || {}).textContent || '';
 const desc = (sec.querySelector('.settings-section-description') || {}).textContent || '';
 const wholeSection = (header + ' ' + desc).toLowerCase().includes(q);
 const rows = sec.querySelectorAll('.settings-item');
 let shown = 0;
 rows.forEach((row) => {
 const match = wholeSection || row.textContent.toLowerCase().includes(q);
 row.style.display = match ? '' : 'none';
 if (match) shown++;
 });
 const visible = shown > 0 || (wholeSection && rows.length === 0);
 sec.style.display = visible ? '' : 'none';
 hits += shown || (visible ? 1 : 0);
 });
 // Matches are useless inside a collapsed card: open every section with a hit
 // (and bypass the Advanced gate) while the query is active.
 applySectionState();
 if (empty) {
 empty.hidden = hits > 0;
 empty.textContent = hits > 0 ? '' : `No setting matches “${raw.trim()}”.`;
 }
 }

 // ── Collapsible sections, summaries & advanced toggle ──────────────────────
 // The page used to show every field of every section at once. Where a tab has
 // several sections they start collapsed with a one-line summary ("12 configured ·
 // 3 not set"), expand on click, and keep their state across re-renders so
 // switching tabs and coming back does not re-collapse the one you were working
 // in. The only section of a tab stands open. Rarely-used groups (raw provider
 // keys, API endpoints) sit behind "Advanced".
 const SECTION_OPEN_KEY = 'autoar.settings.openSections';
 const _openSections = new Set();
 let _advancedOpen = false;
 (function restoreOpenSections() {
 try {
 const raw = (window.localStorage && window.localStorage.getItem(SECTION_OPEN_KEY)) || '';
 if (raw) JSON.parse(raw).forEach((k) => _openSections.add(String(k)));
 } catch (e) { /* private mode / storage unavailable — in-memory default */ }
 }());

 function persistOpenSections() {
 try {
 if (window.localStorage) window.localStorage.setItem(SECTION_OPEN_KEY, JSON.stringify(Array.from(_openSections)));
 } catch (e) { /* ignore quota / private mode */ }
 }

 // sectionKeyOf is the stable identity of a section: its tab plus its position
 // among that tab's sections (the header text changes with the summary chip).
 function sectionKeyOf(sec) {
 if (sec.dataset.skey) return sec.dataset.skey;
 const tab = sec.dataset.tab || '';
 const peers = Array.from(document.querySelectorAll(`.settings-section[data-tab="${tab}"]`));
 const idx = Math.max(0, peers.indexOf(sec));
 sec.dataset.skey = `${tab}#${idx}`;
 return sec.dataset.skey;
 }

 function isOnlySection(sec) {
 return document.querySelectorAll(`.settings-section[data-tab="${sec.dataset.tab}"]`).length === 1;
 }

 // refreshSectionSummary fills the collapsed one-liner from the badges beside the
 // keys, so it can never disagree with what expanding shows. Other badges
 // (system health, backups) say something else and are not counted.
 function refreshSectionSummary(sec) {
 const el = sec.querySelector('[data-section-summary]');
 if (!el) return;
 // Subfinder's keys are grid cells (.timeout-field) instead of rows, and carry a second badge once used.
 const configured = sec.querySelectorAll('.settings-hint .badge-done, .timeout-field:has(.badge-done)').length;
 const missing = sec.querySelectorAll('.settings-hint .badge-failed').length;
 const next = [configured && `${configured} configured`, missing && `${missing} not set`].filter(Boolean).join(' · ');
 if (el.textContent !== next) el.textContent = next;
 }

 // enhanceSections turns the header of each .settings-section that has neighbours
 // into a disclosure button and wires its summary. Idempotent — renderSettings
 // may run more than once.
 function enhanceSections(root) {
 if (!root) return;
 root.querySelectorAll('.settings-section[data-tab]').forEach((sec) => {
 const header = sec.querySelector('.settings-section-header');
 if (!header || header.dataset.enhanced === '1') return;
 header.dataset.enhanced = '1';
 // Sections with a second header ("Change My Password" under Users) keep it as
 // a plain sub-heading — only the first header is the disclosure toggle.
 sec.querySelectorAll('.settings-section-header').forEach((extra) => {
 if (extra !== header) extra.classList.add('settings-section-header-sub');
 });
 if (isOnlySection(sec)) return;
 const title = (header.textContent || '').trim();
 header.dataset.title = title;
 header.innerHTML = `<span class="settings-caret" aria-hidden="true"></span>`
 + `<span class="settings-section-title">${escValue(title)}</span>`
 + `<span class="settings-section-summary" data-section-summary></span>`
 + `${sec.dataset.advanced === '1' ? '<span class="settings-section-adv">advanced</span>' : ''}`;
 header.setAttribute('role', 'button');
 header.setAttribute('tabindex', '0');
 header.addEventListener('click', () => toggleSection(sec));
 header.addEventListener('keydown', (e) => {
 if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggleSection(sec); }
 });
 refreshSectionSummary(sec);
 });
 applySectionState();
 watchSectionContent(root);
 }

 // Async panels (accounts, AI providers, users, audit, health) fill their rows
 // after the first paint, so the summaries are refreshed whenever the pane
 // content changes. refreshSectionSummary only writes when the text differs,
 // so its own update cannot re-trigger this observer.
 let _sectionObserver = null;
 function watchSectionContent(root) {
 if (typeof MutationObserver !== 'function') return;
 const panes = root.querySelector('.settings-panes') || root;
 if (_sectionObserver) _sectionObserver.disconnect();
 // No setTimeout debounce here: a background tab throttles timers, so the
 // summary would never catch up. Updates only write when the text changes,
 // which makes this safe to run straight from the observer callback.
 _sectionObserver = new MutationObserver(() => {
 document.querySelectorAll('.settings-section[data-tab]').forEach(refreshSectionSummary);
 });
 _sectionObserver.observe(panes, { childList: true, subtree: true });
 }

 // applySectionState re-derives collapsed/advanced visibility from the two
 // switches. While searching, everything visible stays open.
 function applySectionState() {
 const root = document.getElementById('settings-container');
 if (!root) return;
 const searching = root.classList.contains('settings-searching');
 root.querySelectorAll('.settings-section[data-tab]').forEach((sec) => {
 const key = sectionKeyOf(sec);
 const only = isOnlySection(sec);
 const collapsed = !searching && !only && !_openSections.has(key);
 sec.classList.toggle('is-collapsed', collapsed);
 const header = sec.querySelector('.settings-section-header');
 if (header && !only) header.setAttribute('aria-expanded', String(!collapsed));
 const hideAdvanced = sec.dataset.advanced === '1' && !_advancedOpen && !searching;
 sec.classList.toggle('is-advanced-hidden', hideAdvanced);
 });
 const btn = root.querySelector('#settings-advanced-toggle');
 if (btn) {
 btn.setAttribute('aria-pressed', String(_advancedOpen));
 btn.classList.toggle('active', _advancedOpen);
 }
 }

 function toggleSection(sec) {
 const key = sectionKeyOf(sec);
 if (_openSections.has(key)) _openSections.delete(key);
 else _openSections.add(key);
 persistOpenSections();
 applySectionState();
 }

 function toggleAdvanced() {
 _advancedOpen = !_advancedOpen;
 applySectionState();
 }

 function expandAllSections() {
 document.querySelectorAll('.settings-section[data-tab]').forEach((sec) => {
 _openSections.add(sectionKeyOf(sec));
 });
 persistOpenSections();
 applySectionState();
 }

 function collapseAllSections() {
 _openSections.clear();
 persistOpenSections();
 applySectionState();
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
 host.innerHTML = '<div class="settings-hint" style="padding:12px">Checking system health…</div>';
 let h;
 try {
 h = await window.apiFetch('/api/health/detailed');
 } catch (e) {
 host.innerHTML = `<div class="settings-hint" style="padding:12px">Health check unavailable: ${escValue((e && e.message) || String(e))}</div>`;
 return;
 }
 const state = String(h.status || 'unknown');
 const badgeCls = state === 'healthy' ? 'badge-done' : state === 'degraded' ? 'badge-muted' : 'badge-failed';
 const row = (label, valueHtml, hint = '') => `
 <div class="settings-item">
 <div class="settings-label"><div class="settings-title">${label}</div>${hint ? `<div class="settings-hint">${hint}</div>` : ''}</div>
 <div class="settings-value">${valueHtml}</div>
 </div>`;
 const ok = (good, text) => `<span class="badge ${good ? 'badge-done' : 'badge-failed'}">${escValue(text)}</span>`;
 const diskFree = Number(h.disk_free_gb || 0);
 const diskTotal = Number(h.disk_total_gb || 0);
 const memPct = Number(h.memory_used_pct || 0);
 const warns = Array.isArray(h.warnings) ? h.warnings : [];

 host.innerHTML = `
 ${row('Overall', `<span class="badge ${badgeCls}">${escValue(state)}</span>`, warns.length ? escValue(warns.join('; ')) : 'All checks passing')}
 ${row('Database', ok(h.db_connected, h.db_connected ? 'connected' : 'unreachable'))}
 ${row('Disk free', `<span class="money-mono">${escValue(diskFree.toFixed(2))} GB</span>${diskTotal ? ` <span class="settings-hint">of ${escValue(diskTotal.toFixed(2))} GB</span>` : ''}`, diskFree > 0 && diskFree < 1 ? 'Below the 1 GB floor — the server alerts Discord' : '')}
 ${row('Memory used', `<span class="money-mono">${escValue(memPct.toFixed(1))}%</span>`, memPct > 90 ? 'Above 90% — the server alerts Discord' : '')}
 ${row('Uptime', `<span class="money-mono">${escValue(fmtUptimeShort(h.uptime_seconds))}</span>`)}
 ${row('Version', `<span class="money-mono">${escValue(h.version || '—')}</span>`, h.checked_at ? `checked ${escValue(h.checked_at)}` : '')}
 <div class="settings-item">
 <div class="settings-label"><div class="settings-hint">Sampled every 5 minutes. Alerts post to Discord at most once an hour.</div></div>
 <div class="settings-control"><button class="btn btn-ghost" type="button" onclick="window.SettingsPage.refreshHealth()">Re-check</button></div>
 </div>`;
 }

 function refreshHealth() { loadHealthPanel(); }

 // ── Unsaved-changes bar ───────────────────────────────────────────────────
 // Each row saves itself, which is easy to miss: you type in a field, switch
 // section, and the edit is silently gone. This tracks touched rows and offers
 // "Save all", which CLICKS each row's own Save button — the existing handler
 // and endpoint run, nothing is re-implemented here, so a row can never be
 // saved through the wrong call.
 function dirtyRows() {
 const root = document.getElementById('settings-container');
 return root ? Array.from(root.querySelectorAll('.settings-item.is-dirty')) : [];
 }

 function updateDirtyBar() {
 const bar = document.getElementById('settings-dirty-bar');
 if (!bar) return;
 const rows = dirtyRows();
 const savable = rows.filter((r) => r.querySelector('button.btn-primary')).length;
 bar.hidden = rows.length === 0;
 const label = bar.querySelector('#settings-dirty-count');
 if (label) {
 label.textContent = rows.length === 1 ? '1 unsaved change' : `${rows.length} unsaved changes`;
 }
 const note = bar.querySelector('#settings-dirty-note');
 if (note) {
 const manual = rows.length - savable;
 note.textContent = manual > 0
 ? `${manual} of them has no Save of its own — use the button in that row.`
 : '';
 }
 const btn = bar.querySelector('#settings-dirty-save');
 if (btn) btn.disabled = savable === 0;
 }

 async function saveAllDirty() {
 // Snapshot VALUES, not row elements: a successful save may re-render the
 // entire Settings DOM. Before each subsequent save, restore that row's values
 // into the newly rendered inputs and click the NEW row's Save button.
 const queue = dirtyRows()
 .filter((r) => r.querySelector('button.btn-primary'))
 .map((row) => Array.from(row.querySelectorAll('input[id], textarea[id]'))
 .filter((el) => !el.readOnly && el.type !== 'checkbox' && el.type !== 'radio')
 .map((el) => ({ id: el.id, value: el.value })));
 const btn = document.getElementById('settings-dirty-save');
 if (btn) { btn.disabled = true; btn.textContent = 'Saving…'; }
 try {
 for (const fields of queue) {
 let anchor = null;
 fields.forEach((field) => {
 const input = document.getElementById(field.id);
 if (!input) return;
 input.value = field.value;
 if (!anchor) anchor = input;
 });
 const row = anchor && anchor.closest('.settings-item');
 const save = row && row.querySelector('button.btn-primary');
 if (!save) continue;
 save.click();
 // Handlers are async and several re-render the page; give each one a beat
 // so its request completes before the next row is restored and saved.
 await new Promise((resolve) => setTimeout(resolve, 450));
 }
 } finally {
 if (btn) { btn.disabled = false; btn.textContent = 'Save all'; }
 updateDirtyBar();
 }
 }

 function discardDirty() {
 dirtyRows().forEach((row) => {
 row.querySelectorAll('input, textarea').forEach((el) => {
 if (el.type !== 'checkbox' && el.type !== 'radio' && !el.readOnly) el.value = '';
 });
 row.classList.remove('is-dirty');
 });
 updateDirtyBar();
 }

 // Bound once on the container, so rows rendered later are covered too.
 function wireDirtyTracking() {
 const root = document.getElementById('settings-container');
 if (!root || root.dataset.dirtyWired === '1') return;
 root.dataset.dirtyWired = '1';
 root.addEventListener('input', (ev) => {
 const el = ev.target;
 if (!el || !el.tagName) return;
 if (el.id === 'settings-search') return;
 if (el.dataset && el.dataset.noDirty === '1') return; // action inputs, not stored settings
 if (!/^(INPUT|TEXTAREA)$/.test(el.tagName)) return;
 if (el.readOnly || el.type === 'checkbox' || el.type === 'radio') return;
 const row = el.closest('.settings-item');
 if (!row) return;
 row.classList.add('is-dirty');
 updateDirtyBar();
 });
 }

 // ── AI Providers tab ──────────────────────────────────────────────────────
 // Rendered from GET /api/ai/providers (admin-only). Exactly one provider is
 // active (DeepSeek by default); each provider has a masked key and a model.
 // Handlers are bound via data-* attributes, never interpolated into onclick.
 const AI_TOKEN_FIELD = { claudecode: 'claude_code_token' }; // one token; every other provider takes several keys
 const AI_MODEL_FIELD = { deepseek: 'deepseek_model', opencode: 'opencode_model', 'opencode-go': 'opencode_go_model', commandcode: 'commandcode_model', openrouter: 'openrouter_model', zai: 'zai_model', gemini: 'gemini_model', claudecode: 'claude_code_model' };

 async function loadAIProviders() {
 const host = document.getElementById('ai-providers-panel');
 if (!host) return;
 try {
 const data = await window.apiFetch('/api/ai/providers');
 renderAIProviders(host, data || {});
 renderHuntModels(host, data && data.hunt_models, data && data.hunt_opencode_go);
 } catch (e) {
 host.innerHTML = `<div class="settings-hint" style="padding:12px">Could not load AI providers: ${escValue(e.message || String(e))}</div>`;
 }
 }

 // Why hunts leave a provider alone. Only the admin sees Settings, so it quotes the provider.
 const OUTAGES = { credit: 'no credit', key: 'key refused', limit: 'limit reached', down: 'not answering' };
 function outageTag(p) {
 const o = p.hunt_outage;
 if (!o) return '';
 const next = new Date(o.until) > new Date() ? `at ${new Date(o.until).toLocaleString()}` : 'with the next call';
 return `<span class="badge badge-failed" id="ai-out-${escValue(p.id)}" title="${escValue(`${o.reason}. Hunts try it again ${next}, or at once after a successful Test.`)}">${OUTAGES[o.kind] || OUTAGES.down}</span>`;
 }

 // The saved keys of a provider: which one is in use, and why another one rests.
 function aiKeyList(p) {
 const keys = p.admin_only || !Array.isArray(p.keys) ? [] : p.keys;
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
 const badge = (ok, yes, no) => ok ? `<span class="badge badge-done">${yes}</span>` : `<span class="badge badge-failed">${no}</span>`;
 const options = shared.map((p) => `<option value="${escValue(p.id)}" ${p.active ? 'selected' : ''}>${escValue(p.name)}${p.default_choice ? ' — default' : ''}${p.key_set ? '' : ' (no key)'}</option>`).join('');
 const active = list.find((p) => p.active) || {};
 const fallbackIds = String(data.fallback || '').split(',').filter(Boolean);

 // Compact layout: one grid row per provider (name+status | key | model |
 // actions), with the active-provider and fallback controls on two short rows.
 const rows = list.map((p) => {
 const id = escValue(p.id);
 const tags = [
 p.active ? '<span class="badge badge-done">active</span>' : '',
 p.admin_only ? '<span class="badge badge-running" title="Used only for AI you start yourself as an admin: reports and the agent chat. Members, MCP and background jobs keep the providers above.">admin only</span>' : '',
 p.fallback ? `<span class="badge badge-running">fb ${fallbackIds.indexOf(p.id) + 1}</span>` : '',
 badge(p.key_set, 'key', 'no key'),
 outageTag(p),
 ].join(' ');
 return `
 <div class="ai-prov-row">
 <div class="ai-prov-name" title="${escValue(p.name)} — model ${escValue(p.model)}">
 <span>${escValue(p.name)}</span> ${tags}
 ${p.key_url ? `<a class="ai-prov-link" href="${escValue(p.key_url)}" target="_blank" rel="noopener noreferrer">${p.admin_only ? 'get token' : 'get key'}</a>` : ''}
 </div>
 <div class="ai-prov-keys">
 <div class="ai-prov-field">
 <input type="password" id="ai-key-${id}" value="" autocomplete="off" placeholder="${p.admin_only ? (p.key_set ? '•••• saved' : 'claude setup-token') : (p.key_set ? 'Add another key' : 'API key')}" class="form-control premium-input ai-prov-input">
 <button class="btn btn-primary btn-sm" type="button" data-ai-save-key="${id}">${p.admin_only ? 'Save' : 'Add'}</button>
 </div>
 ${aiKeyList(p)}
 </div>
 <div class="ai-prov-field">
 <input type="text" id="ai-model-${id}" list="ai-models-${id}" value="${escValue(p.model === p.default_model ? '' : p.model)}" placeholder="${escValue(p.default_model)}" class="form-control premium-input ai-prov-input">
 <datalist id="ai-models-${id}"></datalist>
 ${p.lists_models ? `<button class="btn btn-secondary btn-sm" type="button" title="Load the provider's model list" data-ai-load-models="${id}">List</button>` : ''}
 <button class="btn btn-primary btn-sm" type="button" data-ai-save-model="${id}">Save</button>
 </div>
 <div class="ai-prov-actions"><button class="btn btn-secondary btn-sm" type="button" data-ai-test="${id}">Test</button></div>
 </div>`;
 }).join('');

 host.innerHTML = `
 <div class="ai-prov-top">
 <label class="ai-prov-label">Active</label>
 <select id="ai-provider-select" class="form-control premium-input ai-prov-input">${options}</select>
 <button class="btn btn-primary btn-sm" type="button" data-ai-activate="1">Use</button>
 <button class="btn btn-secondary btn-sm" type="button" data-ai-test="${escValue(active.id || '')}">Test</button>
 ${data.available ? badge(true, 'key saved', '') : badge(false, '', 'no key')}
 </div>
 <div class="ai-prov-top">
 <label class="ai-prov-label" title="Provider IDs tried in order when the active provider fails. Empty = no fallback. Providers without a key are skipped.">Fallback</label>
 <input type="text" id="ai-fallback-input" value="${escValue(data.fallback || '')}" placeholder="${escValue(shared.filter((p) => !p.active).map((p) => p.id).slice(0, 2).join(',') || 'commandcode,opencode-go')}" autocomplete="off" class="form-control premium-input ai-prov-input">
 <button class="btn btn-primary btn-sm" type="button" data-ai-save-fallback="1">Save</button>
 <span class="ai-prov-hint">IDs: ${shared.map((p) => `<code>${escValue(p.id)}</code>`).join(' ')}</span>
 </div>
 <div class="ai-prov-head"><span>Provider</span><span>API key</span><span>Model (blank = default)</span><span></span></div>
 ${rows}
 <div class="ai-prov-hint" style="padding:6px 16px 10px">"key" only means a key is stored — press <em>Test</em> to check the provider accepts it. A provider can have several keys: when one is refused or reaches its limit, AutoAR goes on with the next at once.${list.some((p) => p.admin_only) ? ' <strong>Claude Code</strong> runs on your own Claude plan (token from <code>claude setup-token</code>), with no tools: it answers AI you start yourself as an admin first, then falls back to the active provider. Members, MCP and background jobs never use it.' : ''}</div>`;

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
 const act = host.querySelector('[data-ai-activate]');
 if (act) act.addEventListener('click', () => activateAIProvider(act));
 const fb = host.querySelector('[data-ai-save-fallback]');
 if (fb) fb.addEventListener('click', () => saveAIFallback(fb));
 attachCopyButtons();
 }

 // Models of the hunt engine's agents — appended under the provider rows.
 const HUNT_MODELS = {
 hunt_planner_model: ['Planner', 'Sets the goals and plans each step.'],
 hunt_brainstorm_model: ['Dreamer', 'Off until you switch it on in a hunt. Reads its notes and adds facts and open questions the others missed.'],
 hunt_worker_model: ['Workers', 'Every other agent: testing, writing up and chat.'],
 hunt_planner_max_calls: ['Planning calls per hunt', 'How often one hunt may ask Claude to plan. After that the worker model plans, and the hunt says so. 0 is no limit.'],
 };
 function renderHuntModels(host, models, goPlan) {
 const rows = (Array.isArray(models) ? models : []).filter((m) => HUNT_MODELS[m.field]);
 if (!rows.length) return;
 const section = document.createElement('div');
 section.id = 'ai-hunt-models';
 section.innerHTML = `
 <div class="settings-section-header" style="margin-top:18px"> Hunt models</div>
 <div class="settings-section-description">What the agents on the Hunts page run on. <code>claude-*</code> models use your Claude plan and answer only in hunts an admin started. Any other name runs DeepSeek V4.1 Flash on the first of OpenRouter, CommandCode, OpenCode and DeepSeek that has a working key; this also takes over while the Claude plan is at its limit. Each hunt shows the model that really answered.</div>
 ${rows.map((m) => `
 <div class="settings-item">
 <div class="settings-label"><div class="settings-title">${HUNT_MODELS[m.field][0]}</div><div class="settings-hint">${HUNT_MODELS[m.field][1]}</div></div>
 <div class="settings-control ai-prov-field">
 <input type="text" id="ai-${m.field}" aria-label="${HUNT_MODELS[m.field][0]}${m.field.endsWith('_model') ? ' model' : ''}" value="${escValue(m.model === m.default_model ? '' : m.model)}" placeholder="${escValue(m.default_model)}" autocomplete="off" class="form-control premium-input ai-prov-input">
 <button class="btn btn-primary btn-sm" type="button" data-hunt-model="${m.field}">Save</button>
 </div>
 </div>`).join('')}
 <div class="settings-item">
 <div class="settings-label"><div class="settings-title">Use my OpenCode Go plan</div><div class="settings-hint">The workers then ask the plan first, and the providers that bill every call only when it does not answer. OpenCode describes the plan as made for <a href="https://opencode.ai/docs/console/go" target="_blank" rel="noopener noreferrer">coding agents</a>, so this is your decision.</div></div>
 <div class="settings-control"><input type="checkbox" id="ai-hunt-opencode-go" aria-label="Use my OpenCode Go plan" ${goPlan ? 'checked' : ''}></div>
 </div>`;
 host.appendChild(section);
 const go = section.querySelector('#ai-hunt-opencode-go');
 if (go) go.addEventListener('change', () => saveHuntGoPlan(go));
 section.querySelectorAll('[data-hunt-model]').forEach((b) => b.addEventListener('click', () => saveHuntModel(b.dataset.huntModel, b)));
 }

 async function saveHuntModel(field, btn) {
 const input = document.getElementById(`ai-${field}`);
 if (!input) return;
 const model = input.value.trim();
 try {
 await withBusy(btn, 'Saving…', () => saveAISetting({ [field]: model }));
 window.showToast('success', 'Saved', `${HUNT_MODELS[field][0]}: ${model || 'default'}. New hunts use it within a minute.`);
 } catch (e) {
 window.showToast('error', 'Save failed', e.message || String(e));
 }
 }

 async function saveHuntGoPlan(box) {
 const on = box.checked;
 box.disabled = true;
 try {
 await saveAISetting({ hunt_opencode_go: on });
 window.showToast('success', 'Saved', on ? 'The workers use your OpenCode Go plan first.' : 'The workers no longer use your OpenCode Go plan.');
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

 async function saveAISetting(payload) {
 const res = await window.apiPost('/api/settings', payload);
 const refused = settingsRefused(res);
 if (refused) throw new Error(refused);
 await reloadAI();
 }

 async function reloadAI() {
 try { window.state.config = await window.apiFetch('/api/config'); } catch (_) { /* non-fatal */ }
 await loadAIProviders();
 updateDirtyBar(); // the rows are new, and none of them is marked as changed
 }

 async function saveAIKey(id, btn) {
 const input = document.getElementById(`ai-key-${id}`);
 if (!input) return;
 const field = AI_TOKEN_FIELD[id];
 const key = input.value.trim();
 if (!key) { window.showToast('error', 'Empty key', 'Paste an API key before saving.'); return; }
 try {
 await withBusy(btn, 'Saving…', async () => {
 if (field) return saveAISetting({ [field]: key });
 await window.apiPost('/api/ai/keys', { provider: id, add: key });
 await reloadAI();
 });
 window.showToast('success', 'Saved', field ? 'Token stored in the database.' : 'API key stored in the database.');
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
 await withBusy(btn, 'Saving…', () => saveAISetting({ [field]: model }));
 window.showToast('success', 'Saved', model ? `Model set to "${model}".` : 'Model reset to the default.');
 } catch (e) {
 window.showToast('error', 'Save failed', e.message || String(e));
 }
 }

 async function activateAIProvider(btn) {
 const sel = document.getElementById('ai-provider-select');
 if (!sel) return;
 try {
 await withBusy(btn, 'Saving…', () => saveAISetting({ ai_provider: sel.value }));
 window.showToast('success', 'Saved', 'Active AI provider updated.');
 } catch (e) {
 window.showToast('error', 'Save failed', e.message || String(e));
 }
 }

 async function saveAIFallback(btn) {
 const input = document.getElementById('ai-fallback-input');
 if (!input) return;
 const value = input.value.trim();
 try {
 await withBusy(btn, 'Saving…', () => saveAISetting({ ai_fallback: value }));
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
 window.showToast('success', 'Models loaded', `${models.length} model(s) — pick one from the model field's suggestions.`);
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
 const title = ok === forHunts ? `${name} ${ok ? 'works' : 'failed'}` : `${name} works${ok ? ', but not for the hunts' : ' for the hunts only'}`;
 const dot = (text) => String(text || 'Unknown error').replace(/\.?\s*$/, '.');
 const keys = (res && res.keys) || [], dead = keys.filter((k) => !k.ok); // set when there are several
 const count = keys.length ? `${keys.length - dead.length} of ${keys.length} keys work. ` : '';
 const why = dead.map((k) => ` Key ${k.n}: ${dot(k.error)}`).join('');
 const own = count + (ok ? `${r.model} replied in ${r.latency_ms} ms: "${r.reply}".${why}` : why.trim() || dot(res && res.error));
 const theirs = hunts ? ` Hunts use ${hunts.model}: ${hunts.ok ? 'it replied.' : dot(hunts.error)}` : '';
 window.showToast(ok && forHunts && !dead.length ? 'success' : ok || forHunts ? 'warning' : 'error', title, own + theirs);
 if (keys.length) await loadAIProviders(); // a key that failed rests now, one that works is free again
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
 const note = document.getElementById('timeout-save-note');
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
 if (note) note.textContent = `Saved at ${new Date().toLocaleTimeString()}`;
 try { window.state.config = await window.apiFetch('/api/config'); } catch(_) {}
 } catch (e) {
 window.showToast('error', 'Error', e.message);
 }
 if (btn) { btn.disabled = false; btn.textContent = ' Save'; }
 }

 async function saveWebhookField(field, inputId, label) {
 const input = document.getElementById(inputId);
 if (!input) return;
 const webhook = input.value.trim();
 if (!webhook) { window.showToast('info', 'No change', 'Enter a webhook URL to set or replace it.'); return; }
 try {
 const headers = await window.buildAuthHeaders({ 'Content-Type': 'application/json' });
 const res = await fetch('/api/settings', { method: 'POST', headers, body: JSON.stringify({ [field]: webhook }) });
 if (!res.ok) throw new Error('Failed to update webhook');
 window.showToast('success', 'Saved!', label + ' updated.');
 input.value = '';
 try { window.state.config = await window.apiFetch('/api/config'); renderSettings(); } catch(_) {}
 } catch (e) { window.showToast('error', 'Error', e.message); }
 }

 // Mute / unmute a purpose channel. On success the config is re-fetched and the
 // section re-rendered, so the badge flips to "muted" (or back) on its own.
 async function saveWebhookMute(field, muted, label) {
 try {
 const headers = await window.buildAuthHeaders({ 'Content-Type': 'application/json' });
 const res = await fetch('/api/settings', { method: 'POST', headers, body: JSON.stringify({ [field]: !!muted }) });
 if (!res.ok) throw new Error('Failed to update');
 window.showToast('success', muted ? 'Muted' : 'Unmuted', `${label} ${muted ? 'silenced — no posts, no fallback.' : 'will post again.'}`);
 try { window.state.config = await window.apiFetch('/api/config'); renderSettings(); } catch(_) {}
 } catch (e) {
 window.showToast('error', 'Error', e.message);
 try { window.state.config = await window.apiFetch('/api/config'); renderSettings(); } catch(_) {} // revert the checkbox
 }
 }

 // Send a one-off test message to a channel to confirm it's actually wired,
 // without waiting for a real event. The backend posts through the channel's
 // resolved URL regardless of mute, and reports whether the dedicated channel or
 // the monitor fallback was used and whether the channel is currently muted.
 async function sendWebhookTest(purpose, label, btn) {
 if (btn) { btn.disabled = true; btn.textContent = '…'; }
 try {
 const r = await window.apiPost('/api/notifications/test', { purpose });
 const where = r && r.used === 'fallback' ? ' via the fallback webhook' : '';
 const muteNote = r && r.muted ? ' — note: this channel is muted, so normal events stay silenced' : '';
 window.showToast('success', 'Test sent', `${label}: check Discord${where}.${muteNote}`);
 } catch (e) {
 window.showToast('error', 'Test failed', (e && e.message) || String(e));
 } finally {
 if (btn) { btn.disabled = false; btn.textContent = 'Test'; }
 }
 }

 async function saveWebhookSettings() {
 const input = document.getElementById('monitor-webhook-input');
 if (!input) return;
 const webhook = input.value.trim();
 // The raw webhook is no longer returned by /api/config (it's a secret), so the
 // field renders empty; an empty submit means "no change" rather than clearing it.
 if (!webhook) {
 window.showToast('info', 'No change', 'Enter a webhook URL to set or replace the current one.');
 return;
 }
 try {
 const headers = await window.buildAuthHeaders({ 'Content-Type': 'application/json' });
 const res = await fetch('/api/settings', {
 method: 'POST',
 headers,
 body: JSON.stringify({ monitor_webhook: webhook })
 });
 if (!res.ok) throw new Error('Failed to update webhook');
 window.showToast('success', 'Saved!', 'Notification webhook updated.');
 try { window.state.config = await window.apiFetch('/api/config'); } catch(_) {}
 } catch (e) {
 window.showToast('error', 'Error', e.message);
 }
 }

 // Save the Cloudflare R2 storage settings. Non-secret fields are always sent
 // (set/clear); the two API keys are sent only when non-blank so a blank submit
 // keeps the stored secret. The server persists everything to the DB and reloads
 // the R2 client so the change applies without a redeploy.
 async function saveR2Settings() {
 const val = (id) => (document.getElementById(id)?.value || '').trim();
 const payload = {
 use_r2: !!document.getElementById('r2-enabled-input')?.checked,
 r2_account_id: val('r2-account-id-input'),
 r2_bucket: val('r2-bucket-input'),
 r2_public_url: val('r2-public-url-input'),
 r2_access_key: val('r2-access-key-input'),
 r2_secret_key: val('r2-secret-key-input'),
 };
 try {
 await postSettings(payload, 'R2 storage settings saved.');
 } catch (e) {
 window.showToast('error', 'Error', e.message);
 }
 }

 // postSettings sends a partial settings body and reloads the config on success.
 async function postSettings(payload, successMsg) {
 const headers = await window.buildAuthHeaders({ 'Content-Type': 'application/json' });
 const res = await fetch('/api/settings', { method: 'POST', headers, body: JSON.stringify(payload) });
 const body = await res.json().catch(() => null);
 if (!res.ok) throw new Error((body && body.error) || 'Failed to update server config');
 const refused = settingsRefused(body);
 if (refused) throw new Error(refused);
 window.showToast('success', 'Saved!', successMsg);
 try { window.state.config = await window.apiFetch('/api/config'); renderSettings(); } catch (_) {}
 }

 // Generic single-token save (Bugcrowd / Intigriti / YesWeHack). Empty = no change.
 async function savePlatformToken(field, inputId, label) {
 const input = document.getElementById(inputId);
 if (!input) return;
 const val = input.value.trim();
 if (!val) { window.showToast('info', 'No change', `Enter a ${label} value to set or replace it.`); return; }
 try {
 await postSettings({ [field]: val }, `${label} saved. Programs will refresh shortly.`);
 } catch (e) { window.showToast('error', 'Error', e.message); }
 }

 // Subfinder passive-source providers exposed in Settings. env must match the
 // provider-key names in the backend allowlist (subfinderProviderKeys).
 // env must match the backend allowlist (subfinderProviderKeys). single:true marks
 // credential/username fields that hold ONE value — appending to them would create a
 // bogus "old,new" list, so those replace instead of append.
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
 { env: 'INTELX_HOST', label: 'IntelX host (blank = free.intelx.io)', single: true },
 { env: 'URLSCAN_API_KEY', label: 'urlscan.io' },
 { env: 'WHOISXMLAPI_API_KEY', label: 'WhoisXML API' },
 { env: 'THREATBOOK_API_KEY', label: 'ThreatBook' },
 { env: 'FOFA_EMAIL', label: 'FOFA email', single: true },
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
 const problems = all.filter((r) => ['failing', 'missing', 'skipped', 'quiet'].indexOf(r.health) !== -1);
 const working = all.filter((r) => r.health === 'working');

 const problemList = problems.length
 ? `<ul style="margin:6px 0 0 16px;padding:0;font-size:12px;">` +
 problems.map((r) => `<li><strong>${escValue(r.source)}</strong> — ${escValue(r.detail)}</li>`).join('') +
 `</ul>`
 : `<div style="font-size:12px;color:var(--text-muted);margin-top:6px;">No configured provider is failing.</div>`;

 const avail = providerHealth.available.length
 ? `<details style="margin-top:10px;">
 <summary style="cursor:pointer;font-size:12px;">${providerHealth.available.length} more source(s) subfinder supports but AutoAR has no field for</summary>
 <div style="font-size:12px;color:var(--text-muted);margin-top:6px;line-height:1.7;">
 ${providerHealth.available.map((a) => `<code>${a.source}</code>`).join(' ')}
 </div>
 </details>`
 : '';

 return `<div style="margin:14px 24px;padding:10px 12px;border:1px solid var(--border);border-radius:8px;">
 <div style="font-size:12px;font-weight:600;">
 Provider health
 <span class="badge badge-done">${working.length} working</span>
 ${problems.length ? `<span class="badge badge-failed">${problems.length} need attention</span>` : ''}
 </div>
 <div style="font-size:11px;color:var(--text-muted);margin-top:4px;">
 Measured from what each source returned on real enumerations — not a live probe.
 A provider shows here only once a scan has used it.
 </div>
 ${problemList}
 ${avail}
 </div>`;
 }

 // Append one list-provider's key without replacing its existing list (the "+").
 async function addSubfinderKey(env) {
 const el = document.getElementById('sf-' + env);
 const v = el ? el.value.trim() : '';
 if (!v) { window.showToast('info', 'Nothing to add', 'Enter a key first.'); return; }
 try {
 await postSettings({ subfinder_keys_append: { [env]: v } }, `Key added to ${env}.`);
 if (el) el.value = '';
 checkSubfinderEnvs([env]);
 } catch (e) { window.showToast('error', 'Error', e.message); }
 }

 // Replace a single-valued field (credential / username) — no append.
 async function setSubfinderKey(env) {
 const el = document.getElementById('sf-' + env);
 const v = el ? el.value.trim() : '';
 if (!v) { window.showToast('info', 'Nothing to set', 'Enter a value first.'); return; }
 try {
 await postSettings({ subfinder_keys: { [env]: v } }, `${env} set.`);
 if (el) el.value = '';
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
  await postSettings({ subfinder_keys_clear: [env] }, `${label} keys removed.`);
  } catch (e) { window.showToast('error', 'Error', e.message); }
 }

 // Save every filled field: list fields append, single fields replace.
 async function saveSubfinderKeys() {
 const append = {}, replace = {};
 document.querySelectorAll('input[data-sf-env]').forEach((el) => {
 const v = el.value.trim();
 if (!v) return;
 const env = el.getAttribute('data-sf-env');
 if (el.getAttribute('data-sf-single') === '1') replace[env] = v; else append[env] = v;
 });
 const total = Object.keys(append).length + Object.keys(replace).length;
 if (total === 0) { window.showToast('info', 'No change', 'Fill at least one field.'); return; }
 const body = {};
 if (Object.keys(append).length) body.subfinder_keys_append = append;
 if (Object.keys(replace).length) body.subfinder_keys = replace;
 try {
 await postSettings(body, `${total} subfinder field(s) saved.`);
 checkSubfinderEnvs([...Object.keys(append), ...Object.keys(replace)]);
 } catch (e) { window.showToast('error', 'Error', e.message); }
 }

 // Live key check: runs subfinder's own source with each stored key against one
 // domain and reports per key (valid / rejected + the vendor's answer). Called
 // right after a save so the verdict is immediate, not after the next scan.
 const CHECK_STATUS = { valid: 'valid', rejected: 'rejected', no_results: 'no results', unverified: 'not verifiable' };
 async function checkSubfinderEnvs(envs) {
 const all = !envs || envs.length === 0;
 // Show "checking…" on the affected rows while the check runs.
 Object.values(providerHealth.byEnv).forEach((row) => {
 if (all || (row.envs || []).some((e) => envs.indexOf(e) !== -1)) { row._prev = row.health; row.health = 'checking'; }
 });
 showProviderHealth();
 try {
 const r = await window.apiPost('/api/settings/subfinder-keys/check', all ? {} : { envs });
 const lines = (r.checks || []).map((c) => {
 const keys = (c.keys || []).map((k) => `${k.key} ${CHECK_STATUS[k.status] || k.status}${k.status === 'valid' ? ` (${Number(k.results) || 0})` : ''}`).join(', ');
 return `${c.source}: ${keys || 'no key'}`;
 });
 const bad = (r.checks || []).some((c) => (c.keys || []).some((k) => k.status === 'rejected'));
 window.showToast(bad ? 'error' : 'success', 'Key check', lines.join(' · ') || 'Nothing to check.');
 } catch (e) {
 window.showToast('error', 'Key check failed', e.message || String(e));
 }
 await loadProviderHealth();
 }


 function saveBugcrowdToken() { return savePlatformToken('bc_token', 'bc-token-input', 'Bugcrowd token'); }
 function saveIntigritiToken() { return savePlatformToken('it_token', 'it-token-input', 'Intigriti token'); }
 function saveYWHToken() { return savePlatformToken('ywh_token', 'ywh-token-input', 'YesWeHack token'); }
 // ProjectDiscovery key list (Chaos + PDCP): the textarea replaces the list.
 async function savePDKeys() {
 const input = document.getElementById('pd-keys-input');
 if (!input) return;
 const val = input.value.trim();
 if (!val) { window.showToast('info', 'No change', 'Paste one or more ProjectDiscovery keys (comma-separated or one per line), or use Clear all.'); return; }
 try { await postSettings({ pd_keys: val }, 'ProjectDiscovery API keys saved.'); } catch (e) { window.showToast('error', 'Error', e.message); }
 }
 async function clearPDKeys() {
 if (!await window.uiConfirm('Remove every stored ProjectDiscovery API key? Chaos lookups and the nuclei template watch stop until you add one.')) return;
 try { await postSettings({ pd_keys: '' }, 'ProjectDiscovery API keys cleared.'); } catch (e) { window.showToast('error', 'Error', e.message); }
 }
 const PD_STATUS = {
 valid: ['badge-done', 'valid'], invalid: ['badge-failed', 'invalid'], rate_limited: ['badge-starting', 'rate limited'],
 unreachable: ['badge-failed', 'unreachable'], error: ['badge-failed', 'error'],
 };
 async function testPDKeys() {
 const out = document.getElementById('pd-keys-test');
 const btn = document.getElementById('pd-keys-test-btn');
 if (btn) btn.disabled = true;
 if (out) out.textContent = 'Testing…';
 try {
 const r = await window.apiPost('/api/settings/pd-keys/test', {});
 const rows = (r.keys || []).map((k) => {
 const [cls, label] = PD_STATUS[k.status] || PD_STATUS.error;
 return `<div class="pd-key-row"><code>${escValue(k.key)}</code> <span class="badge ${cls}">${escValue(label)}${k.code ? ' ' + (Number(k.code) || 0) : ''}</span>${k.error ? ` <span style="color:var(--text-muted)">${escValue(k.error)}</span>` : ''}</div>`;
 });
 if (out) out.innerHTML = `<div style="font-size:12px;margin-bottom:4px">${(Number(r.valid) || 0)} of ${(Number(r.total) || 0)} key${(Number(r.total) || 0) === 1 ? '' : 's'} valid</div>${rows.join('')}`;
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
 try { await postSettings(body, 'Binance API keys saved.'); } catch (e) { window.showToast('error', 'Error', e.message); }
 }
 async function saveBybitKeys() {
 const keyInput = document.getElementById('bybit-key-input');
 const secretInput = document.getElementById('bybit-secret-input');
 const body = {};
 if (keyInput && keyInput.value.trim()) body.bybit_key = keyInput.value.trim();
 if (secretInput && secretInput.value.trim()) body.bybit_secret = secretInput.value.trim();
 if (!Object.keys(body).length) { window.showToast('info', 'No change', 'Enter at least one value.'); return; }
 try { await postSettings(body, 'Bybit API keys saved.'); } catch (e) { window.showToast('error', 'Error', e.message); }
 }

 // Docker Hub account for the docker exposure scan. The username is sent as
 // typed (empty clears it); a blank token field keeps the stored token.
 async function saveDockerHub() {
 const u = document.getElementById('dockerhub-username-input');
 const t = document.getElementById('dockerhub-token-input');
 const body = { dockerhub_username: u ? u.value.trim() : '' };
 const token = t ? t.value.trim() : '';
 if (token) body.dockerhub_token = token;
 try { await postSettings(body, 'Docker Hub account saved.'); } catch (e) { window.showToast('error', 'Error', e.message); }
 }

 // Shodan multi-key list — the whole textarea replaces the stored list
 // (server normalizes comma/newline-separated input).
 async function saveShodanKeys() {
 const input = document.getElementById('shodan-keys-input');
 if (!input) return;
 const val = input.value.trim();
 if (!val) { window.showToast('info', 'No change', 'Paste one or more Shodan keys (comma-separated or one per line), or use Clear all.'); return; }
 try {
 await postSettings({ shodan_keys: val }, 'Shodan API keys saved.');
 } catch (e) { window.showToast('error', 'Error', e.message); }
 }

 async function clearShodanKeys() {
 if (!await window.uiConfirm('Remove all stored Shodan API keys?')) return;
 try {
 await postSettings({ shodan_keys: '' }, 'Shodan API keys cleared.');
 } catch (e) { window.showToast('error', 'Error', e.message); }
 }

 async function saveH1Creds() {
 const u = document.getElementById('h1-username-input');
 const t = document.getElementById('h1-token-input');
 const username = u ? u.value.trim() : '';
 const token = t ? t.value.trim() : '';
 if (!username && !token) { window.showToast('info', 'No change', 'Enter a HackerOne username and/or token.'); return; }
 // Empty = keep current (the username is no longer pre-filled, so a blank field
 // must NOT clear it — only send when the user typed something).
 const body = {};
 if (username) body.h1_username = username;
 if (token) body.h1_token = token;
 try {
 await postSettings(body, 'HackerOne credentials saved. Programs will refresh shortly.');
 if (t) t.value = '';
 } catch (e) { window.showToast('error', 'Error', e.message); }
 }

 async function saveBBHunterID() {
 const el = document.getElementById('bb-hunter-id-input');
 const val = el ? el.value.trim() : '';
 if (!val) { window.showToast('info', 'No change', 'Enter your hunter ID.'); return; }
 try {
 await postSettings({ bb_hunter_id: val }, 'Hunter ID saved — outgoing requests will include X-Bug-Bounty-Hunter: ' + val);
 el.value = '';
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
 panel.innerHTML = `<div style="color:var(--accent-red);padding:8px;">Failed to load proxies: ${escValue(e.message)}</div>`;
 }
 }

 function renderProxyPool(panel, proxies) {
 const statusBadge = (s) => {
 const cls = s === 'healthy' ? 'badge-done' : s === 'dead' ? 'badge-failed' : 'badge-pending';
 return `<span class="badge ${cls}">${escValue(s)}</span>`;
 };
 const ago = (ts) => {
 if (!ts) return 'never';
 const d = Math.floor((Date.now() / 1000 - ts) / 60);
 if (d < 1) return 'just now';
 if (d < 60) return d + 'm ago';
 return Math.floor(d / 60) + 'h ago';
 };
 let html = `<div style="display:flex;gap:8px;margin-bottom:12px;">
 <button class="btn btn-primary" onclick="window.SettingsPage.showProxyForm()">Add Proxy</button>
 </div>`;
 html += `<div id="proxy-form-slot"></div>`;
 if (proxies.length === 0) {
 html += `<div style="color:var(--text-muted);font-size:13px;padding:8px 0;">No proxies configured. Add a SOCKS5 or HTTP proxy to route scan traffic.</div>`;
 } else {
 html += `<table class="data-table" style="width:100%;font-size:13px;"><thead><tr>
 <th>Label</th><th>URL</th><th>Region</th><th>Status</th><th>Latency</th><th>Checked</th><th>Enabled</th><th></th>
 </tr></thead><tbody>`;
 for (const p of proxies) {
 html += `<tr>
 <td>${escValue(p.label || '—')}</td>
 <td style="font-family:var(--font-mono);font-size:12px;">${escValue(p.url)}</td>
 <td>${escValue(p.region || '—')}</td>
 <td>${statusBadge(p.status)}</td>
 <td>${p.latency_ms ? p.latency_ms + 'ms' : '—'}</td>
 <td>${ago(p.last_check)}</td>
 <td>${p.enabled ? 'On' : 'Off'}</td>
 <td style="white-space:nowrap;">
 <button class="btn btn-ghost" style="font-size:11px;" onclick="window.SettingsPage.testProxyItem('${p.id}', this)">Test</button>
 <button class="btn btn-ghost" style="font-size:11px;" onclick="window.SettingsPage.editProxyItem('${p.id}')">Edit</button>
 <button class="btn btn-ghost" style="font-size:11px;color:var(--accent-red);" onclick="window.SettingsPage.deleteProxyItem('${p.id}')">Del</button>
 </td></tr>`;
 }
 html += '</tbody></table>';
 }
 panel.innerHTML = html;
 }

 function showProxyForm(editData) {
 const slot = document.getElementById('proxy-form-slot');
 if (!slot) return;
 _proxyEditId = editData ? editData.id : null;
 slot.innerHTML = `<div style="background:var(--bg-secondary);border-radius:8px;padding:12px;margin-bottom:12px;display:grid;grid-template-columns:1fr 1fr;gap:8px;">
 <div><label style="font-size:11px;color:var(--text-muted);">Label</label><input type="text" id="proxy-label" class="form-control premium-input" value="${escValue(editData?.label || '')}" placeholder="US residential"></div>
 <div><label style="font-size:11px;color:var(--text-muted);">Region</label><input type="text" id="proxy-region" class="form-control premium-input" value="${escValue(editData?.region || '')}" placeholder="us, eu, asia…"></div>
 <div style="grid-column:1/-1;"><label style="font-size:11px;color:var(--text-muted);">Proxy URL</label><input type="text" id="proxy-url" class="form-control premium-input" value="${escValue(editData?.url || '')}" placeholder="socks5://user:pass@host:port or http://host:port"></div>
 <div style="display:flex;align-items:center;gap:8px;">
 <label style="font-size:11px;color:var(--text-muted);display:flex;align-items:center;gap:6px;"><input type="checkbox" id="proxy-enabled" ${editData?.enabled !== false ? 'checked' : ''}> Enabled</label>
 </div>
 <div style="display:flex;gap:8px;justify-content:flex-end;">
 <button class="btn btn-ghost" onclick="document.getElementById('proxy-form-slot').innerHTML='';">Cancel</button>
 <button class="btn btn-primary" onclick="window.SettingsPage.saveProxyForm()">${_proxyEditId ? 'Update' : 'Add'}</button>
 </div>
 </div>`;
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
 await postSettings(body, 'HackAdvisor saved — external targets will load on the next Programs refresh.');
 if (t) t.value = '';
 } catch (e) { window.showToast('error', 'Error', e.message); }
 }

 // ── Dashboard users (multi-user auth) ─────────────────────────────────────
 // The Users tab: current identity + change-own-password (everyone) and the
 // admin-only user manager (list / add / role / disable / reset / delete).
 // Non-admins reach Settings only for this tab, so every other tab is removed
 // from the DOM for them.
 async function loadUsersPanel() {
 let me = null;
 try { me = await window.apiFetch('/api/auth/me'); } catch (e) { /* not signed in / no auth */ }
 // Keep a previously known identity on a transient failure; unknown viewer.
 me = me || window.state._me || { username: '', role: 'member', is_admin: false, auth_enforced: true };
 window.state._me = me;

 if (!me.is_admin) restrictSettingsToUsersTab();

 const label = document.getElementById('settings-me-label');
 if (label) {
 if (me.username) {
 const badge = me.role === 'admin' ? 'badge-done' : 'badge-neutral';
 label.innerHTML = `Signed in as <strong>${escValue(me.username)}</strong> <span class="badge ${badge}">${escValue(me.role || 'user')}</span>`;
 } else {
 label.textContent = me.auth_enforced ? '' : 'Authentication is disabled — set DASHBOARD_USER / DASHBOARD_PASSWORD, or add users below to require login.';
 }
 }

 const host = document.getElementById('settings-users-manager');
 if (!host) return;
 if (!me.is_admin) {
 host.innerHTML = `<div class="settings-loose" style="color:var(--text-secondary);font-size:13px;">Only admins can manage users. Ask an administrator to create or change accounts. You can still change your own password below.</div>`;
 return;
 }
 let users = [];
 try {
 const data = await window.apiFetch('/api/users');
 users = data.users || [];
 } catch (e) {
 host.innerHTML = `<div class="settings-loose" style="color:var(--accent-amber);font-size:13px;">Failed to load users: ${escValue(e.message || String(e))}</div>`;
 return;
 }
 window.state._users = users;
 renderUsersManager(host, users, me);
 }

 // Non-admin view of Settings: drop every tab/section except Users (their
 // content is admin data and the server 403s it anyway) and select Users.
 function restrictSettingsToUsersTab() {
 const root = document.getElementById('settings-container');
 if (!root) return;
 root.querySelectorAll('.settings-tab').forEach((b) => { if (b.dataset.tab !== 'users') b.remove(); });
 root.querySelectorAll('.settings-section[data-tab]').forEach((sec) => { if (sec.dataset.tab !== 'users') sec.remove(); });
 settingsTab('users');
 }

 function userNameById(id) {
 const u = (window.state._users || []).find((x) => String(x.id) === String(id));
 return u ? u.username : `user #${id}`;
 }

 // Row controls carry only the numeric user id in data-* attributes and are
 // wired with addEventListener — a username never lands inside an inline JS
 // handler (HTML-escaping alone doesn't make that safe).
 function renderUsersManager(host, users, me) {
 const rows = (users || []).map((u) => {
 const id = Number(u.id) || 0;
 const isSelf = me && u.username === me.username;
 const last = u.last_login_at ? new Date(u.last_login_at).toLocaleString() : 'never';
 return `
 <div class="settings-item">
 <div class="settings-label">
 <div class="settings-title">${escValue(u.username)}${isSelf ? ' <span class="badge badge-neutral">you</span>' : ''}${u.disabled ? ' <span class="badge badge-failed">disabled</span>' : ''}</div>
 <div class="settings-hint">last login: ${escValue(last)}</div>
 </div>
 <div class="settings-control" style="flex-wrap:wrap;gap:6px;">
 <select class="form-control premium-input" data-user-action="role" data-user-id="${id}">
 <option value="admin" ${u.role === 'admin' ? 'selected' : ''}>admin</option>
 <option value="member" ${u.role === 'member' || u.role === 'viewer' ? 'selected' : ''}>member</option>
 </select>
 <button class="btn btn-secondary" data-user-action="toggle" data-user-id="${id}" data-user-disabled="${u.disabled ? '1' : '0'}">${u.disabled ? 'Enable' : 'Disable'}</button>
 <button class="btn btn-secondary" data-user-action="reset" data-user-id="${id}">Reset password</button>
 <button class="btn btn-secondary" style="color:#e5484d" data-user-action="delete" data-user-id="${id}">Delete</button>
 </div>
 </div>`;
 }).join('');

 // With no users yet the first account must be an admin (the server forces it).
 const noUsers = !(users || []).length;
 host.innerHTML = `
 ${rows || '<div class="settings-loose" style="color:var(--text-secondary);font-size:13px;">No users yet — the first user is created as an admin and turns on login.</div>'}
 <div class="settings-item" style="margin-top:10px;border-top:1px solid var(--border);padding-top:12px;">
 <div class="settings-label"><div class="settings-title">Add user</div><div class="settings-hint">Username: letters, digits, . _ @ - (max 64). Password: 8–72 characters.</div></div>
 <div class="settings-control" style="flex-wrap:wrap;gap:6px;">
 <input id="newuser-name" class="form-control premium-input" placeholder="username" maxlength="64">
 <input id="newuser-pass" type="password" class="form-control premium-input" placeholder="password">
 <select id="newuser-role" class="form-control premium-input">
 <option value="member" ${noUsers ? '' : 'selected'}>member</option>
 <option value="admin" ${noUsers ? 'selected' : ''}>admin</option>
 </select>
 <button class="btn btn-primary" data-user-action="add">Add</button>
 </div>
 </div>`;

 host.querySelectorAll('[data-user-action]').forEach((el) => {
 const action = el.dataset.userAction;
 const id = Number(el.dataset.userId) || 0;
 if (action === 'role') el.addEventListener('change', () => setUserRole(id, el.value));
 else if (action === 'toggle') el.addEventListener('click', () => toggleUserDisabled(id, el.dataset.userDisabled !== '1'));
 else if (action === 'reset') el.addEventListener('click', () => resetUserPassword(id));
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
 const note = created && created.role_forced ? ' (made admin — there was no other admin)' : '';
 window.showToast('success', 'User created', `${name} added as ${finalRole}${note}.`);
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
 window.showToast('success', 'Password reset', `${name}'s password updated — their sessions were signed out.`);
 } catch (e) { window.showToast('error', 'Reset failed', e.message || String(e)); }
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
 const o = document.getElementById('chpw-old'); if (o) o.value = '';
 const n = document.getElementById('chpw-new'); if (n) n.value = '';
 } catch (e) { window.showToast('error', 'Change failed', e.message || String(e)); }
 }

 // ── Audit activity log (admin only) ───────────────────────────────────────
 const AUDIT_ACTION_LABELS = {
 'scan.launch': 'launched scan', 'scan.delete': 'deleted scan', 'scan.bulk_delete': 'bulk-deleted scans',
 'settings.update': 'updated settings', 'user.create': 'created user', 'user.update': 'updated user',
 'user.delete': 'deleted user', 'auth.login': 'signed in', 'auth.login_failed': 'failed sign-in', 'auth.logout': 'signed out',
 'auth.token': 'made a token for another program', 'auth.change_password': 'changed password', 'auth.change_password_failed': 'failed password change',
 'account.upsert': 'saved platform account', 'account.toggle': 'toggled platform account', 'account.delete': 'deleted platform account',
 'account.reveal': 'revealed account secret', 'secret.reveal': 'revealed setting secret',
 'scan.clear_all': 'cleared all scans', 'r2.delete': 'deleted R2 objects', 'domain.delete': 'deleted domain',
 'monitor.clear_changes': 'cleared monitor changes',
 'gmail.connect': 'connected a Gmail', 'gmail.disconnect': 'disconnected the Gmail', 'gmail.ended': 'lost the connection to the Gmail',
 'hunt.signups.allow': 'let a hunt sign up', 'hunt.signups.address': 'gave a hunt an address', 'hunt.signups.mails': 'showed a hunt the mails to its address', 'hunt.signups.refused': 'refused a hunt a sign-up',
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
 host.innerHTML = '<div class="settings-loose" style="color:var(--text-secondary);font-size:13px;">The activity log is visible to admins only.</div>';
 return;
 }
 let events = [];
 try {
 const data = await window.apiFetch('/api/audit?limit=200');
 events = data.events || [];
 } catch (e) {
 host.innerHTML = `<div class="settings-loose" style="color:var(--accent-amber);font-size:13px;">Failed to load activity: ${escValue(e.message || String(e))}</div>`;
 return;
 }
 if (!events.length) {
 host.innerHTML = '<div class="settings-loose" style="color:var(--text-secondary);font-size:13px;">No activity recorded yet.</div>';
 return;
 }
 const rows = events.map((ev) => {
 const when = ev.timestamp ? new Date(ev.timestamp).toLocaleString() : '';
 const action = AUDIT_ACTION_LABELS[ev.action] || ev.action;
 const failed = ev.action === 'auth.login_failed';
 const detail = [ev.target, ev.detail].filter(Boolean).map(escValue).join(' — ');
 return `<tr>
 <td style="font-size:11px;color:var(--text-muted);white-space:nowrap">${escValue(when)}</td>
 <td style="font-size:12px;font-weight:600">${escValue(ev.actor || '—')}</td>
 <td style="font-size:12px;${failed ? 'color:var(--accent-red)' : ''}">${escValue(action)}</td>
 <td style="font-size:12px;color:var(--text-secondary)">${detail || ''}</td>
 <td style="font-size:11px;font-family:'JetBrains Mono',monospace;color:var(--text-muted)">${escValue(ev.ip || '')}</td>
 </tr>`;
 }).join('');
 host.innerHTML = `
 <div style="overflow-x:auto">
 <table class="data-table" style="width:100%">
 <thead><tr><th>When</th><th>Who</th><th>Action</th><th>Detail</th><th>IP</th></tr></thead>
 <tbody>${rows}</tbody>
 </table>
 </div>
 <div class="settings-loose" style="font-size:11px;color:var(--text-muted)">Showing the ${events.length} most recent events.</div>`;
 }

 window.SettingsPage = {
 loadConfig,
 loadProviderHealth,
 renderSettings,
 settingsTab,
 loadSettingsAccounts,
 addAccount,
 editAccount,
 cancelEditAccount,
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
 saveWebhookSettings,
 saveR2Settings,
 saveH1Creds,
 saveBugcrowdToken,
 saveIntigritiToken,
 saveYWHToken,
 saveBBHunterID,
 loadProxyPool,
 showProxyForm,
 saveProxyForm,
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
 saveWebhookField,
 saveWebhookMute,
 sendWebhookTest,
 saveShodanKeys,
 saveDockerHub,
 clearShodanKeys,
 saveSubfinderKeys,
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
 expandAllSections,
 collapseAllSections,
 toggleAdvanced,
 refreshHealth,
 saveAllDirty,
 discardDirty,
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
 loadConnectors,
 saveConnector,
 testConnectorForm,
 closeConnectorForm,
 deleteConnector,
 loadGmail,
 gmailCard,
 connectGmail,
 disconnectGmail,
 copyGmailRedirect,
 };

 // ── MCP Server tab (admin-only) ──────────────────────────────────────────
 async function loadMCPStatus() {
 const line = document.getElementById('mcp-status-line');
 if (!line) return;
 const isAdmin = !!(window.state._me && window.state._me.role === 'admin');
 if (!isAdmin) return;
 try {
 const st = await window.apiFetch('/api/mcp/status');
 const last = st.last_used && st.last_used !== '1970-01-01T00:00:00Z' ? new Date(st.last_used).toLocaleString() : 'never';
 line.innerHTML = 'Endpoint: <b>POST /mcp</b> · tools: <b>' + st.tools + '</b> · token: <b>' + (st.enabled ? 'active' : 'none') + '</b> · last used: <b>' + last + '</b>' + (st.member_tools != null ? ' · member tokens: <b>' + st.member_tokens + '</b> (' + st.member_tools + ' tools)' : '');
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
 const copyBtn = document.getElementById('mcp-token-copy');
 if (copyBtn) copyBtn.disabled = !r.token;
 out.focus();
 out.select(); // so ⌘C works straight away, not only the Copy button
 window.showToast('success', 'Rotated', 'New token issued — copy it now, it is shown only here');
 loadMCPStatus();
 } catch (e) {
 window.showToast('error', 'Error', e.message);
 }
 }

 // Copies what is in the box — the token just issued. There is deliberately no
 // way to read an existing token back out of the server, so this is client-side
 // only and does nothing until a rotation has filled the field.
 async function copyMCPToken() {
 const out = document.getElementById('mcp-token-out');
 const token = out && out.value.trim();
 if (!token) {
 window.showToast('error', 'Nothing to copy', 'Rotate the token first — an existing token cannot be read back.');
 return;
 }
 try {
 await window.ClipboardUtilsPage.copyToClipboard(token);
 window.showToast('success', 'Copied', 'MCP token copied. Paste it into your client now.');
 } catch (e) {
 out.select();
 window.showToast('error', 'Copy blocked', 'The browser refused clipboard access — the token is selected, press ⌘C / Ctrl+C.');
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
 const rows = (r.tokens || []).map(m =>
 '<tr><td>' + escValue(m.label) + '</td><td>' + escValue(mcpWhen(m.created)) + (m.created_by ? ' · ' + escValue(m.created_by) : '') + '</td><td>' + escValue(mcpWhen(m.last_used)) +
 '</td><td style="text-align:right"><button class="btn btn-ghost btn-sm" data-mcp-revoke="' + escValue(m.id) + '">Revoke</button></td></tr>').join('');
 box.innerHTML = rows
 ? '<table class="table" style="width:100%;font-size:12px"><thead><tr><th>Label</th><th>Created</th><th>Last used</th><th></th></tr></thead><tbody>' + rows + '</tbody></table>'
 : '<span style="color:var(--text-muted);font-size:12px">No member tokens.</span>';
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
 window.showToast('success', 'Member token created', 'Copy it now — it is shown only here');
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

 // ── Hunt Connectors ──

 const CONN_KINDS = {
   mcp_server: { label: 'MCP Server', fields: ['endpoint', 'token'], placeholders: { endpoint: 'stdio:command or http://host:port/sse', token: 'Bearer token or API key' } },
   // Saved by older versions. The hunt engine takes MCP servers only.
   chrome_extension: { label: 'Chrome Extension', unused: true },
   interceptor: { label: 'Interceptor', unused: true },
   temp_phone: { label: 'Temp Phone / SMS', unused: true },
   gmail: { label: 'Gmail', unused: true },
   custom: { label: 'Custom', unused: true },
 };

 function connKindChanged() {
   const kind = document.getElementById('conn-kind').value;
   const form = document.getElementById('conn-form');
   if (!kind) { form.style.display = 'none'; return; }
   form.style.display = '';
   const cfg = CONN_KINDS[kind];
   const ep = document.getElementById('conn-endpoint-row');
   const tk = document.getElementById('conn-token-row');
   ep.style.display = cfg.fields.includes('endpoint') ? '' : 'none';
   tk.style.display = cfg.fields.includes('token') ? '' : 'none';
   if (cfg.placeholders.endpoint) document.getElementById('conn-endpoint').placeholder = cfg.placeholders.endpoint;
   if (cfg.placeholders.token) document.getElementById('conn-token').placeholder = cfg.placeholders.token;
 }

 // Wire the select change after render.
 function wireConnectorForm() {
   const sel = document.getElementById('conn-kind');
   if (sel) sel.addEventListener('change', connKindChanged);
 }

 let connectors = []; // as last loaded
 let editedConnector = null;

 async function loadConnectors() {
   try {
     const r = await window.apiFetch('/api/hunt/connectors');
     const list = document.getElementById('conn-list');
     if (!list) return;
     const conns = connectors = r.connectors || [];
     if (!conns.length) {
       list.innerHTML = '<span style="color:var(--text-muted);font-size:12px">No connectors configured yet. Add one above.</span>';
       return;
     }
     const rows = conns.map(c => {
       const kind = CONN_KINDS[c.kind] || { label: c.kind, unused: true };
       const state = kind.unused ? 'Not used by hunts. Add its MCP server instead.'
         : !c.enabled ? 'Not used by hunts until you save it again'
         : c.sensitive ? (r.sensitive_allowed ? 'Every call needs an approval' : 'Off: AUTOAR_HUNT_ALLOW_SENSITIVE=1 is not set') : 'Used by hunts';
       const id = escValue(c.id);
       const about = [kind.label, c.auth_token ? 'token saved' : 'no token', state].map(escValue).join(' · ');
       return '<div data-conn style="display:flex;flex-wrap:wrap;gap:10px;align-items:center;padding:12px 0;border-top:1px solid var(--border)">' +
         '<div style="flex:1 1 260px;min-width:0"><div style="font-weight:600">' + escValue(c.label || c.id) + '</div>' +
         '<div style="color:var(--text-muted);font-size:12px;overflow-wrap:anywhere">' + escValue(c.endpoint || c.description || '') + '</div>' +
         '<div style="color:var(--text-muted);font-size:12px">' + about + '</div>' +
         '<div role="status" data-conn-result style="font-size:12px"></div></div>' +
         '<div style="display:flex;gap:6px">' +
         (kind.unused ? '' : '<button class="btn btn-ghost btn-sm" data-conn-test="' + id + '">Test</button><button class="btn btn-ghost btn-sm" data-conn-edit="' + id + '">Edit</button>') +
         '<button class="btn btn-ghost btn-sm" style="color:var(--accent-red)" data-conn-del="' + id + '">Delete</button></div></div>';
     }).join('');
     list.innerHTML = rows;
     list.querySelectorAll('[data-conn-del]').forEach(b => b.addEventListener('click', () => deleteConnector(b.getAttribute('data-conn-del'))));
     list.querySelectorAll('[data-conn-edit]').forEach(b => b.addEventListener('click', () => editConnector(b.getAttribute('data-conn-edit'))));
     list.querySelectorAll('[data-conn-test]').forEach(b => b.addEventListener('click', () =>
       testConnector({ id: b.getAttribute('data-conn-test') }, b, b.closest('[data-conn]').querySelector('[data-conn-result]'))));
   } catch (e) {
     const list = document.getElementById('conn-list');
     if (list) list.textContent = 'failed to load: ' + e.message;
   }
 }

 // showConnectorForm fills the form with a saved connector, or empties and closes it.
 function showConnectorForm(c) {
   editedConnector = c || null;
   const byId = id => document.getElementById(id);
   byId('conn-kind').value = c ? c.kind : '';
   byId('conn-kind').disabled = !!c;
   connKindChanged();
   byId('conn-label').value = c ? c.label || c.id : '';
   byId('conn-endpoint').value = c ? c.endpoint || '' : '';
   byId('conn-token').value = '';
   byId('conn-sensitive').checked = !!(c && c.sensitive);
   byId('conn-test-result').textContent = '';
   byId('conn-form-title').textContent = c ? 'Edit ' + (c.label || c.id) : 'Add Connector';
   const kept = !!(c && c.auth_token);
   byId('conn-token-hint').textContent = kept ? 'Leave it empty to keep the saved one. With a new address, enter it again.' : 'Authentication credential (stored encrypted)';
   if (kept) byId('conn-token').placeholder = 'Saved';
 }

 function closeConnectorForm() { showConnectorForm(null); }

 function editConnector(id) {
   const c = connectors.find(x => x.id === id);
   if (!c) return;
   showConnectorForm(c);
   document.getElementById('conn-form-title').scrollIntoView({ block: 'center' });
   document.getElementById('conn-label').focus({ preventScroll: true });
 }

 // connectorForm reads the form. A renamed connector keeps its id.
 function connectorForm() {
   const value = id => (document.getElementById(id).value || '').trim();
   const kind = value('conn-kind');
   const label = value('conn-label');
   return {
     id: editedConnector ? editedConnector.id : kind + '_' + label.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/_+$/, ''),
     kind, label, endpoint: value('conn-endpoint'), auth_token: value('conn-token'),
     enabled: true, // the page has no switch: what is saved here is used
     sensitive: document.getElementById('conn-sensitive').checked,
     description: editedConnector && editedConnector.endpoint ? editedConnector.description : undefined,
   };
 }

 async function testConnector(body, button, out) {
   button.disabled = true;
   out.style.color = '';
   out.textContent = 'Testing…';
   try {
     const r = await window.apiPost('/api/hunt/connectors/test', body);
     out.style.color = r.ok ? 'var(--accent-emerald)' : 'var(--accent-red)';
     out.textContent = r.ok ? 'It works: ' + r.tools + (r.tools === 1 ? ' tool.' : ' tools.') : r.error;
   } catch (e) {
     out.style.color = 'var(--accent-red)';
     out.textContent = e.message;
   } finally {
     button.disabled = false;
   }
 }

 function testConnectorForm() {
   const out = document.getElementById('conn-test-result');
   const c = connectorForm();
   if (!c.endpoint) { out.style.color = 'var(--accent-red)'; out.textContent = 'Enter the address first.'; return; }
   testConnector({ id: editedConnector ? c.id : '', endpoint: c.endpoint, auth_token: c.auth_token }, document.getElementById('conn-test'), out);
 }

 async function saveConnector() {
   const c = connectorForm();
   if (!c.kind) { window.showToast('error', 'Missing type', 'Select a connector type.'); return; }
   if (!c.label) { window.showToast('error', 'Missing label', 'Give this connector a name.'); return; }
   if (!editedConnector && connectors.some(x => x.id === c.id)) {
     window.showToast('error', 'Name in use', 'There is already a connector with this name. Edit that one, or choose another name.');
     return;
   }
   try {
     await window.apiPost('/api/hunt/connectors', c);
     window.showToast('success', 'Saved', c.label + ' connector saved.');
     closeConnectorForm();
     loadConnectors();
   } catch (e) {
     window.showToast('error', 'Save failed', e.message);
   }
 }

 async function deleteConnector(id) {
   const c = connectors.find(x => x.id === id);
   if (!confirm('Delete the connector ' + ((c && c.label) || id) + '?')) return;
   try {
     await window.apiDelete('/api/hunt/connectors/' + id);
     window.showToast('success', 'Deleted', 'Connector removed.');
     if (editedConnector && editedConnector.id === id) closeConnectorForm();
     loadConnectors();
   } catch (e) {
     window.showToast('error', 'Delete failed', e.message);
   }
 }
 // ── Gmail for sign-ups ──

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

 function gmailCard(s, problem) {
   const page = (url, text) => `<a href="https://console.cloud.google.com/${url}" target="_blank" rel="noopener noreferrer" style="color:var(--accent-primary)">${text}</a>`;
   const note = (text, color) => `<div class="settings-loose"${color ? ' role="alert"' : ''} style="font-size:13px${color ? `;color:var(--accent-${color})` : ''}">${text}</div>`;
   const row = (title, hint, control) => `<div class="settings-item"><div class="settings-label"><div class="settings-title">${title}</div><div class="settings-hint">${hint}</div></div><div class="settings-control">${control}</div></div>`;
   const audience = page('auth/audience', 'Audience');
   if (!s.engine) return note('This AutoAR has no hunt engine, so there is nothing that signs up.');
   let out = [problem, s.error, s.warning].filter(Boolean).map(t => note(escValue(t), 'red')).join('');
   if (!s.allowed) out += note('Hunts cannot use it yet. Set AUTOAR_HUNT_ALLOW_SENSITIVE=1 in .env and run docker compose up -d. A restart alone does not load it.', 'amber');
   if (s.address && !s.ended) {
     return out + row(escValue(s.address), s.ends_at ? `Google ends this connection on ${escValue(new Date(s.ends_at * 1000).toLocaleDateString())}. In "Testing" Google ends the connection after 7 days: set the app to "In production" under ${audience}, then connect again.` : 'Connected',
       '<button class="btn btn-secondary" onclick="window.SettingsPage.disconnectGmail()">Disconnect</button>');
   }
   if (s.ended) out += note(`Google ended the connection to ${escValue(s.address)}. Press Connect to allow it again. If this happens every 7 days, the app is in "Testing": set it to "In production" under ${audience}.`, 'red');
   if (!gmailRedirectOK()) return out + note('Google sends a browser back only to an https address with a domain name, or to localhost. Open AutoAR there.', 'amber');
   return out + `<div class="settings-loose settings-hint">
     <ol style="margin:0 0 8px;padding-left:20px">
     <li>Open ${page('auth/overview/personal', "Google's page for a personal app")} with the Gmail you want to use, and make a client of the type "Web application" with the redirect address below. Google shows its secret only once: paste the client ID and the secret below before you close that window.</li>
     <li>Enable the ${page('apis/library/gmail.googleapis.com', 'Gmail API')} in the same project.</li>
     <li>Press Connect, and allow it at Google.</li>
     </ol>
     With a project you already have: make the client under ${page('auth/clients', 'Clients')}, and set the app to "In production" under ${audience}: in "Testing" Google ends the connection after 7 days. When you connect, Google warns that it has not verified the app, and lets you go on.
     </div>`
     + row('Redirect address', 'Enter it at Google exactly like this', `<input type="text" id="gmail-redirect" class="form-control premium-input" data-no-dirty="1" readonly value="${escValue(gmailRedirect())}" aria-label="Redirect address"><button class="btn btn-secondary" onclick="window.SettingsPage.copyGmailRedirect()">Copy</button>`)
     + row('Client ID', '', `<input type="text" id="gmail-client-id" class="form-control premium-input" data-no-dirty="1" autocomplete="off" value="${escValue(s.client_id)}" aria-label="Client ID">`)
     + row('Client secret', '', `<input type="password" id="gmail-client-secret" class="form-control premium-input" data-no-dirty="1" autocomplete="off" placeholder="${s.secret_set ? 'Saved' : ''}" aria-label="Client secret"><button class="btn btn-primary" onclick="window.SettingsPage.connectGmail()">Connect</button>`);
 }

 // The page is drawn more than once while it loads: each time waits for the one answer,
 // and writes to the card that is there by then.
 async function loadGmail() {
   if (!document.getElementById('gmail-card')) return;
   if (gmailBack) {
     gmailFinished = window.apiPost('/api/settings/gmail/finish', gmailBack).then(() => '', e => 'Not connected. ' + e.message);
     gmailBack = null;
   }
   let html;
   try {
     const problem = await gmailFinished;
     html = gmailCard(await window.apiFetch('/api/settings/gmail'), problem);
   } catch (e) {
     html = `<div class="settings-loose" role="alert" style="font-size:13px">Failed to load: ${escValue(e.message)}</div>`;
   }
   const card = document.getElementById('gmail-card');
   if (card) card.innerHTML = html;
 }

 async function connectGmail() {
   const value = id => (document.getElementById(id).value || '').trim();
   try {
     const r = await window.apiPost('/api/settings/gmail/connect', { client_id: value('gmail-client-id'), client_secret: value('gmail-client-secret'), redirect: gmailRedirect() });
     window.location.assign(r.url);
   } catch (e) {
     window.showToast('error', 'Not connected', e.message);
   }
 }

 async function disconnectGmail() {
   if (!await window.uiConfirm('Disconnect this Gmail? Hunts can no longer read the mails to their addresses.', { confirmLabel: 'Disconnect', danger: true })) return;
   try {
     document.getElementById('gmail-card').innerHTML = gmailCard(await window.apiDelete('/api/settings/gmail'));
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
})();
