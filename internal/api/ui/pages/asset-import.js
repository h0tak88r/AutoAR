// What fetches names from elsewhere into Assets: the scope of a platform's programs (an
// action of the Domains tab) and the subdomains ProjectDiscovery's Chaos knows of a domain
// (one of the Subdomains tab). Names come from outside: they are escaped, and a button
// carries its name in data-value, never in code.
(() => {
  const { count } = window.AssetsPage.cells;
  const esc = (v) => window.esc(v);
  const toast = (...args) => window.showToast(...args);
  const why = (e) => String((e && e.message) || e);
  const OPTIONS = [['bbp_only', 'Only programs that pay'], ['pvt_only', 'Only private ones'], ['public_only', 'Only public ones'], ['include_oos', 'Out of scope too']];
  const LOGIN = { username: 'User name', token: 'API token', email: 'Email', password: 'Password' };

  async function copy(names) {
    try {
      await window.copyToClipboard(names.join('\n'));
      toast('success', 'Copied', names.length === 1 ? names[0] : `${count(names.length)} lines`);
    } catch (e) { toast('error', 'Not copied', why(e)); }
  }

  // ── Import from a platform ──────────────────────────────────────────────
  async function platform() {
    const box = window.AssetsPage.dialog('Import from a platform');
    box.innerHTML = '<p class="fx-muted">Loading…</p>';
    let platforms;
    try { platforms = (await window.apiFetch('/api/scope/platforms')).platforms || []; } catch (e) { box.innerHTML = `<p>The platforms could not be read: ${esc(why(e))}</p>`; return; }
    box.innerHTML = `<form><div class="as-line"><select name="platform" aria-label="Platform">${platforms.map((p) => `<option value="${esc(p.id)}">${esc(p.name)}</option>`).join('')}</select>
        <select name="roots" aria-label="What to fetch"><option value="1">Root domains</option><option value="">The scope as it is written</option></select>
        <button type="submit" class="btn btn-primary btn-sm">Fetch</button></div>
      <div class="as-checks">${OPTIONS.map(([key, name]) => `<label><input type="checkbox" name="${key}"> ${name}</label>`).join('')}</div><div data-im-login></div></form><div data-im-results role="status"></div>`;
    const form = box.querySelector('form');
    const chosen = () => platforms.find((p) => p.id === form.elements.platform.value) || { auth_fields: [] };
    // A platform with a saved account needs nothing here. The accounts are kept in Settings.
    const askLogin = () => {
      const p = chosen();
      const fields = p.env_configured ? [] : p.auth_fields || [];
      box.querySelector('[data-im-login]').innerHTML = fields.length ? `<p class="fx-muted">No account of ${esc(p.name)} is saved. This login is used once and not kept.</p>
        <div class="as-line">${fields.map((f) => `<input name="${esc(f)}" type="${['token', 'password'].includes(f) ? 'password' : 'text'}" placeholder="${esc(LOGIN[f] || f)}" aria-label="${esc(LOGIN[f] || f)}" autocomplete="off">`).join('')}</div>` : '';
    };
    form.elements.platform.addEventListener('change', askLogin);
    askLogin();
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const button = form.querySelector('[type="submit"]');
      const v = new FormData(form);
      const roots = !!v.get('roots');
      Object.assign(button, { disabled: true, textContent: 'Fetching…' });
      try {
        const d = await window.apiPost('/api/scope/fetch', {
          platform: v.get('platform'), extract_roots: roots, ...Object.fromEntries(Object.keys(LOGIN).map((f) => [f, v.get(f) || ''])), ...Object.fromEntries(OPTIONS.map(([key]) => [key, v.has(key)])),
        });
        results(box.querySelector('[data-im-results]'), (roots ? d.root_domains : d.raw_targets) || [], roots, d.programs);
      } catch (err) { toast('error', 'Fetch failed', why(err)); }
      Object.assign(button, { disabled: false, textContent: 'Fetch' });
    });
  }

  // results lists what came. Root domains can be added to Domains, all at once or one by one.
  function results(box, names, roots, programs) {
    if (!names.length) { box.innerHTML = '<p>Nothing came back for this choice.</p>'; return; }
    let shown = names;
    box.innerHTML = `<div class="as-line"><span>${count(names.length)} ${roots ? 'root domains' : 'lines of scope'} of ${count(programs)} programs</span><input type="search" placeholder="Filter" aria-label="Filter" autocomplete="off">
        <button type="button" class="btn btn-ghost btn-sm" data-im="copy">Copy</button>${roots ? '<button type="button" class="btn btn-primary btn-sm" data-im="all">Add to Domains</button>' : ''}</div><ul class="as-results as-mono"></ul>`;
    const list = box.querySelector('ul');
    const draw = () => {
      list.innerHTML = shown.slice(0, 1000).map((d) => `<li><span>${esc(d)}</span>${roots ? `<button type="button" class="tri-link" data-im="add" data-value="${esc(d)}">Add</button> <button type="button" class="tri-link" data-im="scan" data-value="${esc(d)}">Scan</button> <button type="button" class="tri-link" data-im="chaos" data-value="${esc(d)}">Chaos</button>` : ''}</li>`).join('')
        + (shown.length > 1000 ? `<li class="fx-muted">and ${count(shown.length - 1000)} more: the filter finds them</li>` : '');
    };
    draw();
    box.querySelector('input').addEventListener('input', (e) => {
      const q = e.target.value.trim().toLowerCase();
      shown = names.filter((d) => d.toLowerCase().includes(q));
      draw();
    });
    box.onclick = async (e) => {
      const el = e.target.closest('[data-im]');
      if (!el) return;
      const { im: act, value } = el.dataset;
      if (act === 'copy') copy(shown);
      if (act === 'scan') { // the launcher: the user looks at it and starts the scan
        box.closest('.as-dialog-body').close();
        window.cloneScanToLauncher('domain_run', value);
      }
      if (act === 'chaos') { box.closest('.as-dialog-body').close(); chaos(value); }
      if (!['add', 'all'].includes(act)) return;
      el.disabled = true;
      try {
        if (act === 'add') await window.apiPost('/api/domains', { domain: value });
        const d = act === 'all' ? await window.apiPost('/api/domains/bulk', { domains: shown }) : { added: 1 };
        toast('success', 'Added to Domains', act === 'add' ? value : `${count(d.added)} domains${(d.errors || []).length ? `, ${d.errors.length} could not be added` : ''}`);
        window.loadAssetsPage();
      } catch (err) { toast('error', 'Not added', why(err)); }
      el.disabled = false;
    };
  }

  // ── Get subdomains from Chaos ───────────────────────────────────────────
  function chaos(domain) {
    const box = window.AssetsPage.dialog('Get subdomains from Chaos');
    const ready = (window.state.config || {}).chaos_key_set;
    box.innerHTML = `<form class="as-line"><input name="domain" required placeholder="example.com" aria-label="Root domain" autocomplete="off" autocapitalize="off" spellcheck="false"><label><input type="checkbox" name="save" checked> Save them</label>
      <button type="submit" class="btn btn-primary btn-sm">Get</button></form>${ready ? '' : '<p class="fx-muted">It needs a ProjectDiscovery key, which an admin saves in Settings.</p>'}<div data-im-results role="status"></div>`;
    const form = box.querySelector('form');
    if (domain) form.elements.domain.value = domain;
    form.elements.domain.focus();
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const button = form.querySelector('[type="submit"]');
      const into = box.querySelector('[data-im-results]');
      Object.assign(button, { disabled: true, textContent: 'Asking…' });
      try {
        const d = await window.apiPost('/api/chaos/subdomains', { domain: form.elements.domain.value.trim(), save: form.elements.save.checked });
        const names = d.subdomains || [];
        into.innerHTML = names.length ? `<div class="as-line"><span>${count(names.length)} subdomains of ${esc(d.domain)}${d.saved ? `, ${count(d.saved)} saved` : ''}${d.save_error ? `. Not saved: ${esc(d.save_error)}` : ''}</span><button type="button" class="btn btn-ghost btn-sm">Copy</button></div>
          <ul class="as-results as-mono">${names.slice(0, 1000).map((n) => `<li><a href="https://${esc(n)}" target="_blank" rel="noopener noreferrer">${esc(n)}</a></li>`).join('')}${names.length > 1000 ? `<li class="fx-muted">and ${count(names.length - 1000)} more</li>` : ''}</ul>` : `<p>Chaos knows no subdomain of ${esc(d.domain)}.</p>`;
        if (names.length) into.querySelector('button').onclick = () => copy(names);
        if (d.saved) window.loadAssetsPage();
      } catch (err) { toast('error', 'Chaos failed', why(err)); }
      Object.assign(button, { disabled: false, textContent: 'Get' });
    });
  }

  window.ImportPage = { platform, chaos };
})();
