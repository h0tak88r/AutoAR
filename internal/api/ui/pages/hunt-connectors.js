// Settings ▸ Hunt connectors: the MCP servers a hunt may use, and the form for one. The
// server never sends a saved value, only the names of the headers and variables that have
// one. Names, addresses and tools come from people and servers: all are escaped.
(() => {
  // As the hunt engine calls them. place is what decides whether saved values still count.
  const TYPES = {
    stdio: { name: 'Command', icon: 'terminal', values: 'Variables', value: 'variable', place: 'command',
      where: 'Runs in the hunt engine\'s container, which has Node.js and Python, as the hunt\'s own user and behind the scope guard: it reaches the hosts of the hunt and those in AUTOAR_HUNT_ALLOW_HOSTS. npx needs registry.npmjs.org there.' },
    http: { name: 'Remote (HTTP)', icon: 'globe', values: 'Headers', value: 'header', place: 'address',
      where: 'The hunt engine calls this address itself, not through the scope guard. It refuses loopback, link-local and cloud metadata addresses.' },
  };
  TYPES.sse = { ...TYPES.http, name: 'Remote (SSE)' };

  const state = { rows: [], sensitive: false, edited: null, transport: 'stdio' }; // edited: the row in the form

  const byId = (id) => document.getElementById(id);
  const esc = (v) => window.esc(v);
  const icon = (name, size) => window.uiIcon(name, size);
  const why = (e) => String((e && e.message) || e);
  const count = (n, one) => `${n} ${one}${n === 1 ? '' : 's'}`;
  const find = (id) => state.rows.find((c) => c.id === id);
  const button = (act, name, cls = 'btn-ghost') => `<button type="button" class="btn ${cls} btn-sm" data-hc="${act}">${name}</button>`;

  function html() {
    return `<div class="hc-head st-head">
      <div><h1 class="view-title">Hunt connectors</h1><p class="st-about">MCP servers the agents of a hunt may use beside their own tools: your proxy, a browser, a mail or SMS service. Every hunt gets the ones that are on.</p></div>
      ${button('add', 'Add server', 'btn-primary')}
    </div>
    <div id="hc-list" class="st-card"><div class="st-row"><div class="st-desc">Loading…</div></div></div>
    <form id="hc-form" class="st-card hc-form" autocomplete="off" hidden></form>`;
  }

  async function load() {
    const list = byId('hc-list');
    if (!list) return;
    wire(list.parentElement);
    try {
      const d = await window.apiFetch('/api/hunt/connectors');
      state.rows = d.connectors || [];
      state.sensitive = !!d.sensitive_allowed;
      render();
    } catch (e) {
      const at = byId('hc-list');
      if (at) at.innerHTML = `<div class="st-row"><div class="st-main st-desc">The servers could not be loaded: ${esc(why(e))}</div>${button('retry', 'Try again')}</div>`;
    }
  }

  // ── The list ────────────────────────────────────────────────────────────
  function render() {
    byId('hc-list').innerHTML = state.rows.map(row).join('')
      || '<div class="st-row"><div class="st-desc">No server yet. Hunts work with their own tools.</div></div>';
  }

  const line = (c) => (c.transport === 'stdio' ? [c.command, ...(c.args || [])].map((a) => (/^[^\s"']+$/.test(a) ? a : JSON.stringify(a))).join(' ') : c.endpoint || '');

  function toolsOf(c) {
    const tools = c.tools || [];
    if (!tools.length) return '<div class="st-desc">No tools seen yet. Test it.</div>';
    return `<details class="hc-tools"><summary>${count(tools.length, 'tool')}</summary><div>${tools.map((t) => `<code>${esc(t)}</code>`).join('')}</div></details>`;
  }

  function row(c) {
    const type = TYPES[c.transport];
    const chips = [], about = [], act = [];
    if (type) {
      chips.push(`<span class="st-chip">${type.name}</span>`);
      if (c.sensitive) chips.push('<span class="st-chip warn">Sensitive</span>');
      about.push(`<div class="st-desc hc-line">${esc(line(c))}</div>`);
      if (c.description) about.push(`<div class="st-desc">${esc(c.description)}</div>`);
      if (c.values && c.values.length) about.push(`<div class="st-desc">${type.values}: ${esc(c.values.join(', '))} · values saved</div>`);
      if (c.sensitive) about.push(`<div class="st-desc">${state.sensitive ? 'Every call waits for an approval.' : 'Off for hunts: AUTOAR_HUNT_ALLOW_SENSITIVE=1 is not set.'}</div>`);
      about.push(toolsOf(c));
      act.push(button('test', 'Test'), button('edit', 'Edit'));
    } else if (c.error) {
      about.push(`<div class="st-desc hc-bad">${esc(c.error)}</div>`);
      act.push(button('edit', 'Edit'));
    } else {
      about.push('<div class="st-desc">Saved by an older version. It is not an MCP server, so no hunt uses it.</div>');
    }
    act.push(button('remove', 'Remove'));
    if (type) act.push(`<input type="checkbox" role="switch" class="st-switch" data-hc="switch" aria-label="Use ${esc(c.name)} in hunts" ${c.enabled ? 'checked' : ''}>`);
    return `<div class="st-row" data-hc-id="${esc(c.id)}">
      <span class="st-ico">${icon(type ? type.icon : 'plug', 17)}</span>
      <div class="st-main"><div class="st-name">${esc(c.name)} ${chips.join(' ')}</div>${about.join('')}<div class="hc-result" role="status"></div></div>
      <div class="st-act">${act.join('')}</div>
    </div>`;
  }

  // ── The form ────────────────────────────────────────────────────────────
  // pair is one variable or header. A saved one has no value here, only the word.
  const pair = (name = '', saved = false) => `<div class="hc-pair"${saved ? ` data-hc-saved="${esc(name)}"` : ''}>
    <input type="text" class="form-control premium-input" aria-label="Name" placeholder="Name" value="${esc(name)}" autocapitalize="off" spellcheck="false">
    <input type="password" class="form-control premium-input" aria-label="Value" placeholder="${saved ? 'Saved' : 'Value'}" autocomplete="off">
    <button type="button" class="btn btn-ghost btn-sm" data-hc="drop" aria-label="Take it out">${icon('close', 14)}</button></div>`;

  function openForm(c) {
    state.edited = c || null;
    const v = c || {};
    const form = byId('hc-form');
    const field = (label, input, hint = '', cls = '') => `<label class="hc-field ${cls}"><span>${label}</span>${input}${hint ? `<small>${hint}</small>` : ''}</label>`;
    const input = (id, value, more) => `<input id="${id}" class="form-control premium-input" value="${esc(value)}" ${more}>`;
    form.innerHTML = `<h3>${c ? `Edit ${esc(c.name)}` : 'Add an MCP server'}</h3>
      <div class="hc-two">
        ${field('Name', input('hc-name', v.name || '', 'type="text" maxlength="32" placeholder="caido" autocapitalize="off" spellcheck="false"'), 'Lowercase letters, digits, - and _.')}
        <div class="hc-field"><span id="hc-type-label">Type</span><div class="fx-seg" role="group" aria-labelledby="hc-type-label">${Object.entries(TYPES).map(([key, t]) => `<button type="button" data-hc="type" data-hc-type="${key}">${t.name}</button>`).join('')}</div></div>
      </div>
      <div data-hc-for="stdio">
        ${field('Command', input('hc-command', v.command || '', 'type="text" placeholder="npx" autocapitalize="off" spellcheck="false"'))}
        ${field('Arguments', `<textarea id="hc-args" class="form-control premium-input" rows="${Math.max(3, (v.args || []).length + 1)}" placeholder="-y\n@acme/mcp-server" autocapitalize="off" spellcheck="false">${esc((v.args || []).join('\n'))}</textarea>`, 'One per line. They are shown on this page, so give a key as a variable.')}
      </div>
      <div data-hc-for="remote">${field('Address', input('hc-endpoint', v.endpoint || '', 'type="text" inputmode="url" placeholder="https://mcp.example.com/mcp" autocapitalize="off" spellcheck="false"'))}</div>
      <p class="hc-note" id="hc-where"></p>
      <div class="hc-field"><span id="hc-values-label"></span><div id="hc-pairs" role="group" aria-labelledby="hc-values-label">${(v.values || []).map((name) => pair(name, true)).join('')}</div>
        <div><button type="button" class="btn btn-ghost btn-sm" data-hc="pair" id="hc-pair-add"></button></div><small>Values are stored encrypted and never shown again.</small></div>
      <div class="hc-two">
        ${field('What it is for', input('hc-about', v.description || '', 'type="text" maxlength="500" placeholder="Reads the mails of the test accounts"'), 'The agents read this to know when to use it.')}
        ${field('Timeout in seconds', input('hc-timeout', v.timeout || 120, 'type="number" min="10" max="600"'), 'For one call of a tool, 10 to 600.')}
      </div>
      <label class="hc-check"><input type="checkbox" id="hc-sensitive" ${v.sensitive ? 'checked' : ''}><span>Sensitive<small>For phone numbers, mailboxes, sign-ups and payments. Every call waits for an approval, and hunts get it only with AUTOAR_HUNT_ALLOW_SENSITIVE=1 in AutoAR's .env.</small></span></label>
      <label class="hc-check"><input type="checkbox" id="hc-enabled" ${c && c.transport && !c.enabled ? '' : 'checked'}><span>Use in hunts</span></label>
      <div class="hc-end"><button type="submit" class="btn btn-primary btn-sm">Save</button>${button('try', 'Test')}${button('cancel', 'Cancel')}<div class="hc-result" role="status"></div></div>`;
    setType(v.transport || 'stdio');
    show(true);
    byId('hc-name').focus();
  }

  function show(form) {
    byId('hc-form').hidden = !form;
    byId('hc-list').hidden = form;
    byId('hc-form').parentElement.querySelector('[data-hc="add"]').hidden = form;
    if (!form) { state.edited = null; byId('hc-form').innerHTML = ''; }
  }

  function setType(key) {
    state.transport = key;
    const form = byId('hc-form'), t = TYPES[key];
    form.querySelectorAll('[data-hc-type]').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.hcType === key)));
    form.querySelectorAll('[data-hc-for]').forEach((el) => { el.hidden = (el.dataset.hcFor === 'stdio') !== (key === 'stdio'); });
    byId('hc-where').textContent = t.where;
    byId('hc-values-label').textContent = key === 'stdio' ? 'Environment variables' : 'Headers';
    byId('hc-pair-add').innerHTML = `${icon('plus', 13)} Add ${t.value}`;
    markSaved();
  }

  const args = () => byId('hc-args').value.split('\n').filter((a) => a.trim());

  // samePlace: saved values go to the address or command they were entered for, and to no
  // other. The server insists on it, the form says it while the person types.
  function samePlace() {
    const c = state.edited;
    if (!c || !c.transport || (c.transport === 'stdio') !== (state.transport === 'stdio')) return false;
    if (state.transport !== 'stdio') return byId('hc-endpoint').value.trim() === c.endpoint;
    return byId('hc-command').value.trim() === c.command && JSON.stringify(args()) === JSON.stringify(c.args || []);
  }

  function markSaved() {
    const same = samePlace();
    byId('hc-pairs').querySelectorAll('[data-hc-saved]').forEach((p) => {
      const [name, value] = p.querySelectorAll('input');
      value.placeholder = same && name.value.trim() === p.dataset.hcSaved ? 'Saved' : 'Enter it again';
    });
  }

  // read is the server as the form has it. It throws what the person has to change.
  function read() {
    const t = TYPES[state.transport], env = {};
    for (const p of byId('hc-pairs').querySelectorAll('.hc-pair')) {
      const [name, value] = Array.from(p.querySelectorAll('input'), (i) => i.value);
      const key = name.trim();
      if (!key && !value) continue;
      if (!key) throw new Error(`Enter a name for every ${t.value}.`);
      if (key in env) throw new Error(`${key} is there twice.`);
      env[key] = value;
    }
    const c = { id: state.edited ? state.edited.id : '', name: byId('hc-name').value.trim(), transport: state.transport, env,
      description: byId('hc-about').value.trim(), timeout: Number(byId('hc-timeout').value) || 0,
      enabled: byId('hc-enabled').checked, sensitive: byId('hc-sensitive').checked };
    return state.transport === 'stdio' ? { ...c, command: byId('hc-command').value.trim(), args: args() } : { ...c, endpoint: byId('hc-endpoint').value.trim() };
  }

  // ── What the buttons do ─────────────────────────────────────────────────
  function say(out, text, cls = '') {
    out.className = `hc-result ${cls}`;
    out.textContent = text;
  }

  // During a request the button that made it is off.
  async function busy(b, out, work) {
    b.disabled = true;
    try { await work(); } catch (e) { say(out, why(e), 'hc-bad'); } finally { b.disabled = false; }
  }

  async function test(body, out) {
    say(out, 'Testing…');
    const r = await window.apiPost('/api/hunt/connectors/test', body);
    const tools = r.tools || [];
    say(out, r.ok ? `It works: ${count(tools.length, 'tool')}.` : r.error, r.ok ? 'hc-good' : 'hc-bad');
    return r.ok ? tools : null;
  }

  const resultOf = (id) => byId('hc-list').querySelector(`[data-hc-id="${CSS.escape(id)}"] .hc-result`);

  async function save() {
    const c = read();
    await window.apiPost('/api/hunt/connectors', c);
    window.showToast('success', 'Saved', c.enabled ? `The next hunt gets ${c.name}.` : `${c.name} is saved and off.`);
    show(false);
    await load();
  }

  async function remove(c) {
    if (!await window.uiConfirm(`Remove ${c.name}?`, { confirmLabel: 'Remove', danger: true })) return;
    await window.apiDelete(`/api/hunt/connectors/${encodeURIComponent(c.id)}`);
    await load();
  }

  async function setEnabled(c, box) {
    try {
      await window.apiPatch(`/api/hunt/connectors/${encodeURIComponent(c.id)}/enabled`, { enabled: box.checked });
      c.enabled = box.checked;
    } catch (e) {
      box.checked = c.enabled;
      throw e;
    }
  }

  function wire(root) {
    if (root.dataset.hcWired) return;
    root.dataset.hcWired = '1';
    root.addEventListener('click', (e) => {
      const b = e.target.closest('button[data-hc]');
      if (!b) return;
      const at = b.closest('[data-hc-id]');
      const c = at && find(at.dataset.hcId);
      const out = at ? at.querySelector('.hc-result') : byId('hc-form').querySelector('.hc-result');
      switch (b.dataset.hc) {
        case 'retry': load(); break;
        case 'add': openForm(null); break;
        case 'edit': openForm(c); break;
        case 'cancel': show(false); break;
        case 'type': setType(b.dataset.hcType); break;
        case 'pair': byId('hc-pairs').insertAdjacentHTML('beforeend', pair()); byId('hc-pairs').lastElementChild.querySelector('input').focus(); break;
        case 'drop': b.closest('.hc-pair').remove(); break;
        case 'remove': busy(b, out, () => remove(c)); break;
        case 'try': busy(b, out, () => test(read(), out)); break;
        case 'test': busy(b, out, async () => {
          const tools = await test({ id: c.id }, out);
          if (!tools) return;
          c.tools = tools;
          const said = out.textContent;
          render(); // the list was perhaps drawn again meanwhile
          const now = resultOf(c.id);
          if (now) say(now, said, 'hc-good');
        }); break;
      }
    });
    root.addEventListener('change', (e) => {
      if (e.target.dataset.hc !== 'switch') return;
      const at = e.target.closest('[data-hc-id]');
      busy(e.target, at.querySelector('.hc-result'), () => setEnabled(find(at.dataset.hcId), e.target));
    });
    root.addEventListener('input', (e) => { if (e.target.closest('#hc-form')) markSaved(); });
    root.addEventListener('submit', (e) => {
      e.preventDefault();
      busy(e.target.querySelector('[type="submit"]'), e.target.querySelector('.hc-result'), save);
    });
  }

  window.HuntConnectorsPage = { html, load };
})();
