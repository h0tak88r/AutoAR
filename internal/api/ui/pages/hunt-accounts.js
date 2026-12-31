// Test accounts: the accounts on targets that people added and that the agents of
// hunts registered, in one table. A row opens to its note and its sign-in address;
// there the password is shown and copied, and the account deleted. New ones are typed in or
// come from a .txt or .csv file. Sites, logins, notes and addresses come from agents and
// targets: they are escaped wherever they are shown, and only http(s) links link.
(() => {
  const ROLES = new Map([['attacker', 'Attacker'], ['victim', 'Victim'], ['admin', 'Admin'], ['user', 'User'], ['other', 'Other']]);
  const MOST = 1000; // rows in one answer of the server

  const state = { rows: null, q: '', program: '', platform: '', open: 0, shown: null, turn: 0 }; // shown: the passwords of the opened row

  const byId = (id) => document.getElementById(id);
  const esc = (v) => window.esc(v);
  const icon = (name, size) => window.uiIcon(name, size);
  const num = (v) => Number(v) || 0;
  const toast = (...args) => window.showToast(...args);
  const why = (e) => String((e && e.message) || e);
  const say = (html) => `<div class="empty-state"><div class="empty-title">${html}</div></div>`;
  const button = (act, name, cls = 'tri-link') => `<button type="button" class="${cls}" data-ta="${act}">${name}</button>`;
  const webLink = (v) => (/^https?:\/\/[^\s"'<>`]+$/i.test(String(v || '').trim()) ? String(v).trim() : '');
  const programLabel = (r) => [r.platform === 'other' ? '' : r.platform, r.program].filter(Boolean).join(' ');
  const opened = () => (state.rows || []).find((r) => r.id === state.open);

  // ── The list ────────────────────────────────────────────────────────────
  async function load() {
    const turn = ++state.turn;
    const at = new URLSearchParams(location.search);
    Object.assign(state, { program: at.get('program') || '', platform: at.get('platform') || '', shown: null });
    wire();
    renderBar();
    try {
      const rows = [];
      for (let total = 1; rows.length < total;) {
        const q = new URLSearchParams({ limit: MOST, offset: rows.length });
        if (state.program) q.set('program', state.program);
        const d = await window.apiFetch(`/api/test-accounts?${q}`);
        if (turn !== state.turn) return;
        if (!d.rows.length) break;
        rows.push(...d.rows);
        total = d.total;
      }
      state.rows = rows;
      render();
    } catch (e) {
      if (turn === state.turn) byId('ta-list').innerHTML = say(`The test accounts could not be loaded: ${esc(why(e))}. ${button('retry', 'Try again')}`);
    }
  }

  function renderBar() {
    const chip = byId('ta-program');
    chip.hidden = !state.program;
    chip.title = 'Show the accounts of all programs';
    chip.innerHTML = state.program ? `<span>${esc(state.program)}</span>${icon('close', 12)}` : '';
    if (document.activeElement !== byId('ta-search')) byId('ta-search').value = state.q;
  }

  function render() {
    if (!state.rows) return;
    const words = state.q.toLowerCase().split(/\s+/).filter(Boolean);
    const shown = state.rows.filter((r) => {
      const text = [r.host, r.login, ROLES.get(r.role), programLabel(r), r.made_by, r.note].join(' ').toLowerCase();
      return words.every((w) => text.includes(w));
    });
    const box = byId('ta-list');
    const focus = box.contains(document.activeElement) ? document.activeElement.dataset : {};
    box.innerHTML = shown.length ? tableHTML(shown) : say(emptyText());
    if (focus.taOpen) box.querySelector(`[data-ta-open="${num(focus.taOpen)}"]`)?.focus();
    else if (focus.ta) (box.querySelector(`[data-ta="${focus.ta}"]`) || box.querySelector('.ta-more button'))?.focus();
  }

  function emptyText() {
    if (state.rows.length) return 'No account matches.';
    if (state.program) return 'No test account is saved for this program.';
    return `No test accounts yet. The accounts that AutoAi runs make appear here, and you can add your own.`;
  }

  function tableHTML(rows) {
    return `<table class="eg-tbl fx-tbl ta-tbl"><thead><tr>
      <th scope="col" class="eg-th">Site</th><th scope="col" class="eg-th">Login</th><th scope="col" class="eg-th ta-c-role">Role</th>
      <th scope="col" class="eg-th ta-c-program">Program</th><th scope="col" class="eg-th ta-c-by">Made by</th><th scope="col" class="eg-th ta-c-added">Added</th>
      </tr></thead><tbody>${rows.map(rowHTML).join('')}</tbody></table>`;
  }

  function rowHTML(r) {
    const id = num(r.id);
    const on = id === state.open;
    return `<tr class="eg-tr${on ? ' open' : ''}" data-ta-row="${id}">
      <th scope="row" title="${esc(r.host)}"><button type="button" class="eg-open" data-ta-open="${id}" aria-expanded="${on}"><span class="eg-title">${esc(r.host)}</span></button></th>
      <td title="${esc(r.login)}">${signInIcon(r)}${esc(r.login)}</td>
      <td class="ta-c-role">${roleOf(r)}</td>
      <td class="ta-c-program" title="${esc(programLabel(r))}">${esc(programLabel(r))}</td>
      <td class="ta-c-by" title="${esc(r.made_by)}">${makerHTML(r)}</td>
      <td class="ta-c-added" title="${esc(addedAt(r))}">${esc(window.timeAgo(num(r.created_at) * 1000))}</td>
    </tr>${on ? moreHTML(r) : ''}`;
  }

  const roleOf = (r) => ROLES.get(r.role) || ROLES.get('other');
  const addedAt = (r) => new Date(num(r.created_at) * 1000).toLocaleString();
  const huntPath = (r) => `/function/tasks/detail/?id=${num(r.hunt)}`;
  const makerHTML = (r) => (num(r.hunt) ? `<a href="/hunts${huntPath(r)}" data-ta-hunt>${esc(r.made_by)}</a>` : esc(r.made_by));

  // Hunts start with a saved sign-in. The list shows how its last check went, never what is in it.
  const signIns = (r) => r.sign_ins || [];
  const works = (s) => s.state !== 'expired';

  function signInIcon(r) { // before the login, which the column cuts off
    if (!signIns(r).length) return '';
    const ok = signIns(r).some(works);
    const name = ok ? 'Sign-in saved' : 'Saved sign-in expired';
    return `<span class="ta-key${ok ? '' : ' expired'}" role="img" aria-label="${name}" title="${name}">${icon(ok ? 'key' : 'warning', 13)}</span>`;
  }

  function signInHTML(r, s) {
    const at = (sec) => esc(window.timeAgo(num(sec) * 1000));
    const forget = ` <button type="button" class="btn btn-ghost btn-sm" data-ta="forget" data-site="${esc(s.site)}" aria-label="Remove the sign-in on ${esc(s.site)}">Remove</button>`;
    return `<div class="ta-signin-row">${esc(s.site)} <span class="ta-signin${works(s) ? '">Works' : ' expired">Expired'}</span> <span class="fx-muted">checked ${at(s.checked_at || s.saved_at)}, saved ${at(s.saved_at)}</span>${forget}</div>`;
  }

  // What a row cuts off on a phone is in the opened part there (.ta-phone).
  function moreHTML(r) {
    const line = (name, html, cls = '') => `<div${cls && ` class="${cls}"`}><dt>${name}</dt><dd>${html}</dd></div>`;
    const dim = (text) => `<span class="fx-muted">${text}</span>`;
    const url = webLink(r.login_url);
    const before = (state.shown && state.shown.former_secrets) || [];
    const address = url ? `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(url)} ${icon('external', 12)}</a>` : esc(r.login_url);
    return `<tr class="ta-more"><td colspan="6"><dl>
      ${[['Site', esc(r.host)], ['Login', esc(r.login)], ['Role', roleOf(r)], ['Program', esc(programLabel(r)) || dim('None')], ['Added', esc(addedAt(r))]].map(([name, html]) => line(name, html, 'ta-phone')).join('')}
      ${line('Sign in at', address || dim('Not saved'))}
      ${line('Note', r.note ? `<span dir="auto">${esc(r.note)}</span>` : dim('None'))}
      ${line('Password', passwordHTML(r))}
      ${signIns(r).length ? line('Sign-in', signIns(r).map((s) => signInHTML(r, s)).join('')) : ''}
      ${before.length ? line('Before', `${before.map((s) => `<code>${esc(s)}</code>`).join(' ')} ${dim('Replaced by an AutoAi run')}`) : ''}
      </dl>${button('delete', 'Delete', 'btn btn-ghost btn-sm')}</td></tr>`;
  }

  function passwordHTML(r) {
    if (!r.has_password) return '<span class="fx-muted">None saved</span>';
    const act = (name, label) => button(name, label, 'btn btn-ghost btn-sm');
    return state.shown ? `<code>${esc(state.shown.secret)}</code> ${act('copy', 'Copy')} ${act('hide', 'Hide')}` : `${act('show', 'Show')} ${act('copy', 'Copy')}`;
  }

  function toggle(id) {
    Object.assign(state, { open: state.open === id ? 0 : id, shown: null });
    render();
  }

  // ── What the admin does ─────────────────────────────────────────────────
  // Every reading of a password is in the audit log.
  const reveal = (r) => window.apiFetch(`/api/test-accounts/${num(r.id)}/reveal`);

  async function show(r) {
    try {
      const shown = await reveal(r);
      if (state.open !== r.id) return; // closed, or another one opened
      state.shown = shown;
      render();
    } catch (e) { toast('error', 'Password not shown', why(e)); }
  }

  async function copy(r) {
    try {
      await window.copyToClipboard((state.shown || await reveal(r)).secret);
      toast('success', 'Password copied');
    } catch (e) { toast('error', 'Password not copied', why(e)); }
  }

  async function remove(r) {
    if (!await window.uiConfirm(`Delete ${r.login} on ${r.host} from this list?\nThe account on the site stays as it is.`, { confirmLabel: 'Delete', danger: true })) return;
    try {
      await window.apiDelete(`/api/test-accounts/${num(r.id)}`);
      Object.assign(state, { open: 0, shown: null });
      load();
    } catch (e) { toast('error', 'Not deleted', why(e)); }
  }

  async function forget(r, { site }) {
    if (!await window.uiConfirm(`Remove the saved sign-in of ${r.login} on ${site}?\nHunts have to sign in again. The account stays.`, { confirmLabel: 'Remove', danger: true })) return;
    try {
      await window.apiDelete(`/api/test-accounts/${num(r.id)}/sign-ins/${encodeURIComponent(site)}`);
      load();
    } catch (e) { toast('error', 'Not removed', why(e)); }
  }

  const input = (name, label, attrs, wide = '') => `<label class="ff-field${wide}"><span>${label}</span><input name="${name}" spellcheck="false" ${attrs}></label>`;

  // openForm shows a dialog with one form. send gets what was typed in, and the dialog stays
  // open with the reason when it fails. The Quick hunts page uses it too, with a done of its own.
  function openForm(title, body, okText, send, done = load) {
    const box = document.createElement('dialog');
    box.className = 'ff-dialog ta-dialog';
    box.setAttribute('aria-label', title);
    box.innerHTML = `<form>
      <div class="ff-head"><h2>${title}</h2><button type="button" class="tri-x" data-close aria-label="Close">${icon('close', 14)}</button></div>
      <div class="ff-body">${body}<div class="ff-err" role="alert" hidden></div></div>
      <div class="ff-foot"><button type="button" class="btn btn-ghost" data-close>Cancel</button><button type="submit" class="btn btn-primary">${okText}</button></div></form>`;
    const form = box.querySelector('form');
    const error = box.querySelector('.ff-err');
    const ok = box.querySelector('[type="submit"]');
    const close = () => box.close();
    const fail = (why) => { error.textContent = why; error.hidden = !why; };
    box.addEventListener('mousedown', (e) => { if (e.target === box) close(); });
    box.addEventListener('click', (e) => { if (e.target.closest('[data-close]')) close(); });
    box.addEventListener('close', () => { window.removeEventListener('popstate', close); box.remove(); });
    window.addEventListener('popstate', close); // Back leaves the page the form belongs to
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      fail('');
      ok.disabled = true;
      const f = new FormData(form);
      try {
        await send((key) => String(f.get(key) || '').trim());
        close();
        done();
      } catch (err) { fail(why(err)); }
      ok.disabled = false;
    });
    document.body.appendChild(box);
    box.showModal();
    return { box, form, ok, fail };
  }

  function add() {
    const { program, platform } = state;
    const { form } = openForm('Add account', `
        ${input('host', 'Site', 'required autocomplete="off" placeholder="app.example.com"')}
        <label class="ff-field"><span>Role</span><select name="role"><option value="">Optional</option>${[...ROLES].map(([k, l]) => `<option value="${k}">${l}</option>`).join('')}</select></label>
        ${input('login', 'Login', 'required autocomplete="off" maxlength="500"')}
        ${input('secret', 'Password', 'type="password" autocomplete="new-password"')}
        ${input('login_url', 'Sign in at', 'autocomplete="off" placeholder="https://app.example.com/login"', ' ff-wide')}
        <label class="ff-field ff-wide"><span>Note</span><textarea name="note" rows="3" maxlength="4000" dir="auto" placeholder="No passwords here: members can read it."></textarea></label>`, 'Save', async (text) => {
      const saved = await window.apiPost('/api/test-accounts', {
        host: text('host'), login: text('login'), secret: text('secret'), role: text('role'), login_url: text('login_url'), note: text('note'), program, platform,
      });
      if (saved.created) toast('success', 'Account saved');
      else toast('success', 'Account updated', 'This login was already saved for the site.');
    });
    form.elements.host.focus();
  }

  // ── Import from a .txt or .csv file ─────────────────────────────────────
  // The server reads the file twice: first it shows what is in it, then it saves it.
  const many = (n, one) => `${n} ${one}${n === 1 ? '' : 's'}`;

  function importFile() {
    const { program, platform } = state;
    let file = null; // {name, text} once the server could read it
    const send = (more) => window.apiPost('/api/test-accounts/import', { text: file.text, file: file.name, program, platform, ...more });
    const { form, ok, fail } = openForm('Import accounts', `
        <label class="ff-field ff-wide"><span>File</span><input type="file" name="file" accept=".txt,.csv,.tsv,text/plain,text/csv"></label>
        <p class="ta-hint ff-wide">A CSV whose first line names the columns, or one account per line: <code>site,login,password</code> or <code>login:password</code>. A browser's or password manager's export works too.</p>
        <div class="ta-read ff-wide" aria-live="polite"></div>
        <div class="ta-site ff-wide" hidden>${input('site', 'Site of the accounts that have none', 'autocomplete="off" placeholder="app.example.com"')}</div>`, 'Import', async (text) => {
      const done = await send({ site: text('site') });
      const about = [done.updated && `${done.updated} already saved, now with the password of the file`, done.skipped && `${many(done.skipped.length, 'line')} left out`];
      toast('success', `${many(done.added + done.updated, 'account')} imported`, about.filter(Boolean).join('. '));
    });
    const [read, site] = [form.querySelector('.ta-read'), form.querySelector('.ta-site')];
    ok.disabled = true;
    form.elements.file.addEventListener('change', async (e) => {
      const chosen = e.target.files[0];
      Object.assign(ok, { disabled: true, textContent: 'Import' });
      [read.innerHTML, site.hidden, file] = ['', true, null];
      fail('');
      if (!chosen) return;
      try {
        if (chosen.size > 1 << 20) throw new Error('The file is larger than 1 MB.');
        const now = file = { name: chosen.name, text: await chosen.text() };
        const found = await send({ check: true });
        if (file !== now) return; // another one was chosen meanwhile
        const rows = found.rows || [];
        read.innerHTML = foundHTML(rows, found);
        site.hidden = !found.needs_site;
        if (rows.length) Object.assign(ok, { disabled: false, textContent: `Import ${many(rows.length, 'account')}` });
      } catch (err) { fail(why(err)); }
    });
  }

  function foundHTML(rows, { skipped, left_out: leftOut }) {
    const line = (r) => `<tr><td>${esc(r.host) || '<span class="fx-muted">None</span>'}</td><td>${esc(r.login)}${r.known ? ' <span class="fx-muted">(saved already: gets this password)</span>' : ''}</td><td>${r.role ? roleOf(r) : ''}</td><td>${esc(r.note)}</td></tr>`;
    return `${rows.length ? `<div class="ta-found"><table><thead><tr><th scope="col">Site</th><th scope="col">Login</th><th scope="col">Role</th><th scope="col">Note</th></tr></thead><tbody>${rows.map(line).join('')}</tbody></table></div>` : '<p>No account found in this file.</p>'}
      ${skipped ? `<p>Left out:</p><ul>${skipped.map((s) => `<li>Line ${num(s.line)}: ${esc(s.why)}</li>`).join('')}</ul>` : ''}
      ${leftOut ? `<p>Not imported from the columns: ${leftOut.map(esc).join(', ')}</p>` : ''}`;
  }

  // ── Wiring ──────────────────────────────────────────────────────────────
  function wire() {
    const view = byId('view-test-accounts');
    if (view.dataset.wired) return;
    view.dataset.wired = '1';
    byId('ta-search').addEventListener('input', (e) => { state.q = e.target.value; render(); });
    view.addEventListener('click', (e) => {
      const link = e.target.closest('a');
      if (link) {
        // A plain click opens the hunt in the dashboard, any other one a new tab.
        if (link.dataset.taHunt === undefined || e.ctrlKey || e.metaKey || e.shiftKey) return;
        e.preventDefault();
        window.HuntEnginePage.open(link.getAttribute('href').slice('/hunts'.length));
        return;
      }
      const on = e.target.closest('[data-ta]')?.dataset;
      const row = e.target.closest('[data-ta-row]');
      if (on) acts[on.ta](opened(), on);
      else if (row && !String(window.getSelection?.() || '')) toggle(num(row.dataset.taRow));
    });
  }
  const acts = {
    retry: load, add, import: importFile, show, copy, delete: remove, forget,
    hide: () => { state.shown = null; render(); },
    all: () => { history.pushState(null, '', '/test-accounts'); load(); },
  };

  // open shows the accounts of one program.
  function open(platform, program) {
    history.pushState(null, '', `/test-accounts?${new URLSearchParams({ platform: platform || '', program: program || '' })}`);
    window.navigateTo('test-accounts', { noHistory: true });
  }

  // The next user of this tab must not see what this one had open.
  function clearSessionState() {
    state.turn++;
    Object.assign(state, { rows: null, q: '', open: 0, shown: null });
    document.querySelector('.ta-dialog')?.close();
    const box = byId('ta-list');
    if (box) box.innerHTML = '';
  }

  window.loadTestAccountsPage = load;
  window.TestAccountsPage = { open, openForm, clearSessionState };
})();
