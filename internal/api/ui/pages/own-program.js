// Add program, of the Programs tab: a program that no platform gives AutoAR, a private
// invitation or a company's own. Its scope and rules are written down here, and it can be
// edited and deleted from its drawer. New hunt has the same fields (artex/web, own-program-form.tsx).
(() => {
  const esc = (v) => window.esc(v);
  const why = (e) => String((e && e.message) || e);
  const toast = (...args) => window.showToast(...args);
  const HOME = 'Self-hosted';
  const PLATFORMS = [[HOME, "The company's own page"], ...['HackerOne', 'Bugcrowd', 'Intigriti', 'YesWeHack'].map((name) => [name, name])];
  const area = (name, label, value, rows, more, example = '') => `<label class="ff-field ${more}"><span>${label}</span><textarea name="${name}" rows="${rows}" placeholder="${example}" spellcheck="false" autocapitalize="off">${esc(value || '')}</textarea></label>`;
  const line = (name, label, value, attrs) => `<label class="ff-field"><span>${label}</span><input name="${name}" value="${esc(value || '')}" autocomplete="off" ${attrs}></label>`;

  // open shows the form: empty, with the stored program of a handle, or with what a public list
  // knows of a program that is not one of ours yet.
  async function open(handle, known) {
    const box = window.AssetsPage.dialog(handle ? 'Edit program' : 'Add program');
    let p = known || {};
    if (handle) {
      box.innerHTML = '<p class="fx-muted">Loading…</p>';
      try { p = await window.apiFetch(at(handle)); } catch (e) { box.innerHTML = `<p role="alert">The program could not be read: ${esc(why(e))}</p>`; return; }
    }
    const platforms = !p.platform || PLATFORMS.some(([v]) => v === p.platform) ? PLATFORMS : [...PLATFORMS, [p.platform, p.platform]];
    box.innerHTML = `<form class="op-form">
      ${known ? `<p class="fx-muted ff-wide">Filled in from a public list, which can be old or leave things out. Check it on ${/^https?:/i.test(p.url) ? `<a href="${esc(p.url)}" target="_blank" rel="noopener noreferrer">the program's page</a>` : "the program's page"}.</p>` : ''}
      ${line('name', 'Name <b>*</b>', p.name, 'required maxlength="200"')}
      <label class="ff-field"><span>Runs on</span><select name="platform">${platforms.map(([v, name]) => `<option value="${esc(v)}"${v === (p.platform || HOME) ? ' selected' : ''}>${esc(name)}</option>`).join('')}</select></label>
      <label class="ff-field ff-wide"><span>Link</span><input name="url" inputmode="url" value="${esc(p.url || '')}" autocomplete="off" placeholder="https://"></label>
      ${area('in_scope', 'In scope <b>*</b> <small>one per line</small>', p.in_scope, 7, 'op-list', '*.example.com&#10;api.example.net')}
      ${area('out_of_scope', 'Out of scope <small>one per line</small>', p.out_of_scope, 7, 'op-list', 'blog.example.com')}
      ${area('rules', 'Rules <small>what the program allows and forbids: an AutoAi run follows them</small>', p.rules, 6, 'ff-wide')}
      <div class="ff-err" role="alert" hidden></div>
      <div class="op-foot">${handle ? '<button type="button" class="btn btn-danger btn-sm" data-op-delete>Delete</button>' : ''}<span class="eg-spacer"></span>
        <button type="button" class="btn btn-ghost btn-sm" data-close>Cancel</button><button type="submit" class="btn btn-primary btn-sm">${handle ? 'Save' : 'Add program'}</button></div></form>`;
    const form = box.querySelector('form');
    if (!handle) form.querySelector('[name="name"]').focus();
    const failed = (e) => Object.assign(form.querySelector('.ff-err'), { hidden: false, textContent: why(e) });
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const button = form.querySelector('[type="submit"]');
      const body = Object.fromEntries(['name', 'platform', 'url', 'in_scope', 'out_of_scope', 'rules'].map((key) => [key, form.elements[key].value.trim()]));
      if (!body.in_scope) { failed('Write at least one asset that is in scope.'); form.elements.in_scope.focus(); return; }
      button.disabled = true;
      try {
        const saved = handle ? await window.apiPut(at(handle), body) : await window.apiPost('/api/programs/own', body);
        box.close();
        toast('success', handle ? 'Program saved' : 'Program added', `${saved.name}: ${saved.in_scope} in scope, ${saved.out_of_scope} out of scope`);
        window.ProgramsPage.reload({ ...saved, url: body.url });
      } catch (err) { failed(err); }
      button.disabled = false;
    });
    const remove = form.querySelector('[data-op-delete]');
    if (handle) remove.addEventListener('click', async () => {
      if (!await window.uiConfirm(`Delete the program "${p.name}"?\n\nIts scope and rules are removed. Findings, subdomains and AutoAi runs stay.`)) return;
      remove.disabled = true;
      try {
        await window.apiDelete(at(handle));
        box.close();
        toast('success', 'Program deleted', p.name);
        window.ProgramsPage.reload();
      } catch (err) { failed(err); }
      remove.disabled = false;
    });
  }
  const at = (handle) => `/api/programs/own/${encodeURIComponent(handle)}`;

  window.OwnProgramPage = { open };
})();
