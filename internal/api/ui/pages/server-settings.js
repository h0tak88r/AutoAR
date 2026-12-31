// Settings ▸ Scans & timeouts and ▸ Hunts: what AutoAR does by itself, and what every hunt may use.
//
// The server's file .env gives these their value until one is saved here; an emptied field goes
// back to it. A switch says what holds now, wherever that comes from: its title tells.
(() => {
  const esc = (v) => window.esc(v);
  const parts = () => window.SettingsPage.parts;

  let data = null; // GET /api/settings/values

  const now = (name) => (data.values[name] || {}).value || '';
  const FROM = { saved: 'Saved here', server: 'From the server’s file .env', default: 'The default' };
  const from = (name) => FROM[(data.values[name] || {}).from] || '';
  const id = (name) => `srv-${name}`;
  const save = (act) => parts().actions(`<button type="button" class="btn btn-primary btn-sm" data-srv="${act}">Save</button>`);
  const toggle = (name, label, on, title = '') => `<input type="checkbox" role="switch" class="st-switch" aria-label="${esc(label)}" title="${esc(title)}" data-srv-switch="${name}" ${on ? 'checked' : ''}>`;
  const plural = (n, one) => `${n} ${one}${Number(n) === 1 ? '' : 's'}`;
  const pick = (el, label, value, options) => `<div class="st-field"><label for="${el}">${label}</label><div class="st-in"><select id="${el}" class="form-control premium-input">${
    options.map(([v, text]) => `<option value="${v}" ${v === value ? 'selected' : ''}>${text}</option>`).join('')}</select></div></div>`;

  const WATCHED = { private: 'Private programs', reported: 'Private ones and those you reported to', all: 'Every program on HackerOne' };

  // One setting in an editor: [name, label, kind, none]. An empty field shows what counts without it.
  function input([name, label, kind, none = '']) {
    const v = data.values[name] || {}, own = v.from === 'saved' ? v.value : '';
    if (kind === 'check') return parts().checkBox(id(name), label, v.value === 'on');
    if (kind === 'severity') return pick(id(name), label, own, [['', `Default (${esc(v.under)})`], ...['info', 'low', 'medium', 'high', 'critical'].map((s) => [s, s])]);
    if (kind === 'watched') return pick(id(name), label, own, [['', `Default (${esc((WATCHED[v.under] || v.under).toLowerCase())})`], ...Object.entries(WATCHED)]);
    return parts().field({ id: id(name), label, value: own, hint: v.under || none, type: kind });
  }

  // sw is the switch, about the row's text, edit the fields of its editor. server: only the
  // server's file changes it.
  const CVE_RUNS = [
    { key: 'radar', sw: 'CVE_RADAR', name: 'CVE Radar', about: () => `Looks for new CVEs and public PoCs every ${plural(now('CVE_RADAR_INTERVAL_MINUTES'), 'minute')}.`,
      edit: [['CVE_RADAR_INTERVAL_MINUTES', 'Minutes between two looks', 'number'], ['CVE_RADAR_CRITICAL_MIN', 'Tell of any product from CVSS'], ['CVE_RADAR_HIGH_MIN', 'Tell of watched products from CVSS'],
        ['CVE_RADAR_EXTRA_KEYWORDS', 'More products to watch, with commas between']] },
    { key: 'review', sw: 'CVE_RADAR_AI_REVIEW', name: 'AI review of CVEs', about: () => 'An AI model reads each new CVE and its PoC.' },
    { key: 'race', sw: 'RACE_PASS', name: 'Race pass', about: () => 'A new high or critical CVE template gets a scan of all live targets at once.' },
    { key: 'pocday', sw: 'POCDAY', name: 'PoC-day', about: () => 'Race on the CVE Radar page: one template, once approved, against all live targets.',
      edit: [['POCDAY_FETCH_HOSTS', 'More hosts to read PoCs from, with commas between'], ['POCDAY_HOST_CAP', 'Most hosts of a scan aimed at one product', 'number']] },
    { key: 'autorun', sw: 'NUCLEI_TEMPLATE_AUTORUN', name: 'Run new Nuclei templates', about: () => `Against all live targets, from ${esc(now('NUCLEI_TEMPLATE_AUTORUN_MIN_SEVERITY'))} up${now('NUCLEI_TEMPLATE_AUTORUN_DRAFTS') === 'on' ? ', drafts too' : ''}.`,
      edit: [['NUCLEI_TEMPLATE_AUTORUN_MIN_SEVERITY', 'Lowest severity', 'severity'], ['NUCLEI_TEMPLATE_AUTORUN_DRAFTS', 'Drafts too, once no approval is needed for CVE scans', 'check']] },
  ];
  const WATCHERS = [
    { key: 'programs', sw: 'PROGRAM_MONITOR', name: 'Programs', about: () => `Tells of new programs and scope every ${esc(now('PROGRAM_WATCH_INTERVAL'))}, ${now('PROGRAM_MONITOR_PLATFORMS') ? `on ${esc(now('PROGRAM_MONITOR_PLATFORMS').replace(/,/g, ', '))}` : 'on every platform'}.`,
      edit: [['PROGRAM_MONITOR_PLATFORMS', 'Platforms: h1, bc, it, ywh, ha, sa', 'text', 'all'], ['PROGRAM_WATCH_INTERVAL', 'Time between two looks, such as 5m']] },
    { key: 'disclosures', sw: 'DISCLOSURE_WATCH', name: 'Disclosed reports', about: () => `Tells of reports that were disclosed on HackerOne, every ${esc(now('DISCLOSURE_WATCH_INTERVAL'))}. ${esc(WATCHED[now('DISCLOSURE_WATCH_PROGRAMS')] || '')}.`,
      edit: [['DISCLOSURE_WATCH_PROGRAMS', 'Programs', 'watched'], ['DISCLOSURE_WATCH_INTERVAL', 'Time between two looks, such as 1h']] },
    { key: 'h1', sw: 'H1_SCOPE_WATCH', name: 'HackerOne scopes', about: () => 'Reads the scope of every HackerOne program in turn.', server: true },
    { key: 'templates', sw: 'NUCLEI_TEMPLATE_WATCH', name: 'Nuclei templates', about: () => `Looks for new templates every ${plural(now('NUCLEI_TEMPLATE_WATCH_INTERVAL_MINUTES'), 'minute')}.`, server: true },
    { key: 'bridge', sw: 'POC_SCAN_BRIDGE', name: 'PoC-day upkeep', about: () => 'Starts the approved runs that wait, and looks again for missing templates.' },
  ];
  const TASK = [['ARTEX_TASK_BUDGET_TOKENS', 'Tokens', 'number'], ['ARTEX_TASK_BUDGET_TURNS', 'Calls of a model', 'number'], ['ARTEX_TASK_BUDGET_COST', 'Cost in EUR']];
  const CHECK = TASK.map(([name, ...more]) => [name.replace('_TASK_', '_INTENT_'), ...more]);
  const MENU = [['MENU_PICTURE', 'Link to a GIF or a picture, or to its page on Tenor']];
  const EDITORS = { menu: MENU, hosts: [['AUTOAR_HUNT_ALLOW_HOSTS']], task: TASK, check: CHECK, public: [['AUTOAR_PUBLIC_URL']] };
  [...CVE_RUNS, ...WATCHERS].forEach((r) => { if (r.edit) EDITORS[r.key] = r.edit; });

  function switchRow(r) {
    const { row, chip, fields } = parts();
    const on = now(r.sw) === 'on', lacks = on && data.lacks[r.sw];
    return row({
      key: `srv-${r.key}`, name: r.name, about: r.about() + (r.server ? ' Set on the server.' : ''),
      chips: (r.server ? `<span title="${esc(from(r.sw))}">${chip(on ? 'On' : 'Off', on ? 'ok' : '')}</span>` : '') + (lacks ? chip(`Needs ${esc(lacks)}`, 'warn') : ''),
      end: r.server ? '' : toggle(r.sw, r.name, on, from(r.sw)),
      edit: r.edit ? fields(...r.edit.map(input)) + save(r.key) : '',
    });
  }

  // The scope autopilot has its own settings; only its switch is here.
  function autopilotRow() {
    const { row, chip } = parts(), off = now('SCOPE_AUTOPILOT') === 'off';
    return row({
      key: 'srv-autopilot', name: 'Scope autopilot', about: `Plans scans for new in-scope assets.${off ? ' Set on the server.' : ''}`,
      chips: off ? chip('Off') : '', end: off ? '' : toggle('autopilot', 'Scope autopilot', data.autopilot_on),
    });
  }

  const SCANS = [['domain_run', 'Domain workflow'], ['subdomain_run', 'Subdomain workflow'], ['recon', 'Recon']];
  function rescanRows() {
    const { row, chip, field, fields, checkBox } = parts();
    const c = data.rescan_digest, off = now('RESCAN_DIGEST') === 'off';
    const when = [c.rescan_interval_hours > 0 ? `every ${plural(c.rescan_interval_hours, 'hour')}` : '', c.rescan_on_new_assets ? 'when a new asset appears' : ''].filter(Boolean).join(' and ');
    const held = { chips: off ? chip('Off') : '', end: '' }, onServer = off ? ' Set on the server.' : '';
    return row({
      key: 'srv-rescan', name: 'Re-scan', about: `Scans the domains of the Monitor page again${when ? ` ${when}` : ', once an interval or new assets are chosen'}.${onServer}`,
      ...held, ...(off ? {} : { end: toggle('rescan', 'Re-scan', c.rescan_enabled) }),
      edit: fields(
        field({ id: 'srv-rescan-hours', label: 'Hours between two scans, 0 for none', value: c.rescan_interval_hours, type: 'number' }),
        field({ id: 'srv-rescan-parallel', label: 'At once, 1 to 10', value: c.rescan_max_concurrent, type: 'number' }),
        pick('srv-rescan-type', 'Scan', c.rescan_scan_type, SCANS),
        checkBox('srv-rescan-new', 'When a new asset appears', c.rescan_on_new_assets)) + save('rescan'),
    }) + row({
      key: 'srv-digest', name: 'Digest', about: `Tells in Discord what changed, every ${plural(c.digest_interval_hours, 'hour')}.${onServer}`,
      ...held, ...(off ? {} : { end: toggle('digest', 'Digest', c.digest_enabled) }),
      edit: fields(field({ id: 'srv-digest-hours', label: 'Hours between two digests', value: c.digest_interval_hours, type: 'number' })) + save('digest'),
    });
  }

  // limits says what a hunt or a check may use.
  function limits(names) {
    const [tokens, turns, cost] = names.map(([name]) => Number(now(name)) || 0);
    return [tokens && `${tokens.toLocaleString('en-US')} tokens`, turns && plural(turns, 'call'), cost && `${cost} EUR`].filter(Boolean).join(', ') || 'No limit';
  }

  function huntRows() {
    const { row, chip, field, fields, note } = parts();
    const hosts = now('AUTOAR_HUNT_ALLOW_HOSTS').split(',').filter(Boolean), pub = data.public;
    const kept = note('0 is no limit. The cost needs the prices of the models under LLM. An AutoAi run under way keeps its limits until the AutoAi engine restarts.');
    return row({
      key: 'srv-hosts', name: 'Hosts for every AutoAi run', chips: hosts.length ? chip(plural(hosts.length, 'host'), 'warn') : chip('None'),
      about: hosts.length ? `Every AutoAi run can reach ${esc(hosts.join(', '))}, whatever its scope says.` : 'A run reaches its own scope and what you approve.',
      edit: fields(input(['AUTOAR_HUNT_ALLOW_HOSTS', 'Hosts, with commas between']))
        + note('Every AutoAi run can then reach these hosts and their sub-domains, also outside its scope. For tools such as crt.sh. A run under way gets a change within a minute. Private addresses stay closed.') + save('hosts'),
    }) + row({ key: 'srv-task', name: 'Limits of an AutoAi run', about: limits(TASK), edit: fields(...TASK.map(input)) + kept + save('task') })
    + row({ key: 'srv-check', name: 'Limits of one check', about: limits(CHECK), edit: fields(...CHECK.map(input)) + kept + save('check') })
    + row({
      key: 'srv-public', name: 'AutoAR’s public address', chips: pub.why_not ? chip(pub.address ? 'Not reachable' : 'Missing', 'bad') : '',
      about: pub.why_not ? `<span class="is-bad">${pub.address ? `${esc(pub.why_not)} Callback addresses do not work.` : 'Callback addresses do not work until AutoAR knows it.'}</span>` : `Targets call back at ${esc(pub.address)}.`,
      edit: fields(input(['AUTOAR_PUBLIC_URL', 'Address, such as https://autoar.example.com'])) + save('public'),
    }) + row({ key: 'srv-browsers', name: 'Browsers and memory', about: `${esc(plural(now('AUTOAR_HUNT_MAX_BROWSERS'), 'browser'))} at once, ${esc(now('AUTOAR_HUNT_MEMORY').replace(/g$/i, ' GB').replace(/m$/i, ' MB'))} of memory. Set on the server.` });
  }

  function menuRow() {
    const { row, chip, fields } = parts(), set = !!now('MENU_PICTURE');
    return row({
      key: 'srv-menu', name: 'Picture', chips: set ? '' : chip('None'), about: 'Everybody who signs in sees it at the end of the menu, where there is room.',
      open: set ? 'Change' : 'Add', edit: fields(...MENU.map(input)) + save('menu'),
    });
  }

  function draw() {
    const runs = document.getElementById('run-settings'), hunts = document.getElementById('hunt-settings'), menu = document.getElementById('menu-settings');
    if (!data || !runs || !hunts || !menu) return;
    const { card, group } = parts();
    [runs, hunts, menu].forEach(wire);
    parts().draw(menu, group('Menu', card(menuRow())));
    parts().draw(runs, group('Re-scan and digest', card(rescanRows())) + group('CVE runs', card(CVE_RUNS.map(switchRow).join('')))
      + group('Automatic watchers', card(autopilotRow() + WATCHERS.map(switchRow).join(''))));
    parts().draw(hunts, group('Every AutoAi run', card(huntRows())));
  }

  async function load() {
    if (!document.getElementById('run-settings')) return;
    draw(); // what is known, while it is read again
    try {
      data = await window.apiFetch('/api/settings/values');
      draw();
    } catch (e) {
      const { card, note } = parts();
      ['run-settings', 'hunt-settings', 'menu-settings'].forEach((el) => { const host = document.getElementById(el); if (host) host.innerHTML = card(note(`<span class="is-bad">${esc((e && e.message) || String(e))}</span>`)); });
    }
  }

  // change saves and shows what holds then. done: the field whose editor closes.
  async function change(route, body, told, done) {
    try {
      await window.apiPost(route, body);
      if (done) parts().saved(done);
      window.showToast('success', 'Saved', told);
    } catch (e) {
      window.showToast('error', 'Not saved', ((e && e.message) || String(e)).replace(/^[A-Z][A-Z0-9_]+: /, ''));
    }
    await load(); // a refused switch goes back
  }

  const RESCAN = '/api/rescan-digest/config';
  function saveEditor(key) {
    const el = (name) => document.getElementById(name), num = (name) => parseInt(el(name).value, 10);
    if (key === 'rescan' || key === 'digest') {
      const body = key === 'digest' ? { digest_interval_hours: num('srv-digest-hours') }
        : { rescan_interval_hours: num('srv-rescan-hours'), rescan_max_concurrent: num('srv-rescan-parallel'), rescan_scan_type: el('srv-rescan-type').value, rescan_on_new_assets: el('srv-rescan-new').checked };
      if (Object.values(body).some(Number.isNaN)) { window.showToast('error', 'Not saved', 'Type a whole number.'); return undefined; }
      return change(RESCAN, body, `The ${key === 'digest' ? 'digest' : 're-scan'} goes by it from now on.`, `srv-${key}-hours`);
    }
    // What is no number reads as empty, and that would take a limit away.
    if (EDITORS[key].some(([name]) => (el(id(name)).validity || {}).badInput)) { window.showToast('error', 'Not saved', 'Type a whole number.'); return undefined; }
    const values = {};
    EDITORS[key].forEach(([name, , kind]) => {
      const v = data.values[name] || {}, box = el(id(name));
      const was = kind === 'check' ? v.value : v.from === 'saved' ? v.value : '';
      const is = kind === 'check' ? (box.checked ? 'on' : 'off') : box.value.trim();
      if (is !== was) values[name] = is;
    });
    if (!Object.keys(values).length) { window.showToast('info', 'No change', 'Nothing was changed.'); return undefined; }
    const told = { menu: values.MENU_PICTURE ? 'The menu shows it.' : 'The menu shows none.', hosts: 'Every AutoAi run gets it within a minute.', task: 'Runs that start from now on go by it.', check: 'Runs that start from now on go by it.', public: 'AutoAR gives out this address.' };
    const saved = change('/api/settings', { values }, told[key] || 'AutoAR goes by it from now on.', id(EDITORS[key][0][0]));
    return key === 'menu' ? saved.then(() => window.showMenuPicture()) : saved;
  }

  function flip(name, on) {
    const told = on ? 'It is on.' : 'It is off.';
    if (name === 'rescan' || name === 'digest') return change(RESCAN, { [`${name}_enabled`]: on }, told);
    if (name === 'autopilot') return change('/api/scope-autopilot/config', { enabled: on }, told);
    return change('/api/settings', { values: { [name]: on ? 'on' : 'off' } }, told);
  }

  function wire(host) {
    if (host.dataset.wired) return;
    host.dataset.wired = '1';
    host.addEventListener('click', async (e) => {
      const el = e.target.closest('[data-srv]');
      if (!el) return;
      el.disabled = true;
      await saveEditor(el.dataset.srv);
      el.disabled = false;
    });
    host.addEventListener('change', (e) => {
      const name = e.target.dataset.srvSwitch;
      if (!name) return;
      e.target.disabled = true;
      flip(name, e.target.checked);
    });
  }

  // The next user must not see what this one's Settings showed.
  window.ServerSettings = { load, clear() { data = null; } };
})();
