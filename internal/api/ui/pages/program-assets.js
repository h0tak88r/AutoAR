// Scope: every asset the programs of all accounts list, as the platforms publish them, in
// scope and out of it (/api/programs/assets). Read-only: looking at it starts no scan.
(() => {
  const { NONE, td, text, tag, ago, onPlatform, programPage } = window.AssetsPage.cells;
  const PLATFORMS = { h1: 'HackerOne', ywh: 'YesWeHack', bc: 'Bugcrowd', it: 'Intigriti', cantina: 'Cantina', ha: 'HackAdvisor', sa: 'bugbounty.sa', bizone: 'BI.ZONE', manual: 'Imported' };
  const TYPES = {
    web: 'Web', api: 'API', ios: 'iOS', android: 'Android', desktop: 'Desktop', source_code: 'Source code', hardware: 'Hardware',
    smart_contract: 'Smart contract', ai_model: 'AI model', ip_range: 'IP / CIDR', other: 'Other',
  };
  const KEYS = ['platform', 'type', 'scope', 'account', 'present'];
  const esc = (v) => window.esc(v);
  const typeName = (v) => TYPES[String(v || 'other').toLowerCase()] || String(v).replaceAll('_', ' ');
  const platformName = (v) => PLATFORMS[String(v || '').replace(/^manual:/, '')] || String(v || '').toUpperCase();

  let facets = {}; // how many assets each choice would leave, as the last answer had it

  let asked = 0;
  async function rows({ q, f, page, size }) {
    const turn = ++asked;
    const p = new URLSearchParams({ ...f, ...(q && { q }), limit: size, offset: (page - 1) * size });
    const d = await window.apiFetch(`/api/programs/assets?${p}`);
    if (turn === asked) facets = d.facets || {};
    return { items: d.assets || [], total: d.total };
  }

  // choices are the values the list has, the most frequent first. One that is set stays among them.
  function choices(name, now, label) {
    const list = (facets[name] || []).map((r) => [r.value, label(r.value), r.count]);
    if (now && !list.some(([v]) => v === now)) list.push([now, label(now), 0]);
    return list;
  }

  const program = (a) => a.program_name || a.handle;
  window.AssetsPage.add('scope', {
    name: 'Scope', one: 'asset', width: 1000, find: 'Search an asset, a program or an account', keys: KEYS, rows,
    // Every signed-in user reads it; while nobody knows who is looking, nobody does.
    may: () => !!(window.state._me && window.state._me.role),
    platforms: ({ f }) => choices('platforms', f.platform, platformName),
    filters: ({ f }) => [
      { key: 'type', name: 'Type', one: [['', 'All types'], ...choices('types', f.type, typeName)] },
      { key: 'scope', name: 'Scope', one: [['', 'In and out of scope'], ['in', 'In scope'], ['out', 'Out of scope']] },
      { key: 'account', name: 'Account', one: [['', 'All accounts'], ...choices('accounts', f.account, String)] },
      { key: 'present', name: 'Removed assets', one: [['', 'Leave out'], ['all', 'Show too'], ['removed', 'Only these']] },
    ],
    nothing: ['No scope yet', 'It comes from the platforms: Actions, Sync catalog on the Programs tab reads it.', ''],
    actions: () => [['catalog', 'Sync catalog', () => window.ProgramLookup.sync()]],
    cols: [
      ['Asset', 32, (a) => text(a.asset, 'as-mono')],
      ['Type', 11, (a) => td(tag(typeName(a.type_class), a.asset_type || typeName(a.type_class)))],
      ['Scope', 12, (a) => td(`${a.in_scope ? '<span class="as-in">In scope</span>' : '<span class="as-out">Out of scope</span>'}${a.present === false ? ` ${tag('Removed')}` : ''}`)],
      ['Program', 18, (a) => td(`${a.handle ? programPage(a, esc(program(a))) : esc(program(a))} ${onPlatform(a.url)}`, program(a))],
      ['Platform', 10, (a) => td(esc(platformName(a.platform)))],
      ['Accounts', 10, (a) => td(esc((a.accounts || []).join(', ')) || NONE, (a.accounts || []).join(', '))],
      ['Updated', 7, (a) => ago(Number(a.updated_at) || a.updated_at)],
    ],
  });
  window.ProgramAssetsPage = { clearSessionState() { facets = {}; } };
})();
