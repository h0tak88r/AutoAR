// Settings ▸ Notifications: the Discord bot, and which channel gets which kind of message.
//
// The bot writes into the channels chosen here. A kind without a channel of its own goes
// to its webhook when it has one, else to the default. Token and webhooks are never read back.
(() => {
  const esc = (v) => window.esc(v);
  const parts = () => window.SettingsPage.parts;

  let data = null; // GET /api/settings/discord
  let bot = null; // { name, invite, servers, channels } or { error }

  const post = (body) => window.apiPost('/api/settings/discord', body);
  const btn = (text, act, id = '', cls = 'btn-ghost') => `<button type="button" class="btn ${cls} btn-sm" data-discord="${act}" data-id="${id}">${text}</button>`;
  const link = (url, text) => `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${text}</a>`;
  const toggle = (id, label, on, off) => `<input type="checkbox" role="switch" class="st-switch" aria-label="${esc(label)}" data-discord-switch="${id}" ${on ? 'checked' : ''} ${off ? 'disabled' : ''}>`;
  const channelsKnown = () => !!(bot && bot.channels && bot.channels.length);

  // Where a kind goes while it has no channel of its own.
  function otherwise(c) {
    if (c.webhook_set) return 'Webhook';
    if (c.id === 'default') return 'None';
    const own = !c.of || c.of === c.id;
    const other = own ? null : data.categories.find((x) => x.id === c.of);
    return other ? `Like ${other.name}` : c.of || c.channel ? 'Default' : 'Nowhere';
  }

  function picker(c) {
    if (!data.bot_set || (bot && bot.error)) return '';
    const known = channelsKnown() ? bot.channels : [];
    const option = (id, text) => `<option value="${esc(id)}" ${id === c.channel ? 'selected' : ''}>${esc(text)}</option>`;
    const servers = [...new Set(known.map((ch) => ch.server))];
    const groups = servers.map((s) => `<optgroup label="${esc(s)}">${known.filter((ch) => ch.server === s).map((ch) => option(ch.id, `#${ch.name}`)).join('')}</optgroup>`).join('');
    const strange = c.channel && !known.some((ch) => ch.id === c.channel) ? option(c.channel, bot ? 'Unknown channel' : '…') : '';
    return `<select class="st-pick" aria-label="${esc(`Channel for ${c.name}`)}" data-discord-channel="${c.id}">${option('', otherwise(c))}${strange}${groups}</select>`;
  }

  function channelRow(c) {
    const { row, chip, field, fields, actions } = parts();
    const picks = picker(c);
    const muted = c.muted && !data.mute_all;
    const where = c.channel && data.bot_set ? 'Channel' : otherwise(c);
    return row({
      key: `discord-${c.id}`, name: esc(c.name), about: esc(c.about),
      chips: muted ? chip('Muted', 'warn') : picks ? '' : chip(esc(where), where === 'Channel' || where === 'Webhook' ? 'ok' : where === 'Nowhere' ? 'warn' : ''),
      act: picks + btn('Test', 'test', c.id),
      end: c.id === 'default' ? '' : toggle(c.id, `Post ${c.name}`, !c.muted, data.mute_all),
      edit: fields(
        bot && bot.error ? field({ id: `discord-${c.id}-channel`, label: 'Channel ID', value: c.channel }) : '',
        field({ id: `discord-${c.id}-webhook`, label: 'Webhook, instead of a channel of the bot', secret: true, type: 'text', saved: c.webhook_set, hint: 'https://discord.com/api/webhooks/…' }))
        + actions(btn('Save', 'save', c.id, 'btn-primary'), c.webhook_set ? btn('Remove webhook', 'unhook', c.id, 'btn-ghost is-danger') : ''),
    });
  }

  const invite = (cls) => (bot && bot.invite ? `<a class="btn ${cls} btn-sm" href="${esc(bot.invite)}" target="_blank" rel="noopener noreferrer">Add to a server</a>` : '');

  function botRow() {
    const { row, chip, field, fields, actions } = parts();
    const chips = !data.bot_set ? chip('Not connected') : !bot ? chip('…') : bot.error ? chip('Error', 'bad') : chip(esc(bot.name), 'ok');
    const lost = data.bot_set && bot && !bot.error && !bot.servers;
    const about = bot && bot.error ? `<span class="is-bad">${esc(bot.error)}</span>`
      : lost ? 'It is on no server yet. Add it to yours, then choose the channels below.'
        : data.bot_set ? 'Choose a channel for each kind of message below.' : 'Writes each kind of message into the channel you choose.';
    return row({
      key: 'discord-bot', tile: window.uiIcon('bell', 17), name: 'Discord bot', chips, about,
      act: (lost ? invite('btn-primary') : '') + (data.bot_set ? btn('Refresh', 'refresh') : ''),
      open: data.bot_set ? 'Edit' : 'Connect', cls: data.bot_set ? 'btn-ghost' : 'btn-primary',
      edit: fields(field({ id: 'discord-bot-token', label: 'Bot token', secret: true, saved: data.bot_set }))
        + `<p class="st-note">${link('https://discord.com/developers/applications', 'Discord developer portal')}: your application, Bot, Reset Token.</p>`
        + actions(btn(data.bot_set ? 'Save' : 'Connect', 'connect', '', 'btn-primary'), data.bot_set ? (lost ? '' : invite('btn-ghost')) + btn('Disconnect', 'disconnect', '', 'btn-ghost is-danger') : ''),
    });
  }

  function draw() {
    const host = document.getElementById('discord-settings');
    if (!host || !data) return;
    wire(host);
    const { row, chip } = parts();
    const all = [...data.categories, { id: 'default', name: 'Default', about: 'Everything without a channel of its own.', ...data.default }];
    parts().draw(host, `<div class="st-card">${botRow()}${row({
      key: 'notify', name: 'All notifications', chips: data.mute_all ? chip('Muted', 'warn') : '', about: 'Off: nothing is posted anywhere. The switches below stay as they are.',
      end: toggle('all', 'Post notifications', !data.mute_all),
    })}</div>
    <div data-group><div class="st-bar" data-title><h2 class="st-h">Channels</h2></div><div class="st-card">${all.map(channelRow).join('')}</div></div>`);
  }

  async function loadBot() {
    bot = null;
    if (!data || !data.bot_set) return;
    try { bot = await window.apiFetch('/api/settings/discord/channels'); } catch (e) { bot = { error: (e && e.message) || String(e) }; }
  }

  async function load() {
    const host = document.getElementById('discord-settings');
    if (!host) return;
    draw(); // what is known, while it is read again
    try {
      data = await window.apiFetch('/api/settings/discord');
    } catch (e) {
      host.innerHTML = `<div class="st-card"><p class="st-note is-bad">${esc((e && e.message) || String(e))}</p></div>`;
      return;
    }
    if (data.bot_set && !bot) { draw(); await loadBot(); }
    draw();
  }

  const value = (id) => { const el = document.getElementById(id); return el ? el.value.trim() : ''; };
  const nameOf = (id) => (id === 'default' ? 'Default' : (data.categories.find((c) => c.id === id) || {}).name || 'All notifications');

  // change saves and draws what the server then says. done: the field whose editor closes.
  async function change(body, told, done) {
    try {
      data = await post(body);
      if (done) parts().saved(done);
      window.showToast('success', 'Saved', told);
      return true;
    } catch (e) {
      window.showToast('error', 'Not saved', (e && e.message) || String(e));
      return false;
    } finally { draw(); } // a switch or a list shows again what is saved
  }

  const ACTIONS = {
    async connect() {
      const token = value('discord-bot-token');
      if (!token) { window.showToast('info', 'No change', 'Paste the token of your bot.'); return; }
      if (await change({ bot_token: token }, 'The bot is connected.', 'discord-bot-token')) { await loadBot(); draw(); }
    },
    async disconnect() {
      if (!window.confirm('Disconnect the bot? Its token is removed; messages go to the webhooks again.')) return;
      if (await change({ bot_token: '' }, 'The bot is disconnected.', 'discord-bot-token')) { bot = null; draw(); }
    },
    async refresh() { await loadBot(); draw(); },
    async save(id) {
      const webhook = value(`discord-${id}-webhook`), channel = document.getElementById(`discord-${id}-channel`);
      const body = { category: id };
      if (webhook) body.webhook = webhook;
      if (channel) body.channel = channel.value.trim();
      if (!webhook && !channel) { window.showToast('info', 'No change', 'Paste a webhook URL.'); return; }
      await change(body, nameOf(id), `discord-${id}-webhook`);
    },
    async unhook(id) { await change({ category: id, webhook: '' }, `${nameOf(id)}: the webhook is removed.`, `discord-${id}-webhook`); },
    async test(id) {
      const r = await window.apiPost('/api/settings/discord/test', { category: id });
      const where = r.of && r.of !== id ? ` in the channel of ${nameOf(r.of)}` : '';
      window.showToast('success', 'Test sent', `${nameOf(id)}: look in Discord${where}.${r.muted ? ' It is muted, so only tests arrive.' : ''}`);
    },
  };

  function wire(host) {
    if (host.dataset.wired) return;
    host.dataset.wired = '1';
    host.addEventListener('click', async (e) => {
      const el = e.target.closest('[data-discord]');
      if (!el) return;
      el.disabled = true;
      try { await ACTIONS[el.dataset.discord](el.dataset.id); } catch (err) { window.showToast('error', 'Discord', (err && err.message) || String(err)); }
      el.disabled = false;
    });
    host.addEventListener('change', (e) => {
      const el = e.target;
      if (el.dataset.discordSwitch) change({ category: el.dataset.discordSwitch, muted: !el.checked }, `${nameOf(el.dataset.discordSwitch)}: ${el.checked ? 'on' : 'muted'}`);
      else if (el.dataset.discordChannel) change({ category: el.dataset.discordChannel, channel: el.value }, nameOf(el.dataset.discordChannel));
    });
  }

  // The next user must not see what this one's Settings showed.
  window.DiscordSettings = { load, clear() { data = null; bot = null; } };
})();
