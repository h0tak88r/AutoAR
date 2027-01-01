// Settings ▸ Notifications: the Discord bot, and which channel gets which kind of message.
//
// The bot writes into the channels chosen here. A kind without a channel of its own goes
// to its webhook when it has one, else where its parent's go, and in the end to the default.
// The kinds within a row are below it and open with a button. Token and webhooks are never
// read back.
(() => {
  const esc = (v) => window.esc(v);
  const parts = () => window.SettingsPage.parts;

  let data = null; // GET /api/settings/discord
  let bot = null; // { name, invite, servers, channels } or { error }
  const opened = new Set(); // the rows whose kinds are shown

  const post = (body) => window.apiPost('/api/settings/discord', body);
  const btn = (text, act, id = '', cls = 'btn-ghost') => `<button type="button" class="btn ${cls} btn-sm" data-discord="${act}" data-id="${id}">${text}</button>`;
  const link = (url, text) => `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${text}</a>`;
  const toggle = (id, label, on, off) => `<input type="checkbox" role="switch" class="st-switch" aria-label="${esc(label)}" data-discord-switch="${id}" ${on ? 'checked' : ''} ${off ? 'disabled' : ''}>`;
  const channelsKnown = () => !!(bot && bot.channels && bot.channels.length);

  const find = (id) => data.categories.find((c) => c.id === id);
  const kindsOf = (c) => data.categories.filter((k) => k.sub && k.parent === c.id);

  // Where a kind goes while it has no channel of its own.
  function otherwise(c) {
    if (c.webhook_set) return 'Webhook';
    if (c.id === 'default') return 'None';
    if (c.sub) return `Same as ${find(c.parent).name}`;
    const own = !c.of || c.of === c.id;
    const other = own ? null : find(c.of);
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

  // The button that shows the kinds of a row, and what differs among them while they are closed.
  function kindsButton(c, kinds) {
    const { chip } = parts();
    const own = kinds.filter((k) => k.webhook_set || (k.channel && data.bot_set)).length;
    const other = data.mute_all ? 0 : kinds.filter((k) => k.muted !== c.muted).length;
    return `<button type="button" class="st-chip st-more" data-discord-kinds="${c.id}" aria-expanded="${opened.has(c.id)}" aria-controls="discord-kinds-${c.id}" aria-label="${esc(`${kinds.length} kinds of ${c.name}`)}">${kinds.length} kinds<span class="fx-chevron" aria-hidden="true">›</span></button>`
      + (own ? chip(own === 1 ? '1 own channel' : `${own} own channels`, 'ok') : '')
      + (other ? chip(c.muted ? `${other} still on` : `${other} muted`, 'warn') : '');
  }

  function channelRow(c) {
    const { row, chip, field, fields, actions } = parts();
    const picks = picker(c);
    const muted = c.muted && !data.mute_all;
    const where = c.channel && data.bot_set ? 'Channel' : otherwise(c);
    const kinds = kindsOf(c);
    return row({
      key: `discord-${c.id}`, name: esc(c.name), about: esc(c.about),
      chips: (kinds.length ? kindsButton(c, kinds) : '') + (muted ? chip('Muted', 'warn') : picks ? '' : chip(esc(where), where === 'Channel' || where === 'Webhook' ? 'ok' : where === 'Nowhere' ? 'warn' : '')),
      act: picks + btn('Test', 'test', c.id),
      end: c.id === 'default' ? '' : toggle(c.id, `Post ${c.name}`, !c.muted, data.mute_all),
      edit: fields(
        bot && bot.error ? field({ id: `discord-${c.id}-channel`, label: 'Channel ID', value: c.channel }) : '',
        field({ id: `discord-${c.id}-webhook`, label: 'Webhook, instead of a channel of the bot', secret: true, type: 'text', saved: c.webhook_set, hint: 'https://discord.com/api/webhooks/…' }))
        + actions(btn('Save', 'save', c.id, 'btn-primary'), c.webhook_set ? btn('Remove webhook', 'unhook', c.id, 'btn-ghost is-danger') : ''),
      below: kinds.length ? `<div class="st-below" id="discord-kinds-${c.id}" role="group" aria-label="${esc(`Kinds of ${c.name}`)}" ${opened.has(c.id) ? '' : 'hidden'}>${kinds.map(channelRow).join('')}</div>` : '',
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

  // The control that has the focus, to give it back to the one that is drawn in its place.
  function focused(host) {
    const el = document.activeElement;
    if (!el || !host.contains(el)) return '';
    const { discord, id, discordKinds, discordSwitch, discordChannel } = el.dataset;
    return el.id ? `#${el.id}` : discord ? `[data-discord="${discord}"][data-id="${id}"]` : discordKinds ? `[data-discord-kinds="${discordKinds}"]`
      : discordSwitch ? `[data-discord-switch="${discordSwitch}"]` : discordChannel ? `[data-discord-channel="${discordChannel}"]` : '';
  }

  function draw() {
    const host = document.getElementById('discord-settings');
    if (!host || !data) return;
    wire(host);
    const at = focused(host);
    const { row, chip } = parts();
    const all = [...data.categories.filter((c) => !c.sub), { id: 'default', name: 'Default', about: 'Everything without a channel of its own.', ...data.default }];
    parts().draw(host, `<div class="st-card">${botRow()}${row({
      key: 'notify', name: 'All notifications', chips: data.mute_all ? chip('Muted', 'warn') : '', about: 'Off: nothing is posted on Discord. The bell in the app still has it, and the switches below stay as they are.',
      end: toggle('all', 'Post notifications', !data.mute_all),
    })}</div>
    <div data-group><div class="st-bar" data-title><h2 class="st-h">Channels</h2></div><div class="st-card">${all.map(channelRow).join('')}</div></div>`);
    const again = at && host.querySelector(at);
    if (again) again.focus();
  }

  function toggleKinds(button) {
    const id = button.dataset.discordKinds;
    if (!opened.delete(id)) opened.add(id);
    button.setAttribute('aria-expanded', String(opened.has(id)));
    document.getElementById(`discord-kinds-${id}`).hidden = !opened.has(id);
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
  const nameOf = (id) => (id === 'default' ? 'Default' : (find(id) || {}).name || 'All notifications');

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
      const el = e.target.closest('[data-discord], [data-discord-kinds]');
      if (!el) return;
      if (el.dataset.discordKinds) { toggleKinds(el); return; }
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
  window.DiscordSettings = { load, clear() { data = null; bot = null; opened.clear(); } };
})();
