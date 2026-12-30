// The link to one hunt: connect, keep the sign-ins of the chosen sites fresh, forget.
//
// The link's token is in chrome.storage.local and leaves it only as the Authorization header to
// AutoAR. The sites' own Authorization headers are in chrome.storage.session, which Chrome
// never writes to the disk.

import { EVERYWHERE } from './agents.js';
import { hidden, hostOf, originOf, patternFor, sentTo, wire } from './scope.js';

const QUIET = 2_000; // a sign-in changes several cookies, one after the other
const EVERY = 10_000; // at most one update of a site in this time
const REREAD = 5; // minutes
const MOST_HOSTS = 20; // whose Authorization header is kept for a site: a page can call any number
const MOST_LETTERS = 16_384; // of such a header, more than servers take
const RETRY = 0.5; // minutes, doubled each time up to REREAD; Chrome's alarms allow no less
// HttpOnly cookies of bot walls and load balancers. They outlive a sign-in, or run out during one.
const NO_SIGN_IN = /^(__cf|_cf|cf_|ak_bmsc|bm_|_abck|incap_|visid_incap|nlbi_|datadome|AWSALB)/;

const failure = (message, again = false) => Object.assign(new Error(message), { again });

// browserName is what the hunt's page shows, such as "Brave 142 on macOS".
function browserName({ userAgentData: data }) {
  const brands = (data?.brands ?? []).filter((b) => !/not.?a.?brand/i.test(b.brand));
  const own = brands.find((b) => b.brand !== 'Chromium') ?? brands[0];
  return own ? `${own.brand} ${own.version} on ${data.platform || 'an unknown system'}` : 'Chrome';
}

// onEnd runs when the link is gone, onChange when something the badge shows may have changed.
export function createLink(chrome, fetch, { onEnd, onChange }) {
  const none = () => ({ link: null, sites: {}, notice: '' });
  const nothing = () => ({ auth: {}, extra: {}, wait: RETRY });
  let server = '';
  let local = none();
  let session = nothing();
  const timers = new Map(); // site -> { id, since } of the update that waits
  const last = new Map(); // site -> time of its last update
  const lanes = new Map(); // site -> its last request
  const headers = new Map(); // site -> the last Cookie header looked at

  const ready = (async () => {
    // AutoAR puts its own address into the zip.
    server = await fetch(chrome.runtime.getURL('config.json'))
      .then((r) => r.json())
      .then((config) => new URL(config.server).origin)
      .catch(() => '');
    local = await chrome.storage.local.get(local);
    session = await chrome.storage.session.get(session);
    // Chrome may drop alarms when it restarts.
    if (local.link && !(await chrome.alarms.get('refresh'))) await watch();
    onChange();
  })();

  const watch = () => chrome.alarms.create('refresh', { periodInMinutes: REREAD });
  const save = async () => {
    onChange();
    await Promise.all([chrome.storage.local.set(local), chrome.storage.session.set(session)]);
  };
  const isOwn = (url) => server !== '' && URL.canParse(url) && new URL(url).origin === server;
  const covers = (host) => patternFor(local.link?.scope ?? [], host);

  async function call(method, path, body) {
    const token = local.link?.token;
    let r;
    try {
      r = await fetch(`${server}/api/browser-link${path}`, {
        method,
        headers: {
          ...(token && { Authorization: `Bearer ${token}` }),
          ...(body && { 'Content-Type': 'application/json' }),
        },
        body: body && JSON.stringify(body),
        credentials: 'omit', // never the dashboard's own sign-in
        redirect: 'error',
        cache: 'no-store',
        signal: AbortSignal.timeout({ '/traffic': 90_000, '/drive': 40_000, '/drive/done': 40_000 }[path] ?? 20_000), // AutoAR waits a minute for recordings
      });
    } catch {
      throw failure('AutoAR cannot be reached.', true);
    }
    const answer = await r.json().catch(() => ({}));
    if (r.ok) return answer;
    if (r.status === 401 && token) {
      const gone = 'AutoAR no longer knows this browser: it was disconnected, or its time was up. Connect it with a new code.';
      if (token === local.link?.token) await forget(gone);
      throw failure(gone);
    }
    throw failure(answer.error || `AutoAR answered with the error ${r.status}.`, r.status === 429 || r.status >= 500);
  }

  async function connect(code, name) {
    const letters = code.toUpperCase().replace(/[^A-Z0-9]/g, '');
    const answer = await call('POST', '/claim', {
      code: `${letters.slice(0, 4)}-${letters.slice(4)}`,
      name: name.trim(),
      browser: browserName(navigator),
    });
    local = { ...none(), link: { token: answer.token, name: name.trim(), hunt: answer.hunt, scope: answer.sites ?? [] } };
    await Promise.all([save(), watch()]);
    await refresh().catch(() => {}); // the state of the hunt
  }

  // refresh asks how the hunt is and what is in its scope now.
  async function refresh() {
    await ready;
    if (!local.link) return;
    const { hunt, sites } = await call('GET', '');
    if (!local.link) return;
    Object.assign(local.link, { hunt, scope: sites ?? [] });
    await save();
  }

  async function disconnect() {
    let notice = '';
    try {
      await call('DELETE', '');
    } catch (e) {
      notice = `${e.message} Disconnect this browser on the hunt’s page as well.`;
    }
    if (local.link) await forget(notice);
  }

  async function forget(notice = '') {
    for (const { id } of timers.values()) clearTimeout(id);
    for (const kept of [timers, last, headers]) kept.clear();
    local = { ...none(), notice };
    session = nothing();
    onEnd();
    await Promise.all([save(), chrome.alarms.clearAll()]);
    const all = (await chrome.permissions.getAll()).origins ?? [];
    const origins = all.filter((o) => o !== EVERYWHERE); // that one ends with its own switch
    if (origins.length) await chrome.permissions.remove({ origins });
  }

  // listed are the cookies for host that Chrome shows, also those of other paths than "/".
  const listed = async (host) => (await chrome.cookies.getAll({ partitionKey: {} })).filter((c) => sentTo(c, host));

  // send brings AutoAR in line with one site: its sign-in as it is now, or its end. One request
  // at a time for a site, so that no old sign-in arrives after its end.
  function send(host) {
    const turn = (lanes.get(host) ?? Promise.resolve()).then(() => sendNow(host));
    lanes.set(host, turn);
    return turn;
  }

  async function sendNow(host) {
    clearTimeout(timers.get(host)?.id);
    timers.delete(host);
    const site = local.sites[host];
    if (!site) return;
    last.set(host, Date.now());
    try {
      if (site.leaving) {
        await call('DELETE', `/session?site=${encodeURIComponent(host)}`);
        if (local.sites[host] === site) await drop(host);
        return;
      }
      if (!covers(host)) throw failure('No longer in the hunt’s scope.');
      if (!(await chrome.permissions.contains({ origins: [originOf(site.pattern)] }))) {
        throw failure('Chrome does not allow this site any more. Remove it and switch it on again.');
      }
      const known = await listed(host);
      const names = new Set(known.map((c) => c.name));
      const cookies = [...known.map(wire), ...(session.extra[host] ?? []).filter((c) => !names.has(c.name))];
      const authorizations = Object.fromEntries(Object.entries(session.auth[host] ?? {}).filter(([to]) => covers(to)));
      await call('PUT', '/session', { site: host, cookies, authorizations, user_agent: navigator.userAgent });
      // Only a guess: the site had cookies that scripts cannot read, as a sign-in's are, and has none now.
      const strong = known.filter((c) => c.httpOnly && !NO_SIGN_IN.test(c.name)).length;
      const gone = site.strong > 0 ? strong === 0 : site.cookies > 0 && cookies.length === 0;
      Object.assign(site, {
        cookies: cookies.length,
        strong: gone ? site.strong : strong,
        gone,
        authorization: Object.keys(authorizations).length > 0,
        sent: Date.now(),
        error: '',
        waiting: false,
      });
      session.wait = RETRY;
    } catch (e) {
      Object.assign(site, { error: e.message, waiting: Boolean(e.again) });
      if (e.again) await chrome.alarms.create('retry', { delayInMinutes: session.wait });
    }
    await save();
  }

  // schedule waits for the end of a burst of changes. A site that cannot be sent now waits for
  // the next try, which sends everything.
  function schedule(host) {
    const site = local.sites[host];
    if (!site || site.waiting || site.leaving) return;
    const now = Date.now();
    const { id, since } = timers.get(host) ?? { since: now };
    clearTimeout(id);
    const due = Math.max(Math.min(now + QUIET, since + EVERY), (last.get(host) ?? 0) + EVERY);
    timers.set(host, { since, id: setTimeout(() => send(host), due - now) });
  }

  async function keep(host) {
    const pattern = covers(host);
    if (!pattern) throw failure(`${host} is outside the hunt’s scope.`);
    local.sites[host] = { pattern, cookies: 0, strong: 0, gone: false, authorization: false, sent: 0, error: '' };
    await send(host);
    const site = local.sites[host];
    if (!site?.error || site.waiting) return;
    await drop(host);
    throw failure(site.error);
  }

  async function remove(host) {
    if (!local.sites[host]) return;
    local.sites[host].leaving = true;
    await send(host);
  }

  // drop forgets a site here, with Chrome's permission unless another site needs it.
  async function drop(host) {
    const { pattern } = local.sites[host];
    for (const kept of [local.sites, session.auth, session.extra]) delete kept[host];
    headers.delete(host);
    await save();
    if (Object.values(local.sites).some((s) => s.pattern === pattern)) return;
    await chrome.permissions.remove({ origins: [originOf(pattern)] });
  }

  async function onAlarm({ name }) {
    await ready;
    if (!local.link || !['refresh', 'retry'].includes(name)) return;
    if (name === 'refresh') await refresh().catch(() => {});
    else session.wait = Math.min(session.wait * 2, REREAD);
    const all = Object.entries(local.sites);
    await Promise.all(all.filter(([, site]) => name === 'refresh' || site.waiting).map(([host]) => send(host)));
  }

  async function onCookie({ cookie }) {
    await ready;
    for (const host of Object.keys(local.sites)) if (sentTo(cookie, host)) schedule(host);
  }

  // onRequest notes what only the requests themselves show: the Authorization header, and the
  // cookies of a parent domain that the permission does not cover.
  async function onRequest({ url, type, initiator, requestHeaders = [] }) {
    const header = (name) => requestHeaders.find((h) => h.name.toLowerCase() === name)?.value;
    const authorization = header('authorization');
    const cookie = header('cookie') ?? '';
    await ready;
    const host = hostOf(url);
    if (!covers(host) || isOwn(url)) return;
    const from = hostOf(initiator);
    const site = [from, host].find((h) => local.sites[h]);
    if (site && authorization && authorization.length <= MOST_LETTERS && session.auth[site]?.[host] !== authorization) {
      const others = Object.entries(session.auth[site] ?? {}).filter(([to]) => to !== host);
      session.auth[site] = Object.fromEntries([...others, [host, authorization]].slice(-MOST_HOSTS));
      schedule(site);
      await save();
    }
    // A request from another site may carry only some of the cookies.
    if (!local.sites[host] || (type !== 'main_frame' && from !== host) || headers.get(host) === cookie) return;
    headers.set(host, cookie);
    const extra = hidden(cookie, await listed(host), host);
    if (!local.sites[host] || JSON.stringify(extra) === JSON.stringify(session.extra[host] ?? [])) return;
    session.extra[host] = extra;
    schedule(host);
    await save();
  }

  // snapshot is what the popup shows, without the token.
  const snapshot = () => ({
    server,
    notice: local.notice,
    link: local.link && { name: local.link.name, hunt: local.link.hunt, scope: local.link.scope },
    sites: Object.entries(local.sites).map(([host, site]) => ({ host, ...site })),
  });

  return { ready, call, connect, refresh, disconnect, keep, remove, covers, isOwn, onAlarm, onCookie, onRequest, snapshot };
}
