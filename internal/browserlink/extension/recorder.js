// Records the requests and answers of one tab through Chrome's debugger and hands them on in
// batches. What waits is in memory only: a browser that restarts drops it.

import { hostOf } from './scope.js';

const BATCH = 10;
const MAX_WAITING = 200;
const MAX_BODY = 256 * 1024; // in UTF-16 units, not bytes; the server cuts at 256 KiB
const MAX_TRACKED = 500; // unfinished requests kept in memory
const LINGER = 3_000; // a batch that does not fill up
const AGAIN = 10_000; // while AutoAR cannot be reached
const LATE = 1_000; // for headers that come after the end of their request
const UNREAD = 5_000; // Chrome tells the end of an answer only when the page has read it, and many pages do not
const SKIP_MIME = ['image/', 'font/', 'audio/', 'video/', 'application/octet-stream'];

const cut = (s) => (s.length <= MAX_BODY ? s : `${s.slice(0, MAX_BODY)}\n... [truncated by extension]`);

// flat makes the headers fit for AutoAR: no pseudo headers of HTTP/2, and repeated ones, which
// Chrome joins with a line break, joined with a comma.
const flat = (headers = {}) =>
  Object.fromEntries(
    Object.entries(headers)
      .filter(([name]) => !name.startsWith(':'))
      .map(([name, value]) => [name, String(value ?? '').replaceAll('\n', ', ')]),
  );
const lower = (headers) => Object.fromEntries(Object.entries(flat(headers)).map(([k, v]) => [k.toLowerCase(), v]));

// post sends a batch, takes says whether an address may be sent at all.
export function createRecorder(chrome, { post, takes, onChange }) {
  let rec = { tabId: null, host: '', ingested: 0, skipped: 0, failed: 0, error: '' };
  let queue = [];
  let timer;
  let sending = null; // the batches on their way
  let away = false; // AutoAR did not answer; the timer tries again
  const requests = new Map(); // requestId -> { hops, sent, received }
  const bodies = new Set(); // answers that are being read

  // A worker that Chrome stopped goes on with the tab.
  const ready = chrome.storage.session.get({ rec }).then((kept) => {
    rec = kept.rec;
    onChange();
  });
  const save = async () => {
    onChange();
    await chrome.storage.session.set({ rec });
  };

  async function start(tabId, url) {
    await ready;
    if (rec.tabId !== null) return;
    try {
      await chrome.debugger.attach({ tabId }, '1.3');
      await chrome.debugger.sendCommand({ tabId }, 'Network.enable', {});
    } catch (e) {
      throw new Error(`Chrome does not let this tab be recorded: ${e.message}`);
    }
    requests.clear();
    queue = [];
    away = false;
    rec = { tabId, host: hostOf(url), ingested: 0, skipped: 0, failed: 0, error: '' };
    await save();
  }

  // stop lets go of the tab once the bodies are read, and then sends what waits, also the
  // answers that have not ended.
  async function stop() {
    await ready;
    const { tabId } = rec;
    if (tabId === null) return;
    rec.tabId = null;
    await save();
    for (const [id, r] of requests) finish(tabId, id, r);
    await Promise.all(bodies);
    for (const [id, r] of requests) settle(id, r, true);
    requests.clear();
    await chrome.debugger.detach({ tabId }).catch(() => {}); // the tab may be closed
    await sending;
    await flush();
  }

  // end stops at once and drops what waits: there is nobody to send it to.
  function end() {
    queue = [];
    void stop();
  }

  // flush sends all that waits, also what comes while it is at it.
  function flush() {
    clearTimeout(timer);
    sending ??= Promise.resolve().then(sendAll);
    return sending;
  }

  async function sendAll() {
    away = false;
    while (queue.length && !away) {
      const batch = queue.splice(0, BATCH);
      try {
        const out = await post(batch);
        rec.ingested += out.ingested ?? 0;
        rec.skipped += out.skipped ?? 0;
        rec.failed += out.failed ?? 0;
        rec.error = '';
      } catch (e) {
        rec.error = e.message;
        away = Boolean(e.again);
        if (away) queue = [...batch, ...queue].slice(0, MAX_WAITING);
        else rec.failed += batch.length;
      }
    }
    sending = null;
    if (away) timer = setTimeout(flush, AGAIN);
    await save();
  }

  // A redirect keeps its requestId, so a request holds its hops in order.
  function request(id) {
    if (!requests.has(id)) {
      if (requests.size >= MAX_TRACKED) requests.delete(requests.keys().next().value);
      requests.set(id, { hops: [], sent: [], received: [] });
    }
    return requests.get(id);
  }

  // settle queues the hops that are complete. The headers as they were on the wire, with Cookie
  // and Set-Cookie, come in events of their own, before or after the others: the first of them
  // belong to the first hop that went over the wire.
  function settle(id, r, late) {
    while (r.hops[0]?.done) {
      const [hop] = r.hops;
      if (hop.wire && !late && !(r.sent.length && r.received.length)) {
        clearTimeout(r.timer);
        r.timer = setTimeout(() => settle(id, r, true), LATE);
        break;
      }
      r.hops.shift();
      const sent = hop.wire ? r.sent.shift() : undefined;
      const received = hop.wire ? r.received.shift() : undefined;
      if (!hop.url || !takes(hop.url) || (away && queue.length >= MAX_WAITING)) continue;
      queue.push({
        method: hop.method,
        url: hop.url,
        status: hop.response.status || 0,
        requestHeaders: flat(sent ?? hop.headers),
        requestBody: hop.postData,
        responseHeaders: { ...lower(hop.response.headers), ...lower(received) },
        responseBody: hop.body ?? '',
      });
    }
    if (!r.hops.length) requests.delete(id);
    if (!queue.length || away) return;
    clearTimeout(timer);
    if (queue.length >= BATCH) void flush();
    else timer = setTimeout(flush, LINGER);
  }

  async function read(tabId, requestId, hop) {
    const headers = lower(hop.response.headers);
    const mime = (headers['content-type'] ?? hop.response.mimeType ?? '').toLowerCase();
    if (!takes(hop.url) || SKIP_MIME.some((p) => mime.startsWith(p))) return '';
    try {
      const { body = '', base64Encoded } = await chrome.debugger.sendCommand({ tabId }, 'Network.getResponseBody', { requestId });
      return base64Encoded ? '' : cut(body);
    } catch {
      return ''; // Chrome has dropped it already: the pair is worth keeping without it
    }
  }

  // finish takes the last answer of a request as it is now.
  function finish(tabId, id, r) {
    clearTimeout(r.unread);
    const hop = r.hops.at(-1);
    if (!hop?.response || hop.ended) return;
    hop.ended = true;
    const reading = read(tabId, id, hop).then((body) => {
      Object.assign(hop, { body, done: true });
      settle(id, r);
      bodies.delete(reading);
    });
    bodies.add(reading);
  }

  function finishLater(tabId, id, r) {
    clearTimeout(r.unread);
    r.unread = setTimeout(() => finish(tabId, id, r), UNREAD);
  }

  async function onEvent({ tabId }, method, params) {
    await ready;
    if (rec.tabId === null || tabId !== rec.tabId) return;
    const id = params.requestId;
    switch (method) {
      case 'Network.requestWillBeSent': {
        const r = request(id);
        if (params.redirectResponse) {
          // The hop before this one is over; a redirect has no body to read. When the recording
          // began in the middle of it, only its headers have to be passed over.
          if (!r.hops.length) r.hops.push({});
          Object.assign(r.hops.at(-1), { response: params.redirectResponse, wire: params.redirectHasExtraInfo, done: true });
        }
        const { url, headers, postData = '' } = params.request;
        r.hops.push({ method: params.request.method, url, headers, postData: cut(postData) });
        settle(id, r);
        return;
      }
      case 'Network.requestWillBeSentExtraInfo':
      case 'Network.responseReceivedExtraInfo': {
        const r = request(id);
        (method === 'Network.responseReceivedExtraInfo' ? r.received : r.sent).push(params.headers);
        if (r.hops.length) settle(id, r);
        return;
      }
      case 'Network.responseReceived': {
        const r = requests.get(id);
        const hop = r?.hops.at(-1);
        if (!hop) return;
        Object.assign(hop, { response: params.response, wire: params.hasExtraInfo });
        finishLater(tabId, id, r);
        return;
      }
      case 'Network.dataReceived': {
        const r = requests.get(id);
        if (r?.unread) finishLater(tabId, id, r);
        return;
      }
      case 'Network.loadingFailed': // also of an answer that arrived, when the page goes elsewhere
      case 'Network.loadingFinished': {
        const r = requests.get(id);
        if (r?.hops.at(-1)?.response) finish(tabId, id, r);
        else requests.delete(id);
      }
    }
  }

  // The person closed the tab, or Chrome's bar that says it is being recorded.
  async function onDetach({ tabId }) {
    await ready;
    if (tabId === rec.tabId) await stop();
  }

  return { ready, start, stop, end, onEvent, onDetach, snapshot: () => rec };
}
