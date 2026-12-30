// An agent that works in this browser cannot reach an extension's popup. The switch in the popup
// lets it use AutoAR's own page /browser-link instead: bridge.js runs there, and nowhere else.
// Chrome's question for the sites comes with the switch, once for all, because only a person can
// answer it. Without the switch no page can say anything to the extension.

import { hostOf } from './scope.js';

export const EVERYWHERE = '*://*/*';
const PAGE = '/browser-link';
const BRIDGE = { id: 'bridge', js: ['bridge.js'], runAt: 'document_start' };

export function createAgents(chrome, link) {
  let wanted = false;

  // Chrome forgets the script with every update of the extension.
  const ready = (async () => {
    ({ agents: wanted } = await chrome.storage.local.get({ agents: false }));
    await link.ready;
    await match();
  })();

  const on = async () => wanted && chrome.permissions.contains({ origins: [EVERYWHERE] });
  const page = () => link.snapshot().server + PAGE;

  async function match() {
    const has = (await chrome.scripting.getRegisteredContentScripts({ ids: [BRIDGE.id] })).length > 0;
    const should = await on();
    if (should && !has) await chrome.scripting.registerContentScripts([{ ...BRIDGE, matches: [page()] }]);
    if (!should && has) await chrome.scripting.unregisterContentScripts({ ids: [BRIDGE.id] });
  }

  async function set(to) {
    await ready;
    wanted = to;
    await chrome.storage.local.set({ agents: to });
    await match();
    if (!to) return;
    // The page may be open already.
    const tabs = (await chrome.tabs.query({})).filter((tab) => isPage(tab.url));
    await Promise.all(tabs.map((tab) => chrome.scripting.executeScript({ target: { tabId: tab.id }, files: BRIDGE.js }).catch(() => {})));
  }

  function isPage(url) {
    return link.isOwn(url) && new URL(url).pathname === PAGE;
  }

  // speaks tells whether a message comes from that page while the switch is on.
  async function speaks({ tab, frameId, url }) {
    await ready;
    return Boolean(tab) && frameId === 0 && isPage(url) && on();
  }

  // tabs are the open ones that belong to the hunt, which are all that the page gets to see.
  async function tabs() {
    const open = await chrome.tabs.query({});
    return open
      .filter(({ url }) => link.covers(hostOf(url)) && !link.isOwn(url))
      .map(({ id, url, title }) => ({ id, host: hostOf(url), title: title || new URL(url).pathname }));
  }

  return { ready, on, set, speaks, tabs };
}
