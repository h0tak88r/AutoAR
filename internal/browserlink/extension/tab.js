// here is the tab the popup stands on, with its address and title. Chrome shows an extension these
// only from the click on its icon until the page goes to another site, and not where the person
// keeps extensions off a site. Then the list of the debugger, which records the tab, has it.
export async function here(chrome) {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab || tab.url) return tab;
  const pages = await chrome.debugger.getTargets().catch(() => []);
  const page = pages.find((p) => p.type === 'page' && p.tabId === tab.id);
  return { ...tab, url: page?.url, title: page?.title };
}

// offered is the code that AutoAR's own page /browser-link holds in its title for this browser
// (page/page.js). A page of any other site offers nothing, whatever its title says.
export function offered(tab, server) {
  try {
    const { origin, pathname } = new URL(tab.url);
    if (origin !== new URL(server).origin || pathname !== '/browser-link') return null;
  } catch {
    return null;
  }
  const found = /^AutoAR Browser Link ([A-Z0-9]{4}-[A-Z0-9]{4}) (.{1,40})$/u.exec(tab.title ?? '');
  return found && { code: found[1], name: found[2] };
}
