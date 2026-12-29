// here is the tab the popup stands on, with its address. Chrome shows an extension the address
// only from the click on its icon until the page goes to another site, and not where the person
// keeps extensions off a site. Then the list of the debugger, which records the tab, has it.
export async function here(chrome) {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab || tab.url) return tab;
  const pages = await chrome.debugger.getTargets().catch(() => []);
  return { ...tab, url: pages.find((p) => p.type === 'page' && p.tabId === tab.id)?.url };
}
