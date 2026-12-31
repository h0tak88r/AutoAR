// Chrome keeps every debugger away from a page that holds a frame of another extension, and a
// password manager puts one at each sign-in. emptyFrames makes those frames empty in one tab, and
// the ones that come later too. The frames themselves stay: the other extension would put a new
// one in the place of one that is gone. It needs Chrome's permission for the site.

export async function emptyFrames(chrome, tabId) {
  await chrome.scripting.executeScript({ target: { tabId, allFrames: true }, injectImmediately: true, func: empty });
}

// empty runs in the page, in the extension's own world.
function empty() {
  globalThis.autoarEmpty ??= (() => {
    const roots = new Set(); // of the page and of its parts, also the closed ones
    let most; // an extension that fills its frame again and again wins in the end
    const look = (el) => {
      const root = el instanceof HTMLElement && chrome.dom.openOrClosedShadowRoot(el); // it throws at an SVG
      if (root) watch(root);
      if (el.localName !== 'iframe' || !el.src.startsWith('chrome-extension:') || most <= 0) return;
      most -= 1;
      el.src = 'about:blank';
    };
    const all = (root) => root.querySelectorAll('*').forEach(look);
    const watch = (root) => {
      if (roots.has(root)) return;
      roots.add(root);
      new MutationObserver((changes) => {
        for (const { type, target, addedNodes } of changes) {
          if (type === 'attributes') look(target);
          for (const el of addedNodes) {
            if (el.nodeType !== Node.ELEMENT_NODE) continue;
            look(el);
            all(el);
          }
        }
      }).observe(root, { childList: true, subtree: true, attributes: true, attributeFilter: ['src'] });
      all(root);
    };
    return () => {
      most = 200;
      watch(document);
      roots.forEach(all);
    };
  })();
  globalThis.autoarEmpty();
}
