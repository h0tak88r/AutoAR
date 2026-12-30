// Carries the words of AutoAR's page /browser-link to the extension and its answers back. Chrome
// runs it there alone, and only while the person lets agents use the extension (agents.js).
globalThis.autoarBridge ??= (() => {
  addEventListener('message', async ({ source, origin, data }) => {
    if (source !== window || origin !== location.origin || data?.to !== 'extension') return;
    // Without an answer the extension was updated or removed, or its switch is off.
    const state = await Promise.resolve().then(() => chrome.runtime.sendMessage(data.ask)).catch(() => null);
    postMessage({ to: 'page', n: data.n, state: state ?? null }, origin);
  });
  postMessage({ to: 'page', hello: true }, location.origin);
  return true;
})();
