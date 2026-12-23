// press asks Chrome for the permission in the person's click, which is the only time Chrome
// allows it, and then has the worker do what the click was for. The worker hears of it first:
// Chrome's question can close the popup, and the worker then goes on alone.
export async function press(chrome, action, origins) {
  void chrome.runtime.sendMessage({ type: 'plan', action, origins });
  const granted = await chrome.permissions.request({ origins }).catch(() => false);
  await chrome.runtime.sendMessage({ type: granted ? 'go' : 'refuse', action, origins });
}
