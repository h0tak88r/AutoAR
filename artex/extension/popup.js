const $ = (id) => document.getElementById(id);

async function refreshState() {
  const st = await chrome.runtime.sendMessage({ type: "getState" });
  const lines = [];
  lines.push(st.capturing
    ? `● Recording tab ${st.tabId}`
    : "○ Not recording");
  lines.push(`ingested: ${st.ingested} · queued: ${st.queued} · failed: ${st.failed}`);
  $("status").textContent = lines.join("\n");
  $("error").textContent = st.lastError || "";
}

const save = () => chrome.storage.local.set({
  serverUrl: $("serverUrl").value.trim(),
  token: $("token").value.trim(),
});

// Chrome closes this window when its reader goes back to the page for the second value.
$("serverUrl").addEventListener("input", save);
$("token").addEventListener("input", save);

$("save").addEventListener("click", async () => {
  await save();
  $("save").textContent = "Saved ✓";
  setTimeout(() => ($("save").textContent = "Save settings"), 1200);
});

$("start").addEventListener("click", async () => {
  await chrome.runtime.sendMessage({ type: "start" });
  refreshState();
});

$("stop").addEventListener("click", async () => {
  await chrome.runtime.sendMessage({ type: "stop" });
  refreshState();
});

$("flush").addEventListener("click", async () => {
  await chrome.runtime.sendMessage({ type: "flushNow" });
  refreshState();
});

(async () => {
  const { serverUrl = "", token = "" } = await chrome.storage.local.get(["serverUrl", "token"]);
  $("serverUrl").value = serverUrl;
  $("token").value = token;
  refreshState();
  setInterval(refreshState, 1500);
})();
