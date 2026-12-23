// Security Lab: small tools for testing, one page with a tab each. Keyhacks is drawn here
// (pages/keyhacks.js); the others are one page of their own (/ui/securitylab/) in a frame,
// which is loaded when the first of them opens. /securitylab/<tool> is the address of a tab.
(() => {
  const TOOLS = {
    keyhacks: 'Keyhacks', jwt: 'JWT Analyzer', regex: 'Regex Workbench', depconf: 'Dependency Confusion',
    ssrf: 'SSRF Payloads', xss: 'XSS Cheat Sheet', dorks: 'Recon Dorks', takeover: 'Takeover Reference',
  };
  const byId = (id) => document.getElementById(id);

  // toolAt reads the tool out of the address; /keyhacks was a page of its own.
  function toolAt() {
    const [, name] = /^(?:\/ui)?\/(?:securitylab\/)?(\w+)\/?$/.exec(location.pathname) || [];
    return Object.hasOwn(TOOLS, name) ? name : '';
  }

  function show(tool, same) {
    const path = `/securitylab/${tool}`;
    if (location.pathname !== path) history[same ? 'replaceState' : 'pushState'](null, '', path);
    localStorage.setItem('sl.tool', tool);
    for (const el of byId('sl-tabs').children) {
      const on = el.dataset.sl === tool;
      el.classList.toggle('on', on);
      el.setAttribute('aria-selected', on);
      el.tabIndex = on ? 0 : -1;
      if (on) el.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    }
    byId('sl-keyhacks').hidden = tool !== 'keyhacks';
    byId('securitylab-frame').hidden = tool === 'keyhacks';
    if (tool === 'keyhacks') window.loadKeyhacks(byId('keyhacks-search').value.trim());
    else openFrame(tool);
  }

  function openFrame(tool) {
    const frame = byId('securitylab-frame');
    window.setAuditorTokenCookies(window.state._authAccessToken || window.localTokenGet()); // the frame signs in with it
    if (frame.getAttribute('src')) frame.contentWindow.postMessage({ type: 'securitylab-tab', tab: tool }, location.origin);
    frame.dataset.tool = tool;
    if (!frame.getAttribute('src')) frame.src = `/ui/securitylab/#${tool}`;
  }

  function onKey(e) {
    const names = Object.keys(TOOLS);
    const at = names.indexOf(e.target.dataset.sl);
    const to = { ArrowRight: at + 1, ArrowLeft: at - 1, Home: 0, End: -1 }[e.key];
    if (to === undefined) return;
    e.preventDefault();
    const name = names.at(to % names.length);
    show(name, true);
    byId(`sl-tab-${name}`).focus();
  }

  function wire() {
    const strip = byId('sl-tabs');
    if (strip.dataset.wired) return;
    strip.dataset.wired = '1';
    strip.innerHTML = Object.entries(TOOLS).map(([tool, name]) => `<button type="button" class="eg-vtab" role="tab" id="sl-tab-${tool}" data-sl="${tool}" aria-controls="${tool === 'keyhacks' ? 'sl-keyhacks' : 'securitylab-frame'}">${name}</button>`).join('');
    strip.addEventListener('click', (e) => {
      const el = e.target.closest('[data-sl]');
      if (el) show(el.dataset.sl);
    });
    strip.addEventListener('keydown', onKey);
    // A tool chosen while the frame was still loading: it only read the first one.
    const frame = byId('securitylab-frame');
    frame.addEventListener('load', () => { if (frame.dataset.tool) frame.contentWindow.postMessage({ type: 'securitylab-tab', tab: frame.dataset.tool }, location.origin); });
    let typing;
    byId('keyhacks-search').addEventListener('input', (e) => {
      clearTimeout(typing);
      typing = setTimeout(() => window.loadKeyhacks(e.target.value.trim()), 300);
    });
  }

  function load() {
    wire();
    const last = localStorage.getItem('sl.tool');
    show(toolAt() || (Object.hasOwn(TOOLS, last) ? last : 'keyhacks'), true);
  }

  window.SecurityLabPage = { load };
})();
