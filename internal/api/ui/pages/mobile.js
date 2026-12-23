// Mobile: the APK, IPA and ADB auditors, one page with a tab each. An auditor is a page of its
// own in a frame, which is loaded when its tab first opens and keeps its work while another
// tab or page is open. /mobile/<tool> is the address of a tab.
(() => {
  const TOOLS = {
    apk: ['APK Auditor', '/ui/apkauditor/?mode=android'],
    ipa: ['IPA Auditor', '/ui/ipaauditor/?mode=ios'],
    adb: ['ADB Auditor', '/ui/adbauditor/?mode=adb'],
  };
  const NAMES = Object.keys(TOOLS);
  const byId = (id) => document.getElementById(id);

  function show(tool, same) {
    const path = `/mobile/${tool}`;
    if (location.pathname !== path) history[same ? 'replaceState' : 'pushState'](null, '', path);
    localStorage.setItem('mb.tool', tool);
    window.setAuditorTokenCookies(window.state._authAccessToken || window.localTokenGet()); // the ADB auditor signs in with it
    for (const name of NAMES) {
      const on = name === tool;
      const tab = byId(`mb-tab-${name}`);
      tab.classList.toggle('on', on);
      tab.setAttribute('aria-selected', on);
      tab.tabIndex = on ? 0 : -1;
      const frame = byId(`${name}auditor-frame`);
      frame.hidden = !on;
      if (on && !frame.getAttribute('src')) {
        // The theme goes in the address, so the frame is not dark before it can be told. Told
        // again once loaded: a frame that reloads itself still carries the address of its start.
        frame.addEventListener('load', () => window.tellFrameTheme(frame));
        frame.src = `${TOOLS[name][1]}&theme=${window.currentTheme()}`;
      }
    }
  }

  function wire() {
    const strip = byId('mb-tabs');
    if (strip.dataset.wired) return;
    strip.dataset.wired = '1';
    strip.innerHTML = NAMES.map((name) => `<button type="button" class="eg-vtab" role="tab" id="mb-tab-${name}" data-mb="${name}" aria-controls="${name}auditor-frame">${TOOLS[name][0]}</button>`).join('');
    strip.addEventListener('click', (e) => {
      const el = e.target.closest('[data-mb]');
      if (el) show(el.dataset.mb);
    });
    strip.addEventListener('keydown', (e) => {
      const at = NAMES.indexOf(e.target.dataset.mb);
      const to = { ArrowRight: at + 1, ArrowLeft: at - 1, Home: 0, End: -1 }[e.key];
      if (to === undefined) return;
      e.preventDefault();
      const name = NAMES.at(to % NAMES.length);
      show(name, true);
      byId(`mb-tab-${name}`).focus();
    });
  }

  function load() {
    wire();
    const known = (name) => (NAMES.includes(name) ? name : '');
    const [, tool] = /^(?:\/ui)?\/mobile\/(\w+)\/?$/.exec(location.pathname) || [];
    show(known(tool) || known(localStorage.getItem('mb.tool')) || 'apk', true);
  }

  window.MobilePage = { load };
})();
