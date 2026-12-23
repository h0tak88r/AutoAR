// The order of the menu: every entry can be dragged to any place, and this browser remembers it.
(() => {
  const ORDER_KEY = 'autoar.sidebar.order';
  // Up to 7.4 the menu had groups with an order each, and entries pinned above them.
  const PINS_KEY = 'autoar.sidebar.pins';
  // Entries that are now a part of another one.
  const MOVED = { 'nav-programs': 'nav-assets', 'nav-targets': 'nav-assets', 'nav-announcements': 'nav-assets', 'nav-keyhacks': 'nav-securitylab', 'nav-report-templates': 'nav-settings', 'nav-group-mobile': 'nav-mobile', 'nav-coverage': 'nav-engagements', 'nav-tasks': 'nav-engagements' };

  function read(key) {
    try { return JSON.parse(localStorage.getItem(key)); } catch { return null; }
  }
  function write(order) {
    try { localStorage.setItem(ORDER_KEY, JSON.stringify(order)); } catch { /* the menu keeps it until the next load */ }
  }

  // merge returns the entries of the page in the saved order. One that the order does not
  // know comes behind the entry it follows in the page.
  function merge(page, saved) {
    const out = [...new Set(saved.map((id) => (page.includes(id) ? id : MOVED[id])))].filter((id) => page.includes(id));
    page.forEach((id, i) => {
      if (!out.includes(id)) out.splice(i ? out.indexOf(page[i - 1]) + 1 : 0, 0, id);
    });
    return out;
  }

  // fromGroups makes one order of what 7.4 saved: the pinned entries first, then the others,
  // those of a group in the order they had there.
  function fromGroups(page, groups, pins) {
    const known = (ids) => [...new Set(ids.map((id) => MOVED[id] || id))].filter((id) => page.includes(id));
    const out = [...page];
    for (const group of Object.values(groups)) {
      const ids = known(group);
      const places = ids.map((id) => out.indexOf(id)).sort((a, b) => a - b);
      ids.forEach((id, i) => { out[places[i]] = id; });
    }
    const first = known(pins);
    return [...first, ...out.filter((id) => !first.includes(id))];
  }

  function restore(nav) {
    const page = Array.from(nav.children, (el) => el.id);
    const saved = read(ORDER_KEY);
    let order;
    if (Array.isArray(saved)) order = merge(page, saved);
    else {
      const pins = read(PINS_KEY) || [];
      if (!saved && !pins.length) return;
      order = fromGroups(page, saved || {}, pins);
      write(order);
    }
    order.forEach((id) => nav.appendChild(document.getElementById(id)));
  }

  function wire(nav) {
    let moving = null;
    // Hunt is dragged by its head: its pages below open with a click.
    for (const el of nav.children) (el.querySelector('.nav-group-head') || el).setAttribute('draggable', 'true');

    // place returns the entry under the pointer and whether the dragged one goes behind it.
    const place = (e) => {
      const el = Array.from(nav.children).find((entry) => entry.contains(e.target));
      if (!el) return [nav.lastElementChild, true];
      const { top, height } = el.getBoundingClientRect();
      return [el, e.clientY > top + height / 2];
    };
    const unmark = () => nav.querySelectorAll('.drop-before, .drop-after').forEach((el) => el.classList.remove('drop-before', 'drop-after'));

    nav.addEventListener('dragstart', (e) => {
      moving = Array.from(nav.children).find((entry) => entry.contains(e.target));
      moving.classList.add('dragging');
      e.dataTransfer.effectAllowed = 'move';
      e.dataTransfer.setData('text/plain', moving.dataset.label || '');
    });
    nav.addEventListener('dragover', (e) => {
      if (!moving) return; // a file or a text from elsewhere
      e.preventDefault();
      e.dataTransfer.dropEffect = 'move';
      const scroller = nav.parentElement;
      const { top, bottom } = scroller.getBoundingClientRect();
      if (e.clientY < top + 36) scroller.scrollTop -= 10;
      if (e.clientY > bottom - 36) scroller.scrollTop += 10;
      const [el, behind] = place(e);
      unmark();
      if (el !== moving) el.classList.add(behind ? 'drop-after' : 'drop-before');
    });
    nav.addEventListener('dragleave', (e) => { if (!nav.contains(e.relatedTarget)) unmark(); });
    nav.addEventListener('drop', (e) => {
      if (!moving) return;
      e.preventDefault();
      const [el, behind] = place(e);
      if (el === moving) return;
      if (behind) el.after(moving); else el.before(moving);
      write(Array.from(nav.children, (entry) => entry.id));
    });
    nav.addEventListener('dragend', () => {
      unmark();
      moving?.classList.remove('dragging');
      moving = null;
    });
  }

  function init() {
    const nav = document.getElementById('nav-list');
    if (!nav || nav.dataset.wired) return;
    nav.dataset.wired = '1';
    restore(nav);
    wire(nav);
  }

  window.SidebarCustomize = { init };
})();
