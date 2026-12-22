(() => {
 const PINS_KEY = 'autoar.sidebar.pins';
 const ORDER_KEY = 'autoar.sidebar.order';
 const PIN_SVG = '<svg xmlns="http://www.w3.org/2000/svg" width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><path d="M16 2l-4 4-4-1.5L5.5 7 10 11.5l-5.5 7L6 20l7-5.5L17.5 19 20 16.5 18.5 12.5 22.5 8.5z"/></svg>';
 const PIN_SVG_FILLED = '<svg xmlns="http://www.w3.org/2000/svg" width="12" height="12" viewBox="0 0 24 24" fill="currentColor" stroke="none"><path d="M16 2l-4 4-4-1.5L5.5 7 10 11.5l-5.5 7L6 20l7-5.5L17.5 19 20 16.5 18.5 12.5 22.5 8.5z"/></svg>';

 function loadPins() {
  try { return JSON.parse(localStorage.getItem(PINS_KEY) || '[]'); } catch { return []; }
 }
 function savePins(pins) {
  try { localStorage.setItem(PINS_KEY, JSON.stringify(pins)); } catch { /* ignore */ }
 }
 function loadOrder() {
  try { return JSON.parse(localStorage.getItem(ORDER_KEY) || '{}'); } catch { return {}; }
 }
 function saveOrder(order) {
  try { localStorage.setItem(ORDER_KEY, JSON.stringify(order)); } catch { /* ignore */ }
 }

 function isPinned(id) { return loadPins().includes(id); }

 function togglePin(id) {
  const pins = loadPins();
  const idx = pins.indexOf(id);
  if (idx >= 0) pins.splice(idx, 1);
  else pins.push(id);
  savePins(pins);
  renderPinned();
  updatePinButtons();
 }

 function addPinButton(navItem) {
  if (navItem.querySelector('.nav-pin-btn')) return;
  if (navItem.classList.contains('nav-group-head')) return;
  const id = navItem.id;
  if (!id) return;
  const btn = document.createElement('button');
  btn.className = 'nav-pin-btn' + (isPinned(id) ? ' pinned' : '');
  btn.setAttribute('aria-label', 'Pin to top');
  btn.title = 'Pin to top';
  btn.innerHTML = isPinned(id) ? PIN_SVG_FILLED : PIN_SVG;
  btn.addEventListener('click', (e) => {
   e.stopPropagation();
   togglePin(id);
  });
  navItem.appendChild(btn);
 }

 function updatePinButtons() {
  document.querySelectorAll('.sidebar-nav .nav-pin-btn').forEach((btn) => {
   const item = btn.closest('.nav-item');
   if (!item) return;
   const pinned = isPinned(item.id);
   btn.classList.toggle('pinned', pinned);
   btn.innerHTML = pinned ? PIN_SVG_FILLED : PIN_SVG;
  });
 }

 function renderPinned() {
  const container = document.getElementById('nav-pinned');
  if (!container) return;
  const pins = loadPins();

  // Remove old cloned pin items (keep the label).
  container.querySelectorAll('.nav-item').forEach((el) => el.remove());

  // An item the menu hides (Hunt Runs while the hunt engine is on) keeps its pin
  // but is not shown.
  const shown = pins.map((id) => document.getElementById(id)).filter((el) => el && el.style.display !== 'none');
  if (!shown.length) {
   container.classList.remove('has-pins');
   return;
  }
  container.classList.add('has-pins');

  shown.forEach((original) => {
   const id = original.id;
   const clone = original.cloneNode(true);
   clone.id = id + '-pin';
   clone.classList.remove('active');
   clone.removeAttribute('tabindex');
   // Remove pin button from clone.
   const pinBtn = clone.querySelector('.nav-pin-btn');
   if (pinBtn) pinBtn.remove();
   // Add an unpin button instead.
   const unpinBtn = document.createElement('button');
   unpinBtn.className = 'nav-pin-btn pinned';
   unpinBtn.setAttribute('aria-label', 'Unpin');
   unpinBtn.title = 'Unpin';
   unpinBtn.innerHTML = PIN_SVG_FILLED;
   unpinBtn.addEventListener('click', (e) => {
    e.stopPropagation();
    togglePin(id);
   });
   clone.appendChild(unpinBtn);
   // Wire click to navigate.
   const href = original.dataset.href;
   if (href) {
    clone.addEventListener('click', () => { window.location.href = href; });
   } else {
    clone.addEventListener('click', () => {
     const viewName = id.replace(/^nav-/, '');
     if (typeof window.navigateTo === 'function') window.navigateTo(viewName);
    });
   }
   clone.setAttribute('tabindex', '0');
   clone.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); clone.click(); }
   });
   container.appendChild(clone);
  });
 }

 // Drag-reorder within a nav-section (admin only).
 let dragSrc = null;
 function enableDragReorder(section) {
  const items = section.querySelectorAll(':scope > .nav-item:not(.nav-group-head), :scope > .nav-group');
  items.forEach((item) => {
   item.setAttribute('draggable', 'true');
   item.addEventListener('dragstart', (e) => {
    dragSrc = item;
    item.classList.add('dragging');
    e.dataTransfer.effectAllowed = 'move';
    e.dataTransfer.setData('text/plain', item.id || '');
   });
   item.addEventListener('dragend', () => {
    item.classList.remove('dragging');
    section.querySelectorAll('.drag-over').forEach((el) => el.classList.remove('drag-over'));
    dragSrc = null;
    persistOrder(section);
   });
   item.addEventListener('dragover', (e) => {
    e.preventDefault();
    e.dataTransfer.dropEffect = 'move';
    if (item !== dragSrc) item.classList.add('drag-over');
   });
   item.addEventListener('dragleave', () => { item.classList.remove('drag-over'); });
   item.addEventListener('drop', (e) => {
    e.preventDefault();
    item.classList.remove('drag-over');
    if (dragSrc && dragSrc !== item && dragSrc.parentNode === item.parentNode) {
     const parent = item.parentNode;
     const children = Array.from(parent.children);
     const fromIdx = children.indexOf(dragSrc);
     const toIdx = children.indexOf(item);
     if (fromIdx < toIdx) parent.insertBefore(dragSrc, item.nextSibling);
     else parent.insertBefore(dragSrc, item);
    }
   });
  });
 }

 function persistOrder(section) {
  const sectionId = section.closest('.nav-section')?.querySelector('.nav-section-label')?.textContent?.trim() || 'unknown';
  const ids = [];
  section.querySelectorAll(':scope > .nav-item, :scope > .nav-group').forEach((el) => {
   const id = el.id || el.querySelector('.nav-group-head')?.id;
   if (id) ids.push(id);
  });
  const order = loadOrder();
  order[sectionId] = ids;
  saveOrder(order);
 }

 function restoreOrder() {
  const order = loadOrder();
  Object.entries(order).forEach(([sectionLabel, ids]) => {
   const label = Array.from(document.querySelectorAll('.nav-section-label')).find((el) => el.textContent.trim() === sectionLabel);
   if (!label) return;
   const section = label.parentElement;
   if (!section) return;
   // Items added after the order was saved stay behind the one they follow.
   const added = Array.from(section.querySelectorAll(':scope > .nav-item, :scope > .nav-group'))
    .filter((el) => !ids.includes(el.id) && !ids.includes(el.querySelector('.nav-group-head')?.id))
    .map((el) => [el, el.previousElementSibling]);
   ids.forEach((id) => {
    const el = document.getElementById(id) || section.querySelector(`#${CSS.escape(id)}`);
    if (el) {
     const movable = el.closest('.nav-group') || el;
     if (movable.parentNode === section) section.appendChild(movable);
    }
   });
   added.forEach(([el, prev]) => { if (prev && !prev.classList.contains('nav-section-label')) prev.after(el); });
  });
 }

 // Wire the Hunt Runs external link (data-href items).
 function wireExternalLinks() {
  document.querySelectorAll('.nav-item[data-href]').forEach((el) => {
   if (el.dataset.wiredHref) return;
   el.dataset.wiredHref = '1';
   el.setAttribute('tabindex', '0');
   el.setAttribute('role', 'link');
   const go = () => { window.location.href = el.dataset.href; };
   el.addEventListener('click', go);
   el.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); go(); }
   });
  });
 }

 function init() {
  const isAdmin = typeof window.isAdminUser === 'function' ? window.isAdminUser() : true;

  wireExternalLinks();

  if (isAdmin) {
   // Add pin buttons to all nav items.
   document.querySelectorAll('.sidebar-nav .nav-item:not(.nav-group-head)').forEach(addPinButton);
   renderPinned();

   // Enable drag reorder on each section.
   document.querySelectorAll('.nav-section').forEach((section) => {
    enableDragReorder(section);
   });
   restoreOrder();
  }
 }

 window.SidebarCustomize = { init, renderPinned, togglePin, isPinned };
})();
