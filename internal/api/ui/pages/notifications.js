// In-app notification bell (platform notifications). Polls /api/notifications,
// shows an unread badge, lists recent items, and deep-links reminders to their
// finding. Admin-only (the API is admin-gated); the bell hides for others.
(function () {
  let pollTimer = null;

  function isAdmin() {
    const me = window.state && window.state._me;
    return !me || me.role === 'admin';
  }
  function esc(s) { return window.esc ? window.esc(s) : String(s == null ? '' : s); }
  function rel(unix) {
    const s = Math.max(0, Math.floor(Date.now() / 1000 - (Number(unix) || 0)));
    if (s < 60) return 'just now';
    if (s < 3600) return Math.floor(s / 60) + 'm ago';
    if (s < 86400) return Math.floor(s / 3600) + 'h ago';
    if (s < 7 * 86400) return Math.floor(s / 86400) + 'd ago';
    try { return new Date(Number(unix) * 1000).toLocaleDateString(undefined, { month: 'short', day: 'numeric' }); } catch (_) { return ''; }
  }

  function renderList(list) {
    const el = document.getElementById('notif-list');
    if (!el) return;
    if (!list.length) { el.innerHTML = '<div class="notif-empty">No notifications</div>'; return; }
    el.innerHTML = list.map((n) =>
      `<button type="button" class="notif-item${n.read_at ? '' : ' unread'}" data-id="${Number(n.id) || 0}" data-link="${esc(n.link || '')}">
        <div class="notif-item-title">${esc(n.title)}</div>
        ${n.body ? `<div class="notif-item-body">${esc(n.body)}</div>` : ''}
        <div class="notif-item-time">${esc(rel(n.created_at))}</div>
      </button>`).join('');
  }

  async function refresh() {
    if (!isAdmin()) return;
    let data;
    try { data = await window.apiFetch('/api/notifications?limit=50'); } catch (_) { return; }
    const wrap = document.getElementById('notif-wrap');
    if (wrap) wrap.style.display = '';
    const unread = Number(data.unread) || 0;
    const badge = document.getElementById('notif-badge');
    if (badge) { badge.hidden = unread === 0; badge.textContent = unread > 99 ? '99+' : String(unread); }
    renderList(Array.isArray(data.notifications) ? data.notifications : []);
  }

  async function markRead(id) { try { if (id) await window.apiPost('/api/notifications/read', { id }); } catch (_) { /* ignore */ } }
  async function markAllRead() { try { await window.apiPost('/api/notifications/read', { all: true }); await refresh(); } catch (_) { /* ignore */ } }

  function openLink(link) {
    const m = /\/findings\?id=(\d+)/.exec(link || '');
    if (m && window.navigateTo && window.FindingsPage && window.FindingsPage.openDetail) {
      window.navigateTo('findings');
      setTimeout(() => window.FindingsPage.openDetail(m[1]), 120);
      return;
    }
    const pm = /\/programs\?platform=([^&]+)&handle=([^&]+)/.exec(link || '');
    if (pm && window.navigateTo && window.ProgramsPage && window.ProgramsPage.openByHandle) {
      window.navigateTo('programs');
      setTimeout(() => window.ProgramsPage.openByHandle(decodeURIComponent(pm[1]), decodeURIComponent(pm[2])), 150);
      return;
    }
    // An absolute link is the program's page on its platform (hackerone.com,
    // yeswehack.com) — credential notifications point there. New tab so the
    // dashboard stays put behind it.
    if (/^https?:\/\//i.test(link || '')) {
      try { window.open(link, '_blank', 'noopener,noreferrer'); } catch (_) { /* ignore */ }
      return;
    }
    // Legacy: notifications queued before v5.1.0 linked to /credentials, a tab
    // retired in v4.88.0 and merged into Programs. Land on the merged view
    // filtered to the claimed sets rather than on a dead page.
    if (/^\/credentials\b/.test(link || '') && window.navigateTo) {
      window.navigateTo('programs');
      setTimeout(() => {
        const sel = document.getElementById('programs-creds-filter');
        if (sel) { sel.value = 'claimed'; sel.dispatchEvent(new Event('change', { bubbles: true })); }
        else if (window.ProgramsPage && window.ProgramsPage.setCredsFilter) window.ProgramsPage.setCredsFilter('claimed');
      }, 150);
      return;
    }
    if (link) { try { window.location.href = link; } catch (_) { /* ignore */ } }
  }

  function wire() {
    const bell = document.getElementById('notif-bell');
    const panel = document.getElementById('notif-panel');
    if (!bell || !panel || bell.dataset.wired) return;
    bell.dataset.wired = '1';
    bell.addEventListener('click', (e) => { e.stopPropagation(); const show = panel.hidden; panel.hidden = !show; if (show) refresh(); });
    document.addEventListener('click', (e) => { if (!panel.hidden && !e.target.closest('#notif-wrap')) panel.hidden = true; });
    const readall = document.getElementById('notif-readall');
    if (readall) readall.addEventListener('click', (e) => { e.stopPropagation(); markAllRead(); });
    const list = document.getElementById('notif-list');
    if (list) list.addEventListener('click', async (e) => {
      const it = e.target.closest('.notif-item');
      if (!it) return;
      await markRead(Number(it.dataset.id) || 0);
      panel.hidden = true;
      openLink(it.dataset.link);
      refresh();
    });
  }

  function init() {
    const wrap = document.getElementById('notif-wrap');
    if (!isAdmin()) { if (wrap) wrap.style.display = 'none'; if (pollTimer) { clearInterval(pollTimer); pollTimer = null; } return; }
    wire();
    refresh();
    if (pollTimer) clearInterval(pollTimer);
    pollTimer = setInterval(refresh, 60000);
  }

  window.NotificationsPage = { init, refresh };
})();
