// Scope autopilot: new in-scope assets of the platforms → AI-planned scans → AI review of
// the results on Discord. An action of the Programs tab. Program names, assets and insights
// come from platforms and the model: everything is escaped, and data-* values are
// whitelisted before they reach CSS.
(() => {
  const esc = (v) => window.esc(v);
  const num = (n) => Number(n) || 0;
  // The scheme and a last slash go, so that what tells assets apart fits the column; the full value is in the tooltip.
  const assetName = (a) => String(a ?? '').replace(/^https?:\/\//i, '').replace(/\/+$/, '') || '—';
  const STATUS = { planned: 'queued', launched: 'scanning', finished: 'reviewing', reviewed: 'reviewed', failed: 'failed', skipped: 'skipped' };
  const PLATFORMS = { h1: 'HackerOne', bc: 'Bugcrowd', ywh: 'YesWeHack', it: 'Intigriti', cantina: 'Cantina' };
  let box = null; // the body of the dialog
  let data = null;
  const unfolded = new Set(); // the events whose insights are shown

  function ago(ts) {
    if (!ts) return '—';
    const d = Date.now() / 1000 - ts;
    if (d < 3600) return `${Math.max(1, Math.round(d / 60))}m`;
    return d < 86400 ? `${Math.round(d / 3600)}h` : `${Math.round(d / 86400)}d`;
  }

  // groupEvents folds runs into one row per event: an asset of one update.
  function groupEvents(runs) {
    const by = new Map();
    for (const r of runs || []) {
      const key = r.event_id || String(r.id);
      if (!by.has(key)) by.set(key, []);
      by.get(key).push(r);
    }
    return [...by].map(([key, rs]) => [key, rs.sort((a, b) => num(a.id) - num(b.id))]);
  }

  function eventRow([key, rs]) {
    const [r0] = rs;
    // The reason of a run goes into the tooltip: as the text of the chip it would be a sentence.
    const scans = rs.map((r) => {
      const st = STATUS[r.status] ? r.status : '';
      return `<span class="ap-scan" data-ap="${st}" title="${esc(r.reason || '')}${r.error ? ` — ${esc(r.error)}` : ''}">${r.scan_type ? `${esc(r.scan_type)} · ` : ''}${STATUS[st] || '—'}</span>`;
    }).join(' ');
    const insight = (rs.find((r) => r.insight) || {}).insight || '';
    const findings = Math.max(0, ...rs.map((r) => num(r.findings)));
    const open = unfolded.has(key);
    return `<tr>
      <td>${ago(r0.created_at)}</td>
      <td><b>${esc(r0.program_name || r0.handle)}</b><small>${esc(PLATFORMS[r0.platform] || r0.platform)}${r0.offers_bounty ? ', pays bounties' : ''}</small></td>
      <td class="ap-asset" title="${esc(r0.asset)}">${esc(assetName(r0.asset))}</td>
      <td><div class="ap-scans">${scans}</div><small>planned by ${r0.planned_by === 'ai' ? 'AI' : 'rules'}</small></td>
      <td>${findings || '—'}</td>
      <td>${insight ? `<button type="button" class="tri-link" data-ap-open="${esc(key)}" aria-expanded="${open}">${open ? 'Hide' : 'Insights'}</button>` : ''}</td>
    </tr>${insight && open ? `<tr class="ap-insight"><td></td><td colspan="5"><pre>${esc(insight)}</pre></td></tr>` : ''}`;
  }

  function draw() {
    const cfg = data.config || {};
    const events = groupEvents(data.runs).slice(0, 25);
    const from = (cfg.platforms || []).map((p) => PLATFORMS[p] || p).join(', ');
    box.innerHTML = `<div class="ap-head"><button type="button" class="tri-chip fx-toggle" data-state="${cfg.enabled ? 'ok' : 'warn'}" data-ap-toggle aria-pressed="${!!cfg.enabled}"><span class="dot"></span>${cfg.enabled ? 'On' : 'Off'}</button>
        <span>New assets on ${esc(from || '—')} get ${data.ai ? 'AI-planned' : 'rule-planned'} scans; what they found is told on Discord. ${num(data.launched_today)} of ${num(cfg.daily_max)} scans today, ${num(cfg.max_assets_per_update)} assets an update at most${cfg.bounty_only ? ', bounty programs only' : ''}.</span></div>
      ${events.length ? `<table class="table ap-table"><colgroup><col class="apc-when"><col class="apc-prog"><col class="apc-asset"><col class="apc-scans"><col class="apc-find"><col class="apc-ins"></colgroup><thead><tr><th>When</th><th>Program</th><th>New asset</th><th>Scans</th><th>Findings</th><th></th></tr></thead><tbody>${events.map(eventRow).join('')}</tbody></table>`
    : '<p class="fx-muted">No new assets since it started.</p>'}`;
  }

  async function load() {
    try {
      data = await window.apiFetch('/api/scope-autopilot?limit=150');
      draw();
    } catch (e) { box.innerHTML = `<p>It could not be read: ${esc(e.message)}</p>`; }
  }

  async function toggle(button) {
    const on = !data.config.enabled;
    button.disabled = true;
    try {
      await window.apiPost('/api/scope-autopilot/config', { enabled: on });
      window.showToast('success', `Scope autopilot ${on ? 'on' : 'off'}`, on ? 'New in-scope assets get AI-planned scans.' : 'Scope updates are still announced; nothing is scanned automatically.');
      await load();
    } catch (e) {
      window.showToast('error', 'Not saved', e.message || String(e));
      button.disabled = false;
    }
  }

  function open() {
    box = window.AssetsPage.dialog('Scope autopilot');
    box.innerHTML = '<p class="fx-muted">Loading…</p>';
    box.addEventListener('click', (e) => {
      const on = e.target.closest('[data-ap-toggle]');
      const more = e.target.closest('[data-ap-open]');
      if (on) toggle(on);
      if (!more) return;
      const key = more.dataset.apOpen;
      if (!unfolded.delete(key)) unfolded.add(key);
      draw();
    });
    return load();
  }

  window.ScopeAutopilot = { open };
})();
