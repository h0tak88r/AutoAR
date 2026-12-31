const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const repoRoot = path.resolve(__dirname, '../..');

function load() {
  const els = {};
  for (const id of ['ai-usage-card', 'ai-usage-body', 'ai-usage-meta']) {
    els[id] = { id, innerHTML: '', textContent: '', hidden: true, clientWidth: 900, querySelector: () => null, querySelectorAll: () => [] };
  }
  const context = {
    console, Date, Math, Number, String, Set,
    document: { getElementById: (id) => els[id] || null },
    window: {
      addEventListener() {},
      state: { _me: { role: 'admin' } },
      esc: (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])),
    },
  };
  vm.createContext(context);
  const rel = 'internal/api/ui/pages/ai-usage.js';
  vm.runInContext(fs.readFileSync(path.join(repoRoot, rel), 'utf8'), context, { filename: rel });
  return { win: context.window, els };
}

const day = (d, calls, cost) => ({ day: d, calls, errors: 0, prompt_tokens: calls * 1000, cache_hit_tokens: calls * 400, completion_tokens: calls * 200, cost_usd: cost, unpriced_calls: 0 });
const BASE = {
  provider: { id: 'deepseek', name: 'DeepSeek (official)', model: 'deepseek-flash', configured: true },
  totals: {
    today: { calls: 3, errors: 0, prompt_tokens: 3000, cache_hit_tokens: 1200, completion_tokens: 600, cost_usd: 0.0021, unpriced_calls: 0 },
    '7d': {}, '30d': { calls: 40, errors: 2, prompt_tokens: 40000, cache_hit_tokens: 20000, completion_tokens: 8000, cost_usd: 0.0315, unpriced_calls: 0 },
    all: { calls: 40, errors: 2, prompt_tokens: 40000, cache_hit_tokens: 20000, completion_tokens: 8000, cost_usd: 0.0315, unpriced_calls: 0 },
  },
  daily: [day('2026-10-16', 37, 0.0294), day('2026-10-17', 3, 0.0021)],
  by_feature: [{ key: 'agent', calls: 30, errors: 2, prompt_tokens: 30000, cache_hit_tokens: 15000, completion_tokens: 6000, cost_usd: 0.025 }],
  tracking_since: 1792195200,
  pricing: { source: 'x', checked: '2026-10-17', peak_now: false, now: { cache_hit: 0.003, cache_miss: 0.15, output: 0.6 } },
  quota: { at: 1792195200, parts: [{ name: 'Balance', text: '$9.87 left', note: 'Topped up $9.87, granted $0.00' }] },
};

test('money keeps small amounts visible instead of rounding to $0.00', () => {
  const { win } = load();
  const u = win.AIUsagePage.usd;
  assert.equal(u(0), '$0.00');
  assert.equal(u(0.0021), '$0.0021');
  assert.equal(u(0.315), '$0.315');
  assert.equal(u(12.5), '$12.50');
  assert.equal(win.AIUsagePage.compact(1530000), '1.5M');
});

test('renders tiles, balance, chart and feature breakdown', () => {
  const { win, els } = load();
  win.AIUsagePage.render(BASE);
  const html = els['ai-usage-body'].innerHTML;
  assert.ok(html.includes('$0.0021'), 'today');
  assert.ok(html.includes('$0.0315'), '30 days');
  assert.ok(html.includes('$9.87'), 'live balance');
  assert.ok(html.includes('AutoAR Agent') && html.includes('(2 failed)'));
  assert.equal((html.match(/class="au-col"/g) || []).length, 2, 'one hover column per day');
  assert.ok(html.includes('<details class="au-details"><summary>Daily table'), 'table view exists');
  assert.match(els['ai-usage-meta'].textContent, /off-peak now: \$0\.15 in \/ \$0\.6 out per 1M/);
});

test('what a removed feature has cost counts as Other, not under its old code word', () => {
  const { win, els } = load();
  win.AIUsagePage.render({ ...BASE, by_feature: [{ key: 'hunt-planner', calls: 9, cost_usd: 0.9 }, { key: 'triage', calls: 2, cost_usd: 0.002 }, { key: 'cve-radar', calls: 4, cost_usd: 0.004 }, { key: 'validate', calls: 3, errors: 1, cost_usd: 0.003 }] });
  const rows = [...els['ai-usage-body'].innerHTML.matchAll(/<td>([^<]*)<\/td>\s*<td class="au-num">(\d+)/g)].map((m) => `${m[1]} ${m[2]}`);
  assert.deepEqual(rows.slice(-3), ['AutoAi: planner 9', 'Other 5', 'CVE Radar 4']);
  assert.doesNotMatch(els['ai-usage-body'].innerHTML, /triage|validate/);
});

test('hostile provider/balance/error strings stay inert', () => {
  const { win, els } = load();
  const evil = '<img src=x onerror=alert(1)>';
  win.AIUsagePage.render({
    ...BASE,
    provider: { id: 'deepseek', name: evil, model: evil },
    quota: { parts: [{ name: evil, text: evil, note: evil, out: true }] },
    by_feature: [{ key: evil, calls: 1 }],
  });
  const html = els['ai-usage-body'].innerHTML;
  assert.doesNotMatch(html, /<img/i);
  assert.ok(html.includes('Too low for API calls'), 'unavailable balance is flagged');
  assert.equal(els['ai-usage-meta'].innerHTML, '', 'meta is set via textContent, never innerHTML');

  win.AIUsagePage.render({ ...BASE, quota: { error: evil } });
  assert.doesNotMatch(els['ai-usage-body'].innerHTML, /<img/i);
});

test('the quota tile shows the limit that is nearest, or why there is no number', () => {
  const { win, els } = load();
  const tile = (quota) => {
    win.AIUsagePage.render({ ...BASE, provider: { id: 'x', name: 'Go' }, quota });
    return els['ai-usage-body'].innerHTML.match(/<div class="au-tile [^>]*>\s*<div class="au-tile-label">(?:Go:|Quota)[\s\S]*?<\/div><\/div>/)[0].replace(/<[^>]+>/g, '|').replace(/[|\s]*\|[|\s]*/g, '|');
  };
  const later = Math.floor(Date.now() / 1000) + 30 * 86400;
  assert.match(tile({ parts: [{ name: '5 hours', used: 12.4 }, { name: 'Week', used: 58.6, resets_at: later }] }), /^\|Go: Week\|59% used\|resets \w+ \d+\|$/);
  assert.equal(tile({ parts: [{ name: '5 hours', used: 100, out: true }, { name: 'Week', used: 100 }] }), '|Go: 5 hours|100% used|Used up|');
  assert.equal(tile({ parts: [{ name: 'Balance', text: '$0.00 left', out: true }] }), '|Go: Balance|$0.00|Too low for API calls: top up|');
  assert.equal(tile({ none: true }), '|Quota left|—|Go does not report it|');
  assert.equal(tile({ waiting: true }), '|Quota left|—|Shown after its next answer|');
  assert.equal(tile(undefined), '|Quota left|—|No API key configured|');
});

test('a reset is a time today, a day this week and a date after that', () => {
  const { win } = load();
  const now = new Date(2026, 11, 23, 9, 0), at = (...d) => win.AIUsagePage.resets(new Date(...d).getTime() / 1000, now);
  assert.match(at(2026, 11, 23, 15, 0), /^0?3:00.PM$|^15:00$/);
  assert.match(at(2026, 11, 25, 15, 0), /^Fri/);
  assert.match(at(2027, 0, 3, 15, 0), /^Jan 3$|^3 Jan$/);
});

test('unpriced calls are called out, not silently dropped', () => {
  const { win, els } = load();
  win.AIUsagePage.render({ ...BASE, totals: { ...BASE.totals, '30d': { ...BASE.totals['30d'], unpriced_calls: 4 } } });
  assert.match(els['ai-usage-body'].innerHTML, /4 calls have no list price/);
});

test('members see the card too', async () => {
  const { win, els } = load();
  win.state._me = { role: 'member' };
  win.apiFetch = async () => BASE;
  await win.loadAIUsage();
  assert.equal(els['ai-usage-card'].hidden, false);
  assert.ok(els['ai-usage-body'].innerHTML);
});
