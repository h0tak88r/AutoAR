// Dashboard start-up makes as few sequential round trips as it can: the stored
// session is checked with /api/auth/me while the public config loads, and the
// full config, stats and identity are then fetched together. Each request to a
// distant server costs a whole round trip, so a waterfall here is felt on
// every page load.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const src = fs.readFileSync(path.resolve(__dirname, '../../internal/api/ui/pages/dashboard-bootstrap.js'), 'utf8');

function deferred() {
  let resolve;
  const promise = new Promise((r) => { resolve = r; });
  return { promise, resolve };
}

// A fake app shell. Every request is recorded; config requests stay pending
// until the test releases them, so "in flight together" is observable.
function harness({ token = 'tok', meStatus = 200, role = 'admin' } = {}) {
  const log = [];
  const pendingConfig = [];
  let stored = token;
  const state = { config: null, loading: {}, error: {} };
  const window = {
    API: '',
    state,
    updateClock() {},
    addEventListener() {},
    localTokenGet: () => stored,
    localTokenClear: () => { stored = null; log.push('token-cleared'); },
    showAuthGate: () => log.push('auth-gate'),
    hideAuthGate() {},
    wireAuthForm() {},
    wireShellOnce() {},
    pathScanId: () => null,
    viewForPath: () => 'overview',
    navigateTo: (v) => log.push('navigate:' + v),
    startMetricsPolling: () => log.push('metrics'),
    loadConfig() {
      const call = state.config ? 'config:full' : 'config:public';
      log.push(call);
      const d = deferred();
      pendingConfig.push(() => {
        state.config = call === 'config:public'
          ? { version: 't', auth_enabled: true, public: true }
          : { version: 't', auth_enabled: true };
        d.resolve();
      });
      return d.promise;
    },
    loadStats: async () => { log.push('stats'); },
    apiFetch: async (p) => { log.push('apiFetch:' + p); return { username: 'u', role }; },
  };
  const fetch = async (url) => {
    log.push('fetch:' + url);
    return { status: meStatus, ok: meStatus === 200, json: async () => ({ username: 'u', role }) };
  };
  const document = { getElementById: () => null };
  vm.runInNewContext(src, { window, document, console, fetch, setInterval: () => 0, location: { pathname: '/' } });
  const flush = () => new Promise((r) => setImmediate(r));
  const releaseConfig = async () => { await flush(); while (pendingConfig.length) pendingConfig.shift()(); await flush(); };
  return { window, state, log, releaseConfig, flush };
}

test('a stored session is checked with /api/auth/me while the public config loads', async () => {
  const h = harness();
  const booting = h.window.DashboardBootstrapPage.boot();
  await h.flush();
  // Both requests are out before the config answers.
  assert.ok(h.log.includes('config:public'));
  assert.ok(h.log.includes('fetch:/api/auth/me'));
  await h.releaseConfig(); // public config
  await h.releaseConfig(); // full config, requested by startDashboard
  await booting;
  assert.ok(!h.log.some((x) => x.includes('/api/dashboard/stats')), 'the stats endpoint is no longer used as the session probe');
  assert.equal(h.log.filter((x) => x === 'stats').length, 1, 'stats load once');
  assert.equal(h.log.filter((x) => x.includes('/api/auth/me')).length, 1, 'the identity is fetched once');
  assert.equal(h.state._me.role, 'admin');
  assert.ok(h.log.includes('metrics'));
  assert.equal(h.state._bootMe, null, 'the prefetched identity is used once and forgotten');
});

test('the full config, stats and identity are requested together after sign-in', async () => {
  const h = harness();
  h.state.config = { version: 't', auth_enabled: true, public: true };
  const starting = h.window.DashboardBootstrapPage.startDashboard();
  await h.flush();
  // The full config is still pending, yet stats and identity are already out.
  assert.ok(h.log.includes('config:full'));
  assert.ok(h.log.includes('stats'));
  assert.ok(h.log.includes('apiFetch:/api/auth/me'));
  await h.releaseConfig();
  await starting;
  assert.ok(h.log.includes('navigate:overview'));
});

test('an expired stored token shows the sign-in form and starts nothing', async () => {
  const h = harness({ meStatus: 401 });
  const booting = h.window.DashboardBootstrapPage.boot();
  await h.releaseConfig();
  await booting;
  assert.ok(h.log.includes('token-cleared'));
  assert.ok(h.log.includes('auth-gate'));
  assert.ok(!h.log.includes('stats'));
  assert.equal(h.state._authAccessToken, null);
});

test('a network error on the session check still starts the dashboard', async () => {
  const h = harness({ meStatus: 0 });
  const booting = h.window.DashboardBootstrapPage.boot();
  await h.releaseConfig();
  await h.releaseConfig();
  await booting;
  assert.ok(!h.log.includes('auth-gate'));
  // Without a prefetched identity it asks again through the normal client.
  assert.ok(h.log.includes('apiFetch:/api/auth/me'));
});

test('signing out forgets a prefetched identity', () => {
  const h = harness();
  h.state._bootMe = { role: 'admin' };
  h.window.DashboardBootstrapPage.clearSessionState(h.state);
  assert.equal(h.state._bootMe, null);
});
