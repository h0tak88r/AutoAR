const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const repoRoot = path.resolve(__dirname, '../..');

// "Clear all" / bulk deletes run as a server job: the click returns at once,
// the page polls progress, locks the buttons and toasts the result. Before,
// one long request died behind the proxy's 504 while the server kept deleting.

function load(opts = {}) {
  const progress = { id: 'scan-delete-progress', textContent: '' };
  const buttons = [{ disabled: false }, { disabled: false }, { disabled: false }];
  const timers = [];
  const calls = { post: [], fetch: [], toasts: [], scans: 0, stats: 0 };
  let jobs = (opts.jobs || []).slice(); // successive GET /api/scans/delete-job answers
  const context = {
    console, Promise, JSON, Number, String, Array,
    setTimeout: (fn) => { timers.push(fn); return timers.length; },
    clearTimeout() {},
    document: {
      getElementById: (id) => (id === 'scan-delete-progress' ? progress : null),
      querySelectorAll: (sel) => (sel === '[data-scan-bulk]' ? buttons : []),
    },
    window: {},
  };
  context.window = {
    state: { scans: { recent_scans: opts.recent || [] } },
    uiConfirm: async () => opts.confirm !== false,
    apiPost: async (p, b) => {
      calls.post.push([p, b]);
      if (opts.postError) throw opts.postError;
      if (opts.post && opts.post[p]) return opts.post[p];
      return { ok: true, started: true, job: { kind: p.endsWith('clear-all') ? 'clear_all' : 'bulk_delete', total: 800, done: 0, running: true } };
    },
    apiFetch: async (p) => {
      calls.fetch.push(p);
      return { job: jobs.length ? jobs.shift() : null };
    },
    apiDelete: async () => ({}),
    showToast: (kind, title, msg) => calls.toasts.push([kind, title, msg]),
    loadScans: () => { calls.scans++; },
    loadStats: () => { calls.stats++; },
  };
  vm.createContext(context);
  const rel = 'internal/api/ui/pages/scan-actions.js';
  vm.runInContext(fs.readFileSync(path.join(repoRoot, rel), 'utf8'), context, { filename: rel });
  const runTimers = async () => {
    while (timers.length) {
      await timers.shift()();
    }
  };
  return { page: context.window.ScanActionsPage, progress, buttons, calls, runTimers };
}

test('Clear all starts a background job, shows progress, locks the buttons, then reports', async () => {
  const { page, progress, buttons, calls, runTimers } = load({
    jobs: [
      { kind: 'clear_all', total: 800, done: 350, running: true },
      { kind: 'clear_all', total: 800, done: 800, deleted: 797, skipped_active: 2, failed: 1, error: 'r2 timeout', running: false },
    ],
  });
  await page.clearAllScans();
  assert.equal(JSON.stringify(calls.post), JSON.stringify([['/api/scans/clear-all', {}]]));
  assert.match(calls.toasts[0][2], /Deleting 800 scan\(s\) in the background/);
  assert.equal(progress.textContent, 'Deleting scans… 0 / 800');
  assert.ok(buttons.every((b) => b.disabled), 'bulk buttons locked while deleting');
  assert.equal(page.isDeleteRunning(), true);

  await page.clearAllScans(); // a second click while it runs does nothing
  assert.equal(calls.post.length, 1);

  await runTimers();
  assert.equal(progress.textContent, '', 'progress cleared when done');
  assert.ok(buttons.every((b) => !b.disabled), 'buttons unlocked');
  const last = calls.toasts.at(-1);
  assert.equal(last[0], 'error', 'a failure is reported as such');
  assert.equal(last[1], 'Clear all done');
  assert.match(last[2], /Removed 797 of 800 scan\(s\)\. 2 skipped \(still active\)\. 1 failed: r2 timeout\./);
  assert.ok(calls.scans >= 1 && calls.stats >= 1, 'list refreshed after the job');
});

test('a cancelled confirm sends nothing', async () => {
  const { page, calls } = load({ confirm: false });
  await page.clearAllScans();
  assert.equal(calls.post.length, 0);
});

test('a 409 follows the delete that is already running', async () => {
  const err = Object.assign(new Error('another scan delete is still running'), { status: 409 });
  const { page, calls, runTimers } = load({ postError: err, jobs: [{ kind: 'bulk_delete', total: 5, done: 5, deleted: 5, running: false }] });
  await page.clearAllScans();
  assert.equal(calls.toasts[0][1], 'Already deleting');
  await runTimers();
  assert.ok(calls.fetch.includes('/api/scans/delete-job'), 'polls the running job');
});

test('Delete no findings and Delete selected go through the same job', async () => {
  const { page, calls } = load({
    recent: [
      { scan_id: 's1', status: 'completed', files_uploaded: 0 },
      { scan_id: 's2', status: 'completed', files_uploaded: 4 },
      { scan_id: 's3', status: 'running', files_uploaded: 0 },
    ],
  });
  await page.deleteScansNoFindings();
  assert.equal(JSON.stringify(calls.post), JSON.stringify([['/api/scans/bulk-delete', { scan_ids: ['s1'] }]]));
});

test('reopening the page picks up a delete that is still running', async () => {
  const { page, progress, calls } = load({ jobs: [{ kind: 'clear_all', total: 10, done: 4, running: true }] });
  await page.resumeDeleteWatch();
  assert.equal(progress.textContent, 'Deleting scans… 4 / 10');
  await page.resumeDeleteWatch(); // later renders only repaint
  assert.equal(calls.fetch.length, 1, 'one status request per page load');
});

test('Run first says what happens now, or why not', async () => {
  const { page, calls } = load({ post: { '/api/scans/s%201/run-first': { message: 'It goes before every other scan that waits' } } });
  await page.runScanFirst('s 1');
  assert.deepEqual([calls.post[0][0], calls.toasts.pop()], ['/api/scans/s%201/run-first', ['success', 'Put first', 'It goes before every other scan that waits']]);
});

test('Pause says whether the scan stopped at once or after its batch', async () => {
  for (const [message, toast] of [['paused', ['success', 'Scan paused', '']], ['pausing: it stops when the batch is done', ['success', 'Pausing', 'It stops after the batch it is running now. Resume goes on from there.']]]) {
    const { page, calls } = load({ post: { '/api/scans/s%201/pause': { message } } });
    await page.pauseScan('s 1');
    assert.deepEqual([calls.post[0][0], calls.toasts.pop()], ['/api/scans/s%201/pause', toast]);
    await page.resumePausedScan('s 1');
    assert.deepEqual([calls.post[1][0], calls.toasts.pop()], ['/api/scans/s%201/resume', ['success', 'The scan goes on', '']]);
  }
});
