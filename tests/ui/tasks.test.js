// Tasks board: card and note rendering is escaped, notes link URLs and
// finding ids, filters and stats count what the board shows, and the view is
// wired as a Workspace page open to members.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const uiDir = path.resolve(__dirname, '../../internal/api/ui');
const read = (rel) => fs.readFileSync(path.join(uiDir, rel), 'utf8');

function loadTasks() {
  const window = {};
  const document = { getElementById: () => null };
  const ctx = { window, document, console, setTimeout, clearTimeout, URL };
  vm.runInNewContext(read('pages/html-escape.js'), ctx);
  window.esc = window.HtmlEscapePage.esc;
  vm.runInNewContext(read('pages/tasks.js'), ctx);
  return window.TasksPage;
}

const base = {
  id: 'a1', name: 'Acme', platform: 'h1', status: 'in_progress', priority: 'normal', program_url: 'https://hackerone.com/acme/',
  tags: [], checklist: [{ id: '1', text: 'x', done: true }, { id: '2', text: 'y', done: false }], checklist_done: 1,
  finding_ids: [], findings: [], entries: [], notes: 0, reportable: 0,
};

test('notes link http(s) URLs and #finding ids, and nothing else', () => {
  const { noteHTML } = loadTasks();
  const html = noteHTML('see https://x.test/a?b=1&c="2" and #42, not&#39; javascript:alert(1) <img src=x onerror=alert(1)>');
  assert.match(html, /<a href="https:\/\/x\.test\/a\?b=1&amp;c=" target="_blank" rel="noopener noreferrer">/);
  assert.match(html, /<a href="\/findings\?id=42">#42<\/a>/);
  assert.doesNotMatch(html, /<img/);
  assert.doesNotMatch(html, /href="javascript/);
  assert.equal((html.match(/<a /g) || []).length, 2);
  assert.match(noteHTML('(#7)'), /\(<a href="\/findings\?id=7">#7<\/a>\)/);
  assert.equal(noteHTML('issue#9'), 'issue#9');
});

test('a card escapes everything it shows and carries its badges', () => {
  const { cardHTML } = loadTasks();
  const html = cardHTML({
    ...base, name: '<script>x</script>', tags: ['"><b>', 'api'], finding_ids: [1, 2], reportable: 1, notes: 3,
    overdue: true, stale: true, due_date: '2026-01-02', priority: 'high',
  });
  assert.doesNotMatch(html, /<script>|<b>/);
  assert.match(html, /data-id="a1"/);
  assert.match(html, /tk-prio-high/);
  assert.match(html, /Overdue/);
  assert.match(html, /Stale/);
  assert.match(html, /1 reportable/);
  assert.match(html, /hackerone\.com\/acme</);
  assert.match(html, /width:50%/);
  const quiet = cardHTML(base);
  assert.doesNotMatch(quiet, /Overdue|Stale|tk-prio">/);
});

test('search matches name, URL, tags and platform label; the platform filter narrows', () => {
  const { filterTasks } = loadTasks();
  const tasks = [
    { ...base, id: '1', name: 'Acme', platform: 'h1', tags: ['web'] },
    { ...base, id: '2', name: 'Globex', platform: 'ywh', program_url: 'https://yeswehack.com/programs/globex', tags: ['mobile'] },
  ];
  const ids = (list) => list.map((t) => t.id).join(',');
  assert.equal(ids(filterTasks(tasks, '', 'all')), '1,2');
  assert.equal(ids(filterTasks(tasks, 'MOBILE', 'all')), '2');
  assert.equal(ids(filterTasks(tasks, 'yeswehack', 'all')), '2');
  assert.equal(ids(filterTasks(tasks, 'hackerone', 'all')), '1');
  assert.equal(ids(filterTasks(tasks, '', 'ywh')), '2');
});

test('stats count statuses, findings, reportable, overdue and stale', () => {
  const { statsOf } = loadTasks();
  const s = statsOf([
    { ...base, status: 'in_progress', finding_ids: [1, 2], reportable: 1, stale: true },
    { ...base, status: 'done', finding_ids: [3] },
    { ...base, status: 'not_started', overdue: true },
  ]);
  assert.equal(s.by.in_progress, 1);
  assert.equal(s.by.done, 1);
  assert.equal(s.by.on_hold, 0);
  assert.equal(s.findings, 3);
  assert.equal(s.reportable, 1);
  assert.equal(s.overdue, 1);
  assert.equal(s.stale, 1);
});

test('catalog platforms map onto engagement platforms', () => {
  const { mapPlatform } = loadTasks();
  assert.equal(mapPlatform('HackerOne'), 'h1');
  assert.equal(mapPlatform('bc'), 'bc');
  assert.equal(mapPlatform('immunefi'), 'other');
});

test('Tasks is a member-visible Workspace page with its own route', () => {
  const html = read('index.html');
  const workspace = html.slice(html.indexOf('id="nav-section-workspace"'), html.indexOf('id="nav-group-system"'));
  assert.match(workspace, /id="nav-tasks"/);
  assert.match(html, /<div class="view" id="view-tasks">/);
  assert.match(html, /<script defer src="\/ui\/pages\/tasks\.js"><\/script>/);
  assert.match(read('pages/app-config-state.js'), /'tasks'/);
  assert.match(read('pages/router-core.js'), /tasks: '\/tasks'/);
  assert.match(read('pages/polling.js'), /case 'tasks': window\.loadTasksPage\(\)/);
  assert.doesNotMatch(read('pages/dashboard-bootstrap.js'), /MEMBER_HIDDEN_VIEWS = \[[^\]]*'tasks'[^\]]*\]/);
});

test('the agent hand-off line carries the task id and the MCP calls', () => {
  const { agentPrompt } = loadTasks();
  const line = agentPrompt({ id: '0123456789abcdef', name: 'Desktop targets' });
  assert.match(line, /^ASM task 0123456789abcdef \("Desktop targets"\)/);
  assert.match(line, /tasks action=get id=0123456789abcdef/);
  assert.match(line, /action=note/);
  assert.match(line, /action=check/);
  assert.match(line, /action=link/);
});

test('the drawer offers Copy ID and Copy for agent', () => {
  const src = read('pages/tasks.js');
  assert.match(src, /data-tk="copy-id"/);
  assert.match(src, /data-tk="copy-prompt"/);
  assert.match(src, /a === 'copy-id' \? t\.id : agentPrompt\(t\)/);
  assert.match(read('pages/ui-helpers.js'), /\bcopy: '<rect/);
});

test('plain tasks and engagements: kind filter, legacy cards, task chip', () => {
  const { filterTasks, cardHTML, kindOf } = loadTasks();
  const tasks = [
    { ...base, id: '1', name: 'Acme', platform: 'h1' }, // before kinds: an engagement
    { ...base, id: '2', name: 'Renew VPS', kind: 'task', platform: 'other' },
    { ...base, id: '3', name: 'Globex', kind: 'engagement', platform: 'ywh' },
  ];
  const ids = (list) => list.map((t) => t.id).join(',');
  assert.equal(kindOf(tasks[0]), 'engagement');
  assert.equal(ids(filterTasks(tasks, '', 'all', 'task')), '2');
  assert.equal(ids(filterTasks(tasks, '', 'all', 'engagement')), '1,3');
  assert.equal(ids(filterTasks(tasks, '', 'all', 'all')), '1,2,3');
  assert.equal(ids(filterTasks(tasks, '', 'all')), '1,2,3');
  assert.match(cardHTML(tasks[1]), /tk-kind-task">Task</);
  assert.doesNotMatch(cardHTML(tasks[1]), /tk-plat-other/);
  assert.match(cardHTML(tasks[0]), /tk-plat-h1/);
});

test('everyone gets the card and note Delete', () => {
  const src = read('pages/tasks.js');
  assert.match(src, /<button type="button" class="btn btn-ghost tk-danger" data-tk="delete">/);
  assert.match(src, /<button type="button" class="tk-icon-btn" data-tk-del-note=/);
  assert.doesNotMatch(src, /isAdmin\(\)/);
});

test('the table sorts by a column and edits status, priority and due in place', () => {
  const T = loadTasks();
  const a = { ...base, id: 'a', name: 'Beta', status: 'done', priority: 'low', due_date: '2026-03-01', updated_at: '2026-01-01T00:00:00Z' };
  const b = { ...base, id: 'b', name: 'alpha', status: 'in_progress', priority: 'high', due_date: '', updated_at: '2026-02-01T00:00:00Z' };
  const c = { ...base, id: 'c', name: 'Gamma', status: 'not_started', priority: 'normal', due_date: '2026-01-15', updated_at: '2026-03-01T00:00:00Z' };
  const ids = (list) => list.map((t) => t.id).join('');
  assert.equal(ids(T.sortTasks([a, b, c], { key: 'name', dir: 'asc' })), 'bac');
  assert.equal(ids(T.sortTasks([a, b, c], { key: 'status', dir: 'asc' })), 'bca');
  assert.equal(ids(T.sortTasks([a, b, c], { key: 'priority', dir: 'asc' })), 'bca');
  assert.equal(ids(T.sortTasks([a, b, c], { key: 'due', dir: 'asc' })), 'cab');
  assert.equal(ids(T.sortTasks([a, b, c])), 'cba');
  const html = T.tableHTML([{ ...a, name: '<img src=x onerror=alert(1)>', tags: ['"><b>'] }]);
  assert.doesNotMatch(html, /<img|<b>/);
  assert.match(html, /data-tk-field="status" data-id="a"/);
  assert.match(html, /data-tk-field="priority" data-id="a"/);
  assert.match(html, /type="date"[^>]*data-tk-field="due_date"[^>]*value="2026-03-01"/);
  assert.match(html, /data-tk="open" data-id="a"/);
  assert.match(html, /eg-namecell/);
  assert.equal(T.VIEWS.map((v) => v.id).join(','), 'active,all,board');
});

test('the drawer works steps as a table: status, priority, who, note, drag', () => {
  const T = loadTasks();
  const html = T.stepsHTML({ ...base, checklist: [
    { id: 's1', text: 'Map <script>', done: false, status: 'blocked', priority: 'high', who: 'claude', note: 'needs "2nd" org' },
    { id: 's2', text: 'Done one', done: true },
  ] });
  assert.doesNotMatch(html, /<script>/);
  assert.match(html, /draggable="true" data-item="s1"/);
  for (const f of ['text', 'status', 'priority', 'who', 'note']) assert.match(html, new RegExp(`data-tk-step="${f}" data-item="s1"`));
  assert.match(html, /data-s="blocked"/);
  assert.match(html, /data-s="done"/);
  assert.match(html, /needs &quot;2nd&quot; org/);
  assert.match(T.stepsHTML({ ...base, checklist: [] }), /No steps yet/);
  const src = read('pages/tasks.js');
  assert.match(src, /\/api\/engagements\/step\/update/);
  assert.match(src, /\/api\/engagements\/step\/move/);
  const css = read('styles.css');
  assert.match(css, /\.tk-drawer \{[^}]*width: min\(780px, 100%\)/);
  assert.match(css, /\.tk-tbl /);
});

test('a link in a step note opens from the row, and only http(s) links do', () => {
  const T = loadTasks();
  assert.equal(T.noteLink('low severity · https://github.com/example/a.yaml'), 'https://github.com/example/a.yaml');
  assert.equal(T.noteLink('PoC: https://example.com/x).'), 'https://example.com/x');
  assert.equal(T.noteLink('javascript:alert(1)'), '');
  assert.equal(T.noteLink(''), '');
  const html = T.stepsHTML({ ...base, checklist: [
    { id: 's1', text: 'CVE-2026-1 · Acme [LOW]', note: 'low severity · https://example.com/a?b=1&c="2"' },
    { id: 's2', text: 'No link', note: 'just text' },
  ] });
  assert.match(html, /class="tk-note-link" href="https:\/\/example\.com\/a\?b=1&amp;c=" target="_blank" rel="noopener noreferrer"/);
  assert.equal((html.match(/tk-note-link/g) || []).length, 1);
  assert.match(read('styles.css'), /\.tk-note-link \{/);
});
