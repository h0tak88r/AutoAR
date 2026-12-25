// What one page's script takes from another has to be there. FindingsPage.LABELS went in a
// rebuild, and every program with a finding stayed on "Loading…" from then on.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const ui = path.resolve(__dirname, '../../internal/api/ui');
const scripts = Object.fromEntries(['', 'pages'].flatMap((dir) => fs.readdirSync(path.join(ui, dir)).filter((f) => f.endsWith('.js'))
  .map((f) => [path.join(dir, f), fs.readFileSync(path.join(ui, dir, f), 'utf8')])));
const line = (text, i) => text.slice(0, i).split('\n').length;

// keysAt are the keys of the object literal whose brace is at i; '...' stands for a spread.
function keysAt(text, i) {
  const keys = [];
  let depth = 0;
  let quote = '';
  let start = i + 1;
  const key = (end) => {
    const part = text.slice(start, end).replace(/\/\/[^\n]*/g, '').replace(/\/\*[\s\S]*?\*\//g, '').trim();
    const name = part.match(/^(?:(?:async|get|set)\s+)?['"]?([A-Za-z_$][\w$]*)/);
    if (part.startsWith('...')) keys.push('...');
    else if (name) keys.push(name[1]);
  };
  for (let j = i; j < text.length; j++) {
    const c = text[j];
    if (quote) {
      if (c === '\\') j++;
      else if (c === quote) quote = '';
    } else if (c === '/' && text[j + 1] === '/') {
      while (j < text.length && text[j] !== '\n') j++;
    } else if (`'"\``.includes(c)) {
      quote = c;
    } else if ('{[('.includes(c)) {
      depth++;
    } else if ('}])'.includes(c)) {
      if (--depth === 0) { key(j); break; }
    } else if (c === ',' && depth === 1) {
      key(j);
      start = j + 1;
    }
  }
  return keys;
}

// missing are the uses of window.<Page>.<member> that nothing makes.
function missing(all) {
  const made = {};
  const add = (page, names) => { made[page] = new Set([...(made[page] || []), ...names]); };
  for (const text of Object.values(all)) {
    for (const m of text.matchAll(/window\.([A-Z]\w+)\s*=\s*(?:Object\.\w+\([^{]*)?\{/g)) add(m[1], keysAt(text, m.index + m[0].length - 1));
    for (const m of text.matchAll(/window\.([A-Z]\w+)\.(\w+)\s*=[^=]/g)) add(m[1], [m[2]]);
  }
  const bad = [];
  const use = (file, at, page, member) => { if (made[page] && !made[page].has(member) && !made[page].has('...')) bad.push(`${file}:${at} window.${page}.${member}`); };
  for (const [file, text] of Object.entries(all)) {
    for (const m of text.matchAll(/window\.([A-Z]\w+)\??\.(\w+)/g)) use(file, line(text, m.index), m[1], m[2]);
    for (const m of text.matchAll(/\{([^{}]*)\}\s*=\s*window\.([A-Z]\w+)\s*;/g)) {
      for (const name of m[1].split(',').map((n) => n.trim().split(/[\s:=]/)[0]).filter(Boolean)) use(file, line(text, m.index), m[2], name);
    }
    for (const m of text.matchAll(/callPageMethod\('(\w+)',\s*'(\w+)'/g)) use(file, line(text, m.index), m[1], m[2]);
  }
  return bad;
}

test('no page uses something of another page that is not there', () => {
  assert.deepEqual(missing(scripts), []);
  assert.deepEqual(missing({ 'a.js': 'window.APage = { load, ...more() };\nwindow.BPage = { draw() {}, LABELS: { x: 1 } };', 'b.js': '\nwindow.BPage?.LABELS[x]; window.BPage.gone(); window.APage.any();\nconst { draw, lost } = window.BPage;' }),
    ['b.js:2 window.BPage.gone', 'b.js:3 window.BPage.lost'], 'and the check finds one');
});

test('every script the shell loads is there', () => {
  const html = fs.readFileSync(path.join(ui, 'index.html'), 'utf8');
  const files = [...html.matchAll(/<(?:script|link)[^>]*?(?:src|href)="\/ui\/([\w./-]+\.(?:js|css))/g)].map((m) => m[1]);
  assert.ok(files.length > 20, `${files.length} files`);
  for (const f of files) assert.ok(fs.existsSync(path.join(ui, f)), f);
});

test('no block of a stylesheet stays open and takes the rules after it with it', () => {
  for (const f of fs.readdirSync(ui).filter((n) => n.endsWith('.css'))) {
    const css = fs.readFileSync(path.join(ui, f), 'utf8').replace(/\/\*[\s\S]*?\*\//g, (c) => c.replace(/[^\n]/g, '')).replace(/"[^"\n]*"|'[^'\n]*'/g, '""');
    const open = [];
    for (let i = 0; i < css.length; i++) {
      if (css[i] === '{') open.push(line(css, i));
      else if (css[i] === '}') assert.notEqual(open.pop(), undefined, `${f}:${line(css, i)} closes nothing`);
    }
    assert.deepEqual(open, [], `${f}: open at the end`);
  }
});
