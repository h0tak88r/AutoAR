// The page behind the link that hunt_runs action=browser_code gives. The code stands after the #,
// which a browser sends to nobody. The page takes it out of the address at once and keeps it in
// its title: that is all of a page that the extension's popup sees without more permissions.
const $ = (id) => document.getElementById(id);
const plain = document.title;
let timer;

function none(why) {
  clearTimeout(timer);
  document.title = plain;
  $('ready').hidden = true;
  $('none').hidden = false;
  $('none').textContent = why;
}

function read() {
  const given = new URLSearchParams(location.hash.slice(1));
  if (location.hash) history.replaceState(null, '', location.pathname);
  const code = (given.get('browser-link') ?? '').trim().toUpperCase();
  if (!/^[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(code)) {
    return none('There is no code here. Open the whole link that you were given, or ask for a new one.');
  }
  const until = new Date(Number(given.get('until')) * 1000);
  const left = until - Date.now();
  if (!(left > 0)) return none('This code has run out. Ask for a new link.');
  const name = (given.get('name') ?? '').replace(/\s+/g, ' ').trim().slice(0, 40) || 'attacker';
  clearTimeout(timer);
  timer = setTimeout(() => none('This code has run out. Ask for a new link.'), Math.min(left, 3_600_000));
  document.title = `${plain} ${code} ${name}`;
  $('code').textContent = code;
  $('name').textContent = name;
  $('until').textContent = until.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  $('ready').hidden = false;
  $('none').hidden = true;
}

read();
addEventListener('hashchange', () => { if (location.hash) read(); }); // the next link, in the same tab
