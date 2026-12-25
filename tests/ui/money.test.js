const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const repoRoot = path.resolve(__dirname, '../..');

// money.js is a self-contained IIFE that only touches the DOM when the page is
// rendered, so it loads under a bare context; its pure helpers are exported on
// window.MoneyPage.
function load() {
  const context = { console, Intl, document: {}, window: {} };
  vm.createContext(context);
  const rel = 'internal/api/ui/pages/money.js';
  vm.runInContext(fs.readFileSync(path.join(repoRoot, rel), 'utf8'), context, { filename: rel });
  return context.window.MoneyPage;
}

const {
  parseThndrInput, holdingsToText, holdingsMeta, fxRate, toUsd, monthlyBountySeries, yearlyBountySeries,
  monthlyIncomeExpense, incomeBySource, expenseCategory, expenseByCategory, incomeStats,
  filterTransactions, importEndpointFor, normalize, niceStep, accountState,
  renderHeader, renderNetWorth, renderMonth, renderAccounts, renderIncomeExpenseChart, renderHoldings, renderTransactions,
  platformKeyOf, platformDisplayOf, txKind,
} = load();

// tx builds a normalised ledger row the way money.js' normalize() does.
const tx = (o) => ({
  typeLower: String(o.type || '').toLowerCase(),
  platform: o.platform || '',
  account: o.account || '',
  entry: o.entry || '',
  notes: o.notes || '',
  status: o.status || '',
  amount: o.amount || 0,
  currency: o.currency || 'USD',
  ts: new Date(`${o.date}T00:00:00`),
});
const pad = (n) => String(n).padStart(2, '0');
// monthShift returns the YYYY-MM key of the month `months` away from today.
const monthShift = (months) => {
  const d = new Date();
  const s = new Date(d.getFullYear(), d.getMonth() + months, 5);
  return `${s.getFullYear()}-${pad(s.getMonth() + 1)}`;
};

// Array.from builds a host-realm array: arrays made inside the vm context have a
// different prototype and fail assert.deepEqual on identity alone.
const rows = (parsed) => Array.from(parsed.holdings, (h) => `${h.ticker}:${h.shares}:${h.value}:${h.pnl_pct}`);
const rejects = (input, pattern) => assert.throws(() => parseThndrInput(input), (e) => pattern.test(e.message));

test('whitespace rows: TICKER SHARES VALUE PNL%', () => {
  assert.deepEqual(rows(parseThndrInput('COMI 600 38760 12.5\nHRHO 1200 19752 -3.2')),
    ['COMI:600:38760:12.5', 'HRHO:1200:19752:-3.2']);
  assert.deepEqual(rows(parseThndrInput('COMI 600 38760')), ['COMI:600:38760:0'], 'P&L % is optional');
});

test('the Notion shorthand, all positions on one comma-separated line', () => {
  const parsed = parseThndrInput('COMI 600sh@38760, HRHO 1200@19752, ABUK 300@10836, SWDY 400@9120, '
    + 'PHDC 100@7220, ESRS 100@6340, CCAP 200@3692, ISPH 300@1776');
  assert.equal(parsed.holdings.length, 8);
  assert.equal(parsed.holdings.reduce((sum, h) => sum + h.value, 0), 97496);
  assert.deepEqual(rows(parsed).slice(0, 2), ['COMI:600:38760:0', 'HRHO:1200:19752:0']);
});

test('shorthand variants: spacing, "shares", thousands separators, trailing P&L', () => {
  assert.deepEqual(rows(parseThndrInput('COMI 600 sh @ 38760 +12.5%')), ['COMI:600:38760:12.5']);
  assert.deepEqual(rows(parseThndrInput('abuk 300shares@10,836 8')), ['ABUK:300:10836:8']);
  assert.deepEqual(rows(parseThndrInput('COMI 600sh@38760 25, HRHO 1200@19752 -5')),
    ['COMI:600:38760:25', 'HRHO:1200:19752:-5']);
});

test('CSV / TSV / pipe / semicolon separators', () => {
  for (const line of ['COMI,600,38760,12.5', 'COMI, 600, 38760, 12.5', 'COMI\t600\t38760\t12.5',
    'COMI | 600 | 38760 | 12.5', 'COMI;600;38760;12.5']) {
    assert.deepEqual(rows(parseThndrInput(line)), ['COMI:600:38760:12.5'], line);
  }
  // A 3-digit CSV field is a value, not a thousands group.
  assert.deepEqual(rows(parseThndrInput('XYZ,100,500,5')), ['XYZ:100:500:5']);
});

test('markdown tables, header rows, comments, EGP suffix and CRLF are tolerated', () => {
  const table = '| Ticker | Shares | Value | PnL |\n|---|---|---|---|\n| COMI | 600 | 38,760 | 12.5% |\n| HRHO | 1200 | 19752 | -3.2% |';
  assert.deepEqual(rows(parseThndrInput(table)), ['COMI:600:38760:12.5', 'HRHO:1200:19752:-3.2']);
  assert.deepEqual(rows(parseThndrInput('Ticker Shares Value PnL\r\n\r\n# my stocks\r\n// note\r\nCOMI 600 38,760 EGP 12.5\r\n')),
    ['COMI:600:38760:12.5']);
  assert.deepEqual(rows(parseThndrInput('ticker,shares,value,pnl_pct\nCOMI,600,38760,12.5')), ['COMI:600:38760:12.5']);
});

test('shares 0 + value 0 is accepted: it closes a position server-side', () => {
  assert.deepEqual(rows(parseThndrInput('ISPH 0 0')), ['ISPH:0:0:0']);
});

test('JSON: bare array, {holdings,total_value}, and total only', () => {
  assert.deepEqual(rows(parseThndrInput('[{"ticker":"comi","shares":600,"value":38760,"pnl_pct":12.5}]')),
    ['COMI:600:38760:12.5']);
  const withTotal = parseThndrInput('{"holdings":[{"ticker":"COMI","value":38760}],"total_value":97496}');
  assert.deepEqual(rows(withTotal), ['COMI:0:38760:0']);
  assert.equal(withTotal.total, 97496);
  const totalOnly = parseThndrInput('{"holdings":[],"total_value":97496}');
  assert.equal(totalOnly.holdings.length, 0);
  assert.equal(totalOnly.total, 97496);
});

test('bad input is rejected with a message that names the line', () => {
  rejects('  \n ', /Paste your holdings/);
  rejects('COMI 600 38760 1\nHRHO 1200', /Line 2: expected TICKER SHARES VALUE/);
  rejects('COMI 600 38760 1 2', /Line 1: expected TICKER SHARES VALUE/);
  rejects('COMI 600 lots', /Line 1: value “lots” is not a number/);
  rejects('COMI 1.5 100', /Line 1: shares must be a whole number/);
  rejects('COMI 10 -5', /value must be a number ≥ 0/);
  rejects('<b> 1 2', /not a valid ticker/);
  rejects('COMI 600 38760 1\ncomi 600 38760 1', /Line 2: COMI is listed more than once/);
  rejects('{"holdings": [', /Invalid JSON/);
  rejects('{"foo": 1}', /needs an array of holdings/);
  rejects('[{"ticker":"COMI","shares":1}]', /Holding 1: value must be a number/);
});

test('pre-fill text round-trips through the parser (sorted by value)', () => {
  const text = holdingsToText([
    { ticker: 'HRHO', shares: 1200, value: 19752, pnlPct: -5 },
    { ticker: 'COMI', shares: 600, value: 38760.126, pnlPct: 25 },
    { ticker: 'ISPH', shares: 0, value: 1776, pnlPct: 0 },
  ]);
  assert.equal(text.split('\n')[0], 'COMI 600 38760.13 25');
  assert.deepEqual(rows(parseThndrInput(text)), ['COMI:600:38760.13:25', 'HRHO:1200:19752:-5', 'ISPH:0:1776:0']);
});

// ── analytics: categorisation, FX, charts ────────────────────────────────

test('one Import button routes PDFs to the statement parser and CSVs to the ledger importer', () => {
  assert.equal(importEndpointFor('statement.PDF').path, '/api/money/import-statement');
  assert.equal(importEndpointFor('QNB bebasta account statement.xls').path, '/api/money/import-qnb');
  assert.equal(importEndpointFor('book.xlsx'), null);
  assert.equal(importEndpointFor('ledger.csv').path, '/api/money/import-csv');
  assert.equal(importEndpointFor('money.CSV').path, '/api/money/import-csv');
  assert.equal(importEndpointFor('ledger.tsv'), null);
  assert.equal(importEndpointFor('statement.docx'), null);
  assert.equal(importEndpointFor(''), null);
  assert.equal(importEndpointFor(undefined), null);
});

const monthRow = (s) => `${s.key}:${s.total}:${s.count}`;

test('FX: every ledger currency converts to USD, unknown at face value', () => {
  assert.equal(fxRate('usd'), 1);
  assert.equal(fxRate('USDT'), 1);
  assert.equal(fxRate('EUR'), 1.08);
  assert.equal(fxRate('EGP'), 0.02);
  assert.equal(fxRate('XYZ'), 1);
  assert.equal(toUsd(100, 'EUR'), 108);
  assert.equal(toUsd(-50, 'EGP'), -1);
});

test('monthly bounty analytics use direct platform payouts, not nsave cash receipts', () => {
  const series = monthlyBountySeries([
    tx({ date: '2025-11-10', type: 'Bounty', platform: 'h1', entry: 'acme report', amount: 500 }),
    tx({ date: '2025-11-18', type: 'Bounty', platform: 'YesWeHack', entry: 'beta report', amount: 100, currency: 'EUR' }),
    tx({ date: '2026-01-04', type: 'Deposit', platform: 'nsave', account: 'nsave', entry: 'Deposit from ACH Deposit', amount: 1000 }),
    tx({ date: '2026-01-20', type: 'Deposit', platform: 'nsave', account: 'nsave', entry: 'Deposit from nsave cashback', amount: 3 }),
    tx({ date: '2026-01-25', type: 'Expense', platform: 'nsave', entry: 'GOOGLE*CLOUD', amount: -30 }),
    tx({ date: '2025-12-01', type: 'Transfer', platform: 'nsave', entry: 'Transfer from nsave', amount: 200 }),
  ]);
  assert.deepEqual(Array.from(series, monthRow), [
    '2025-11:608:2', // 500 + EUR 100 @ 1.08; wallet receipts are cash income, not another bounty
  ]);
});

test('yearly bounty income groups the same payouts by year', () => {
  const series = yearlyBountySeries([
    tx({ date: '2024-06-01', type: 'Bounty', platform: 'h1', entry: 'a', amount: 100 }),
    tx({ date: '2025-02-01', type: 'Bounty', platform: 'h1', entry: 'b', amount: 50, currency: 'EUR' }),
    tx({ date: '2026-03-01', type: 'Bounty', platform: 'h1', entry: 'c', amount: 200 }),
    tx({ date: '2026-04-01', type: 'Expense', platform: 'nsave', entry: 'OVH', amount: -10 }),
  ]);
  assert.deepEqual(Array.from(series, monthRow), ['2024:100:1', '2025:54:1', '2026:200:1']);
});

test('direct bounty platforms drive analytics while nsave receipts stay in the ledger and cash income', () => {
  const rows = [
    tx({ date: '2026-01-01', type: 'Bounty', platform: 'h1', entry: 'H1 report', amount: 100 }),
    tx({ date: '2026-01-02', type: 'Bounty', platform: 'YesWeHack', entry: 'YWH report', amount: 200 }),
    tx({ date: '2026-01-03', type: 'Bounty', platform: 'Bugcrowd', entry: 'Bugcrowd report', amount: 300 }),
    tx({ date: '2026-01-04', type: 'Bounty', platform: 'Intigriti', entry: 'Intigriti report', amount: 400 }),
    tx({ date: '2026-01-05', type: 'Deposit', platform: 'nsave', account: 'nsave', entry: 'Deposit from ACH Deposit', amount: 500 }),
    tx({ date: '2026-01-06', type: 'Deposit', platform: 'Binance', entry: 'Binance deposit', amount: 1000 }),
    tx({ date: '2026-01-07', type: 'Expense', platform: 'nsave', entry: 'OVH', amount: -25 }),
  ];
  assert.deepEqual(Array.from(monthlyBountySeries(rows), monthRow), ['2026-01:1000:4']);
  assert.deepEqual(Array.from(yearlyBountySeries(rows), monthRow), ['2026:1000:4']);
  assert.deepEqual(Array.from(filterTransactions(rows, 'bounty', 'all'), (t) => t.entry), [
    'H1 report', 'YWH report', 'Bugcrowd report', 'Intigriti report', 'Deposit from ACH Deposit',
  ]);
  assert.deepEqual(Array.from(incomeBySource(rows), (s) => `${s.name}:${s.total}`), [
    'Binance:1000', 'nsave:500',
  ]);
});

test('Bugcrowd and Intigriti aliases filter direct bounties without adding general income', () => {
  const rows = [
    tx({ date: '2026-01-01', type: 'Bounty', platform: 'Bugcrowd', entry: 'Bugcrowd report', amount: 100 }),
    tx({ date: '2026-01-02', type: 'Bounty', platform: 'bc', entry: 'Bugcrowd alias report', amount: 200 }),
    tx({ date: '2026-01-03', type: 'Bounty', platform: 'Intigriti', entry: 'Intigriti report', amount: 300 }),
    tx({ date: '2026-01-04', type: 'Bounty', platform: 'it', entry: 'Intigriti alias report', amount: 400 }),
  ];
  assert.deepEqual(Array.from(rows, (t) => platformKeyOf(t)), ['bc', 'bc', 'it', 'it']);
  assert.deepEqual(Array.from(filterTransactions(rows, 'bounty', 'bc'), (t) => t.entry), [
    'Bugcrowd report', 'Bugcrowd alias report',
  ]);
  assert.deepEqual(Array.from(filterTransactions(rows, 'bounty', 'it'), (t) => t.entry), [
    'Intigriti report', 'Intigriti alias report',
  ]);
  assert.deepEqual(Array.from(filterTransactions(rows, 'all', 'bc'), (t) => t.entry), [
    'Bugcrowd report', 'Bugcrowd alias report',
  ]);
  assert.deepEqual(Array.from(filterTransactions(rows, 'all', 'it'), (t) => t.entry), [
    'Intigriti report', 'Intigriti alias report',
  ]);
  assert.deepEqual(Array.from(filterTransactions(rows, 'income', 'all')), []);
  assert.equal(incomeStats(rows).totalIncome, 0);
  assert.deepEqual(Array.from(incomeBySource(rows)), []);
  assert.deepEqual(Array.from(monthlyBountySeries(rows), monthRow), ['2026-01:1000:4']);
});

test('recategorized nsave ACH does not duplicate a direct payout in bounty charts', () => {
  const rows = [
    tx({ date: '2026-01-10', type: 'Bounty', platform: 'h1', account: 'HackerOne', entry: 'Acme report', amount: 500 }),
    tx({ date: '2026-01-18', type: 'Bounty', platform: 'h1', account: 'nsave', entry: 'Deposit from ACH Deposit', amount: 500 }),
  ];
  assert.deepEqual(Array.from(monthlyBountySeries(rows), monthRow), ['2026-01:500:1']);
  assert.deepEqual(Array.from(yearlyBountySeries(rows), monthRow), ['2026:500:1']);
  assert.deepEqual(Array.from(filterTransactions(rows, 'bounty', 'all'), (t) => t.entry), [
    'Acme report', 'Deposit from ACH Deposit',
  ]);
  assert.deepEqual(Array.from(incomeBySource(rows), (s) => `${s.name}:${s.total}`), ['nsave:500']);
});

test('general income counts a same-value direct H1 bounty and Binance deposit only once', () => {
  const rows = [
    tx({ date: `${monthShift(0)}-10`, type: 'Bounty', platform: 'h1', entry: 'H1 bounty', amount: 500 }),
    tx({ date: `${monthShift(0)}-18`, type: 'Deposit', platform: 'binance', entry: 'Binance deposit', amount: 500 }),
  ];
  const stats = incomeStats(rows);
  assert.equal(stats.totalIncome, 500);
  assert.equal(stats.monthIncome, 500);
  assert.equal(stats.net, 500);
  assert.deepEqual(Array.from(monthlyIncomeExpense(rows, 1), (m) => `${m.key}:${m.income}:${m.expense}`), [
    `${monthShift(0)}:500:0`,
  ]);
  assert.deepEqual(Array.from(incomeBySource(rows), (s) => `${s.name}:${s.total}`), ['Binance:500']);
  assert.deepEqual(Array.from(filterTransactions(rows, 'income', 'all'), (t) => t.entry), ['Binance deposit']);
  assert.deepEqual(Array.from(filterTransactions(rows, 'bounty', 'all'), (t) => t.entry), ['H1 bounty']);
  assert.deepEqual(Array.from(monthlyBountySeries(rows), monthRow), [`${monthShift(0)}:500:1`]);
});

test('direct bounty awards that mention owned exchanges remain bounty income', () => {
  const rows = [
    tx({ date: '2026-10-28', type: 'Bounty', platform: 'h1', account: 'HackerOne', entry: 'Account takeover in Bybit wallet', notes: 'HackerOne bounty: Bybit', amount: 750 }),
    tx({ date: '2026-10-29', type: 'Bounty', platform: 'ywh', account: 'YesWeHack', entry: 'Binance Pay IDOR', amount: 100 }),
  ];
  assert.deepEqual(Array.from(monthlyBountySeries(rows), monthRow), ['2026-10:850:2']);
  assert.deepEqual(Array.from(yearlyBountySeries(rows), monthRow), ['2026:850:2']);
  assert.equal(incomeStats(rows).totalIncome, 0);
});

test('general income uses only Binance, Bybit and nsave deposits', () => {
  const rows = [
    tx({ date: '2026-01-01', type: 'Deposit', platform: 'Binance', entry: 'Binance cash in', amount: 100 }),
    tx({ date: '2026-01-02', type: 'Deposit', platform: 'Bybit', entry: 'Bybit cash in', amount: 200 }),
    tx({ date: '2026-01-03', type: 'Deposit', platform: 'nsave', entry: 'Deposit from friend', amount: 300 }),
    tx({ date: '2026-01-04', type: 'Dividend', platform: 'Thndr', entry: 'COMI dividend', amount: 40 }),
    // Recategorisation changes ACH deposits to Bounty; they are still actual nsave cash arrivals.
    tx({ date: '2026-01-05', type: 'Bounty', platform: 'h1', account: 'nsave', entry: 'Deposit from ACH Deposit', amount: 50 }),
    tx({ date: '2026-01-06', type: 'Deposit', platform: 'Other', entry: 'Unrelated positive row', amount: 700 }),
    tx({ date: '2026-01-07', type: 'Bounty', platform: 'YesWeHack', entry: 'YWH direct payout', amount: 800 }),
    tx({ date: '2026-01-08', type: 'Bounty', platform: 'Bugcrowd', entry: 'Bugcrowd direct payout', amount: 900 }),
    tx({ date: '2026-01-09', type: 'Bounty', platform: 'Intigriti', entry: 'Intigriti direct payout', amount: 1000 }),
    tx({ date: '2026-01-10', type: 'Transfer', platform: 'nsave', entry: 'Transfer from Binance', amount: 1100 }),
    tx({ date: '2026-01-11', type: 'Income', platform: 'nsave', entry: 'Positive non-deposit', amount: 1200 }),
  ];
  assert.equal(incomeStats(rows).totalIncome, 650);
  assert.deepEqual(Array.from(incomeBySource(rows), (s) => `${s.name}:${s.total}`), [
    'nsave:350', 'Bybit:200', 'Binance:100',
  ]);
  assert.deepEqual(Array.from(filterTransactions(rows, 'income', 'all'), (t) => t.entry), [
    'Binance cash in', 'Bybit cash in', 'Deposit from friend', 'Deposit from ACH Deposit',
  ]);
});

test('general expenses include merchant debits and exchange withdrawals but exclude crypto destinations', () => {
  const rows = [
    tx({ date: `${monthShift(0)}-01`, type: 'Withdrawal', platform: 'Binance', entry: 'Binance withdrawal USDT', amount: -50 }),
    tx({ date: `${monthShift(0)}-02`, type: 'Withdrawal', platform: 'Bybit', entry: 'Bybit withdrawal USDT', amount: -60 }),
    tx({ date: `${monthShift(0)}-03`, type: 'Expense', platform: 'nsave', entry: 'OVH SAS', amount: -10 }),
    tx({ date: `${monthShift(0)}-04`, type: 'Debit', platform: 'nsave', entry: 'GOOGLE*CLOUD', amount: -20 }),
    tx({ date: `${monthShift(0)}-05`, type: 'Expense', platform: 'nsave', entry: 'CLAUDE.AI SUBSCRIPTION', amount: -30 }),
    tx({ date: `${monthShift(0)}-06`, type: 'Withdrawal', platform: 'nsave', entry: 'Withdrawal to OVH', amount: -40 }),
    tx({ date: `${monthShift(0)}-07`, type: 'Withdrawal', platform: 'nsave', entry: 'Withdrawal to Binance', amount: -100 }),
    tx({ date: `${monthShift(0)}-08`, type: 'Withdrawal', platform: 'nsave', entry: 'Withdrawal to Bybit', amount: -110 }),
    tx({ date: `${monthShift(0)}-09`, type: 'Withdrawal', platform: 'nsave', entry: 'Withdrawal to crypto wallet', amount: -120 }),
    tx({ date: `${monthShift(0)}-10`, type: 'Expense', platform: 'nsave', entry: 'Transfer to Binance', amount: -130 }),
    tx({ date: `${monthShift(0)}-11`, type: 'Transfer', platform: 'nsave', entry: 'Transfer to external bank', amount: -140 }),
    tx({ date: `${monthShift(0)}-12`, type: 'Expense', platform: 'Other', entry: 'Unrelated negative row', amount: -700 }),
    tx({ date: `${monthShift(0)}-13`, type: 'Expense', platform: 'Binance', entry: 'Withdrawal fee', amount: -1 }),
    tx({ date: `${monthShift(0)}-14`, type: 'Deposit', platform: 'Bybit', entry: 'Negative deposit correction', amount: -2 }),
    tx({ date: `${monthShift(0)}-15`, type: 'Deposit', platform: 'nsave', entry: 'Negative deposit correction', amount: -3 }),
  ];
  const stats = incomeStats(rows);
  assert.equal(stats.totalExpense, 210);
  assert.equal(stats.monthExpense, 210);
  assert.equal(stats.net, -210);
  assert.deepEqual(Array.from(monthlyIncomeExpense(rows, 1), (m) => `${m.key}:${m.income}:${m.expense}`), [
    `${monthShift(0)}:0:210`,
  ]);
  assert.deepEqual(Array.from(expenseByCategory(rows), (s) => `${s.name}:${s.total}`), [
    'Cloud:70', 'AI:30', 'Exchange withdrawals:110',
  ]);
  assert.deepEqual(Array.from(filterTransactions(rows, 'expenses', 'all'), (t) => t.entry), [
    'Binance withdrawal USDT', 'Bybit withdrawal USDT', 'OVH SAS', 'GOOGLE*CLOUD',
    'CLAUDE.AI SUBSCRIPTION', 'Withdrawal to OVH',
  ]);
});

test('pending and failed exchange rows do not affect general cash flow', () => {
  const rows = [
    tx({ date: `${monthShift(0)}-01`, type: 'Deposit', platform: 'Binance', entry: 'Pending deposit', status: 'Pending', amount: 100 }),
    tx({ date: `${monthShift(0)}-02`, type: 'Deposit', platform: 'Bybit', entry: 'Failed deposit', status: 'Failed', amount: 200 }),
    tx({ date: `${monthShift(0)}-03`, type: 'Deposit', platform: 'Bybit', entry: 'Completed deposit', status: 'Completed', amount: 300 }),
    tx({ date: `${monthShift(0)}-04`, type: 'Withdrawal', platform: 'Binance', entry: 'Failed withdrawal', status: 'Failed', amount: -50 }),
    tx({ date: `${monthShift(0)}-05`, type: 'Withdrawal', platform: 'Bybit', entry: 'Pending withdrawal', status: 'Pending', amount: -60 }),
    tx({ date: `${monthShift(0)}-06`, type: 'Withdrawal', platform: 'Binance', entry: 'Completed withdrawal', status: 'completed', amount: -70 }),
  ];
  const stats = incomeStats(rows);
  assert.equal(stats.totalIncome, 300);
  assert.equal(stats.totalExpense, 70);
  assert.equal(stats.net, 230);
  assert.deepEqual(Array.from(filterTransactions(rows, 'income', 'all'), (t) => t.entry), ['Completed deposit']);
  assert.deepEqual(Array.from(filterTransactions(rows, 'expenses', 'all'), (t) => t.entry), ['Completed withdrawal']);
  assert.equal(txKind(rows[0]), 'other');
  assert.equal(txKind(rows[3]), 'other');
});

test('manual Paid nsave rows remain settled cash flow', () => {
  const rows = [
    tx({ date: `${monthShift(0)}-01`, type: 'Deposit', platform: 'nsave', entry: 'Paid deposit', status: 'Paid', amount: 125 }),
    tx({ date: `${monthShift(0)}-02`, type: 'Expense', platform: 'nsave', entry: 'Paid expense', status: 'Paid', amount: -25 }),
  ];
  const stats = incomeStats(rows);
  assert.equal(stats.totalIncome, 125);
  assert.equal(stats.totalExpense, 25);
  assert.deepEqual(Array.from(filterTransactions(rows, 'income', 'all'), (t) => t.entry), ['Paid deposit']);
  assert.deepEqual(Array.from(filterTransactions(rows, 'expenses', 'all'), (t) => t.entry), ['Paid expense']);
});

test('owned-account movements between nsave, Binance and Bybit create no cash flow', () => {
  const cases = [
    {
      label: 'nsave -> Binance',
      rows: [
        tx({ date: '2026-01-05', type: 'Withdrawal', platform: 'nsave', account: 'nsave', entry: 'Withdrawal to Binance', amount: -500 }),
        tx({ date: '2026-01-05', type: 'Deposit', platform: 'Binance', entry: 'Deposit from nsave', amount: 500 }),
      ],
    },
    {
      label: 'Binance -> nsave',
      rows: [
        tx({ date: '2026-01-06', type: 'Withdrawal', platform: 'Binance', entry: 'Withdrawal to nsave', amount: -500 }),
        tx({ date: '2026-01-06', type: 'Deposit', platform: 'nsave', account: 'nsave', entry: 'Deposit from Binance', amount: 500 }),
      ],
    },
    {
      label: 'Binance <-> Bybit',
      rows: [
        tx({ date: '2026-01-07', type: 'Withdrawal', platform: 'Binance', entry: 'Withdrawal to Bybit', amount: -250 }),
        tx({ date: '2026-01-07', type: 'Deposit', platform: 'Bybit', entry: 'Deposit from Binance', amount: 250 }),
      ],
    },
    {
      label: 'notes name the other owned account',
      rows: [
        tx({ date: '2026-01-08', type: 'Withdrawal', platform: 'nsave', account: 'nsave', entry: 'Withdrawal to Binance', amount: -300 }),
        tx({ date: '2026-01-08', type: 'Deposit', platform: 'Binance', entry: 'Binance deposit', notes: 'moved from nsave', amount: 300 }),
      ],
    },
  ];
  cases.forEach(({ label, rows: legs }) => {
    const stats = incomeStats(legs);
    assert.equal(stats.totalIncome, 0, `${label}: no phantom income`);
    assert.equal(stats.totalExpense, 0, `${label}: no phantom expense`);
    assert.equal(stats.net, 0, `${label}: no net movement`);
    assert.ok(Array.from(legs).every((t) => txKind(t) === 'transfer'), `${label}: both legs are transfers`);
    assert.deepEqual(Array.from(monthlyIncomeExpense(legs, 3)), [], `${label}: empty cash-flow series`);
    assert.deepEqual(Array.from(incomeBySource(legs)), [], `${label}: no income source`);
    assert.deepEqual(Array.from(filterTransactions(legs, 'income', 'all')), [], `${label}: no income rows`);
    assert.deepEqual(Array.from(filterTransactions(legs, 'expenses', 'all')), [], `${label}: no expense rows`);
  });
});

test('explicit self/internal-transfer wording suppresses cash flow without another venue name', () => {
  const rows = [
    tx({ date: '2026-02-01', type: 'Deposit', platform: 'Binance', entry: 'Internal transfer top-up', amount: 400 }),
    tx({ date: '2026-02-02', type: 'Withdrawal', platform: 'nsave', account: 'nsave', entry: 'Self transfer', amount: -150 }),
  ];
  const stats = incomeStats(rows);
  assert.equal(stats.totalIncome, 0);
  assert.equal(stats.totalExpense, 0);
  assert.ok(Array.from(rows).every((t) => txKind(t) === 'transfer'));
});

test('ordinary external deposits and withdrawals still follow the cash-flow rules', () => {
  const rows = [
    tx({ date: '2026-03-01', type: 'Deposit', platform: 'Binance', entry: 'Binance deposit', amount: 500 }),
    tx({ date: '2026-03-02', type: 'Deposit', platform: 'Bybit', entry: 'Bybit deposit', amount: 100 }),
    tx({ date: '2026-03-03', type: 'Deposit', platform: 'nsave', account: 'nsave', entry: 'Deposit from friend', amount: 200 }),
    tx({ date: '2026-03-04', type: 'Withdrawal', platform: 'Binance', entry: 'Binance withdrawal USDT', amount: -50 }),
    tx({ date: '2026-03-05', type: 'Withdrawal', platform: 'nsave', account: 'nsave', entry: 'Withdrawal to OVH', amount: -10 }),
    tx({ date: '2026-03-06', type: 'Withdrawal', platform: 'nsave', account: 'nsave', entry: 'Withdrawal to crypto wallet', amount: -30 }),
  ];
  const stats = incomeStats(rows);
  assert.equal(stats.totalIncome, 800);
  assert.equal(stats.totalExpense, 60);
  assert.deepEqual(Array.from(incomeBySource(rows), (s) => `${s.name}:${s.total}`), [
    'Binance:500', 'nsave:200', 'Bybit:100',
  ]);
});

test('recategorized nsave ACH rows resolve to nsave in filters and display; direct H1 stays h1', () => {
  const recat = tx({ date: '2026-01-18', type: 'Bounty', platform: 'h1', account: 'nsave', entry: 'Deposit from ACH Deposit', amount: 500 });
  const direct = tx({ date: '2026-01-10', type: 'Bounty', platform: 'h1', account: 'HackerOne', entry: 'Acme report', amount: 500 });
  assert.equal(platformKeyOf(recat), 'nsave');
  assert.equal(platformKeyOf(direct), 'h1');
  assert.equal(platformDisplayOf(recat), 'nsave');
  assert.equal(platformDisplayOf(direct), 'h1');
  assert.deepEqual(Array.from(filterTransactions([direct, recat], 'all', 'nsave'), (t) => t.entry), ['Deposit from ACH Deposit']);
  assert.deepEqual(Array.from(filterTransactions([direct, recat], 'all', 'h1'), (t) => t.entry), ['Acme report']);
  assert.deepEqual(Array.from(incomeBySource([direct, recat]), (s) => `${s.name}:${s.total}`), ['nsave:500']);
});

test('stock dividends stay outside the three-source general cash flow', () => {
  const rows = [
    tx({ date: '2026-04-01', type: 'Dividend', platform: 'Thndr', account: 'Thndr', entry: 'COMI dividend', amount: 40 }),
    tx({ date: '2026-04-02', type: 'Dividend', platform: 'Interactive Brokers', account: 'broker', entry: 'AAPL dividend', amount: 25 }),
    tx({ date: '2026-04-03', type: 'Dividend', platform: 'binance', entry: 'Crypto staking dividend', amount: 100 }),
    tx({ date: '2026-04-04', type: 'Dividend', platform: 'nsave', account: 'nsave', entry: 'Fund distribution dividend', amount: 200 }),
    tx({ date: '2026-04-05', type: 'Dividend', platform: 'h1', entry: 'Referral dividend', amount: 300 }),
  ];
  assert.equal(incomeStats(rows).totalIncome, 0);
  assert.deepEqual(Array.from(incomeBySource(rows)), []);
  assert.deepEqual(Array.from(filterTransactions(rows, 'income', 'all')), []);
});

test('cash-flow chart copy does not promise dividend coverage', () => {
  const source = fs.readFileSync(path.join(repoRoot, 'internal/api/ui/pages/money.js'), 'utf8');
  assert.doesNotMatch(source, /deposits and stock dividends|deposits plus stock dividends|Deposits and stock dividends/);
  assert.match(source, /settled Binance, Bybit and nsave deposits/i);
});

test('spending names exchange withdrawals', () => {
  assert.equal(expenseCategory(tx({ entry: 'Binance withdrawal' })), 'Exchange withdrawals');
  const segments = expenseByCategory([
    tx({ date: '2026-05-01', type: 'Withdrawal', platform: 'binance', entry: 'Binance withdrawal USDT', amount: -50 }),
    tx({ date: '2026-05-02', type: 'Expense', platform: 'nsave', entry: 'GOOGLE*CLOUD', amount: -20 }),
  ]);
  assert.deepEqual(Array.from(segments, (s) => `${s.name}:${s.total}`), ['Cloud:20', 'Exchange withdrawals:50']);
});

test('income vs expenses: transfers are neither income nor spending', () => {
  const series = monthlyIncomeExpense([
    tx({ date: `${monthShift(-1)}-03`, type: 'Deposit', platform: 'binance', entry: 'Binance deposit', amount: 100 }),
    tx({ date: `${monthShift(-1)}-04`, type: 'Expense', platform: 'nsave', entry: 'GOOGLE*CLOUD', amount: -20 }),
    tx({ date: `${monthShift(-1)}-05`, type: 'Transfer', platform: 'nsave', entry: 'Transfer from nsave', amount: 500 }),
    tx({ date: `${monthShift(0)}-02`, type: 'Deposit', platform: 'nsave', entry: 'Deposit from friend', amount: 40 }),
  ], 3);
  assert.deepEqual(Array.from(series, (m) => `${m.key}:${m.income}:${m.expense}`), [
    `${monthShift(-1)}:100:20`,
    `${monthShift(0)}:40:0`,
  ]);
});

test('income by source includes only general cash sources and ignores transfers', () => {
  const segments = incomeBySource([
    tx({ date: '2026-01-01', type: 'Bounty', platform: 'h1', entry: 'a', amount: 100 }),
    tx({ date: '2026-01-02', type: 'Bounty', platform: 'YesWeHack', entry: 'b', amount: 50 }),
    tx({ date: '2026-01-03', type: 'Deposit', platform: 'nsave', account: 'nsave', entry: 'Deposit from nsave cashback', amount: 5 }),
    tx({ date: '2026-01-04', type: 'Deposit', platform: 'binance', entry: 'Binance deposit', amount: 200 }),
    tx({ date: '2026-01-05', type: 'Transfer', platform: 'nsave', entry: 'Transfer from nsave', amount: 999 }),
    tx({ date: '2026-01-06', type: 'Expense', platform: 'nsave', entry: 'OVH', amount: -10 }),
    tx({ date: '2026-01-07', type: 'Deposit', platform: 'bybit', entry: 'Bybit deposit', amount: 1 }),
  ]);
  assert.deepEqual(Array.from(segments, (s) => `${s.name}:${s.total}`), [
    'Binance:200', 'nsave:5', 'Bybit:1',
  ]);
});

test('spending breakdown: cloud, AI, gaming, fees, exchange withdrawals, other', () => {
  assert.equal(expenseCategory(tx({ entry: 'GOOGLE*CLOUD 8JW7XD' })), 'Cloud');
  assert.equal(expenseCategory(tx({ entry: 'OVH SAS' })), 'Cloud');
  assert.equal(expenseCategory(tx({ entry: 'CLAUDE.AI SUBSCRIPTION' })), 'AI');
  assert.equal(expenseCategory(tx({ entry: 'DEEPSEEK API' })), 'AI');
  assert.equal(expenseCategory(tx({ entry: 'CODASHOP' })), 'Gaming');
  assert.equal(expenseCategory(tx({ entry: 'PAYPAL *DEEPSEERWEA' })), 'Payment fees');
  assert.equal(expenseCategory(tx({ entry: 'Binance withdrawal' })), 'Exchange withdrawals');
  assert.equal(expenseCategory(tx({ entry: 'SOMETHING ELSE' })), 'Other');

  const segments = expenseByCategory([
    tx({ date: '2026-01-01', type: 'Expense', platform: 'nsave', entry: 'GOOGLE*CLOUD 8JW7XD', amount: -30 }),
    tx({ date: '2026-01-02', type: 'Expense', platform: 'nsave', entry: 'CLAUDE.AI SUBSCRIPTION', amount: -20 }),
    tx({ date: '2026-01-03', type: 'Expense', platform: 'nsave', entry: 'CODASHOP', amount: -10 }),
    tx({ date: '2026-01-04', type: 'Expense', platform: 'nsave', entry: 'PAYPAL *DEEPSEERWEA', amount: -5 }),
    tx({ date: '2026-01-05', type: 'Expense', platform: 'binance', entry: 'Withdrawal fee', amount: -1 }),
    tx({ date: '2026-01-06', type: 'Expense', platform: 'nsave', entry: 'SOMETHING ELSE', amount: -2 }),
    tx({ date: '2026-01-07', type: 'Withdrawal', platform: 'binance', entry: 'Binance withdrawal', amount: -7 }),
    tx({ date: '2026-01-08', type: 'Transfer', platform: 'nsave', entry: 'Transfer from nsave', amount: -99 }),
  ]);
  assert.deepEqual(Array.from(segments, (s) => `${s.name}:${s.total}`), [
    'Cloud:30', 'AI:20', 'Gaming:10', 'Payment fees:5', 'Exchange withdrawals:7', 'Other:2',
  ]);
});

test('income stats: USD totals, this month and a six-month average', () => {
  const s = incomeStats([
    tx({ date: `${monthShift(-5)}-10`, type: 'Deposit', platform: 'binance', entry: 'Binance deposit', amount: 600 }),
    tx({ date: `${monthShift(-1)}-10`, type: 'Deposit', platform: 'bybit', entry: 'Bybit deposit', amount: 100, currency: 'EUR' }),
    tx({ date: `${monthShift(0)}-02`, type: 'Deposit', platform: 'nsave', entry: 'Deposit from ACH Deposit', amount: 1000 }),
    tx({ date: `${monthShift(0)}-03`, type: 'Expense', platform: 'nsave', entry: 'GOOGLE*CLOUD', amount: -25 }),
    tx({ date: `${monthShift(0)}-04`, type: 'Transfer', platform: 'nsave', entry: 'Transfer from nsave', amount: 500 }),
  ]);
  assert.equal(s.totalIncome, 1708);
  assert.equal(s.totalExpense, 25);
  assert.equal(s.net, 1683);
  assert.equal(s.monthIncome, 1000);
  assert.equal(s.monthExpense, 25);
  assert.equal(s.avgMonthlyIncome, 284.67); // 1708 / 6 calendar months
});

test('ledger filters combine type and platform', () => {
  const rows = [
    tx({ date: '2026-01-01', type: 'Bounty', platform: 'h1', entry: 'a', amount: 100 }),
    tx({ date: '2026-01-02', type: 'Deposit', platform: 'nsave', account: 'nsave', entry: 'Deposit from ACH Deposit', amount: 1000 }),
    tx({ date: '2026-01-03', type: 'Expense', platform: 'nsave', account: 'nsave', entry: 'OVH', amount: -10 }),
    tx({ date: '2026-01-04', type: 'Transfer', platform: 'nsave', entry: 'Transfer from nsave', amount: 100 }),
    tx({ date: '2026-01-05', type: 'Bounty', platform: 'YesWeHack', entry: 'b', amount: 50 }),
  ];
  const entries = (list) => Array.from(list, (t) => t.entry);
  assert.deepEqual(entries(filterTransactions(rows, 'income', 'all')), ['Deposit from ACH Deposit']);
  assert.deepEqual(entries(filterTransactions(rows, 'expenses', 'all')), ['OVH']);
  // Bounty also keeps the nsave deposit that carried a payout in — rows
  // imported before the categorisation pass are still shown under Bounty.
  assert.deepEqual(entries(filterTransactions(rows, 'bounty', 'all')),
    ['a', 'Deposit from ACH Deposit', 'b']);
  assert.deepEqual(entries(filterTransactions(rows, 'transfers', 'all')), ['Transfer from nsave']);
  assert.deepEqual(entries(filterTransactions(rows, 'all', 'nsave')), ['Deposit from ACH Deposit', 'OVH', 'Transfer from nsave']);
  assert.deepEqual(entries(filterTransactions(rows, 'all', 'h1')), ['a']);
});

test('holdings meta shows price freshness: delayed EGX quotes vs a manual snapshot', () => {
  assert.equal(holdingsMeta([]), '');
  const manual = holdingsMeta([{ ticker: 'ABUK', value: 1000 }, { ticker: 'ETEL', value: 500.5 }]);
  assert.equal(manual, 'as entered');
  // The newest stamp wins; a position the refresh could not price has none.
  const priced = holdingsMeta([
    { ticker: 'ABUK', value: 1000, priceAt: '2026-12-04T10:00:00Z' },
    { ticker: 'ETEL', value: 500, priceAt: '2026-12-05T12:30:00Z' },
    { ticker: 'XYZ', value: 10, priceAt: '' },
  ]);
  const d = new Date('2026-12-05T12:30:00Z');
  const hhmm = `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
  assert.equal(priced, `prices ${String(d.getDate()).padStart(2, '0')} Dec 2026, ${hhmm} (15-min delayed)`);
});

test('QNB statement rows: wires are income, ETRANSFER and fees are spending, nsave ACH is a transfer', () => {
  const qnb = (o) => tx(Object.assign({ platform: 'qnb', account: 'QNB', status: 'Completed' }, o));
  const rows = [
    qnb({ date: '2026-10-25', type: 'Deposit', entry: 'Wire from Yes We Hack', notes: 'Incoming wire transfer', amount: 210.4 }),
    qnb({ date: '2026-10-25', type: 'Withdrawal', entry: 'QNB incoming wire fee', notes: 'Bank charge on an incoming wire', amount: -1 }),
    qnb({ date: '2026-11-01', type: 'Withdrawal', entry: 'ETRANSFER to EGP account', notes: 'Moved to the EGP account it is spent from', amount: -120 }),
    qnb({ date: '2026-12-02', type: 'Deposit', entry: 'ACH transfer from nsave', notes: 'Internal transfer from nsave', amount: 25.25 }),
  ];
  assert.deepEqual(Array.from(rows, (r) => txKind(r)), ['income', 'expense', 'expense', 'transfer']);
  assert.equal(platformKeyOf(rows[0]), 'qnb');
  assert.equal(platformDisplayOf(rows[0]), 'qnb');
  assert.equal(expenseCategory(rows[1]), 'Payment fees');
  assert.equal(expenseCategory(rows[2]), 'EGP account');
  assert.deepEqual(Array.from(incomeBySource(rows), (s) => `${s.name}:${s.total}`), ['QNB:210.4']);
  assert.deepEqual(Array.from(expenseByCategory(rows), (s) => `${s.name}:${s.total}`), ['Payment fees:1', 'EGP account:120']);
  // A payout wire is cash income, not a second bounty: bounty charts use the awards.
  assert.deepEqual(Array.from(monthlyBountySeries(rows)), []);
  // The nsave leg of the same move is internal too, once it names QNB.
  const nsaveLeg = tx({ date: '2026-12-01', type: 'Withdrawal', platform: 'nsave', account: 'nsave', entry: 'Transfer to QNB', amount: -25.25 });
  assert.equal(txKind(nsaveLeg), 'transfer');
});

// data builds what the server sends for the whole page and normalises it.
const NOW = new Date(2026, 11, 25, 12);
const HOUR = 3600e3;
const ago = (h) => new Date(Date.now() - h * HOUR).toISOString();
const page = (over = {}) => normalize({
  accounts: [
    { name: 'Bybit', balance: 250, currency: 'USDT', type: 'crypto', last_sync: ago(9) },
    { name: 'HackerOne', balance: 900, currency: 'USD', type: 'bounty', last_sync: ago(9) },
    { name: 'Thndr', balance: 5000, currency: 'EGP', type: 'stocks', last_sync: ago(2) },
    { name: 'QNB', balance: 70, currency: 'USD', type: 'bank', last_sync: ago(600) },
  ],
  sync: [
    { account: 'Bybit', mode: 'auto', ready: true, last_sync: ago(9) },
    { account: 'HackerOne', mode: 'auto', ready: true, last_sync: ago(9) },
    { account: 'YesWeHack', mode: 'auto', ready: true },
    { account: 'Thndr', mode: 'manual', last_sync: ago(2) },
    { account: 'QNB', mode: 'manual', last_sync: ago(600), through: '2026-12-01' },
  ],
  holdings: [{ ticker: 'COMI', shares: 60, value: 5000, pnl_egp: 500, pnl_pct: 11.1, price: 83.33, price_at: ago(1) }],
  summary: { total_egp: 66000, crypto_usdt: 250, bounties_usd: 900, stocks_egp: 5000, crypto_egp: 12500, bounties_egp: 45000, cash_egp: 3500 },
  fx_rates: { USD: 1, USDT: 1, EGP: 0.02 },
  budget: { budget_usd: 200, spent_usd: 50, percent: 25 },
  transactions: [
    { date: '2026-12-03', type: 'Deposit', platform: 'bybit', account: 'Bybit', entry: 'Bybit deposit USDT', amount: 300, currency: 'USDT', status: 'Completed' },
    { date: '2026-12-04', type: 'Expense', platform: 'nsave', account: 'nsave', entry: 'OVH', amount: -40, currency: 'USD', status: 'Completed' },
    { date: '2026-02-04', type: 'Expense', platform: 'nsave', account: 'nsave', entry: 'OVH', amount: -60, currency: 'USD', status: 'Completed' },
    { date: '2025-06-04', type: 'Deposit', platform: 'bybit', account: 'Bybit', entry: 'old', amount: 1000, currency: 'USDT', status: 'Completed' },
  ],
  ...over,
});

test('income vs expenses shows the last twelve months, whatever an old date says', () => {
  const row = (date, amount) => tx({ date, type: 'Deposit', platform: 'bybit', entry: 'Bybit deposit', amount });
  const months = (rows) => Array.from(monthlyIncomeExpense(rows, 12, NOW), (m) => `${m.key}:${m.income}`);
  // Bybit's seconds read as milliseconds gave a row of 1970: the chart then
  // counted 600 months from there and ended, empty, in December 2019.
  for (const old of ['1970-01-21', '2019-05-01']) {
    const got = months([row(old, 7), row('2026-11-05', 100), row('2026-12-05', 40)]);
    assert.equal(got.length, 12);
    assert.deepEqual([got[0], got[10], got[11]], ['2026-01:0', '2026-11:100', '2026-12:40']);
  }
  assert.deepEqual(months([row('2026-11-05', 100)]), ['2026-11:100', '2026-12:0'], 'it starts with the first entry when that is younger');
  assert.equal(monthlyBountySeries([tx({ date: '1970-01-21', type: 'Bounty', platform: 'h1', amount: 1 }), tx({ date: '2026-12-01', type: 'Bounty', platform: 'h1', amount: 5 })], 12).at(-1).key, '2026-12');

  // in the data of the page such a row has no month at all, and still counts
  const d = page({ transactions: [{ date: '1970-01-21', type: 'Deposit', platform: 'bybit', entry: 'x', amount: 7, currency: 'USDT' }] });
  assert.equal(d.transactions[0].ts, null);
  assert.equal(incomeStats(d.transactions).totalIncome, 7);

  const html = renderIncomeExpenseChart(page(), NOW);
  assert.equal((html.match(/class="money-col /g) || []).length, 12);
  assert.match(html, /aria-label="Dec 2026: Income 300\.00 USD, Expenses 40\.00 USD, Net \+260\.00 USD"/);
  assert.match(html, /Income <b>300\.00 USD<\/b>/, 'the sum is that of the months shown');
  assert.match(html, /All time: income 1,300\.00 USD, expenses 100\.00 USD/);
});

test('chart lines stand on round numbers', () => {
  assert.deepEqual([3, 17, 90, 1200, 7600, 0.4].map((v) => niceStep(v, 4)), [1, 5, 25, 500, 2000, 0.1]);
  const html = renderIncomeExpenseChart(page(), NOW);
  assert.deepEqual(Array.from(html.matchAll(/class="money-gl( zero)?"[^>]*><span>([^<]+)</g), (m) => m[2] + (m[1] || '')), ['$100', '$0 zero', '$100', '$200', '$300']);
});

test('only what a person has to bring has a button', () => {
  const html = renderHeader() + renderAccounts(page());
  assert.deepEqual(Array.from(html.matchAll(/<button[^>]* id="([^"]+)"/g), (m) => m[1]),
    ['money-add-tx', 'money-export-csv', 'money-recategorize', 'money-sync-thndr', 'money-import-statement']);
  assert.doesNotMatch(html, />Sync /);
});

test('an account says how it gets its figures and whether that works', () => {
  const html = renderAccounts(page());
  const tiles = Array.from(html.matchAll(/data-kind="(\w+)">\s*<div class="money-acct-name">([^<]+)<[\s\S]*?<i><\/i>([^<]+)</g), (m) => `${m[2]}|${m[1]}|${m[3]}`);
  assert.deepEqual(tiles, [
    'HackerOne|ok|Synced 9h ago', 'Bybit|ok|Synced 9h ago', 'Thndr|hand|Shares by hand, prices 2h ago',
    'QNB|hand|Statement until 01 Dec 2026', 'YesWeHack|wait|First sync within the hour']);

  const a = { name: 'Bybit', lastSynced: ago(50) };
  const auto = { mode: 'auto', ready: true };
  assert.equal(accountState(a, { ...auto, late: true }).text, 'Last sync 2d ago');
  assert.equal(accountState(a, { ...auto, late: true }).kind, 'warn');
  assert.equal(accountState(a, { mode: 'auto', ready: false }).text, 'Not syncing: no key set');
  assert.match(accountState({ name: 'QNB' }, { mode: 'manual', late: true, through: '2026-11-01' }).text, /a new one is due$/);
  assert.equal(accountState({ name: 'Cash' }, undefined).text, 'By hand');
  const failing = page({ sync: [{ account: 'Bybit', mode: 'auto', ready: true, failing_since: '2026-12-24T10:00:00Z', why: 'Bybit says: <b>no</b>.' }] });
  assert.match(renderAccounts(failing), /Not syncing since 24 Dec 2026<\/div>\s*<div class="money-acct-why">Bybit says: &lt;b&gt;no&lt;\/b&gt;\.</);
});

test('net worth and the month', () => {
  const worth = renderNetWorth(page());
  assert.match(worth, /66,000 <small>EGP<\/small>/);
  assert.match(worth, /≈ 1,320 USD/);
  assert.deepEqual(Array.from(worth.matchAll(/money-bars-name">([^<]+)<[\s\S]*?money-bars-val">([^<]+)<[\s\S]*?money-bars-pct">([^<]+)</g), (m) => m.slice(1).join('|')),
    ['Bug bounties|900.00 USD|68%', 'Crypto|250.00 USDT|19%', 'Stocks (EGX)|5,000.00 EGP|8%', 'Bank and cash|3,500.00 EGP|5%']);
  const month = renderMonth(page(), NOW);
  assert.match(month, /December 2026/);
  assert.match(month, /Income<\/div><div class="money-fig-value ">300\.00/);
  assert.match(month, /money-pos">\+260\.00/);
  assert.match(month, /Budget: 50\.00 of 200\.00/);
  assert.match(month, /150\.00 left/);
  assert.match(renderMonth(page({ budget: { budget_usd: 200, spent_usd: 230, percent: 115, exceeded: true } }), NOW), /money-neg">30\.00 over[\s\S]*data-state="over"/);
  assert.match(renderMonth(page({ budget: {} }), NOW), /Set a budget/);
  assert.match(renderHoldings(page()), /\+500\.00 EGP \(\+11\.1%\)/);
});

test('the list of transactions starts with the newest fifty and escapes what it shows', () => {
  const many = Array.from({ length: 60 }, (_, i) => ({ date: `2026-${pad((i % 12) + 1)}-01`, type: 'Withdrawal', platform: 'binance', entry: `<i>${i}</i>`, amount: -1, currency: 'USDT', status: i ? 'Completed' : 'Pending' }));
  const html = renderTransactions(page({ transactions: many }));
  assert.equal((html.match(/<tr>/g) || []).length, 51, 'fifty rows and the head');
  assert.match(html, /Show all 60/);
  assert.doesNotMatch(html, /<i>\d/);
  assert.equal((renderTransactions(page({ transactions: many.slice(0, 3) })).match(/money-badge warn">Pending/g) || []).length, 1);
});

test('no text of the ledger, an account or a bill becomes markup anywhere on the page', async () => {
  const evil = `"'><img src=x onerror=alert(1)>`;
  // Every text of the answer is hostile; only what decides which parts are drawn stays.
  const keep = new Set(['date', 'last_sync', 'price_at', 'mode', 'type', 'fx_updated']);
  const spoil = (v, key) => {
    if (Array.isArray(v)) return v.map((x) => spoil(x, key));
    if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, spoil(x, k)]));
    return typeof v === 'string' && !keep.has(key) ? `${v}${evil}` : v;
  };
  const day = `${monthShift(0)}-01`;
  const row = (o) => ({ date: day, platform: 'nsave', account: 'nsave', entry: 'x', notes: 'n', currency: 'USD', status: 'Completed', ...o });
  const answer = spoil({
    accounts: ['Bybit', 'QNB', 'Thndr', 'Cash'].map((name) => ({ name, balance: 5, currency: 'USD', type: 'crypto', last_sync: ago(9) })),
    sync: [{ account: 'Bybit', mode: 'auto', ready: true, failing_since: ago(30), why: 'no' }, { account: 'QNB', mode: 'manual', through: '2026-11-01', late: true }, { account: 'New', mode: 'auto', ready: true }],
    holdings: [{ ticker: 'COMI', name: 'Bank', shares: 1, value: 5, price: 5, price_at: ago(1) }],
    transactions: [row({ type: 'Bounty', platform: 'h1', amount: 5 }), row({ type: 'Deposit', platform: 'bybit', amount: 5 }), row({ type: 'Expense', amount: -5 }), row({ type: 'Withdrawal', platform: 'other', amount: -5, status: 'Pending' })],
    recurring: [{ entry: 'VPS', amount: 5, currency: 'EUR', day_of_month: 3, platform: 'OVH', notes: 'n', active: true }],
    summary: { total_egp: 5 }, fx_rates: { USD: 1, EGP: 0.02 }, budget: { budget_usd: 5, spent_usd: 1, percent: 20, month: '2026-12' }, fx_updated: ago(1),
  });
  const view = { innerHTML: '' };
  const context = {
    console, Intl,
    document: { getElementById: () => view, createElement: () => ({}), head: { appendChild() {} }, body: { appendChild() {} } },
    window: { apiFetch: async () => answer, showToast() {} },
  };
  vm.createContext(context);
  vm.runInContext(fs.readFileSync(path.join(repoRoot, 'internal/api/ui/pages/money.js'), 'utf8'), context);
  await context.window.loadMoneyPage();
  const html = view.innerHTML;
  assert.doesNotMatch(html, /Failed to load/);
  for (const part of ['Net worth', 'Accounts', 'Income vs Expenses', 'Bounties by month', 'Income by source', 'Spending by category', 'Stocks', 'Monthly bills', 'Transactions']) assert.ok(html.includes(part), part);
  assert.ok((html.match(/&lt;img|&lt;IMG/g) || []).length > 15, 'the texts are shown');
  assert.doesNotMatch(html, /<img/i);
  // An attribute that let a quote through would leave its handler outside the quotes.
  for (const tag of html.match(/<[a-z][^>]*>/gi)) assert.doesNotMatch(tag.replace(/"[^"]*"/g, '""'), /onerror|'/i, tag);
});
