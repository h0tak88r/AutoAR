/* Money Management page.
   Net worth and this month, the accounts and how each gets its figures, income
   against expenses, bounties by month and year, stocks, monthly bills and the
   list of transactions. Self-contained IIFE — the router calls
   window.loadMoneyPage() when #view-money becomes active. */
(() => {
  'use strict';

  const VIEW_ID = 'view-money';
  let _data = null;
  let _styleInjected = false;
  let _escHandler = null;
  let _loading = false;
  // _fxRates holds the live USD-per-unit table served by GET /api/money
  // (refreshed daily by the backend). Until it loads — or if the FX cache is
  // empty — fxRate() falls back to FX_TO_USD below.
  let _fxRates = null;

  const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

  // ── formatters ───────────────────────────────────────────────────────────

  const NF2 = new Intl.NumberFormat('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  const NF4 = new Intl.NumberFormat('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 4 });
  const NF1 = new Intl.NumberFormat('en-US', { minimumFractionDigits: 1, maximumFractionDigits: 1 });
  const NF0 = new Intl.NumberFormat('en-US', { maximumFractionDigits: 0 });
  const NFC = new Intl.NumberFormat('en-US', { notation: 'compact', maximumFractionDigits: 1 });

  function num(v) {
    if (typeof v === 'number') return Number.isFinite(v) ? v : 0;
    if (v === null || v === undefined || v === '') return 0;
    const n = parseFloat(String(v).replace(/[^0-9.+-]/g, ''));
    return Number.isFinite(n) ? n : 0;
  }

  function fmtMoney(v, currency) {
    const n = num(v);
    const body = Math.abs(n) > 0 && Math.abs(n) < 1 ? NF4.format(n) : NF2.format(n);
    return currency ? `${body} ${currency}` : body;
  }

  function fmtSignedMoney(v, currency) {
    const n = num(v);
    const sign = n > 0 ? '+' : n < 0 ? '-' : '';
    return `${sign}${fmtMoney(Math.abs(n), currency)}`;
  }

  function fmtPct(v) {
    const n = num(v);
    const sign = n > 0 ? '+' : n < 0 ? '-' : '';
    return `${sign}${NF1.format(Math.abs(n))}%`;
  }

  function currencySymbol(cur) {
    switch (String(cur || '').toUpperCase()) {
      case 'USD': return '$';
      case 'EGP': return 'E£';
      case 'EUR': return '€';
      case 'USDT': return '₮';
      default: return '';
    }
  }

  function compactMoney(v, cur) {
    return `${currencySymbol(cur)}${NFC.format(num(v))}`;
  }

  const esc = window.esc || ((v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])));

  function first(obj, keys) {
    if (!obj || typeof obj !== 'object') return undefined;
    for (let i = 0; i < keys.length; i += 1) {
      const v = obj[keys[i]];
      if (v !== undefined && v !== null && v !== '') return v;
    }
    return undefined;
  }

  function titleCase(s) {
    return String(s === null || s === undefined ? '' : s)
      .replace(/[_-]+/g, ' ')
      .replace(/\s+/g, ' ')
      .trim()
      .replace(/\b\w/g, (c) => c.toUpperCase());
  }

  function toDate(v) {
    if (v === null || v === undefined || v === '') return null;
    if (v instanceof Date) return Number.isNaN(v.getTime()) ? null : v;
    let d;
    if (typeof v === 'number') {
      d = new Date(v < 1e12 ? v * 1000 : v);
    } else {
      const s = String(v).trim();
      if (/^\d+$/.test(s)) {
        const n = Number(s);
        d = new Date(n < 1e12 ? n * 1000 : n);
      } else if (/^\d{4}-\d{2}-\d{2}$/.test(s)) {
        d = new Date(`${s}T00:00:00`);
      } else {
        d = new Date(s);
      }
    }
    return d && !Number.isNaN(d.getTime()) ? d : null;
  }

  function fmtDate(v) {
    const d = toDate(v);
    if (!d) return '—';
    return `${String(d.getDate()).padStart(2, '0')} ${MONTHS[d.getMonth()]} ${d.getFullYear()}`;
  }

  function relTime(v) {
    const d = toDate(v);
    if (!d) return '—';
    const secs = Math.max(0, (Date.now() - d.getTime()) / 1000);
    if (secs < 60) return 'just now';
    if (secs < 3600) return `${Math.floor(secs / 60)}m ago`;
    if (secs < 86400) return `${Math.floor(secs / 3600)}h ago`;
    if (secs < 86400 * 30) return `${Math.floor(secs / 86400)}d ago`;
    return fmtDate(d);
  }

  function ymdLocal(date) {
    const d = date || new Date();
    return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
  }

  const badge = (text, warn) => `<span class="money-badge${warn ? ' warn' : ''}">${esc(text)}</span>`;

  function egpValue(v) {
    if (v && typeof v === 'object') {
      return num(v.egp !== undefined ? v.egp : v.total !== undefined ? v.total : v.value);
    }
    return num(v);
  }

  // A ledger entry from before 2000 has a wrong date: it counts in the totals,
  // but in no month or year.
  function ledgerDate(v) {
    const d = toDate(v);
    return d && d.getFullYear() >= 2000 ? d : null;
  }

  // ── data normalisation ───────────────────────────────────────────────────

  function normalize(raw) {
    const src = raw && typeof raw === 'object' ? raw : {};
    const summary = src.summary && typeof src.summary === 'object' ? src.summary : {};
    const asArray = (v) => (Array.isArray(v) ? v : []);

    const accounts = asArray(src.accounts).map((a, i) => {
      const type = first(a, ['type', 'account_type', 'kind', 'category']) || 'Cash';
      return {
        id: first(a, ['id', 'account_id']) || i,
        name: first(a, ['name', 'account', 'account_name', 'label', 'title']) || 'Account',
        balance: num(first(a, ['balance', 'amount', 'value'])),
        currency: String(first(a, ['currency', 'ccy']) || 'EGP').toUpperCase(),
        type,
        typeLower: String(type).toLowerCase(),
        lastSynced: first(a, ['last_synced', 'lastSynced', 'synced_at', 'last_sync', 'updated_at', 'updatedAt']),
      };
    });

    const holdings = asArray(src.holdings).map((h, i) => {
      const rawWeight = first(h, ['weight', 'weight_pct', 'allocation', 'allocation_pct']);
      return {
        id: first(h, ['id', 'holding_id']) || i,
        ticker: String(first(h, ['ticker', 'symbol', 'code', 'name']) || '—').toUpperCase(),
        name: first(h, ['name', 'company']) || '',
        shares: num(first(h, ['shares', 'quantity', 'qty'])),
        value: num(first(h, ['value_egp', 'value', 'market_value', 'current_value'])),
        currency: String(first(h, ['currency']) || 'EGP').toUpperCase(),
        pnl: num(first(h, ['pnl_egp', 'pnl', 'profit', 'gain', 'change'])),
        pnlPct: num(first(h, ['pnl_pct', 'pnl_percent', 'profit_pct', 'gain_pct', 'change_pct'])),
        weight: num(rawWeight),
        hasWeight: rawWeight !== undefined,
        price: num(first(h, ['price'])),
        priceAt: first(h, ['price_at']) || '',
      };
    });

    const transactions = asArray(src.transactions).map((t, i) => {
      const type = first(t, ['type', 'kind', 'category']) || 'Transfer';
      const status = first(t, ['status']) || 'Completed';
      const date = first(t, ['date', 'tx_date', 'transaction_date', 'created_at', 'createdAt']);
      return {
        id: first(t, ['id', 'transaction_id']) || i,
        date,
        ts: ledgerDate(date),
        entry: first(t, ['entry', 'description', 'name', 'title']) || '—',
        type,
        typeLower: String(type).toLowerCase(),
        platform: first(t, ['platform', 'source', 'exchange']) || '—',
        account: first(t, ['account', 'account_name']) || '',
        amount: num(first(t, ['amount', 'value', 'total'])),
        currency: String(first(t, ['currency', 'ccy']) || 'EGP').toUpperCase(),
        status,
        statusLower: String(status).toLowerCase(),
        notes: first(t, ['notes', 'note', 'memo', 'comment']) || '',
      };
    }).sort((a, b) => ((b.ts ? b.ts.getTime() : 0) - (a.ts ? a.ts.getTime() : 0)));

    const holdingsValue = holdings.reduce((s, h) => s + h.value, 0);
    const totalPnl = holdings.reduce((s, h) => s + h.pnl, 0);
    const costBasis = holdingsValue - totalPnl;
    const totalPnlPct = costBasis > 0
      ? (totalPnl / costBasis) * 100
      : (holdings.length ? holdings.reduce((s, h) => s + h.pnlPct, 0) / holdings.length : 0);

    const hasWeights = holdings.some((h) => h.hasWeight);
    const weightSum = holdings.reduce((s, h) => s + (h.hasWeight ? h.weight : 0), 0);
    const fractional = hasWeights && weightSum > 0 && weightSum <= 1.02;
    holdings.forEach((h) => {
      let w;
      if (h.hasWeight) w = fractional ? h.weight * 100 : h.weight;
      else w = holdingsValue > 0 ? (h.value / holdingsValue) * 100 : 0;
      h.weightPct = Math.max(0, Math.min(100, w));
    });

    const egpAccounts = accounts
      .filter((a) => a.currency === 'EGP')
      .reduce((s, a) => s + a.balance, 0);

    const stocksEgp = summary.stocks_egp !== undefined && summary.stocks_egp !== null
      ? num(summary.stocks_egp)
      : holdingsValue;

    const bountiesUsd = summary.bounties_usd !== undefined && summary.bounties_usd !== null
      ? num(summary.bounties_usd)
      : transactions
        .filter((t) => t.typeLower.indexOf('bounty') !== -1 && t.currency === 'USD')
        .reduce((s, t) => s + t.amount, 0);

    const cryptoUsdt = summary.crypto_usdt !== undefined && summary.crypto_usdt !== null
      ? num(summary.crypto_usdt)
      : accounts
        .filter((a) => a.typeLower.indexOf('crypto') !== -1 && a.currency === 'USDT')
        .reduce((s, a) => s + a.balance, 0);

    const netWorth = egpValue(src.net_worth) || egpValue(summary.total_egp);
    const totalEgp = netWorth || (stocksEgp + egpAccounts);

    // Live FX first, so every helper below (toUsd, chart series) uses it.
    setFXRates(src.fx_rates);

    const recurring = asArray(src.recurring).map((r, i) => ({
      id: first(r, ['id', 'entry']) || i,
      entry: first(r, ['entry', 'name']) || '—',
      type: first(r, ['type']) || 'Expense',
      amount: Math.abs(num(first(r, ['amount', 'value']))),
      currency: String(first(r, ['currency', 'ccy']) || 'USD').toUpperCase(),
      dayOfMonth: Math.max(1, Math.min(31, num(first(r, ['day_of_month', 'day'])) || 1)),
      platform: first(r, ['platform']) || '',
      active: r && r.active !== false,
      notes: first(r, ['notes']) || '',
      lastCreated: first(r, ['last_created']) || '',
    }));

    const b = src.budget && typeof src.budget === 'object' ? src.budget : {};
    const budget = {
      budgetUsd: num(b.budget_usd),
      spentUsd: num(b.spent_usd),
      remainingUsd: num(b.remaining_usd),
      percent: num(b.percent),
      exceeded: !!b.exceeded,
      month: b.month || '',
      recurringUsd: num(b.recurring_usd !== undefined ? b.recurring_usd : src.recurring_total_usd),
    };

    return {
      accounts,
      holdings,
      transactions,
      recurring,
      budget,
      sync: asArray(src.sync),
      fxUpdated: (src.fx_updated && !String(src.fx_updated).startsWith('0001')) ? src.fx_updated : '',
      totals: {
        totalEgp,
        bountiesUsd,
        cryptoUsdt,
        stocksEgp,
        cryptoEgp: num(summary.crypto_egp),
        bountiesEgp: num(summary.bounties_egp),
        cashEgp: num(summary.cash_egp),
        holdingsValue,
        totalPnl,
        totalPnlPct,
      },
    };
  }

  // ── analytics ────────────────────────────────────────────────────────────
  //
  // Everything below is pure: it takes the normalised transactions and returns
  // plain data. Charts only format what these helpers produce, which keeps the
  // numbers testable without a DOM (see tests/ui/money.test.js).

  // Approximate FX to USD, used only until the live rates arrive (or when the
  // backend cache has no entry for a currency). The ledger mixes currencies
  // (nsave is EUR/GBP/USD, Binance USDT, Thndr EGP), so every chart normalises
  // through this table. Unknown currencies are counted at face value rather
  // than dropped.
  const FX_TO_USD = { USD: 1, USDT: 1, USDC: 1, EUR: 1.08, GBP: 1.27, EGP: 0.02 };

  // setFXRates installs the live table from the /api/money payload.
  function setFXRates(rates) {
    if (!rates || typeof rates !== 'object') return;
    const clean = {};
    Object.keys(rates).forEach((k) => {
      const v = num(rates[k]);
      if (v > 0) clean[String(k).toUpperCase()] = v;
    });
    if (Object.keys(clean).length) _fxRates = clean;
  }

  function fxRate(currency) {
    const c = String(currency || 'USD').trim().toUpperCase();
    if (_fxRates && Object.prototype.hasOwnProperty.call(_fxRates, c)) return _fxRates[c];
    return Object.prototype.hasOwnProperty.call(FX_TO_USD, c) ? FX_TO_USD[c] : 1;
  }

  function toUsd(amount, currency) {
    return num(amount) * fxRate(currency);
  }

  function round2(v) {
    const n = num(v);
    return Math.round(n * 100) / 100;
  }

  function monthKeyOf(d) {
    return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`;
  }

  // Explicit transfers are internal money movement, never income or spending,
  // whatever their sign. General income is deliberately narrower than bounty
  // income: direct platform payouts are attribution rows, while deposits and
  // dividends are the cash arrivals counted by the general cash-flow charts.
  function isExplicitTransfer(t) {
    return String(t.typeLower || '').indexOf('transfer') !== -1;
  }

  // The user's own cash venues. A row that names a *different* owned venue (or
  // says internal/self) is one leg of a move between pockets, never external
  // cash income or spending. Naming only its own platform — an ordinary
  // "Binance deposit" — is not evidence of an internal move.
  const OWNED_ACCOUNTS = ['binance', 'bybit', 'nsave', 'qnb'];

  function ownedAccountsIn(text) {
    const hay = String(text || '').toLowerCase();
    return OWNED_ACCOUNTS.filter((name) => hay.indexOf(name) !== -1);
  }

  function hasInternalTransferWording(text) {
    const hay = String(text || '').toLowerCase();
    return /\b(?:internal|self)[\s_-]*(?:transfer|movement|move|top[\s_-]?up)\b/.test(hay)
      || /\b(?:between|across)\s+(?:my|own)\s+(?:own\s+)?accounts?\b/.test(hay)
      || /\bown\s+(?:bank\s+|brokerage\s+|trading\s+)?accounts?\b/.test(hay)
      || /\b(?:to|from)\s+myself\b/.test(hay);
  }

  function isInternalOwnedTransfer(t) {
    const hay = `${t.entry || ''} ${t.notes || ''}`;
    if (hasInternalTransferWording(hay)) return true;
    const own = isNSave(t) ? 'nsave' : platformKeyOf(t);
    return ownedAccountsIn(hay).some((name) => name !== own);
  }

  function isCashFlowCompleted(t) {
    const status = String(t.status || '').trim().toLowerCase();
    return !status || ['completed', 'complete', 'success', 'succeeded', 'settled', 'paid'].includes(status);
  }

  function isGeneralIncome(t) {
    if (!isCashFlowCompleted(t) || num(t.amount) <= 0 || isExplicitTransfer(t) || isInternalOwnedTransfer(t)) return false;
    const ty = String(t.typeLower || '');
    const source = isNSave(t) ? 'nsave' : platformKeyOf(t);
    if (source !== 'binance' && source !== 'bybit' && source !== 'nsave' && source !== 'qnb') return false;
    if (ty.indexOf('deposit') !== -1) return true;
    // The backend recategorises qualifying nsave ACH deposits as Bounty. They
    // remain nsave cash arrivals even though their display type has changed.
    return source === 'nsave' && ty.indexOf('bounty') !== -1 && isNSaveBountyDeposit(t);
  }

  function isCryptoDestination(t) {
    const hay = `${t.entry || ''} ${t.notes || ''}`.toLowerCase();
    return hay.indexOf('binance') !== -1
      || hay.indexOf('bybit') !== -1
      || /crypto\s*(?:wallet|address|account)/.test(hay)
      || /\b(?:usdt|usdc|btc|bitcoin|eth|ethereum)\b/.test(hay);
  }

  function isNSaveCryptoMovement(t) {
    return isNSave(t) && num(t.amount) < 0 && isCryptoDestination(t);
  }

  function isGeneralExpense(t) {
    if (!isCashFlowCompleted(t) || num(t.amount) >= 0 || isExplicitTransfer(t) || isInternalOwnedTransfer(t) || isNSaveCryptoMovement(t)) return false;
    const ty = String(t.typeLower || '');
    const source = isNSave(t) ? 'nsave' : platformKeyOf(t);
    // QNB debits leave for the EGP account they are spent from, or are bank
    // fees: both count as spending.
    if (source === 'binance' || source === 'bybit' || source === 'qnb') return ty.indexOf('withdraw') !== -1;
    if (source !== 'nsave') return false;
    return ['expense', 'withdraw', 'debit', 'bill', 'payment', 'purchase', 'fee']
      .some((kind) => ty.indexOf(kind) !== -1);
  }

  function txKind(t) {
    if (isExplicitTransfer(t) || isInternalOwnedTransfer(t) || isNSaveCryptoMovement(t)) return 'transfer';
    if (isGeneralIncome(t)) return 'income';
    if (isGeneralExpense(t)) return 'expense';
    return 'other';
  }

  function isNSave(t) {
    return String(t.platform || '').toLowerCase() === 'nsave'
      || String(t.account || '').toLowerCase() === 'nsave';
  }

  function isNSaveBountyDeposit(t) {
    if (!isNSave(t)) return false;
    const e = String(t.entry || '').toLowerCase();
    return e.indexOf('hacker') !== -1 || e.indexOf('ach deposit') !== -1;
  }

  // Bounty rows remain visible in the transaction table for attribution. The
  // aggregate charts use direct platform payouts only: an nsave ACH receipt is
  // already general cash income and must not count as a second bounty.
  function isBountyIncome(t) {
    if (num(t.amount) <= 0 || isExplicitTransfer(t)) return false;
    // A bounty-platform award is not a move between owned pockets, even when its
    // report title or program names Binance, Bybit or nsave.
    const venue = isNSave(t) ? 'nsave' : platformKeyOf(t);
    if (OWNED_ACCOUNTS.indexOf(venue) !== -1 && isInternalOwnedTransfer(t)) return false;
    if (String(t.typeLower || '').indexOf('bounty') !== -1) return true;
    return isNSaveBountyDeposit(t);
  }

  function isDirectBountyIncome(t) {
    if (!isBountyIncome(t) || isNSaveBountyDeposit(t)) return false;
    if (String(t.typeLower || '').indexOf('bounty') === -1) return false;
    return ['binance', 'bybit', 'nsave', 'qnb'].indexOf(platformKeyOf(t)) === -1;
  }

  // monthSequence lists every YYYY-MM between two keys, inclusive, so charts
  // keep an honest timeline instead of collapsing gaps.
  function monthSequence(startKey, endKey) {
    const out = [];
    if (!startKey || !endKey) return out;
    let [y, m] = startKey.split('-').map(Number);
    const [ey, em] = endKey.split('-').map(Number);
    let guard = 0;
    while ((y < ey || (y === ey && m <= em)) && guard < 600) {
      out.push(`${y}-${String(m).padStart(2, '0')}`);
      m += 1;
      if (m > 12) { m = 1; y += 1; }
      guard += 1;
    }
    return out;
  }

  // lastMonths lists the `limit` months up to `end`, or fewer when the first
  // entry is younger. It counts back from the end: one entry with a date from
  // decades ago does not move the window.
  function lastMonths(first, end, limit) {
    const n = limit && limit > 0 ? limit : 12;
    const [y, m] = end.split('-').map(Number);
    const start = monthKeyOf(new Date(y, m - n, 1));
    return monthSequence(first > start ? first : start, end);
  }

  // monthlyBountySeries groups bounty income by calendar month in USD,
  // zero-filling the quiet months and keeping the last `limit` (12 by default).
  function monthlyBountySeries(transactions, limit) {
    const rows = (transactions || []).filter((t) => t.ts && isDirectBountyIncome(t));
    if (!rows.length) return [];
    const byMonth = new Map();
    rows.forEach((t) => {
      const key = monthKeyOf(t.ts);
      const b = byMonth.get(key) || { key, total: 0, count: 0 };
      b.total += toUsd(t.amount, t.currency);
      b.count += 1;
      byMonth.set(key, b);
    });
    const keys = Array.from(byMonth.keys()).sort();
    return lastMonths(keys[0], keys[keys.length - 1], limit)
      .map((key) => byMonth.get(key) || { key, total: 0, count: 0 })
      .map((b) => ({ key: b.key, total: round2(b.total), count: b.count }));
  }

  // yearlyBountySeries is the same data grouped by calendar year.
  function yearlyBountySeries(transactions) {
    const rows = (transactions || []).filter((t) => t.ts && isDirectBountyIncome(t));
    if (!rows.length) return [];
    const byYear = new Map();
    rows.forEach((t) => {
      const key = String(t.ts.getFullYear());
      const b = byYear.get(key) || { key, total: 0, count: 0 };
      b.total += toUsd(t.amount, t.currency);
      b.count += 1;
      byYear.set(key, b);
    });
    const years = Array.from(byYear.keys()).map(Number).sort((a, b) => a - b);
    const out = [];
    for (let y = years[0]; y <= years[years.length - 1]; y += 1) {
      out.push(byYear.get(String(y)) || { key: String(y), total: 0, count: 0 });
    }
    return out.map((b) => ({ key: b.key, total: round2(b.total), count: b.count }));
  }

  // monthlyIncomeExpense is the general cash-flow series (USD) up to this month:
  // only actual deposits and allowed withdrawals/merchant debits are included.
  function monthlyIncomeExpense(transactions, limit, now = new Date()) {
    const rows = (transactions || []).filter((t) => t.ts && (txKind(t) === 'income' || txKind(t) === 'expense'));
    if (!rows.length) return [];
    const byMonth = new Map();
    rows.forEach((t) => {
      const key = monthKeyOf(t.ts);
      const b = byMonth.get(key) || { key, income: 0, expense: 0 };
      const usd = toUsd(t.amount, t.currency);
      if (usd > 0) b.income += usd;
      else b.expense += Math.abs(usd);
      byMonth.set(key, b);
    });
    const keys = Array.from(byMonth.keys()).sort();
    return lastMonths(keys[0], monthKeyOf(now), limit)
      .map((key) => byMonth.get(key) || { key, income: 0, expense: 0 })
      .map((b) => ({ key: b.key, income: round2(b.income), expense: round2(b.expense) }));
  }

  // platformKeyOf folds the platform spellings used across importers into the
  // filter keys the table exposes.
  function platformKeyOf(t) {
    const p = String(t.platform || '').toLowerCase().trim();
    const a = String(t.account || '').toLowerCase().trim();
    // The account is the real ledger venue. The backend re-categorises an nsave
    // ACH receipt to Platform=h1, Account=nsave; it must keep resolving to
    // nsave so the platform filter and the table agree with income-by-source.
    if (a.indexOf('nsave') !== -1) return 'nsave';
    if (p === 'h1' || p.indexOf('hackerone') !== -1 || a.indexOf('hackerone') !== -1) return 'h1';
    if (p === 'ywh' || p.indexOf('yeswehack') !== -1 || a.indexOf('yeswehack') !== -1) return 'ywh';
    if (p === 'bc' || p.indexOf('bugcrowd') !== -1 || a === 'bc' || a.indexOf('bugcrowd') !== -1) return 'bc';
    if (p === 'it' || p.indexOf('intigriti') !== -1 || a === 'it' || a.indexOf('intigriti') !== -1) return 'it';
    if (p.indexOf('binance') !== -1) return 'binance';
    if (p.indexOf('bybit') !== -1) return 'bybit';
    if (p.indexOf('nsave') !== -1 || a.indexOf('nsave') !== -1) return 'nsave';
    if (p === 'qnb' || a === 'qnb') return 'qnb';
    return 'other';
  }

  const PLATFORM_DISPLAY = {
    binance: 'Binance', bybit: 'Bybit', nsave: 'nsave', qnb: 'QNB',
    h1: 'H1', ywh: 'YWH', bc: 'Bugcrowd', it: 'Intigriti', cantina: 'Cantina',
  };

  // platformDisplayOf keeps the ledger's Platform column consistent with the
  // filter key. A re-categorised nsave row carries Platform=h1 but
  // Account=nsave, so the canonical nsave key is what the table must show;
  // every other row keeps the spelling its importer wrote.
  function platformDisplayOf(t) {
    const key = platformKeyOf(t);
    const raw = String(t.platform || '').trim();
    if (key === 'nsave') return 'nsave';
    if (raw) return raw;
    return PLATFORM_DISPLAY[key] || '—';
  }

  const SOURCE_LABELS = {
    binance: 'Binance', bybit: 'Bybit', nsave: 'nsave', qnb: 'QNB',
  };
  // incomeBySource sums only general cash income (USD), biggest first.
  function incomeBySource(transactions) {
    const map = new Map();
    (transactions || []).forEach((t) => {
      if (txKind(t) !== 'income') return;
      const key = isNSave(t) ? 'nsave' : platformKeyOf(t);
      const name = SOURCE_LABELS[key];
      if (!name) return;
      map.set(name, (map.get(name) || 0) + toUsd(t.amount, t.currency));
    });
    return Array.from(map.entries())
      .map(([name, total]) => ({ name, total: round2(total) }))
      .filter((s) => s.total > 0)
      .sort((a, b) => b.total - a.total);
  }

  // Spending categories, checked in order; the first keyword hit wins.
  const SPEND_RULES = [
    { name: 'Cloud', match: ['google', 'gcp', 'oracle', 'aws', 'azure', 'ovh', 'digitalocean', 'hetzner', 'cloud'] },
    { name: 'AI', match: ['claude', 'anthropic', 'openai', 'chatgpt', 'deepseek', 'gemini', 'cursor', 'perplexity'] },
    { name: 'Gaming', match: ['codashop', 'my.games', 'steam', 'playstation', 'xbox', 'nintendo'] },
    { name: 'Payment fees', match: ['paypal', 'fee', 'charge', 'commission'] },
    { name: 'EGP account', match: ['egp account'] },
    { name: 'Exchange withdrawals', match: ['binance', 'bybit', 'transfer', 'withdraw'] },
  ];
  const OTHER_SPEND = { name: 'Other' };

  function expenseCategory(t) {
    const hay = `${t.entry || ''} ${t.notes || ''}`.toLowerCase();
    for (let i = 0; i < SPEND_RULES.length; i += 1) {
      const rule = SPEND_RULES[i];
      if (rule.match.some((m) => hay.indexOf(m) !== -1)) return rule.name;
    }
    return OTHER_SPEND.name;
  }

  // expenseByCategory sums allowed general expenses per category (USD).
  function expenseByCategory(transactions) {
    const map = new Map();
    (transactions || []).forEach((t) => {
      if (txKind(t) !== 'expense') return;
      const name = expenseCategory(t);
      map.set(name, (map.get(name) || 0) + Math.abs(toUsd(t.amount, t.currency)));
    });
    const order = SPEND_RULES.map((r) => r.name).concat([OTHER_SPEND.name]);
    return order
      .filter((name) => (map.get(name) || 0) > 0)
      .map((name) => ({ name, total: round2(map.get(name)) }));
  }

  // incomeStats powers the summary cards. Income and expenses are USD
  // equivalents over every recorded row; the month figures use the local
  // calendar month, and the average spans the last six calendar months
  // (quiet months count as zero, which is the honest denominator).
  function incomeStats(transactions, now) {
    const today = now instanceof Date ? now : new Date();
    const nowKey = monthKeyOf(today);
    const byMonth = new Map();
    let totalIncome = 0;
    let totalExpense = 0;
    let monthIncome = 0;
    let monthExpense = 0;

    (transactions || []).forEach((t) => {
      const kind = txKind(t);
      if (kind !== 'income' && kind !== 'expense') return;
      const usd = toUsd(t.amount, t.currency);
      if (usd > 0) totalIncome += usd;
      else totalExpense += Math.abs(usd);
      if (!t.ts) return;
      const key = monthKeyOf(t.ts);
      const b = byMonth.get(key) || { income: 0, expense: 0 };
      if (usd > 0) b.income += usd;
      else b.expense += Math.abs(usd);
      byMonth.set(key, b);
      if (key === nowKey) {
        if (usd > 0) monthIncome += usd;
        else monthExpense += Math.abs(usd);
      }
    });

    let windowIncome = 0;
    for (let i = 5; i >= 0; i -= 1) {
      const key = monthKeyOf(new Date(today.getFullYear(), today.getMonth() - i, 1));
      windowIncome += (byMonth.get(key) || {}).income || 0;
    }

    return {
      totalIncome: round2(totalIncome),
      totalExpense: round2(totalExpense),
      net: round2(totalIncome - totalExpense),
      monthIncome: round2(monthIncome),
      monthExpense: round2(monthExpense),
      avgMonthlyIncome: round2(windowIncome / 6),
    };
  }

  const KIND_FILTERS = [
    { key: 'all', label: 'All' },
    { key: 'income', label: 'Income' },
    { key: 'expenses', label: 'Expenses' },
    { key: 'bounty', label: 'Bounty' },
    { key: 'transfers', label: 'Transfers' },
  ];

  const PLATFORM_FILTERS = [
    { key: 'all', label: 'All' },
    { key: 'nsave', label: 'nsave' },
    { key: 'h1', label: 'H1' },
    { key: 'ywh', label: 'YWH' },
    { key: 'bc', label: 'Bugcrowd' },
    { key: 'it', label: 'Intigriti' },
    { key: 'cantina', label: 'Cantina' },
    { key: 'binance', label: 'Binance' },
    { key: 'bybit', label: 'Bybit' },
    { key: 'qnb', label: 'QNB' },
  ];

  // _txFilter holds the active ledger filters; render() re-runs on change.
  let _txFilter = { kind: 'all', platform: 'all' };
  // The list starts with the newest; the rest comes with a click.
  const TX_FIRST = 50;
  let _txAll = false;
  let _budgetOpen = false;

  function filterTransactions(transactions, kind, platform) {
    const k = kind || 'all';
    const p = platform || 'all';
    return (transactions || []).filter((t) => {
      if (p !== 'all' && platformKeyOf(t) !== p) return false;
      switch (k) {
        case 'income': return txKind(t) === 'income';
        case 'expenses': return txKind(t) === 'expense';
        case 'bounty': return String(t.typeLower || '').indexOf('bounty') !== -1 || isBountyIncome(t);
        case 'transfers': return txKind(t) === 'transfer';
        default: return true;
      }
    });
  }

  // ── styles ───────────────────────────────────────────────────────────────

  function injectStyles() {
    if (_styleInjected) return;
    _styleInjected = true;
    const style = document.createElement('style');
    style.id = 'money-page-styles';
    style.textContent = `
      /* ── Money page ─────────────────────────────────────────────────────── */
      #view-money { --money-in: var(--accent-emerald); --money-out: var(--accent-red); font-variant-numeric: tabular-nums; }
      #view-money > .money-card, .money-two { margin-bottom: 16px; }
      .money-two { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px; align-items: start; }
      .money-top { align-items: stretch; }

      .money-card {
        background: var(--bg-card);
        border: 1px solid var(--border);
        border-radius: 14px;
        padding: 20px 22px;
        min-width: 0;
      }
      .money-card-head { display: flex; align-items: center; justify-content: space-between; gap: 8px 14px; flex-wrap: wrap; min-height: 28px; margin-bottom: 14px; }
      .money-card-title { font-size: 14px; font-weight: 600; color: var(--text-primary); display: flex; align-items: center; gap: 7px; }
      .money-card-meta { font-size: 12px; color: var(--text-muted); display: flex; flex-wrap: wrap; gap: 4px 16px; }
      .money-card-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
      .money-hintmark {
        width: 15px; height: 15px; border-radius: 50%;
        display: inline-flex; align-items: center; justify-content: center;
        border: 1px solid var(--border-bright); color: var(--text-muted);
        font-size: 10px; font-weight: 600; line-height: 1; cursor: help;
      }
      .money-mini { padding: 4px 11px; font-size: 12px; }
      .money-pos { color: var(--money-in); }
      .money-neg { color: var(--money-out); }
      .money-strong { color: var(--text-primary); font-weight: 500; }
      .money-subtle { color: var(--text-muted); font-size: 12px; }
      .money-num { white-space: nowrap; }

      .money-more { position: relative; }
      .money-more summary { list-style: none; cursor: pointer; }
      .money-more summary::-webkit-details-marker { display: none; }
      .money-more-menu {
        position: absolute; right: 0; top: calc(100% + 6px); z-index: 30; min-width: 210px; padding: 5px;
        background: var(--bg-card); border: 1px solid var(--border-bright); border-radius: 10px; box-shadow: 0 12px 32px rgba(0, 0, 0, 0.28);
      }
      .money-more-menu button {
        display: block; width: 100%; padding: 8px 10px; border: 0; border-radius: 7px; background: none;
        color: var(--text-primary); font: inherit; font-size: 13px; text-align: left; cursor: pointer;
      }
      .money-more-menu button:hover, .money-more-menu button:focus-visible { background: var(--bg-card-hover); }

      /* Net worth and this month */
      .money-hero { font-size: 36px; font-weight: 650; letter-spacing: -0.02em; line-height: 1.15; color: var(--text-primary); overflow-wrap: anywhere; }
      .money-hero small { font-size: 16px; font-weight: 500; letter-spacing: 0; color: var(--text-muted); }
      .money-hero-sub { margin: 4px 0 20px; font-size: 13px; color: var(--text-muted); }
      .money-figs { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 14px; margin-bottom: 16px; }
      .money-fig-label { font-size: 12px; color: var(--text-muted); }
      .money-fig-value { margin-top: 2px; font-size: 22px; font-weight: 600; letter-spacing: -0.01em; color: var(--text-primary); overflow-wrap: anywhere; }
      .money-fig-value.money-pos { color: var(--money-in); }
      .money-fig-value.money-neg { color: var(--money-out); }
      .money-line { display: flex; align-items: center; justify-content: space-between; gap: 6px 12px; flex-wrap: wrap; min-height: 46px; border-top: 1px solid var(--border); font-size: 13px; color: var(--text-secondary); }
      .money-line b { font-weight: 600; color: var(--text-primary); }
      .money-line b.money-neg { color: var(--money-out); }
      .money-line-end { display: flex; align-items: center; gap: 10px; }
      .money-meter, .money-bars-track { height: 6px; border-radius: 99px; background: color-mix(in srgb, var(--text-muted) 20%, transparent); overflow: hidden; }
      .money-meter i, .money-bars-track i { display: block; height: 100%; border-radius: 99px; background: var(--accent-cyan); }
      .money-meter[data-state="near"] i { background: var(--accent-amber); }
      .money-meter[data-state="over"] i { background: var(--money-out); }
      .money-budget-form { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; padding-top: 12px; border-top: 1px solid var(--border); font-size: 13px; color: var(--text-secondary); }
      .money-budget-form input { width: 110px; padding: 6px 10px; border: 1px solid var(--border-bright); border-radius: 8px; background: var(--bg-input); color: var(--text-primary); font: inherit; }

      .money-bars { display: grid; gap: 11px; }
      .money-bars-row { display: grid; grid-template-columns: minmax(0, 9.5em) minmax(40px, 1fr) minmax(0, auto) 3em; align-items: center; gap: 12px; font-size: 13px; }
      .money-bars-name { color: var(--text-secondary); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
      .money-bars-val { min-width: 8.5em; text-align: right; color: var(--text-primary); white-space: nowrap; }
      .money-bars-pct { text-align: right; font-size: 12px; color: var(--text-muted); }

      /* Accounts */
      .money-accts { display: grid; grid-template-columns: repeat(auto-fill, minmax(172px, 1fr)); gap: 12px; }
      .money-acct { border: 1px solid var(--border); border-radius: 12px; padding: 13px 15px; min-width: 0; }
      .money-acct-name { font-size: 12px; color: var(--text-secondary); }
      .money-acct-bal { margin: 3px 0 8px; font-size: 17px; font-weight: 600; color: var(--text-primary); overflow-wrap: anywhere; }
      .money-acct-bal small { font-size: 11px; font-weight: 500; color: var(--text-muted); }
      .money-acct-state { display: flex; align-items: baseline; gap: 7px; font-size: 12px; line-height: 1.4; color: var(--text-muted); }
      .money-acct-state i { flex: 0 0 7px; height: 7px; border-radius: 50%; border: 1.5px solid var(--text-muted); }
      .money-acct[data-kind="ok"] .money-acct-state i { border: 0; background: var(--money-in); }
      .money-acct[data-kind="warn"] .money-acct-state i { border: 0; background: var(--accent-amber); }
      .money-acct[data-kind="warn"] .money-acct-state { color: var(--accent-amber); }
      .money-acct-why { margin-top: 6px; font-size: 12px; line-height: 1.45; color: var(--text-secondary); overflow-wrap: anywhere; }

      /* Charts */
      .money-plot { --up: var(--accent-cyan); padding-top: 6px; }
      .money-plot[data-flow] { --up: var(--money-in); }
      .money-plot-area { position: relative; height: 200px; margin-left: 48px; }
      .money-plot[data-flow] .money-plot-area { height: 260px; }
      .money-gl { position: absolute; left: 0; right: 0; height: 0; border-top: 1px solid var(--border); }
      .money-gl.zero { border-color: var(--border-strong, var(--border-bright)); }
      .money-gl span { position: absolute; right: 100%; margin-right: 9px; transform: translateY(-50%); font-size: 11px; color: var(--text-muted); white-space: nowrap; }
      .money-cols { position: absolute; inset: 0; display: flex; }
      .money-col { position: relative; flex: 1 1 0; min-width: 0; border-radius: 6px; outline: none; }
      .money-col:hover, .money-col:focus-visible { background: color-mix(in srgb, var(--text-muted) 11%, transparent); }
      .money-col > i { position: absolute; left: 50%; width: min(26px, 62%); transform: translateX(-50%); min-height: 2px; }
      .money-col > i.up { background: var(--up); border-radius: 4px 4px 0 0; }
      .money-col > i.down { background: var(--money-out); border-radius: 0 0 4px 4px; }
      .money-col > i b { position: absolute; bottom: 100%; left: 50%; transform: translateX(-50%); margin-bottom: 3px; font-size: 11px; font-style: normal; font-weight: 600; color: var(--text-secondary); white-space: nowrap; }
      .money-x { display: flex; margin: 8px 0 0 48px; }
      .money-x span { flex: 1 1 0; min-width: 0; text-align: center; font-size: 11px; line-height: 1.35; color: var(--text-muted); }
      .money-x em { display: block; font-size: 10px; font-style: normal; color: var(--text-faint); }
      .money-tip {
        display: none; position: absolute; top: 8px; z-index: 5; min-width: 176px; padding: 10px 12px; pointer-events: none;
        background: var(--bg-card); border: 1px solid var(--border-bright); border-radius: 10px; box-shadow: 0 10px 28px rgba(0, 0, 0, 0.28); font-size: 12px;
      }
      .money-col.first .money-tip { left: calc(50% + 20px); }
      .money-col.last .money-tip { right: calc(50% + 20px); }
      .money-col:hover .money-tip, .money-col:focus-visible .money-tip { display: grid; gap: 5px; }
      .money-tip strong { font-weight: 600; color: var(--text-primary); }
      .money-tip span { display: flex; align-items: center; gap: 7px; color: var(--text-secondary); white-space: nowrap; }
      .money-tip span b { margin-left: auto; padding-left: 14px; font-weight: 600; color: var(--text-primary); }
      .money-tip [data-key], .money-key [data-key] { flex: none; width: 9px; height: 9px; border-radius: 3px; background: var(--money-in); }
      .money-tip [data-key="down"], .money-key [data-key="down"] { background: var(--money-out); }
      .money-key { display: inline-flex; align-items: center; gap: 7px; }
      .money-key b { font-weight: 600; color: var(--text-primary); }
      .money-foot { margin-top: 14px; font-size: 12px; color: var(--text-muted); }

      /* Tables */
      .money-table-wrap { overflow-x: auto; }
      .money-table { width: 100%; border-collapse: collapse; font-size: 13px; }
      .money-table th { padding: 0 12px 8px 0; text-align: left; font-size: 12px; font-weight: 500; color: var(--text-muted); white-space: nowrap; border-bottom: 1px solid var(--border); }
      .money-table td { padding: 10px 12px 10px 0; border-bottom: 1px solid var(--border); color: var(--text-secondary); vertical-align: middle; }
      .money-table tbody tr:last-child td { border-bottom: 0; }
      .money-table :is(th, td):last-child { padding-right: 0; }
      .money-table .money-right { text-align: right; }
      .money-table td.money-pos { color: var(--money-in); }
      .money-table td.money-strong { color: var(--text-primary); }
      .money-paused { opacity: 0.6; }
      .money-rowbtns { width: 1%; white-space: nowrap; }
      .money-sum { display: flex; align-items: baseline; gap: 12px; flex-wrap: wrap; margin-bottom: 14px; font-size: 13px; }
      .money-sum b { font-size: 18px; font-weight: 600; color: var(--text-primary); }
      .money-date { width: 1%; white-space: nowrap; }
      .money-ledger { min-width: 640px; }
      .money-entry { max-width: 0; width: 55%; }
      .money-entry > div { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
      .money-badge { display: inline-block; padding: 1px 9px; border-radius: 99px; border: 1px solid var(--border-bright); font-size: 12px; color: var(--text-secondary); white-space: nowrap; }
      .money-badge.warn { border-color: transparent; background: var(--accent-amber-dim); color: var(--accent-amber); }
      .money-showall { display: block; margin: 14px auto 0; }

      .money-filters { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; margin-bottom: 16px; }
      .money-seg { display: inline-flex; flex-wrap: wrap; gap: 2px; padding: 3px; border-radius: 10px; background: color-mix(in srgb, var(--text-muted) 12%, transparent); }
      .money-seg button { padding: 5px 13px; border: 0; border-radius: 7px; background: none; color: var(--text-secondary); font: inherit; font-size: 13px; cursor: pointer; }
      .money-seg button:hover { color: var(--text-primary); }
      .money-seg button[aria-pressed="true"] { background: var(--bg-card); color: var(--text-primary); font-weight: 600; box-shadow: 0 1px 3px rgba(0, 0, 0, 0.18); }
      .money-filters select { padding: 7px 30px 7px 11px; border: 1px solid var(--border-bright); border-radius: 9px; background-color: var(--bg-input); color: var(--text-primary); font: inherit; font-size: 13px; }

      .money-empty { padding: 26px 12px; text-align: center; font-size: 13px; line-height: 1.6; color: var(--text-muted); }
      .money-empty strong { color: var(--text-secondary); font-weight: 600; }

      /* ── Add-transaction modal ─────────────────────────────────────────── */
      body.money-modal-open { overflow: hidden; }
      .money-modal-overlay {
        position: fixed;
        inset: 0;
        background: rgba(0, 0, 0, 0.5);
        display: flex;
        align-items: center;
        justify-content: center;
        z-index: 1000;
        padding: 20px;
      }
      .money-modal {
        width: 560px;
        max-width: 100%;
        max-height: 90vh;
        overflow-y: auto;
        background: var(--bg-card);
        border: 1px solid var(--border);
        border-radius: 12px;
        padding: 20px;
        box-shadow: 0 24px 64px rgba(0, 0, 0, 0.45);
      }
      .money-modal-head {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 12px;
        margin-bottom: 16px;
      }
      .money-modal-title { font-size: 16px; font-weight: 700; color: var(--text-primary); }
      .money-modal-close {
        background: transparent;
        border: 0;
        color: var(--text-muted);
        font-size: 22px;
        line-height: 1;
        padding: 2px 6px;
        cursor: pointer;
        border-radius: 6px;
      }
      .money-modal-close:hover { color: var(--text-primary); background: var(--bg-card-hover, rgba(255, 255, 255, 0.05)); }
      .money-form {
        display: grid;
        grid-template-columns: repeat(2, minmax(0, 1fr));
        gap: 12px;
      }
      .money-field { display: flex; flex-direction: column; min-width: 0; }
      .money-field-full { grid-column: 1 / -1; }
      .money-field label {
        text-transform: uppercase;
        font-size: 11px;
        font-weight: 600;
        letter-spacing: 0.5px;
        color: var(--text-muted);
        margin-bottom: 6px;
      }
      .money-field input,
      .money-field select,
      .money-field textarea {
        width: 100%;
        background: var(--bg-input, var(--bg-base));
        border: 1px solid var(--border);
        border-radius: 8px;
        padding: 9px 11px;
        color: var(--text-primary);
        font-size: 13px;
        font-family: inherit;
        outline: none;
        transition: border-color 0.15s ease, box-shadow 0.15s ease;
      }
      .money-field input:focus,
      .money-field select:focus,
      .money-field textarea:focus {
        border-color: var(--accent-cyan);
        box-shadow: 0 0 0 3px rgba(59, 130, 246, 0.15);
      }
      .money-field textarea { resize: vertical; min-height: 64px; }
      .money-modal-foot {
        display: flex;
        justify-content: flex-end;
        gap: 8px;
        margin-top: 18px;
        padding-top: 16px;
        border-top: 1px solid var(--border);
      }
      .money-field textarea.money-code {
        font-family: var(--font-mono, 'SF Mono', ui-monospace, monospace);
        font-size: 12px;
        line-height: 1.5;
        min-height: 170px;
        white-space: pre;
      }
      .money-hint {
        margin-top: 6px;
        font-size: 11px;
        line-height: 1.55;
        color: var(--text-muted);
      }
      .money-hint code {
        font-family: var(--font-mono, 'SF Mono', ui-monospace, monospace);
        color: var(--text-secondary);
      }
      .money-form-error {
        grid-column: 1 / -1;
        color: var(--accent-red);
        font-size: 12px;
        line-height: 1.45;
      }
      .money-form-error[hidden] { display: none; }

      @media (max-width: 1000px) {
        .money-two { grid-template-columns: minmax(0, 1fr); }
      }
      @media (max-width: 620px) {
        .money-card { padding: 16px; }
        .money-hero { font-size: 30px; }
        .money-figs { gap: 10px; }
        .money-fig-value { font-size: 17px; }
        .money-bars-row { grid-template-columns: minmax(0, 1fr) auto 3em; gap: 5px 10px; }
        .money-bars-track { grid-column: 1 / -1; order: 1; }
        .money-accts { grid-template-columns: repeat(2, minmax(0, 1fr)); }
        .money-plot-area { margin-left: 40px; }
        .money-x { margin-left: 40px; }
        .money-x span { font-size: 10px; }
        /* above the bars, and never past the edge of the plot */
        .money-col.first .money-tip, .money-col.last .money-tip { left: calc(50% - var(--at) * 190px); right: auto; top: auto; bottom: calc(100% + 4px); width: 190px; min-width: 0; }
        .money-ledger { min-width: 0; }
        .money-ledger :is(th, td):is(:nth-child(3), :nth-child(4)) { display: none; }
        .money-seg button { padding: 5px 9px; font-size: 12px; }
        .money-form { grid-template-columns: minmax(0, 1fr); }
        .money-modal { padding: 16px; }
      }
    `;
    document.head.appendChild(style);
  }

  // ── data loading ─────────────────────────────────────────────────────────

  function container() {
    let el = document.getElementById(VIEW_ID);
    if (!el) {
      el = document.createElement('div');
      el.className = 'view';
      el.id = VIEW_ID;
      const host = document.querySelector('.main') || document.querySelector('main') || document.body;
      host.appendChild(el);
    }
    return el;
  }

  async function loadMoneyPage() {
    injectStyles();
    const el = container();
    if (_loading) return;
    _loading = true;
    el.innerHTML = '<div class="money-card" style="padding:40px;text-align:center;color:var(--text-muted)">Loading portfolio…</div>';
    try {
      let res = await window.apiFetch('/api/money');
      // Some callers' apiFetch returns a Response; the dashboard one parses JSON.
      if (res && typeof res.json === 'function') res = await res.json();
      _data = normalize(res);
      render();
    } catch (e) {
      el.innerHTML = `<div class="money-card" style="padding:40px;text-align:center;color:var(--danger, #ef4444)">
        Failed to load portfolio: ${esc(e && e.message ? e.message : 'Unknown error')}
      </div>`;
    } finally {
      _loading = false;
    }
  }

  async function refresh() {
    try {
      let res = await window.apiFetch('/api/money');
      if (res && typeof res.json === 'function') res = await res.json();
      _data = normalize(res);
      render();
    } catch (e) {
      window.showToast('error', 'Refresh failed', e && e.message ? e.message : 'Unknown error');
    }
  }

  // ── rendering ────────────────────────────────────────────────────────────

  function render() {
    if (!_data) return;
    const el = container();
    el.innerHTML = `
      ${renderHeader()}
      <div class="money-two money-top">${renderNetWorth()}${renderMonth()}</div>
      ${renderAccounts()}
      ${renderIncomeExpenseChart()}
      <div class="money-two">${renderMonthlyIncomeChart()}${renderYearlyIncomeChart()}</div>
      <div class="money-two">${renderIncomeSourceChart()}${renderSpendingChart()}</div>
      <div class="money-two">${renderHoldings()}${renderRecurring()}</div>
      ${renderTransactions()}
    `;
    el.onclick = onClick;
    el.onchange = onChange;
    el.onsubmit = onSubmit;
  }

  function card(title, meta, body, attrs) {
    return `
      <section class="money-card"${attrs ? ` ${attrs}` : ''}>
        <div class="money-card-head">
          <h2 class="money-card-title">${title}</h2>
          ${meta ? `<div class="money-card-meta">${meta}</div>` : ''}
        </div>
        ${body}
      </section>
    `;
  }

  const empty = (title, text) => `<div class="money-empty"><strong>${title}</strong>${text ? `<br>${text}` : ''}</div>`;
  // What a figure counts, for whoever wants to know: on hover, not on the page.
  const hint = (text) => `<span class="money-hintmark" tabindex="0" role="note" aria-label="${esc(text)}" title="${esc(text)}">?</span>`;

  function renderHeader() {
    return `
      <div class="view-header">
        <div>
          <h1 class="view-title">Money Management</h1>
          <div class="view-subtitle">What you have, what comes in and what goes out</div>
        </div>
        <div class="view-head-actions">
          <button class="btn btn-primary" id="money-add-tx" type="button">+ Transaction</button>
          <details class="money-more">
            <summary class="btn btn-ghost" aria-label="More actions" title="More actions">⋯</summary>
            <div class="money-more-menu">
              <button id="money-export-csv" type="button">Export as CSV</button>
              <button id="money-recategorize" type="button" title="Sorts every transaction into income, expenses, bounties and transfers again">Recategorize transactions</button>
            </div>
          </details>
        </div>
      </div>
    `;
  }

  // barList is a list of amounts with one bar each. The name says what it is, so
  // all bars have one colour.
  function barList(rows) {
    const max = rows.reduce((m, r) => Math.max(m, r.value), 0) || 1;
    const total = rows.reduce((s, r) => s + r.value, 0) || 1;
    return `
      <div class="money-bars">
        ${rows.map((r) => `
          <div class="money-bars-row">
            <span class="money-bars-name">${esc(r.name)}</span>
            <span class="money-bars-track"><i style="width:${(r.value > 0 ? Math.max(1, (r.value / max) * 100) : 0).toFixed(1)}%"></i></span>
            <span class="money-bars-val">${esc(r.text)}</span>
            <span class="money-bars-pct">${esc(NF0.format((r.value / total) * 100))}%</span>
          </div>
        `).join('')}
      </div>
    `;
  }

  function renderNetWorth(data = _data) {
    const t = data.totals;
    const usd = toUsd(t.totalEgp, 'EGP');
    const parts = [
      { name: 'Crypto', value: t.cryptoEgp, text: fmtMoney(t.cryptoUsdt, 'USDT') },
      { name: 'Bug bounties', value: t.bountiesEgp, text: fmtMoney(t.bountiesUsd, 'USD') },
      { name: 'Stocks (EGX)', value: t.stocksEgp, text: fmtMoney(t.stocksEgp, 'EGP') },
      { name: 'Bank and cash', value: t.cashEgp, text: fmtMoney(t.cashEgp, 'EGP') },
    ].filter((p) => p.value > 0).sort((a, b) => b.value - a.value);
    return card('Net worth', data.fxUpdated ? `<span title="${esc(fmtDate(data.fxUpdated))}">rates from ${esc(relTime(data.fxUpdated))}</span>` : '', `
      <div class="money-hero">${esc(NF0.format(t.totalEgp))} <small>EGP</small></div>
      <div class="money-hero-sub">≈ ${esc(NF0.format(usd))} USD</div>
      ${parts.length ? barList(parts) : ''}
    `);
  }

  function renderMonth(data = _data, now = new Date()) {
    const s = incomeStats(data.transactions, now);
    const net = round2(s.monthIncome - s.monthExpense);
    const figure = (label, value, cls) => `
      <div class="money-fig"><div class="money-fig-label">${label}</div><div class="money-fig-value ${cls || ''}">${esc(value)}</div></div>`;
    return card(esc(now.toLocaleDateString('en-US', { month: 'long', year: 'numeric' })), 'USD', `
      <div class="money-figs">
        ${figure('Income', fmtMoney(s.monthIncome, ''))}
        ${figure('Expenses', fmtMoney(s.monthExpense, ''))}
        ${figure('Net', fmtSignedMoney(net, ''), net < 0 ? 'money-neg' : net > 0 ? 'money-pos' : '')}
      </div>
      <div class="money-line"><span>Average income a month, last 6 months</span><b>${esc(fmtMoney(s.avgMonthlyIncome, ''))}</b></div>
      ${renderBudget(data.budget)}
    `);
  }

  // The month's spending against the limit the user has set; the limit is set here.
  function renderBudget(b) {
    const set = b && b.budgetUsd > 0;
    const left = set ? b.budgetUsd - b.spentUsd : 0;
    const pct = set ? Math.min(100, Math.max(0, b.percent)) : 0;
    const state = b && b.exceeded ? 'over' : pct > 80 ? 'near' : 'ok';
    const form = `
      <form class="money-budget-form" id="money-budget-form" autocomplete="off">
        <label for="money-budget-input">Budget a month (USD)</label>
        <input id="money-budget-input" name="budget" type="number" step="0.01" min="0" placeholder="0 = none" value="${set ? esc(String(b.budgetUsd)) : ''}">
        <button class="btn btn-ghost money-mini" type="submit" id="money-budget-save">Save</button>
        <button class="btn btn-ghost money-mini" type="button" data-money-budget="close">Cancel</button>
      </form>`;
    if (_budgetOpen) return form;
    if (!set) {
      return '<div class="money-line"><span>No monthly budget</span><button class="btn btn-ghost money-mini" type="button" data-money-budget="open">Set a budget</button></div>';
    }
    return `
      <div class="money-line">
        <span>Budget: ${esc(fmtMoney(b.spentUsd, ''))} of ${esc(fmtMoney(b.budgetUsd, ''))}</span>
        <span class="money-line-end"><b class="${left < 0 ? 'money-neg' : ''}">${left < 0 ? `${esc(fmtMoney(-left, ''))} over` : `${esc(fmtMoney(left, ''))} left`}</b>
          <button class="btn btn-ghost money-mini" type="button" data-money-budget="open">Change</button></span>
      </div>
      <div class="money-meter" data-state="${state}" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${esc(String(Math.round(pct)))}" aria-label="Budget used"><i style="width:${pct.toFixed(1)}%"></i></div>
    `;
  }

  // accountState says in a few words how an account gets its figures and whether
  // that works. Sync states come from the server (moneySyncStates).
  function accountState(a, s, holdings) {
    const at = a && toDate(a.lastSynced);
    const ago = at ? relTime(at) : '';
    if (s && s.mode === 'auto') {
      if (!s.ready) return { kind: 'off', text: 'Not syncing: no key set' };
      if (s.failing_since) return { kind: 'warn', text: `Not syncing since ${fmtDate(s.failing_since)}`, why: s.why || '' };
      if (!at) return { kind: 'wait', text: 'First sync within the hour' };
      return s.late ? { kind: 'warn', text: `Last sync ${ago}` } : { kind: 'ok', text: `Synced ${ago}` };
    }
    if (String((a && a.name) || '').toLowerCase() === 'thndr') {
      const priced = (holdings || []).some((h) => toDate(h.priceAt));
      return { kind: 'hand', text: priced ? `Shares by hand, prices ${ago}` : `By hand${ago ? `, ${ago}` : ''}` };
    }
    if (s && s.through) return { kind: s.late ? 'warn' : 'hand', text: s.late ? `Statement until ${fmtDate(s.through)}: a new one is due` : `Statement until ${fmtDate(s.through)}` };
    return { kind: 'hand', text: `By hand${ago ? `, ${ago}` : ''}` };
  }

  function renderAccounts(data = _data) {
    const key = (v) => String(v || '').trim().toLowerCase();
    const states = new Map(data.sync.map((s) => [key(s.account), s]));
    const list = data.accounts.map((a) => ({ a, s: states.get(key(a.name)) }))
      .concat(data.sync.filter((s) => !data.accounts.some((a) => key(a.name) === key(s.account))).map((s) => ({ a: { name: s.account }, s })))
      .sort((x, y) => Math.abs(toUsd(y.a.balance, y.a.currency)) - Math.abs(toUsd(x.a.balance, x.a.currency)));
    const tiles = list.map(({ a, s }) => {
      const st = accountState(a, s, data.holdings);
      return `
        <div class="money-acct" data-kind="${st.kind}">
          <div class="money-acct-name">${esc(a.name)}</div>
          <div class="money-acct-bal">${a.balance === undefined ? '—' : `${esc(fmtMoney(a.balance, ''))} <small>${esc(a.currency)}</small>`}</div>
          <div class="money-acct-state"${a.lastSynced ? ` title="${esc(new Date(a.lastSynced).toLocaleString())}"` : ''}><i></i>${esc(st.text)}</div>
          ${st.why ? `<div class="money-acct-why">${esc(st.why)}</div>` : ''}
        </div>
      `;
    }).join('');
    return `
      <section class="money-card">
        <div class="money-card-head">
          <h2 class="money-card-title">Accounts ${hint('Binance and Bybit sync by themselves every hour, HackerOne and YesWeHack once a day, EGX prices every three hours. A source that fails is tried again every hour. Thndr has no interface to ask, and nsave and QNB come as statements.')}</h2>
          <div class="money-card-actions">
            <button class="btn btn-ghost money-mini" id="money-sync-thndr" type="button" title="Thndr can't be asked: enter or paste your holdings">Update Thndr</button>
            <button class="btn btn-ghost money-mini" id="money-import-statement" type="button" title="An nsave PDF, a QNB .xls or a CSV export. Rows that are there already are skipped.">Import statement</button>
            <input id="money-import-file" type="file" accept="application/pdf,.pdf,application/vnd.ms-excel,.xls,text/csv,.csv" hidden>
          </div>
        </div>
        ${tiles ? `<div class="money-accts">${tiles}</div>` : empty('No accounts yet.', 'Add the keys of Binance or Bybit in Settings, or import a statement.')}
      </section>
    `;
  }

  // ── charts ───────────────────────────────────────────────────────────────

  // niceStep is a round number (1, 2, 2.5 or 5 times a power of ten) that cuts
  // span into n parts or fewer.
  function niceStep(span, n) {
    const raw = span / n;
    if (!(raw > 0)) return 1;
    const p = 10 ** Math.floor(Math.log10(raw));
    return [1, 2, 2.5, 5, 10].map((k) => k * p).find((s) => s >= raw * 0.9999);
  }

  // barPlot draws one column for each entry {label, sub, up, down, title, tip}:
  // `up` grows above the zero line, `down` below it, on one scale.
  function barPlot(cols, name, flow) {
    const maxUp = cols.reduce((m, c) => Math.max(m, c.up || 0), 0);
    const maxDown = cols.reduce((m, c) => Math.max(m, c.down || 0), 0);
    const step = niceStep((maxUp + maxDown) || 1, 4);
    const above = Math.max(Math.ceil(maxUp / step - 1e-9), maxDown > 0 ? 0 : 1);
    const below = Math.ceil(maxDown / step - 1e-9);
    const parts = above + below;
    const pct = (v) => `${((v / (parts * step)) * 100).toFixed(2)}%`;
    const zero = pct(below * step);
    const lines = [];
    for (let k = -below; k <= above; k += 1) {
      lines.push(`<div class="money-gl${k === 0 ? ' zero' : ''}" style="bottom:${pct((k + below) * step)}"><span>${esc(compactMoney(Math.abs(k) * step, 'USD'))}</span></div>`);
    }
    // Few numbers stand on the bars: all of them when there are few, else the
    // highest and the last.
    const top = cols.reduce((best, c, i) => ((c.up || 0) > (cols[best].up || 0) ? i : best), 0);
    const said = (i) => !flow && (cols.length <= 6 || i === top || i === cols.length - 1);
    const columns = cols.map((c, i) => `
      <div class="money-col${i < cols.length / 2 ? ' first' : ' last'}" style="--at:${((i + 0.5) / cols.length).toFixed(3)}" tabindex="0" role="img" aria-label="${esc(`${c.title}: ${c.tip.map((r) => `${r.name} ${r.value}`).join(', ')}`)}">
        ${c.up > 0 ? `<i class="up" style="bottom:${zero};height:${pct(c.up)}">${said(i) ? `<b>${esc(compactMoney(c.up, 'USD'))}</b>` : ''}</i>` : ''}
        ${c.down > 0 ? `<i class="down" style="top:calc(100% - ${zero});height:${pct(c.down)}"></i>` : ''}
        <div class="money-tip" aria-hidden="true"><strong>${esc(c.title)}</strong>${c.tip.map((r) => `<span>${r.key ? `<i data-key="${r.key}"></i>` : ''}${esc(r.name)}<b>${esc(r.value)}</b></span>`).join('')}</div>
      </div>
    `).join('');
    return `
      <div class="money-plot"${flow ? ' data-flow' : ''} role="group" aria-label="${esc(name)}">
        <div class="money-plot-area">${lines.join('')}<div class="money-cols">${columns}</div></div>
        <div class="money-x">${cols.map((c) => `<span>${esc(c.label)}${c.sub ? `<em>${esc(c.sub)}</em>` : ''}</span>`).join('')}</div>
      </div>
    `;
  }

  function monthLabel(key) {
    const idx = Number(key.slice(5, 7)) - 1;
    return `${MONTHS[idx] || key} ${key.slice(0, 4)}`;
  }

  // The year stands under the first month and under every January.
  const monthTick = (key, i) => ({
    label: MONTHS[Number(key.slice(5, 7)) - 1] || key,
    sub: i === 0 || key.slice(5, 7) === '01' ? key.slice(0, 4) : '',
    title: monthLabel(key),
  });

  function renderMonthlyIncomeChart() {
    const series = monthlyBountySeries(_data.transactions, 12);
    const total = series.reduce((s, x) => s + x.total, 0);
    return card(`Bounties by month ${hint('Paid by the bounty platforms themselves, in USD. What arrives in your wallets afterwards counts as income, not here.')}`,
      series.length ? `${esc(fmtMoney(total, 'USD'))} in ${series.length} ${series.length === 1 ? 'month' : 'months'}` : '',
      series.length ? barPlot(series.map((m, i) => ({
        ...monthTick(m.key, i), up: m.total,
        tip: [{ name: 'Paid', value: fmtMoney(m.total, 'USD') }, { name: 'Bounties', value: NF0.format(m.count) }],
      })), 'Bounties by month') : empty('No bounties yet.', 'HackerOne, YesWeHack, Bugcrowd and Intigriti payouts show here by month.'));
  }

  function renderYearlyIncomeChart() {
    const series = yearlyBountySeries(_data.transactions);
    const total = series.reduce((s, x) => s + x.total, 0);
    return card('Bounties by year', series.length ? `${esc(fmtMoney(total, 'USD'))} in ${series.length} ${series.length === 1 ? 'year' : 'years'}` : '',
      series.length ? barPlot(series.map((y) => ({
        label: y.key, title: y.key, up: y.total,
        tip: [{ name: 'Paid', value: fmtMoney(y.total, 'USD') }, { name: 'Bounties', value: NF0.format(y.count) }],
      })), 'Bounties by year') : empty('No bounties yet.'));
  }

  function renderIncomeExpenseChart(data = _data, now = new Date()) {
    const series = monthlyIncomeExpense(data.transactions, 12, now);
    const title = `Income vs Expenses ${hint('Income: settled Binance, Bybit and nsave deposits and QNB wires. Expenses: withdrawals and card payments. Moves between your own accounts, bounties still on a platform and stock dividends are left out.')}`;
    if (!series.length) return card(title, '', empty('Nothing here yet.', 'Income and expenses show once a wallet has synced or a statement is imported.'));
    const sum = (k) => series.reduce((s, x) => s + x[k], 0);
    const all = incomeStats(data.transactions, now);
    return card(title, `
      <span class="money-key"><i data-key="up"></i>Income <b>${esc(fmtMoney(sum('income'), 'USD'))}</b></span>
      <span class="money-key"><i data-key="down"></i>Expenses <b>${esc(fmtMoney(sum('expense'), 'USD'))}</b></span>
    `, `
      ${barPlot(series.map((m, i) => ({
        ...monthTick(m.key, i), up: m.income, down: m.expense,
        tip: [
          { key: 'up', name: 'Income', value: fmtMoney(m.income, 'USD') },
          { key: 'down', name: 'Expenses', value: fmtMoney(m.expense, 'USD') },
          { name: 'Net', value: fmtSignedMoney(m.income - m.expense, 'USD') },
        ],
      })), 'Income and expenses by month', true)}
      <div class="money-foot">All time: income ${esc(fmtMoney(all.totalIncome, 'USD'))}, expenses ${esc(fmtMoney(all.totalExpense, 'USD'))}, net ${esc(fmtSignedMoney(all.net, 'USD'))}</div>
    `);
  }

  function renderIncomeSourceChart() {
    const rows = incomeBySource(_data.transactions);
    return card('Income by source', '', rows.length
      ? barList(rows.map((r) => ({ name: r.name, value: r.total, text: fmtMoney(r.total, 'USD') })))
      : empty('No income yet.'));
  }

  function renderSpendingChart() {
    const rows = expenseByCategory(_data.transactions).slice().sort((a, b) => b.total - a.total);
    return card('Spending by category', '', rows.length
      ? barList(rows.map((r) => ({ name: r.name, value: r.total, text: fmtMoney(r.total, 'USD') })))
      : empty('No expenses yet.'));
  }

  // ── holdings, bills, transactions ────────────────────────────────────────

  // When the prices of the EGX holdings are from. The automatic refresh stamps
  // price_at on each position; one entered by hand carries none.
  function holdingsMeta(holdings) {
    const list = Array.isArray(holdings) ? holdings : [];
    if (!list.length) return '';
    let latest = null;
    list.forEach((h) => {
      const d = toDate(h && h.priceAt);
      if (d && (!latest || d > latest)) latest = d;
    });
    const hhmm = (d) => `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
    return latest ? `prices ${fmtDate(latest)}, ${hhmm(latest)} (15-min delayed)` : 'as entered';
  }

  const sign = (v) => (v > 0 ? 'money-pos' : v < 0 ? 'money-neg' : '');

  function renderHoldings(data = _data) {
    const holdings = data.holdings.slice().sort((a, b) => b.value - a.value);
    const t = data.totals;
    const body = holdings.map((h) => `
      <tr>
        <td>
          <div class="money-strong">${esc(h.ticker)}</div>
          ${h.shares > 0 ? `<div class="money-subtle">${esc(NF0.format(h.shares))} shares${h.price > 0 ? ` at ${esc(fmtMoney(h.price, ''))}` : ''}</div>` : ''}
        </td>
        <td class="money-right"><div class="money-num money-strong">${esc(fmtMoney(h.value, ''))}</div><div class="money-subtle">${esc(NF1.format(h.weightPct))}%</div></td>
        <td class="money-right"><div class="money-num ${sign(h.pnl)}">${esc(fmtSignedMoney(h.pnl, ''))}</div><div class="money-subtle">${esc(fmtPct(h.pnlPct))}</div></td>
      </tr>
    `).join('');
    return card('Stocks (EGX)', esc(holdingsMeta(holdings)), holdings.length ? `
      <div class="money-sum"><b>${esc(fmtMoney(t.holdingsValue, 'EGP'))}</b><span class="${sign(t.totalPnl)}">${esc(fmtSignedMoney(t.totalPnl, 'EGP'))} (${esc(fmtPct(t.totalPnlPct))})</span></div>
      <div class="money-table-wrap">
        <table class="money-table">
          <thead><tr><th>Stock</th><th class="money-right">Value</th><th class="money-right">Profit or loss</th></tr></thead>
          <tbody>${body}</tbody>
        </table>
      </div>
    ` : empty('No stocks.', 'Enter your holdings with "Update Thndr".'));
  }

  // The fixed monthly bills that AutoAR books on their day.
  function renderRecurring() {
    // Keep the original index so the Edit/Delete buttons target the right row
    // even though the table is sorted by billing day.
    const rows = (_data.recurring || []).map((r, idx) => ({ r, idx }))
      .sort((a, b) => a.r.dayOfMonth - b.r.dayOfMonth);
    const body = rows.map(({ r, idx }) => `
      <tr${r.active ? '' : ' class="money-paused"'}>
        <td>
          <div class="money-strong">${esc(r.entry)}</div>
          <div class="money-subtle">day ${esc(String(r.dayOfMonth))}${r.platform ? `, ${esc(r.platform)}` : ''}${r.active ? '' : ', paused'}</div>
        </td>
        <td class="money-right money-num money-strong">${esc(fmtMoney(r.amount, r.currency))}</td>
        <td class="money-right money-rowbtns">
          <button type="button" class="btn btn-ghost money-mini" data-recurring-edit="${idx}">Edit</button>
          <button type="button" class="btn btn-ghost money-mini" data-recurring-delete="${idx}">Delete</button>
        </td>
      </tr>
    `).join('');
    return `
      <section class="money-card">
        <div class="money-card-head">
          <h2 class="money-card-title">Monthly bills ${hint('Booked as an expense on their day every month.')}</h2>
          <div class="money-card-actions">
            ${rows.length ? `<span class="money-card-meta">${esc(fmtMoney(_data.budget && _data.budget.recurringUsd, 'USD'))} a month</span>` : ''}
            <button class="btn btn-ghost money-mini" id="money-add-recurring" type="button">+ Bill</button>
          </div>
        </div>
        ${rows.length ? `<div class="money-table-wrap"><table class="money-table"><tbody>${body}</tbody></table></div>`
          : empty('No monthly bills.', 'Add a subscription once and it is booked every month.')}
      </section>
    `;
  }

  function renderFilters() {
    const { kind, platform } = _txFilter;
    return `
      <div class="money-filters">
        <div class="money-seg" role="group" aria-label="Show transactions of a kind">
          ${KIND_FILTERS.map((f) => `<button type="button" data-filter-kind="${esc(f.key)}" aria-pressed="${kind === f.key}">${esc(f.label)}</button>`).join('')}
        </div>
        <select id="money-filter-platform" aria-label="Platform">
          ${PLATFORM_FILTERS.map((f) => `<option value="${esc(f.key)}"${platform === f.key ? ' selected' : ''}>${f.key === 'all' ? 'All platforms' : esc(f.label)}</option>`).join('')}
        </select>
      </div>
    `;
  }

  function renderTransactions(data = _data) {
    const all = data.transactions;
    const txs = filterTransactions(all, _txFilter.kind, _txFilter.platform)
      .slice()
      .sort((a, b) => (b.ts ? b.ts.getTime() : 0) - (a.ts ? a.ts.getTime() : 0));
    const shown = _txAll ? txs : txs.slice(0, TX_FIRST);
    const net = txs.reduce((s, t) => s + toUsd(t.amount, t.currency), 0);
    const filtered = txs.length !== all.length;

    const body = shown.map((t) => `
      <tr>
        <td class="money-subtle money-date">${esc(fmtDate(t.date))}</td>
        <td class="money-entry"><div class="money-strong">${esc(t.entry)}</div>${t.notes ? `<div class="money-subtle money-notes" title="${esc(t.notes)}">${esc(t.notes)}</div>` : ''}</td>
        <td>${badge(titleCase(t.type))}${isCashFlowCompleted(t) ? '' : ` ${badge(titleCase(t.status), true)}`}</td>
        <td>${esc(PLATFORM_DISPLAY[platformKeyOf(t)] || platformDisplayOf(t))}</td>
        <td class="money-right money-num ${t.amount > 0 ? 'money-pos' : 'money-strong'}">${esc(fmtSignedMoney(t.amount, ''))} <span class="money-subtle">${esc(t.currency)}</span></td>
      </tr>
    `).join('');

    return card('Transactions', all.length ? `${filtered ? `${txs.length} of ` : ''}${all.length}, net ${esc(fmtSignedMoney(net, 'USD'))}` : '', `
      ${all.length ? renderFilters() : ''}
      ${txs.length ? `
        <div class="money-table-wrap">
          <table class="money-table money-ledger">
            <thead><tr><th>Date</th><th>What</th><th>Type</th><th>Platform</th><th class="money-right">Amount</th></tr></thead>
            <tbody>${body}</tbody>
          </table>
        </div>
        ${shown.length < txs.length ? `<button class="btn btn-ghost money-showall" type="button" id="money-tx-all">Show all ${txs.length}</button>` : ''}
      ` : all.length ? empty('Nothing matches.') : empty('No transactions yet.', 'They come with a sync, a statement or "+ Transaction".')}
    `, 'id="money-transactions"');
  }

  // ── add-transaction modal ────────────────────────────────────────────────

  function closeTxModal() {
    const overlay = document.getElementById('money-modal');
    if (overlay) overlay.remove();
    document.body.classList.remove('money-modal-open');
    if (_escHandler) {
      document.removeEventListener('keydown', _escHandler);
      _escHandler = null;
    }
  }

  function openTxModal() {
    closeTxModal();

    const accountOptions = _data && _data.accounts.length
      ? `<datalist id="money-account-list">${_data.accounts.map((a) => `<option value="${esc(a.name)}"></option>`).join('')}</datalist>`
      : '';

    const overlay = document.createElement('div');
    overlay.className = 'money-modal-overlay';
    overlay.id = 'money-modal';
    overlay.innerHTML = `
      <div class="money-modal" role="dialog" aria-modal="true" aria-labelledby="money-modal-title">
        <div class="money-modal-head">
          <div class="money-modal-title" id="money-modal-title">New Transaction</div>
          <button type="button" class="money-modal-close" id="money-modal-close" aria-label="Close">×</button>
        </div>
        <form id="money-tx-form" class="money-form" autocomplete="off">
          <div class="money-field">
            <label for="money-tx-entry">Entry</label>
            <input id="money-tx-entry" name="entry" type="text" placeholder="H1 bounty — acme.com" required maxlength="200">
          </div>
          <div class="money-field">
            <label for="money-tx-date">Date</label>
            <input id="money-tx-date" name="date" type="date" value="${ymdLocal()}" required>
          </div>
          <div class="money-field">
            <label for="money-tx-type">Type</label>
            <select id="money-tx-type" name="type">
              ${['Bounty', 'Buy', 'Sell', 'Deposit', 'Withdrawal', 'Dividend', 'Transfer']
                .map((v) => `<option value="${v}">${v}</option>`).join('')}
            </select>
          </div>
          <div class="money-field">
            <label for="money-tx-platform">Platform</label>
            <select id="money-tx-platform" name="platform">
              ${['HackerOne', 'YesWeHack', 'Bugcrowd', 'Intigriti', 'Cantina', 'Thndr', 'Bybit', 'Binance', 'nsave', 'QNB', 'Other']
                .map((v) => `<option value="${v}">${v}</option>`).join('')}
            </select>
          </div>
          <div class="money-field">
            <label for="money-tx-account">Account</label>
            <input id="money-tx-account" name="account" type="text" list="money-account-list" placeholder="Main checking" maxlength="120">
            ${accountOptions}
          </div>
          <div class="money-field">
            <label for="money-tx-amount">Amount</label>
            <input id="money-tx-amount" name="amount" type="number" step="any" placeholder="0.00" required>
          </div>
          <div class="money-field">
            <label for="money-tx-currency">Currency</label>
            <select id="money-tx-currency" name="currency">
              ${['EGP', 'USD', 'USDT', 'EUR']
                .map((v) => `<option value="${v}">${v}</option>`).join('')}
            </select>
          </div>
          <div class="money-field">
            <label for="money-tx-status">Status</label>
            <select id="money-tx-status" name="status">
              ${['Pending', 'Completed', 'Paid']
                .map((v) => `<option value="${v}">${v}</option>`).join('')}
            </select>
          </div>
          <div class="money-field money-field-full">
            <label for="money-tx-notes">Notes</label>
            <textarea id="money-tx-notes" name="notes" rows="2" placeholder="Optional" maxlength="500"></textarea>
          </div>
        </form>
        <div class="money-modal-foot">
          <button type="button" class="btn btn-ghost" id="money-tx-cancel">Cancel</button>
          <button type="submit" class="btn btn-primary" id="money-tx-save" form="money-tx-form">Add Transaction</button>
        </div>
      </div>
    `;

    document.body.appendChild(overlay);
    document.body.classList.add('money-modal-open');

    overlay.addEventListener('click', (e) => {
      if (e.target === overlay) closeTxModal();
    });
    document.getElementById('money-modal-close').addEventListener('click', closeTxModal);
    document.getElementById('money-tx-cancel').addEventListener('click', closeTxModal);
    document.getElementById('money-tx-form').addEventListener('submit', submitTransaction);

    _escHandler = (e) => {
      if (e.key === 'Escape') closeTxModal();
    };
    document.addEventListener('keydown', _escHandler);

    const entry = document.getElementById('money-tx-entry');
    if (entry) entry.focus();
  }

  async function submitTransaction(e) {
    if (e) e.preventDefault();
    const form = document.getElementById('money-tx-form');
    if (!form) return;

    const data = new FormData(form);
    const entry = String(data.get('entry') || '').trim();
    const amountRaw = String(data.get('amount') || '').trim();

    if (!entry) {
      window.showToast('error', 'Missing entry', 'Give the transaction a short description.');
      return;
    }
    if (amountRaw === '' || !Number.isFinite(Number(amountRaw))) {
      window.showToast('error', 'Invalid amount', 'Enter a numeric amount.');
      return;
    }

    const payload = {
      entry,
      date: String(data.get('date') || ymdLocal()),
      type: String(data.get('type') || 'Bounty'),
      platform: String(data.get('platform') || 'Other'),
      account: String(data.get('account') || '').trim(),
      amount: Number(amountRaw),
      currency: String(data.get('currency') || 'EGP'),
      status: String(data.get('status') || 'Pending'),
      notes: String(data.get('notes') || '').trim(),
    };

    const save = document.getElementById('money-tx-save');
    if (save) { save.disabled = true; save.textContent = 'Saving…'; }

    try {
      await window.apiPost('/api/money/transaction', payload);
      closeTxModal();
      window.showToast('success', 'Transaction added', `${entry} · ${fmtMoney(payload.amount, payload.currency)}`);
      await refresh();
    } catch (err) {
      window.showToast('error', 'Could not add transaction', err && err.message ? err.message : 'Unknown error');
      if (save) { save.disabled = false; save.textContent = 'Add Transaction'; }
    }
  }

  // ── statements ───────────────────────────────────────────────────────────

  // Routes the one Import control by extension: a PDF keeps the nsave
  // statement parser, an Excel 97 .xls is a QNB account statement, and a CSV
  // goes to the ledger importer. Anything else is refused client-side so the
  // server never sees an unsupported upload.
  function importEndpointFor(filename) {
    const name = String(filename || '').toLowerCase().trim();
    if (name.endsWith('.pdf')) return { path: '/api/money/import-statement', label: 'Statement' };
    if (name.endsWith('.xls')) return { path: '/api/money/import-qnb', label: 'QNB statement' };
    if (name.endsWith('.csv')) return { path: '/api/money/import-csv', label: 'CSV' };
    return null;
  }

  // Imports a PDF bank statement or a CSV ledger bundle through its multipart
  // endpoint. The server parses the file and skips rows it already has, so
  // re-importing the same file is harmless.
  async function runImport(input, btn) {
    const file = input && input.files && input.files[0];
    if (!file) return;
    const target = importEndpointFor(file.name);
    if (!target) {
      window.showToast('error', 'Unsupported file', 'Choose an nsave PDF statement, a QNB .xls statement or a CSV export.');
      if (input) input.value = '';
      return;
    }
    const original = btn ? btn.textContent : '';
    if (btn) {
      btn.disabled = true;
      btn.textContent = 'Importing…';
    }
    try {
      // The shared apiPost helper always sends JSON, so this one goes direct.
      const auth = window.ApiClientPage && typeof window.ApiClientPage.buildAuthHeaders === 'function'
        ? await window.ApiClientPage.buildAuthHeaders()
        : {};
      const body = new FormData();
      body.append('file', file, file.name);
      const res = await fetch(`${window.API}${target.path}`, { method: 'POST', headers: auth, body });
      const out = await res.json().catch(() => ({}));
      if (res.status === 401 && typeof window.ApiClientPage.handleAuthError === 'function') {
        window.ApiClientPage.handleAuthError();
      }
      if (!res.ok) {
        // The CSV importer reports row-level failures; surface the first few.
        const detail = Array.isArray(out.errors) && out.errors.length
          ? `${out.error || 'Validation failed'}: ${out.errors.slice(0, 3).join(' · ')}`
          : (out.error || `HTTP ${res.status}`);
        throw new Error(detail);
      }
      if (out.message) {
        window.showToast('info', 'Nothing imported', String(out.message));
      } else {
        window.showToast('success', `${target.label} imported`,
          `${out.imported || 0} new · ${out.skipped || 0} already recorded`);
      }
      await refresh();
    } catch (e) {
      window.showToast('error', 'Import failed', e && e.message ? e.message : 'Unknown error');
      if (btn) {
        btn.disabled = false;
        btn.textContent = original;
      }
    } finally {
      if (input) input.value = '';
    }
  }

  // Re-runs the backend categorisation rules over the whole ledger and reloads.
  async function runRecategorize(btn) {
    if (!btn || btn.disabled) return;
    const original = btn.textContent;
    btn.disabled = true;
    btn.textContent = 'Recategorizing…';
    try {
      const out = await window.apiPost('/api/money/recategorize', {});
      window.showToast('success', 'Transactions recategorized',
        `${out.updated || 0} updated · ${out.scanned || 0} scanned`);
      await refresh();
    } catch (e) {
      window.showToast('error', 'Recategorize failed', e && e.message ? e.message : 'Unknown error');
      btn.disabled = false;
      btn.textContent = original;
    }
  }

  // ── Thndr: manual holdings ───────────────────────────────────────────────

  const THNDR_SAMPLE = 'COMI 600 38760 12.5\nHRHO 1200 19752 -3.2\nABUK 300sh@10836 8';

  // Turns pasted text into the sync-thndr payload {holdings, total}. Accepts
  //   • JSON — a bare array of holdings, or {"holdings": [...], "total_value": n}
  //   • text — one position per line, `TICKER SHARES VALUE [PNL%]`, separated by
  //     spaces, tabs, `|`, `;` or commas. The Notion shorthand `COMI 600sh@38760`
  //     / `HRHO 1200@19752`, several positions on one comma-separated line,
  //     thousands separators, a header row and #-comments are all tolerated.
  // Throws an Error with a line-specific message on bad input.
  function parseThndrInput(text) {
    const src = String(text === null || text === undefined ? '' : text).trim();
    if (!src) throw new Error('Paste your holdings first.');

    const result = { holdings: [], total: null };
    const seen = new Set();
    const add = (where, ticker, shares, value, pnl) => {
      const t = String(ticker === null || ticker === undefined ? '' : ticker).trim().toUpperCase();
      if (!/^[A-Z0-9][A-Z0-9._-]*$/.test(t)) throw new Error(`${where}: “${ticker}” is not a valid ticker.`);
      if (seen.has(t)) throw new Error(`${where}: ${t} is listed more than once.`);
      if (!Number.isInteger(shares) || shares < 0) throw new Error(`${where}: shares must be a whole number.`);
      if (!Number.isFinite(value) || value < 0) throw new Error(`${where}: value must be a number ≥ 0.`);
      if (!Number.isFinite(pnl)) throw new Error(`${where}: P&L % must be a number.`);
      seen.add(t);
      result.holdings.push({ ticker: t, shares, value, pnl_pct: pnl });
    };

    if (src[0] === '[' || src[0] === '{') {
      let parsed;
      try {
        parsed = JSON.parse(src);
      } catch (e) {
        throw new Error(`Invalid JSON: ${e.message}`);
      }
      const list = Array.isArray(parsed) ? parsed : parsed && parsed.holdings;
      if (!Array.isArray(list)) throw new Error('JSON needs an array of holdings, or an object with a "holdings" array.');
      const n = (v, fallback) => (v === undefined || v === null || v === '' ? fallback : Number(v));
      list.forEach((row, i) => {
        const h = row && typeof row === 'object' ? row : {};
        add(`Holding ${i + 1}`, h.ticker, n(h.shares, 0), n(h.value, NaN), n(h.pnl_pct, 0));
      });
      if (!Array.isArray(parsed) && parsed.total_value !== undefined && parsed.total_value !== null) {
        result.total = Number(parsed.total_value);
      }
      return result;
    }

    const toNum = (where, what, raw) => {
      const v = Number(String(raw).replace(/[%+]/g, ''));
      if (!Number.isFinite(v)) throw new Error(`${where}: ${what} “${raw}” is not a number.`);
      return v;
    };
    src.split(/\r?\n/).forEach((rawLine, i) => {
      const line = rawLine.trim();
      if (!line || line[0] === '#' || line.startsWith('//') || /^[\s|:-]+$/.test(line)) return;
      const where = `Line ${i + 1}`;
      // "COMI 600sh@38760, HRHO 1200@19752" → one entry per position.
      line.split(/,\s*(?=[A-Za-z][\w.-]*\s+\d)/).forEach((entry) => {
        const flat = entry.trim()
          .replace(/(\d)\s*(?:sh(?:ares?)?)?\s*@\s*(?=\d)/gi, '$1 ')
          .replace(/\bEGP\b/gi, ' ');
        const parts = /[\s|;]/.test(flat)
          ? flat.split(/[\s|;]+/).map((p) => p.replace(/,/g, '')).filter(Boolean)
          : flat.split(',').map((p) => p.trim()).filter(Boolean);
        // Header row ("Ticker Shares Value PnL"): no digits after the first word.
        if (/^(ticker|symbol|code|stock|name)$/i.test(parts[0]) && !parts.slice(1).some((p) => /\d/.test(p))) return;
        if (parts.length < 3 || parts.length > 4) {
          throw new Error(`${where}: expected TICKER SHARES VALUE [PNL%], got “${entry.trim()}”.`);
        }
        add(where, parts[0], toNum(where, 'shares', parts[1]), toNum(where, 'value', parts[2]),
          parts.length > 3 ? toNum(where, 'P&L %', parts[3]) : 0);
      });
    });
    return result;
  }

  // Current holdings as editable text: `TICKER SHARES VALUE PNL%` per line.
  function holdingsToText(holdings) {
    const r2 = (n) => Math.round(num(n) * 100) / 100;
    return holdings
      .slice()
      .sort((a, b) => b.value - a.value)
      .map((h) => `${h.ticker} ${Math.max(0, Math.trunc(num(h.shares)))} ${r2(h.value)} ${r2(h.pnlPct)}`)
      .join('\n');
  }

  // Reuses the transaction modal's overlay id, so closeTxModal() (Esc, backdrop,
  // × button) closes this one too.
  function openThndrModal() {
    closeTxModal();

    const prefill = _data && _data.holdings.length ? holdingsToText(_data.holdings) : '';
    const overlay = document.createElement('div');
    overlay.className = 'money-modal-overlay';
    overlay.id = 'money-modal';
    overlay.innerHTML = `
      <div class="money-modal" role="dialog" aria-modal="true" aria-labelledby="money-modal-title">
        <div class="money-modal-head">
          <div class="money-modal-title" id="money-modal-title">Update Thndr holdings</div>
          <button type="button" class="money-modal-close" id="money-modal-close" aria-label="Close">×</button>
        </div>
        <form id="money-thndr-form" class="money-form" autocomplete="off" novalidate>
          <div class="money-field money-field-full">
            <label for="money-thndr-text">Holdings</label>
            <textarea id="money-thndr-text" class="money-code" name="holdings" rows="9" spellcheck="false" placeholder="${esc(THNDR_SAMPLE)}">${esc(prefill)}</textarea>
            <div class="money-hint">
              One position per line: <code>TICKER SHARES VALUE PNL%</code> — value in EGP, P&amp;L % optional
              (<code>COMI 600 38760 12.5</code>, <code>COMI 600sh@38760</code>, tab or comma separated).
              JSON works too: <code>[{"ticker":"COMI","shares":600,"value":38760,"pnl_pct":12.5}]</code>
              or <code>{"holdings":[…],"total_value":97496}</code>.
              Listed tickers are updated and the rest are kept; list a sold position as <code>TICKER 0 0</code> to remove it.
            </div>
          </div>
          <div class="money-field">
            <label for="money-thndr-total">Total value (EGP) — optional</label>
            <input id="money-thndr-total" name="total_value" type="number" step="any" min="0" placeholder="Sum of holdings">
          </div>
          <div class="money-hint" style="align-self:end">Only fill this in if the account also holds cash on top of its positions.</div>
          <div id="money-thndr-error" class="money-form-error" role="alert" hidden></div>
        </form>
        <div class="money-modal-foot">
          <button type="button" class="btn btn-ghost" id="money-thndr-cancel">Cancel</button>
          <button type="submit" class="btn btn-primary" id="money-thndr-save" form="money-thndr-form">Save</button>
        </div>
      </div>
    `;

    document.body.appendChild(overlay);
    document.body.classList.add('money-modal-open');

    overlay.addEventListener('click', (e) => {
      if (e.target === overlay) closeTxModal();
    });
    document.getElementById('money-modal-close').addEventListener('click', closeTxModal);
    document.getElementById('money-thndr-cancel').addEventListener('click', closeTxModal);
    document.getElementById('money-thndr-form').addEventListener('submit', submitThndr);

    _escHandler = (e) => {
      if (e.key === 'Escape') closeTxModal();
    };
    document.addEventListener('keydown', _escHandler);

    // Pre-filled text starts selected, so pasting a fresh portfolio replaces it.
    const area = document.getElementById('money-thndr-text');
    if (area) {
      area.focus();
      area.select();
    }
  }

  async function submitThndr(e) {
    if (e) e.preventDefault();
    const area = document.getElementById('money-thndr-text');
    const totalInput = document.getElementById('money-thndr-total');
    const errBox = document.getElementById('money-thndr-error');
    const save = document.getElementById('money-thndr-save');
    if (!area) return;

    const showError = (msg) => {
      if (!errBox) return;
      errBox.textContent = msg || '';
      errBox.hidden = !msg;
    };
    showError('');

    let payload;
    try {
      const parsed = parseThndrInput(area.value);
      const typed = totalInput ? totalInput.value.trim() : '';
      const total = typed !== '' ? Number(typed) : parsed.total;
      if (total !== null && (!Number.isFinite(total) || total < 0)) throw new Error('Total value must be a number ≥ 0.');
      if (!parsed.holdings.length && !(total > 0)) throw new Error('Nothing to save: add at least one holding or a total value.');
      payload = { holdings: parsed.holdings };
      if (total > 0) payload.total_value = total;
    } catch (err) {
      showError(err.message);
      return;
    }

    if (save) { save.disabled = true; save.textContent = 'Saving…'; }
    try {
      const out = await window.apiPost('/api/money/sync-thndr', payload);
      closeTxModal();
      const count = out && out.holdings !== undefined ? out.holdings : payload.holdings.length;
      window.showToast('success', 'Thndr updated',
        `${count} ${count === 1 ? 'holding' : 'holdings'} · ${fmtMoney(out && out.balance, 'EGP')}`);
      await refresh();
    } catch (err) {
      showError(err && err.message ? err.message : 'Unknown error');
      if (save) { save.disabled = false; save.textContent = 'Save'; }
    }
  }

  // ── Recurring bills ──────────────────────────────────────────────────────

  function openRecurringModal(index) {
    closeTxModal();
    const list = (_data && _data.recurring) || [];
    const editing = typeof index === 'number' && list[index] ? list[index] : null;

    const overlay = document.createElement('div');
    overlay.className = 'money-modal-overlay';
    overlay.id = 'money-modal';
    overlay.innerHTML = `
      <div class="money-modal" role="dialog" aria-modal="true" aria-labelledby="money-modal-title">
        <div class="money-modal-head">
          <div class="money-modal-title" id="money-modal-title">${editing ? 'Edit recurring entry' : 'New recurring entry'}</div>
          <button type="button" class="money-modal-close" id="money-modal-close" aria-label="Close">×</button>
        </div>
        <form id="money-recurring-form" class="money-form" autocomplete="off">
          <div class="money-field">
            <label for="money-rec-entry">Entry</label>
            <input id="money-rec-entry" name="entry" type="text" required maxlength="200" value="${editing ? esc(editing.entry) : ''}" placeholder="Claude subscription">
          </div>
          <div class="money-field">
            <label for="money-rec-amount">Amount</label>
            <input id="money-rec-amount" name="amount" type="number" step="any" min="0" required value="${editing ? esc(String(editing.amount)) : ''}" placeholder="200.00">
          </div>
          <div class="money-field">
            <label for="money-rec-currency">Currency</label>
            <select id="money-rec-currency" name="currency">
              ${['USD', 'EGP', 'EUR', 'USDT']
                .map((v) => `<option value="${v}"${editing && editing.currency === v ? ' selected' : ''}>${v}</option>`).join('')}
            </select>
          </div>
          <div class="money-field">
            <label for="money-rec-day">Day of month</label>
            <input id="money-rec-day" name="day_of_month" type="number" min="1" max="31" required value="${editing ? esc(String(editing.dayOfMonth)) : '1'}">
          </div>
          <div class="money-field">
            <label for="money-rec-type">Type</label>
            <select id="money-rec-type" name="type">
              ${['Expense', 'Income', 'Withdrawal']
                .map((v) => `<option value="${v}"${editing && editing.type === v ? ' selected' : ''}>${v}</option>`).join('')}
            </select>
          </div>
          <div class="money-field">
            <label for="money-rec-platform">Platform</label>
            <input id="money-rec-platform" name="platform" type="text" maxlength="80" value="${editing ? esc(editing.platform) : ''}" placeholder="Anthropic">
          </div>
          <div class="money-field money-field-full">
            <label for="money-rec-notes">Notes</label>
            <input id="money-rec-notes" name="notes" type="text" maxlength="200" value="${editing ? esc(editing.notes) : ''}" placeholder="Optional">
          </div>
          <div class="money-field money-field-full">
            <label class="mute-toggle" style="font-size:13px"><input type="checkbox" id="money-rec-active" ${!editing || editing.active ? 'checked' : ''}> Active — book this automatically each month</label>
          </div>
          <div id="money-rec-error" class="money-form-error" role="alert" hidden></div>
        </form>
        <div class="money-modal-foot">
          <button type="button" class="btn btn-ghost" id="money-rec-cancel">Cancel</button>
          <button type="submit" class="btn btn-primary" id="money-rec-save" form="money-recurring-form">${editing ? 'Save changes' : 'Add recurring'}</button>
        </div>
      </div>
    `;

    document.body.appendChild(overlay);
    document.body.classList.add('money-modal-open');

    overlay.addEventListener('click', (e) => {
      if (e.target === overlay) closeTxModal();
    });
    document.getElementById('money-modal-close').addEventListener('click', closeTxModal);
    document.getElementById('money-rec-cancel').addEventListener('click', closeTxModal);
    document.getElementById('money-recurring-form').addEventListener('submit', submitRecurring);

    _escHandler = (e) => {
      if (e.key === 'Escape') closeTxModal();
    };
    document.addEventListener('keydown', _escHandler);

    const entry = document.getElementById('money-rec-entry');
    if (entry) entry.focus();
  }

  async function submitRecurring(e) {
    if (e) e.preventDefault();
    const errBox = document.getElementById('money-rec-error');
    const save = document.getElementById('money-rec-save');
    const showError = (msg) => {
      if (!errBox) return;
      errBox.textContent = msg || '';
      errBox.hidden = !msg;
    };
    showError('');

    const val = (id) => {
      const el = document.getElementById(id);
      return el ? el.value.trim() : '';
    };
    const payload = {
      entry: val('money-rec-entry'),
      amount: Number(val('money-rec-amount')),
      currency: val('money-rec-currency') || 'USD',
      day_of_month: Number(val('money-rec-day')) || 1,
      type: val('money-rec-type') || 'Expense',
      platform: val('money-rec-platform'),
      notes: val('money-rec-notes'),
      active: !!(document.getElementById('money-rec-active') || {}).checked,
    };
    if (!payload.entry) { showError('Entry is required.'); return; }
    if (!Number.isFinite(payload.amount) || payload.amount <= 0) { showError('Amount must be greater than 0.'); return; }
    if (payload.day_of_month < 1 || payload.day_of_month > 31) { showError('Day of month must be 1-31.'); return; }

    if (save) { save.disabled = true; save.textContent = 'Saving…'; }
    try {
      await window.apiPost('/api/money/recurring', payload);
      closeTxModal();
      window.showToast('success', 'Recurring saved', `${payload.entry} · day ${payload.day_of_month}`);
      await refresh();
    } catch (err) {
      showError(err && err.message ? err.message : 'Unknown error');
      if (save) { save.disabled = false; save.textContent = 'Save'; }
    }
  }

  async function deleteRecurring(index) {
    const item = (_data && _data.recurring) ? _data.recurring[index] : null;
    if (!item) return;
    const ask = typeof window.uiConfirm === 'function'
      ? window.uiConfirm(`Delete recurring entry “${item.entry}”?`)
      : Promise.resolve(window.confirm(`Delete recurring entry “${item.entry}”?`));
    if (!await ask) return;
    try {
      await window.apiDelete(`/api/money/recurring?entry=${encodeURIComponent(item.entry)}`);
      window.showToast('success', 'Recurring deleted', item.entry);
      await refresh();
    } catch (err) {
      window.showToast('error', 'Delete failed', err && err.message ? err.message : 'Unknown error');
    }
  }

  async function saveBudget(e) {
    if (e) e.preventDefault();
    const input = document.getElementById('money-budget-input');
    const btn = document.getElementById('money-budget-save');
    if (!input) return;
    const raw = input.value.trim();
    const value = raw === '' ? 0 : Number(raw);
    if (!Number.isFinite(value) || value < 0) {
      window.showToast('error', 'Invalid budget', 'Enter a number ≥ 0 (0 disables alerts).');
      return;
    }
    if (btn) { btn.disabled = true; btn.textContent = 'Saving…'; }
    try {
      await window.apiPost('/api/money/budget', { monthly_budget_usd: value });
      _budgetOpen = false;
      window.showToast('success', 'Budget saved', value > 0 ? `Alerts above ${fmtMoney(value, 'USD')}/month` : 'Budget alerts disabled');
      await refresh();
    } catch (err) {
      window.showToast('error', 'Save failed', err && err.message ? err.message : 'Unknown error');
      if (btn) { btn.disabled = false; btn.textContent = 'Save'; }
    }
  }

  // ── CSV export ───────────────────────────────────────────────────────────

  async function downloadCSV(btn) {
    const original = btn ? btn.textContent : '';
    if (btn) { btn.disabled = true; btn.textContent = 'Exporting…'; }
    try {
      const headers = (window.ApiClientPage && window.ApiClientPage.buildAuthHeaders)
        ? await window.ApiClientPage.buildAuthHeaders()
        : {};
      const base = window.API || '';
      const res = await fetch(`${base}/api/money/export?format=csv`, { headers });
      if (res.status === 401) throw new Error('Session expired — sign in again');
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `money-transactions-${ymdLocal()}.csv`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 2000);
      window.showToast('success', 'Export ready', 'Your CSV download has started.');
    } catch (err) {
      window.showToast('error', 'Export failed', err && err.message ? err.message : 'Unknown error');
    } finally {
      if (btn && document.body.contains(btn)) {
        btn.disabled = false;
        btn.textContent = original;
      }
    }
  }

  // ── events ───────────────────────────────────────────────────────────────

  // One listener for the page: its parts are drawn again and again.
  function onClick(e) {
    const on = (sel) => e.target.closest(sel);
    const more = document.querySelector('.money-more[open]');
    if (more && !on('.money-more summary')) more.removeAttribute('open');

    let b;
    if (on('#money-add-tx')) openTxModal();
    else if ((b = on('#money-export-csv'))) downloadCSV(b);
    else if ((b = on('#money-recategorize'))) runRecategorize(b);
    else if (on('#money-sync-thndr')) openThndrModal();
    else if (on('#money-import-statement')) document.getElementById('money-import-file').click();
    else if (on('#money-add-recurring')) openRecurringModal();
    else if ((b = on('[data-recurring-edit]'))) openRecurringModal(Number(b.dataset.recurringEdit));
    else if ((b = on('[data-recurring-delete]'))) deleteRecurring(Number(b.dataset.recurringDelete));
    else if ((b = on('[data-money-budget]'))) {
      _budgetOpen = b.dataset.moneyBudget === 'open';
      render();
      if (_budgetOpen) document.getElementById('money-budget-input').focus();
    } else if ((b = on('[data-filter-kind]'))) filterLedger({ kind: b.dataset.filterKind });
    else if (on('#money-tx-all')) { _txAll = true; drawLedger(); }
  }

  function onChange(e) {
    if (e.target.id === 'money-import-file') runImport(e.target, document.getElementById('money-import-statement'));
    if (e.target.id === 'money-filter-platform') filterLedger({ platform: e.target.value });
  }

  function onSubmit(e) {
    if (e.target.id === 'money-budget-form') saveBudget(e);
  }

  function filterLedger(change) {
    _txFilter = { ..._txFilter, ...change };
    _txAll = false;
    drawLedger();
  }

  // Only the list is drawn again, so the page stays where it is.
  function drawLedger() {
    const focus = document.activeElement && document.activeElement.id === 'money-filter-platform';
    document.getElementById('money-transactions').outerHTML = renderTransactions();
    if (focus) document.getElementById('money-filter-platform').focus();
  }

  window.loadMoneyPage = loadMoneyPage;
  // Pure helpers, exported for tests/ui/money.test.js.
  window.MoneyPage = {
    normalize,
    parseThndrInput,
    holdingsToText,
    holdingsMeta,
    fxRate,
    toUsd,
    txKind,
    isBountyIncome,
    monthlyBountySeries,
    yearlyBountySeries,
    monthlyIncomeExpense,
    incomeBySource,
    expenseCategory,
    expenseByCategory,
    incomeStats,
    platformKeyOf,
    platformDisplayOf,
    filterTransactions,
    monthSequence,
    importEndpointFor,
    niceStep,
    accountState,
    renderHeader,
    renderNetWorth,
    renderMonth,
    renderAccounts,
    renderIncomeExpenseChart,
    renderHoldings,
    renderTransactions,
  };
})();
