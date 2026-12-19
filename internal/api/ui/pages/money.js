/* Money Management page.
   Portfolio overview: net-worth cards, income/expense analytics, monthly and
   yearly bounty charts, income vs spending breakdowns, accounts, EGX holdings
   and the filterable transaction ledger. Self-contained IIFE — the router calls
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

  const TYPE_COLORS = {
    bounty: { bg: 'rgba(16, 185, 129, 0.15)', color: '#10b981' },
    'bounty income': { bg: 'rgba(16, 185, 129, 0.15)', color: '#10b981' },
    buy: { bg: 'rgba(249, 115, 22, 0.15)', color: '#f97316' },
    sell: { bg: 'rgba(239, 68, 68, 0.15)', color: '#ef4444' },
    deposit: { bg: 'rgba(59, 130, 246, 0.15)', color: '#3b82f6' },
    withdrawal: { bg: 'rgba(239, 68, 68, 0.15)', color: '#ef4444' },
    dividend: { bg: 'rgba(168, 85, 247, 0.15)', color: '#a855f7' },
    transfer: { bg: 'rgba(107, 114, 128, 0.15)', color: '#6b7280' },
    crypto: { bg: 'rgba(168, 85, 247, 0.15)', color: '#a855f7' },
    investment: { bg: 'rgba(59, 130, 246, 0.15)', color: '#3b82f6' },
    cash: { bg: 'rgba(234, 179, 8, 0.15)', color: '#eab308' },
    savings: { bg: 'rgba(6, 182, 212, 0.15)', color: '#06b6d4' },
    completed: { bg: 'rgba(16, 185, 129, 0.15)', color: '#10b981' },
    pending: { bg: 'rgba(234, 179, 8, 0.15)', color: '#eab308' },
    paid: { bg: 'rgba(59, 130, 246, 0.15)', color: '#3b82f6' },
    default: { bg: 'rgba(107, 114, 128, 0.15)', color: '#9ca3af' },
  };

  const ACCENT = 'var(--accent-primary, #3b82f6)';
  const GREEN = 'var(--success, #10b981)';
  const RED = 'var(--danger, #ef4444)';
  const AMBER = 'var(--warning, #eab308)';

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

  function esc(v) {
    return String(v === null || v === undefined ? '' : v).replace(/[&<>"']/g, (c) => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
    }[c]));
  }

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

  function typeColor(key) {
    return TYPE_COLORS[String(key || '').trim().toLowerCase()] || TYPE_COLORS.default;
  }

  function badge(text, key) {
    const c = typeColor(key !== undefined ? key : text);
    return `<span class="money-badge" style="background:${c.bg};color:${c.color}">${esc(text)}</span>`;
  }

  function egpValue(v) {
    if (v && typeof v === 'object') {
      return num(v.egp !== undefined ? v.egp : v.total !== undefined ? v.total : v.value);
    }
    return num(v);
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
        ts: toDate(date),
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
      fxUpdated: (src.fx_updated && !String(src.fx_updated).startsWith('0001')) ? src.fx_updated : '',
      totals: {
        totalEgp,
        bountiesUsd,
        cryptoUsdt,
        stocksEgp,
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
    const filled = monthSequence(keys[0], keys[keys.length - 1])
      .map((key) => byMonth.get(key) || { key, total: 0, count: 0 });
    const max = limit && limit > 0 ? limit : 12;
    return filled.slice(-max).map((b) => ({ key: b.key, total: round2(b.total), count: b.count }));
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

  // monthlyIncomeExpense is the general cash-flow series (USD): only actual
  // deposits and allowed withdrawals/merchant debits are included.
  function monthlyIncomeExpense(transactions, limit) {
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
    const nowKey = monthKeyOf(new Date());
    const end = keys[keys.length - 1] > nowKey ? keys[keys.length - 1] : nowKey;
    const months = limit && limit > 0 ? limit : 12;
    return monthSequence(keys[0], end)
      .map((key) => byMonth.get(key) || { key, income: 0, expense: 0 })
      .slice(-months)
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
  const SOURCE_COLORS = {
    Binance: '#f59e0b', Bybit: '#f97316', nsave: '#3b82f6', QNB: '#8b5cf6',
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
      .map(([name, total]) => ({ name, total: round2(total), color: SOURCE_COLORS[name] }))
      .filter((s) => s.total > 0)
      .sort((a, b) => b.total - a.total);
  }

  // Spending categories, checked in order; the first keyword hit wins.
  const SPEND_RULES = [
    { name: 'Cloud', color: '#3b82f6', match: ['google', 'gcp', 'oracle', 'aws', 'azure', 'ovh', 'digitalocean', 'hetzner', 'cloud'] },
    { name: 'AI', color: '#a855f7', match: ['claude', 'anthropic', 'openai', 'chatgpt', 'deepseek', 'gemini', 'cursor', 'perplexity'] },
    { name: 'Gaming', color: '#f97316', match: ['codashop', 'my.games', 'steam', 'playstation', 'xbox', 'nintendo'] },
    { name: 'Payment fees', color: '#eab308', match: ['paypal', 'fee', 'charge', 'commission'] },
    { name: 'EGP account', color: '#14b8a6', match: ['egp account'] },
    { name: 'Exchange withdrawals', color: '#6b7280', match: ['binance', 'bybit', 'transfer', 'withdraw'] },
  ];
  const OTHER_SPEND = { name: 'Other', color: '#9ca3af' };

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
      .map((name) => ({
        name,
        total: round2(map.get(name)),
        color: (SPEND_RULES.find((r) => r.name === name) || OTHER_SPEND).color,
      }));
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
      .money-stats {
        display: grid;
        grid-template-columns: repeat(4, minmax(0, 1fr));
        gap: 14px;
        margin-bottom: 18px;
      }
      .money-stat-card {
        position: relative;
        background: var(--bg-card);
        border: 1px solid var(--border);
        border-radius: 12px;
        padding: 20px;
        overflow: hidden;
        min-width: 0;
      }
      .money-stat-card::after {
        content: '';
        position: absolute;
        top: 0;
        left: 20px;
        width: 26px;
        height: 2px;
        border-radius: 0 0 2px 2px;
        background: var(--money-accent, ${ACCENT});
      }
      .money-stat-label {
        text-transform: uppercase;
        font-size: 11px;
        font-weight: 600;
        letter-spacing: 0.5px;
        color: var(--text-muted);
      }
      .money-stat-value {
        margin-top: 10px;
        font-size: 28px;
        font-weight: 700;
        letter-spacing: -0.5px;
        font-family: var(--font-mono, 'SF Mono', ui-monospace, monospace);
        color: var(--text-primary);
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
      }
      .money-stat-value.money-accented { color: var(--money-accent, ${ACCENT}); }
      .money-stat-sub {
        margin-top: 8px;
        font-size: 12px;
        color: var(--text-secondary);
        font-family: var(--font-mono, 'SF Mono', ui-monospace, monospace);
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
      }

      .money-columns {
        display: grid;
        grid-template-columns: minmax(0, 3fr) minmax(0, 2fr);
        gap: 18px;
        align-items: start;
        margin-bottom: 18px;
      }
      .money-col-left,
      .money-col-right {
        display: flex;
        flex-direction: column;
        gap: 18px;
        min-width: 0;
      }

      .money-card {
        background: var(--bg-card);
        border: 1px solid var(--border);
        border-radius: 12px;
        padding: 20px;
        min-width: 0;
      }
      .money-card-head {
        display: flex;
        align-items: baseline;
        justify-content: space-between;
        gap: 12px;
        margin-bottom: 14px;
      }
      .money-card-title {
        font-size: 13px;
        font-weight: 600;
        color: var(--text-primary);
        letter-spacing: 0.2px;
      }
      .money-card-meta {
        font-size: 11px;
        color: var(--text-muted);
        font-family: var(--font-mono, 'SF Mono', ui-monospace, monospace);
        white-space: nowrap;
      }

      .money-table-wrap { overflow-x: auto; }
      .money-table {
        width: 100%;
        border-collapse: collapse;
        font-size: 13px;
      }
      .money-table th {
        text-align: left;
        text-transform: uppercase;
        font-size: 11px;
        font-weight: 600;
        letter-spacing: 0.5px;
        color: var(--text-muted);
        padding: 0 12px 10px 0;
        white-space: nowrap;
      }
      .money-table th:last-child,
      .money-table td:last-child { padding-right: 0; }
      .money-table th.money-right,
      .money-table td.money-right { text-align: right; }
      .money-table td {
        padding: 10px 12px 10px 0;
        border-bottom: 1px solid var(--border);
        color: var(--text-secondary);
        vertical-align: middle;
      }
      .money-table tbody tr:last-child td { border-bottom: 0; }
      .money-table tbody tr { transition: background 0.12s ease; }
      .money-table tbody tr:hover { background: rgba(255, 255, 255, 0.03); }

      .money-strong { color: var(--text-primary); font-weight: 600; }
      .money-mono {
        font-family: var(--font-mono, 'SF Mono', ui-monospace, monospace);
        font-variant-numeric: tabular-nums;
      }
      .money-ticker { font-weight: 700; color: var(--text-primary); letter-spacing: 0.3px; }
      .money-subtle { color: var(--text-muted); font-size: 11px; }
      .money-pos { color: ${GREEN}; }
      .money-neg { color: ${RED}; }
      .money-flat { color: var(--text-muted); }
      /* Table cells set their own colour, so P&L classes need the extra weight. */
      .money-table td.money-pos { color: ${GREEN}; }
      .money-table td.money-neg { color: ${RED}; }
      .money-table td.money-flat { color: var(--text-muted); }

      .money-badge {
        display: inline-block;
        padding: 2px 8px;
        border-radius: 4px;
        font-size: 11px;
        font-weight: 600;
        line-height: 1.6;
        white-space: nowrap;
      }

      .money-weight { display: flex; align-items: center; gap: 8px; min-width: 90px; }
      .money-weight-track {
        flex: 1;
        height: 5px;
        border-radius: 999px;
        background: var(--bg-raise, rgba(255, 255, 255, 0.07));
        overflow: hidden;
      }
      .money-weight-fill {
        height: 100%;
        border-radius: 999px;
        background: ${ACCENT};
        transition: width 0.3s ease;
      }
      .money-weight-label {
        font-size: 11px;
        color: var(--text-muted);
        min-width: 38px;
        text-align: right;
      }

      .money-chart {
        display: flex;
        align-items: stretch;
        justify-content: flex-start;
        gap: 10px;
        height: 190px;
        padding: 4px 2px 0;
        overflow-x: auto;
        overflow-y: hidden;
      }
      .money-bar-col {
        flex: 1 1 0;
        min-width: 34px;
        max-width: 72px;
        display: flex;
        flex-direction: column;
        align-items: center;
        gap: 6px;
      }
      .money-bar-value {
        font-family: var(--font-mono, 'SF Mono', ui-monospace, monospace);
        font-size: 10px;
        color: var(--text-muted);
        white-space: nowrap;
      }
      .money-bar-track {
        flex: 1;
        width: 100%;
        display: flex;
        align-items: flex-end;
        justify-content: center;
      }
      .money-bar {
        width: 100%;
        max-width: 40px;
        min-width: 32px;
        border-radius: 4px 4px 0 0;
        background: ${ACCENT};
        opacity: 0.85;
        transition: height 0.3s ease, opacity 0.15s ease;
      }
      .money-bar:hover { opacity: 1; }
      .money-bar-label {
        font-size: 10px;
        color: var(--text-muted);
        white-space: nowrap;
      }
      .money-chart-note {
        margin-top: 12px;
        font-size: 11px;
        color: var(--text-muted);
        line-height: 1.5;
      }

      .money-quick-list { display: flex; flex-direction: column; }
      .money-quick-row {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 12px;
        padding: 10px 0;
        border-bottom: 1px solid var(--border);
        font-size: 12px;
      }
      .money-quick-row:last-child { border-bottom: 0; }
      .money-quick-label { color: var(--text-muted); }
      .money-quick-value {
        font-family: var(--font-mono, 'SF Mono', ui-monospace, monospace);
        color: var(--text-primary);
        font-weight: 600;
      }

      .money-empty {
        padding: 24px 12px;
        text-align: center;
        font-size: 12px;
        color: var(--text-muted);
        border: 1px dashed var(--border);
        border-radius: 10px;
      }
      .money-empty strong { color: var(--text-secondary); font-weight: 600; }

      .money-notes {
        max-width: 220px;
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
        color: var(--text-muted);
      }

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
        border-color: ${ACCENT};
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
        color: ${RED};
        font-size: 12px;
        line-height: 1.45;
      }
      .money-form-error[hidden] { display: none; }

      /* ── Analytics ─────────────────────────────────────────────────────── */
      .money-analytics {
        display: grid;
        grid-template-columns: repeat(6, minmax(0, 1fr));
        gap: 14px;
        margin-bottom: 18px;
      }
      .money-analytics .money-stat-card { padding: 16px 18px; }
      .money-analytics .money-stat-value { font-size: 21px; margin-top: 8px; }
      .money-analytics .money-stat-sub { margin-top: 6px; font-size: 11px; }

      .money-chart-grid {
        display: grid;
        grid-template-columns: repeat(2, minmax(0, 1fr));
        gap: 18px;
        margin-bottom: 18px;
      }
      .money-chart-grid > .money-card { margin: 0; }

      .money-bar.income { background: ${GREEN}; }
      .money-bar.expense { background: ${RED}; }
      .money-bar.year { background: #a855f7; }
      .money-bar-group {
        display: flex;
        align-items: flex-end;
        justify-content: center;
        gap: 3px;
        width: 100%;
        height: 100%;
      }
      .money-bar-group .money-bar { min-width: 0; width: 46%; max-width: 20px; }

      .money-legend {
        margin-top: 14px;
        display: flex;
        flex-direction: column;
        gap: 7px;
      }
      .money-legend-row {
        display: flex;
        align-items: center;
        gap: 9px;
        font-size: 12px;
      }
      .money-legend-dot {
        width: 9px;
        height: 9px;
        border-radius: 3px;
        flex: 0 0 auto;
      }
      .money-legend-name { color: var(--text-secondary); flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
      .money-legend-val {
        color: var(--text-primary);
        font-family: var(--font-mono, 'SF Mono', ui-monospace, monospace);
        font-variant-numeric: tabular-nums;
      }
      .money-legend-pct { color: var(--text-muted); width: 44px; text-align: right; font-size: 11px; }

      .money-donut-wrap {
        display: flex;
        align-items: center;
        justify-content: center;
        padding: 6px 0 2px;
      }
      .money-donut-svg { width: 168px; height: 168px; max-width: 100%; }
      .money-donut-total {
        fill: var(--text-primary);
        font-size: 13px;
        font-weight: 700;
        font-family: var(--font-mono, 'SF Mono', ui-monospace, monospace);
      }
      .money-donut-caption { fill: var(--text-muted); font-size: 8px; letter-spacing: 0.6px; }

      /* ── Ledger filters ────────────────────────────────────────────────── */
      .money-filters {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: 10px 18px;
        margin-bottom: 14px;
      }
      .money-filter-group { display: flex; flex-wrap: wrap; gap: 6px; }
      .money-filter {
        appearance: none;
        background: transparent;
        border: 1px solid var(--border);
        color: var(--text-secondary);
        border-radius: 999px;
        padding: 4px 12px;
        font-size: 12px;
        font-family: inherit;
        cursor: pointer;
        transition: background 0.12s ease, color 0.12s ease, border-color 0.12s ease;
      }
      .money-filter:hover { color: var(--text-primary); border-color: var(--text-muted); }
      .money-filter.active {
        background: rgba(59, 130, 246, 0.15);
        border-color: ${ACCENT};
        color: ${ACCENT};
        font-weight: 600;
      }

      /* ── Budget & recurring ────────────────────────────────────────────── */
      .money-budget { padding: 14px 16px 16px; display: flex; flex-direction: column; gap: 10px; }
      .money-budget-row { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; font-size: 12.5px; }
      .money-budget-label { color: var(--text-muted); text-transform: uppercase; letter-spacing: 0.05em; font-size: 11px; }
      .money-budget-value { font-size: 18px; font-weight: 700; color: var(--text-primary); }
      .money-budget-track {
        height: 8px;
        border-radius: 999px;
        background: var(--bg-input, rgba(255,255,255,0.06));
        overflow: hidden;
      }
      .money-budget-fill { height: 100%; border-radius: 999px; transition: width 0.25s ease; }
      .money-budget-flag { font-weight: 600; font-size: 12px; }
      .money-budget-form { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-top: 2px; }
      .money-budget-form label { font-size: 12px; color: var(--text-muted); }
      .money-budget-form input {
        width: 130px;
        background: var(--bg-input);
        border: 1px solid var(--border);
        border-radius: 8px;
        padding: 6px 10px;
        color: var(--text-primary);
        font-family: inherit;
        font-size: 13px;
      }
      .money-card-foot { padding: 10px 16px 14px; }
      .money-mini { padding: 3px 9px; font-size: 11.5px; }

      @media (max-width: 1180px) {
        .money-stats { grid-template-columns: repeat(2, minmax(0, 1fr)); }
        .money-analytics { grid-template-columns: repeat(3, minmax(0, 1fr)); }
      }
      @media (max-width: 1000px) {
        .money-columns { grid-template-columns: minmax(0, 1fr); }
        .money-chart-grid { grid-template-columns: minmax(0, 1fr); }
      }
      @media (max-width: 620px) {
        .money-stats { grid-template-columns: minmax(0, 1fr); }
        .money-analytics { grid-template-columns: minmax(0, 1fr); }
        .money-stat-value { font-size: 24px; }
        .money-analytics .money-stat-value { font-size: 22px; }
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
      ${renderSummaryCards()}
      ${renderAnalyticsCards()}
      <div class="money-chart-grid">
        ${renderMonthlyIncomeChart()}
        ${renderYearlyIncomeChart()}
      </div>
      ${renderIncomeExpenseChart()}
      <div class="money-chart-grid">
        ${renderIncomeSourceChart()}
        ${renderSpendingChart()}
      </div>
      <div class="money-columns">
        <div class="money-col-left">
          ${renderBudgetCard()}
          ${renderRecurring()}
          ${renderAccounts()}
          ${renderHoldings()}
        </div>
        <div class="money-col-right">
          ${renderQuickStats()}
        </div>
      </div>
      ${renderTransactions()}
    `;
    wireEvents();
  }

  function renderHeader() {
    return `
      <div class="view-header">
        <div>
          <h1 class="view-title">Money Management</h1>
          <div class="view-subtitle">Portfolio overview &amp; transaction history</div>
        </div>
        <div class="view-head-actions">
          <button class="btn btn-ghost" id="money-sync-all" type="button" title="Force-refresh Binance, Bybit, HackerOne, YesWeHack, Thndr and EGX prices in turn">Sync All</button>
          <button class="btn btn-ghost" id="money-sync-binance" type="button" title="Force-refresh Binance balance">Sync Binance</button>
          <button class="btn btn-ghost" id="money-sync-bybit" type="button" title="Force-refresh Bybit balance">Sync Bybit</button>
          <button class="btn btn-ghost" id="money-sync-ywh" type="button" title="Force-refresh YesWeHack bounty earnings">Sync YWH</button>
          <button class="btn btn-ghost" id="money-sync-h1" type="button" title="Force-refresh HackerOne bounty earnings">Sync H1</button>
          <button class="btn btn-ghost" id="money-sync-thndr" type="button" title="Thndr has no API — paste your holdings">Sync Thndr</button>
          <button class="btn btn-ghost" id="money-import-statement" type="button" title="Import an nsave PDF statement, a QNB .xls statement or a CSV ledger export — duplicate rows are skipped">Import</button>
          <button class="btn btn-ghost" id="money-export-csv" type="button" title="Download every transaction as a CSV file">Export CSV</button>
          <button class="btn btn-ghost" id="money-recategorize" type="button" title="Re-run the nsave categorisation rules over every transaction (bounties, income, expenses, transfers)">Recategorize</button>
          <input id="money-import-file" type="file" accept="application/pdf,.pdf,application/vnd.ms-excel,.xls,text/csv,.csv" hidden>
          <button class="btn btn-primary" id="money-add-tx" type="button">+ Transaction</button>
        </div>
      </div>
    `;
  }

  function renderSummaryCards(data = _data) {
    const t = data.totals;
    const accounts = data.accounts;
    const holdings = data.holdings;

    const bountyPlatforms = Array.from(new Set(
      data.transactions
        .filter((x) => x.typeLower.indexOf('bounty') !== -1 && x.platform && x.platform !== '—')
        .map((x) => x.platform),
    )).slice(0, 3);

    const cryptoAccounts = accounts.filter((a) => a.typeLower.indexOf('crypto') !== -1).length;

    const pnlClass = t.totalPnl > 0 ? 'money-pos' : t.totalPnl < 0 ? 'money-neg' : 'money-flat';
    const pnlArrow = t.totalPnl > 0 ? '▲' : t.totalPnl < 0 ? '▼' : '•';
    const stocksSubMetric = holdings.length ? `${pnlArrow} ${fmtPct(t.totalPnlPct)}` : '';
    const stocksSub = holdings.length
      ? `${fmtSignedMoney(t.totalPnl, 'EGP')} all-time`
      : 'No positions yet';

    const cards = [
      {
        label: 'Total Net Worth',
        value: fmtMoney(t.totalEgp, 'EGP'),
        sub: `${accounts.length} ${accounts.length === 1 ? 'account' : 'accounts'} · ${holdings.length} holdings`,
        accent: ACCENT,
        accented: true,
      },
      {
        label: 'Bug Bounties',
        value: fmtMoney(t.bountiesUsd, 'USD'),
        sub: bountyPlatforms.length ? bountyPlatforms.join(' · ') : 'No bounty income recorded',
        accent: GREEN,
        accented: false,
      },
      {
        label: 'Crypto',
        value: fmtMoney(t.cryptoUsdt, 'USDT'),
        sub: cryptoAccounts ? `${cryptoAccounts} ${cryptoAccounts === 1 ? 'wallet' : 'wallets'} tracked` : 'No crypto accounts',
        accent: AMBER,
        accented: false,
      },
      {
        label: 'Stocks (EGX)',
        value: fmtMoney(t.stocksEgp, 'EGP'),
        sub: stocksSub,
        subMetric: stocksSubMetric,
        subMetricClass: pnlClass,
        accent: '#a855f7',
        accented: false,
      },
    ];

    return `
      <div class="money-stats">
        ${cards.map((c) => `
          <div class="money-stat-card" style="--money-accent:${c.accent}">
            <div class="money-stat-label">${esc(c.label)}</div>
            <div class="money-stat-value${c.accented ? ' money-accented' : ''}">${esc(c.value)}</div>
            <div class="money-stat-sub">${c.subMetric ? `<span class="${esc(c.subMetricClass)}">${esc(c.subMetric)}</span> · ` : ''}${esc(c.sub)}</div>
          </div>
        `).join('')}
      </div>
    `;
  }

  // renderBudgetCard shows this month's spend against the configured ceiling,
  // and doubles as the place the ceiling is set (the task's "budget input field
  // in the Money page settings area").
  function renderBudgetCard() {
    const b = _data.budget || { budgetUsd: 0, spentUsd: 0, percent: 0, exceeded: false, recurringUsd: 0 };
    const month = b.month || monthKeyOf(new Date());
    const hasBudget = b.budgetUsd > 0;
    const pct = hasBudget ? Math.min(100, Math.max(0, b.percent)) : 0;
    const barColor = b.exceeded ? RED : pct > 80 ? AMBER : GREEN;
    const left = hasBudget ? b.budgetUsd - b.spentUsd : 0;

    const status = hasBudget
      ? (b.exceeded
        ? `<span class="money-budget-flag money-neg">Over by ${esc(fmtMoney(Math.abs(left), 'USD'))}</span>`
        : `<span class="money-budget-flag money-pos">${esc(fmtMoney(left, 'USD'))} left</span>`)
      : '<span class="money-subtle">No budget set — alerts are off</span>';

    return `
      <section class="money-card">
        <div class="money-card-head">
          <div class="money-card-title">Monthly Budget</div>
          <div class="money-card-meta">${esc(monthLabel(month))}${hasBudget ? ` · ${NF0.format(pct)}% used` : ''}</div>
        </div>
        <div class="money-budget">
          <div class="money-budget-row">
            <span class="money-budget-label">Spent</span>
            <span class="money-budget-value money-mono">${esc(fmtMoney(b.spentUsd, 'USD'))}${hasBudget ? ` <span class="money-subtle">of ${esc(fmtMoney(b.budgetUsd, 'USD'))}</span>` : ''}</span>
          </div>
          <div class="money-budget-track" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${esc(String(Math.round(pct)))}" aria-label="Budget used">
            <div class="money-budget-fill" style="width:${pct.toFixed(1)}%;background:${barColor}"></div>
          </div>
          <div class="money-budget-row">
            ${status}
            <span class="money-subtle">Recurring ≈ ${esc(fmtMoney(b.recurringUsd, 'USD'))}/mo</span>
          </div>
          <form class="money-budget-form" id="money-budget-form" autocomplete="off">
            <label for="money-budget-input">Monthly budget (USD)</label>
            <input id="money-budget-input" name="budget" type="number" step="0.01" min="0" placeholder="0 = disabled" value="${hasBudget ? esc(String(b.budgetUsd)) : ''}">
            <button class="btn btn-ghost" type="submit" id="money-budget-save">Save</button>
          </form>
          ${_data.fxUpdated ? `<div class="money-hint">FX rates updated ${esc(relTime(_data.fxUpdated))}</div>` : ''}
        </div>
      </section>
    `;
  }

  // renderRecurring lists the fixed monthly bills the scheduler books for you.
  function renderRecurring() {
    // Keep the original index so the Edit/Delete buttons target the right row
    // even though the table is sorted by billing day.
    const rows = (_data.recurring || []).map((r, idx) => ({ r, idx }))
      .sort((a, b) => a.r.dayOfMonth - b.r.dayOfMonth);
    const meta = rows.length
      ? `${rows.length} ${rows.length === 1 ? 'entry' : 'entries'} · ${fmtMoney(_data.budget && _data.budget.recurringUsd, 'USD')}/mo`
      : 'none configured';

    const body = rows.map(({ r, idx }) => `
      <tr>
        <td>
          <div class="money-strong">${esc(r.entry)}</div>
          ${r.platform ? `<div class="money-subtle">${esc(r.platform)}</div>` : ''}
        </td>
        <td class="money-right money-mono money-strong">${esc(fmtMoney(r.amount, r.currency))}</td>
        <td class="money-mono money-subtle">day ${esc(String(r.dayOfMonth))}</td>
        <td>${r.active ? badge('Active', 'completed') : badge('Paused', 'pending')}</td>
        <td class="money-right" style="white-space:nowrap">
          <button type="button" class="btn btn-ghost money-mini" data-recurring-edit="${idx}">Edit</button>
          <button type="button" class="btn btn-ghost money-mini" data-recurring-delete="${idx}" title="Delete this recurring entry">Delete</button>
        </td>
      </tr>
    `).join('');

    return `
      <section class="money-card">
        <div class="money-card-head">
          <div class="money-card-title">Recurring</div>
          <div class="money-card-meta">${esc(meta)}</div>
        </div>
        ${rows.length ? `
          <div class="money-table-wrap">
            <table class="money-table" style="min-width:520px">
              <thead>
                <tr>
                  <th>Entry</th>
                  <th class="money-right">Amount</th>
                  <th>Day</th>
                  <th>Status</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>${body}</tbody>
            </table>
          </div>
        ` : `
          <div class="money-empty">
            <strong>No recurring bills yet.</strong><br>
            Add subscriptions and fixed costs and they are booked into the ledger on their day each month.
          </div>
        `}
        <div class="money-card-foot">
          <button class="btn btn-ghost" id="money-add-recurring" type="button">+ Recurring</button>
        </div>
      </section>
    `;
  }

  function renderAccounts() {
    const accounts = _data.accounts;
    const total = accounts.reduce((s, a) => s + a.balance, 0);
    const meta = accounts.length ? `${accounts.length} linked · ${fmtMoney(total, '')} nominal` : 'none linked';

    const body = accounts.length
      ? accounts.map((a) => `
          <tr>
            <td class="money-strong">${esc(a.name)}</td>
            <td class="money-right money-mono money-strong">${esc(fmtMoney(a.balance, ''))}</td>
            <td><span class="money-subtle money-mono">${esc(a.currency)}</span></td>
            <td>${badge(titleCase(a.type), a.type)}</td>
            <td class="money-subtle" title="${esc(a.lastSynced ? fmtDate(a.lastSynced) : 'Never synced')}">${esc(relTime(a.lastSynced))}</td>
          </tr>
        `).join('')
      : '';

    return `
      <section class="money-card">
        <div class="money-card-head">
          <div class="money-card-title">Accounts</div>
          <div class="money-card-meta">${esc(meta)}</div>
        </div>
        ${accounts.length ? `
          <div class="money-table-wrap">
            <table class="money-table" style="min-width:520px">
              <thead>
                <tr>
                  <th>Account</th>
                  <th class="money-right">Balance</th>
                  <th>Currency</th>
                  <th>Type</th>
                  <th>Last Synced</th>
                </tr>
              </thead>
              <tbody>${body}</tbody>
            </table>
          </div>
        ` : `
          <div class="money-empty">
            <strong>No accounts linked yet.</strong><br>
            Use "Sync Binance", "Sync Bybit", "Sync H1" or "Sync YWH" to pull balances in.
          </div>
        `}
      </section>
    `;
  }

  // Card meta for the EGX holdings: positions, total value and how fresh the
  // prices are. The automatic EGX refresh stamps price_at on each position; a
  // manual Thndr snapshot carries none.
  function holdingsMeta(holdings) {
    const list = Array.isArray(holdings) ? holdings : [];
    if (!list.length) return 'no positions';
    const total = list.reduce((s, h) => s + num(h.value), 0);
    let latest = null;
    list.forEach((h) => {
      const d = toDate(h && h.priceAt);
      if (d && (!latest || d > latest)) latest = d;
    });
    const hhmm = (d) => `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
    const freshness = latest ? `prices ${fmtDate(latest)}, ${hhmm(latest)} (15-min delayed)` : 'manual snapshot';
    return `${list.length} positions · ${fmtMoney(total, 'EGP')} · ${freshness}`;
  }

  function renderHoldings() {
    const holdings = _data.holdings.slice().sort((a, b) => b.value - a.value);
    const meta = holdingsMeta(holdings);

    const body = holdings.map((h) => {
      const cls = h.pnl > 0 ? 'money-pos' : h.pnl < 0 ? 'money-neg' : 'money-flat';
      const pctCls = h.pnlPct > 0 ? 'money-pos' : h.pnlPct < 0 ? 'money-neg' : 'money-flat';
      return `
        <tr>
          <td>
            <div class="money-ticker">${esc(h.ticker)}</div>
            ${h.name ? `<div class="money-subtle">${esc(h.name)}</div>` : ''}
            ${h.shares > 0 ? `<div class="money-subtle">${esc(NF0.format(h.shares))} shares${h.price > 0 ? ` @ ${esc(fmtMoney(h.price, ''))}` : ''}</div>` : ''}
          </td>
          <td class="money-right money-mono money-strong">${esc(fmtMoney(h.value, ''))}</td>
          <td class="money-right money-mono ${pctCls}">${esc(fmtPct(h.pnlPct))}</td>
          <td class="money-right money-mono ${cls}">${esc(fmtSignedMoney(h.pnl, ''))}</td>
          <td>
            <div class="money-weight">
              <div class="money-weight-track">
                <div class="money-weight-fill" style="width:${h.weightPct.toFixed(2)}%"></div>
              </div>
              <span class="money-weight-label money-mono">${esc(NF1.format(h.weightPct))}%</span>
            </div>
          </td>
        </tr>
      `;
    }).join('');

    return `
      <section class="money-card">
        <div class="money-card-head">
          <div class="money-card-title">Holdings — EGX Portfolio</div>
          <div class="money-card-meta">${esc(meta)}</div>
        </div>
        ${holdings.length ? `
          <div class="money-table-wrap">
            <table class="money-table" style="min-width:460px">
              <thead>
                <tr>
                  <th>Ticker</th>
                  <th class="money-right">Value (EGP)</th>
                  <th class="money-right">P&amp;L %</th>
                  <th class="money-right">P&amp;L (EGP)</th>
                  <th>Weight</th>
                </tr>
              </thead>
              <tbody>${body}</tbody>
            </table>
          </div>
        ` : `
          <div class="money-empty"><strong>No stock positions.</strong><br>Holdings appear here once the EGX portfolio is imported.</div>
        `}
      </section>
    `;
  }

  function monthLabel(key) {
    const idx = Number(key.slice(5, 7)) - 1;
    return `${MONTHS[idx] || key} ${key.slice(2, 4)}`;
  }

  // renderAnalyticsCards is the quick-stats row: income, expenses and net for
  // all time plus this month, and the six-month income average.
  function renderAnalyticsCards(transactions) {
    const rows = Array.isArray(transactions) ? transactions : _data.transactions;
    const s = incomeStats(rows);
    const netClass = s.net > 0 ? 'money-pos' : s.net < 0 ? 'money-neg' : 'money-flat';
    const cards = [
      { label: 'Cash Income', value: fmtMoney(s.totalIncome, ''), sub: 'all time · USD', accent: GREEN, cls: 'money-pos' },
      { label: 'Total Expenses', value: fmtMoney(s.totalExpense, ''), sub: 'all time · USD', accent: RED, cls: 'money-neg' },
      { label: 'Net Income', value: fmtSignedMoney(s.net, ''), sub: 'income − expenses · USD', accent: ACCENT, cls: netClass },
      { label: 'This Month Income', value: fmtMoney(s.monthIncome, ''), sub: `${MONTHS[new Date().getMonth()]} · USD`, accent: GREEN, cls: 'money-pos' },
      { label: 'This Month Expenses', value: fmtMoney(s.monthExpense, ''), sub: `${MONTHS[new Date().getMonth()]} · USD`, accent: RED, cls: 'money-neg' },
      { label: 'Avg Monthly Income', value: fmtMoney(s.avgMonthlyIncome, ''), sub: 'last 6 months · USD', accent: AMBER, cls: 'money-accented' },
    ];
    return `
      <div class="money-analytics">
        ${cards.map((c) => `
          <div class="money-stat-card" style="--money-accent:${c.accent}">
            <div class="money-stat-label">${esc(c.label)}</div>
            <div class="money-stat-value ${c.cls}">${esc(c.value)}</div>
            <div class="money-stat-sub">${esc(c.sub)}</div>
          </div>
        `).join('')}
      </div>
    `;
  }

  function renderMonthlyIncomeChart() {
    const series = monthlyBountySeries(_data.transactions, 12);
    if (!series.length) {
      return `
        <section class="money-card">
          <div class="money-card-head">
            <div class="money-card-title">Monthly Bounty Payouts</div>
            <div class="money-card-meta">no data</div>
          </div>
          <div class="money-empty"><strong>No bounty payouts yet.</strong><br>Direct H1, YWH, Bugcrowd, Intigriti and other bounty-platform payouts are grouped here by month.</div>
        </section>
      `;
    }

    const max = series.reduce((m, x) => Math.max(m, x.total), 0) || 1;
    const total = series.reduce((s, x) => s + x.total, 0);
    const bars = series.map((m) => {
      const height = m.total > 0 ? Math.max(3, Math.round((m.total / max) * 100)) : 0;
      const label = monthLabel(m.key);
      return `
        <div class="money-bar-col" title="${esc(`${label}: ${fmtMoney(m.total, 'USD')} (${m.count} tx)`)}">
          <div class="money-bar-value">${m.total > 0 ? esc(compactMoney(m.total, 'USD')) : ''}</div>
          <div class="money-bar-track">
            <div class="money-bar income" style="height:${height}%"></div>
          </div>
          <div class="money-bar-label">${esc(label)}</div>
        </div>
      `;
    }).join('');

    return `
      <section class="money-card">
        <div class="money-card-head">
          <div class="money-card-title">Monthly Bounty Payouts</div>
          <div class="money-card-meta" title="${esc(fmtMoney(total, 'USD'))}">last ${series.length} mo · ${esc(compactMoney(total, 'USD'))}</div>
        </div>
        <div class="money-chart" role="img" aria-label="Monthly bounty payouts bar chart">${bars}</div>
        <div class="money-chart-note">Direct bounty-platform payouts grouped by calendar month and converted to USD. Wallet receipts stay in cash-flow income and are not counted again.</div>
      </section>
    `;
  }

  function renderYearlyIncomeChart() {
    const series = yearlyBountySeries(_data.transactions);
    if (!series.length) {
      return `
        <section class="money-card">
          <div class="money-card-head">
            <div class="money-card-title">Yearly Bounty Payouts</div>
            <div class="money-card-meta">no data</div>
          </div>
          <div class="money-empty"><strong>No bounty payouts yet.</strong><br>The same direct platform payouts, grouped by calendar year.</div>
        </section>
      `;
    }

    const max = series.reduce((m, x) => Math.max(m, x.total), 0) || 1;
    const total = series.reduce((s, x) => s + x.total, 0);
    const bars = series.map((y) => {
      const height = y.total > 0 ? Math.max(3, Math.round((y.total / max) * 100)) : 0;
      return `
        <div class="money-bar-col" title="${esc(`${y.key}: ${fmtMoney(y.total, 'USD')} (${y.count} tx)`)}">
          <div class="money-bar-value">${y.total > 0 ? esc(compactMoney(y.total, 'USD')) : ''}</div>
          <div class="money-bar-track">
            <div class="money-bar year" style="height:${height}%"></div>
          </div>
          <div class="money-bar-label">${esc(y.key)}</div>
        </div>
      `;
    }).join('');

    return `
      <section class="money-card">
        <div class="money-card-head">
          <div class="money-card-title">Yearly Bounty Payouts</div>
          <div class="money-card-meta" title="${esc(fmtMoney(total, 'USD'))}">${series.length} ${series.length === 1 ? 'year' : 'years'} · ${esc(compactMoney(total, 'USD'))}</div>
        </div>
        <div class="money-chart" role="img" aria-label="Yearly bounty payouts bar chart">${bars}</div>
        <div class="money-chart-note">Direct bounty-platform payouts per calendar year, USD equivalent; wallet receipts are excluded.</div>
      </section>
    `;
  }

  function renderIncomeExpenseChart() {
    const series = monthlyIncomeExpense(_data.transactions, 12);
    if (!series.length) {
      return `
        <section class="money-card" style="margin-bottom:18px">
          <div class="money-card-head">
            <div class="money-card-title">Income vs Expenses</div>
            <div class="money-card-meta">no data</div>
          </div>
          <div class="money-empty"><strong>Nothing recorded yet.</strong><br>Income and expenses appear here once transactions are imported.</div>
        </section>
      `;
    }

    const max = series.reduce((m, x) => Math.max(m, x.income, x.expense), 0) || 1;
    const incomeTotal = series.reduce((s, x) => s + x.income, 0);
    const expenseTotal = series.reduce((s, x) => s + x.expense, 0);
    const bars = series.map((m) => {
      const ih = m.income > 0 ? Math.max(3, Math.round((m.income / max) * 100)) : 0;
      const eh = m.expense > 0 ? Math.max(3, Math.round((m.expense / max) * 100)) : 0;
      const label = monthLabel(m.key);
      const net = m.income - m.expense;
      const netLabel = m.income > 0 || m.expense > 0
        ? `${net < 0 ? '−' : ''}${compactMoney(Math.abs(net), 'USD')}`
        : '';
      return `
        <div class="money-bar-col" title="${esc(`${label} — income ${fmtMoney(m.income, 'USD')} · expenses ${fmtMoney(m.expense, 'USD')}`)}">
          <div class="money-bar-value">${esc(netLabel)}</div>
          <div class="money-bar-track">
            <div class="money-bar-group">
              <div class="money-bar income" style="height:${ih}%"></div>
              <div class="money-bar expense" style="height:${eh}%"></div>
            </div>
          </div>
          <div class="money-bar-label">${esc(label)}</div>
        </div>
      `;
    }).join('');

    return `
      <section class="money-card" style="margin-bottom:18px">
        <div class="money-card-head">
          <div class="money-card-title">Income vs Expenses</div>
          <div class="money-card-meta">
            <span class="money-pos">▲ ${esc(compactMoney(incomeTotal, 'USD'))}</span> ·
            <span class="money-neg">▼ ${esc(compactMoney(expenseTotal, 'USD'))}</span>
          </div>
        </div>
        <div class="money-chart" role="img" aria-label="Monthly income versus expenses bar chart">${bars}</div>
        <div class="money-chart-note">
          <span class="money-pos">Green</span> = settled Binance, Bybit and nsave deposits ·
          <span class="money-neg">red</span> = allowed expenses. Stock dividends, direct bounty payouts and internal transfers are excluded. USD equivalent.
        </div>
      </section>
    `;
  }

  // donutSvg draws a segmented ring with stroke-dasharray; segments are
  // {name, total, color} and the centre label shows the USD total.
  function donutSvg(segments, caption) {
    const total = segments.reduce((s, x) => s + x.total, 0) || 1;
    const R = 42;
    const C = 2 * Math.PI * R;
    let offset = 0;
    const rings = segments.map((seg) => {
      const len = (seg.total / total) * C;
      const ring = `<circle cx="60" cy="60" r="${R}" fill="none" stroke="${seg.color}" stroke-width="14"`
        + ` stroke-dasharray="${len.toFixed(2)} ${(C - len).toFixed(2)}"`
        + ` stroke-dashoffset="${(-offset).toFixed(2)}" transform="rotate(-90 60 60)">`
        + `<title>${esc(seg.name)}: ${esc(fmtMoney(seg.total, 'USD'))}</title></circle>`;
      offset += len;
      return ring;
    }).join('');
    return `
      <svg class="money-donut-svg" viewBox="0 0 120 120" role="img" aria-label="${esc(caption)}">
        <circle cx="60" cy="60" r="${R}" fill="none" stroke="var(--border)" stroke-width="14" opacity="0.35"></circle>
        ${rings}
        <text x="60" y="59" text-anchor="middle" class="money-donut-total">${esc(compactMoney(total, 'USD'))}</text>
        <text x="60" y="72" text-anchor="middle" class="money-donut-caption">USD</text>
      </svg>
    `;
  }

  function renderLegend(segments) {
    const total = segments.reduce((s, x) => s + x.total, 0) || 1;
    return `
      <div class="money-legend">
        ${segments.map((seg) => `
          <div class="money-legend-row">
            <span class="money-legend-dot" style="background:${seg.color}"></span>
            <span class="money-legend-name">${esc(seg.name)}</span>
            <span class="money-legend-val">${esc(fmtMoney(seg.total, ''))}</span>
            <span class="money-legend-pct">${esc(NF1.format((seg.total / total) * 100))}%</span>
          </div>
        `).join('')}
      </div>
    `;
  }

  function renderIncomeSourceChart() {
    const segments = incomeBySource(_data.transactions);
    const head = `
      <div class="money-card-head">
        <div class="money-card-title">Income by Source</div>
        <div class="money-card-meta">${segments.length ? `${segments.length} ${segments.length === 1 ? 'source' : 'sources'}` : 'no income'}</div>
      </div>
    `;
    if (!segments.length) {
      return `<section class="money-card">${head}<div class="money-empty"><strong>No income recorded.</strong><br>Settled Binance, Bybit and nsave cash deposits are broken out here.</div></section>`;
    }
    return `
      <section class="money-card">
        ${head}
        <div class="money-donut-wrap">${donutSvg(segments, 'Income by source donut chart')}</div>
        ${renderLegend(segments)}
        <div class="money-chart-note">Settled cash deposits only, grouped by Binance, Bybit or nsave; USD equivalent.</div>
      </section>
    `;
  }

  function renderSpendingChart() {
    const segments = expenseByCategory(_data.transactions);
    const head = `
      <div class="money-card-head">
        <div class="money-card-title">Spending Breakdown</div>
        <div class="money-card-meta">${segments.length ? `${segments.length} ${segments.length === 1 ? 'category' : 'categories'}` : 'no expenses'}</div>
      </div>
    `;
    if (!segments.length) {
      return `<section class="money-card">${head}<div class="money-empty"><strong>No expenses recorded.</strong><br>Cloud, AI, gaming, fees and exchange withdrawals are broken out here.</div></section>`;
    }
    return `
      <section class="money-card">
        ${head}
        <div class="money-donut-wrap">${donutSvg(segments, 'Spending breakdown donut chart')}</div>
        ${renderLegend(segments)}
        <div class="money-chart-note">Expenses grouped by merchant keyword (Cloud, AI, Gaming, Payment fees, Exchange withdrawals), USD equivalent.</div>
      </section>
    `;
  }

  function renderQuickStats() {
    const txs = _data.transactions;
    const year = new Date().getFullYear();
    const ytd = txs.filter((t) => t.typeLower.indexOf('bounty') !== -1 && t.ts && t.ts.getFullYear() === year);
    const pending = txs.filter((t) => t.statusLower === 'pending');
    const synced = _data.accounts.filter((a) => !!toDate(a.lastSynced)).length;

    const rows = [
      { label: 'Accounts linked', value: NF0.format(_data.accounts.length) },
      { label: 'Open positions', value: NF0.format(_data.holdings.length) },
      { label: `Bounties in ${year}`, value: NF0.format(ytd.length) },
      { label: 'Pending items', value: NF0.format(pending.length) },
      { label: 'Accounts synced', value: `${NF0.format(synced)} / ${NF0.format(_data.accounts.length)}` },
    ];

    return `
      <section class="money-card">
        <div class="money-card-head">
          <div class="money-card-title">Quick Stats</div>
        </div>
        <div class="money-quick-list">
          ${rows.map((r) => `
            <div class="money-quick-row">
              <span class="money-quick-label">${esc(r.label)}</span>
              <span class="money-quick-value">${esc(r.value)}</span>
            </div>
          `).join('')}
        </div>
      </section>
    `;
  }

  function filterButton(value, label, active, group) {
    return `<button type="button" class="money-filter${active ? ' active' : ''}" data-filter-${group}="${esc(value)}" aria-pressed="${active ? 'true' : 'false'}">${esc(label)}</button>`;
  }

  function renderFilters() {
    const k = _txFilter.kind;
    const p = _txFilter.platform;
    return `
      <div class="money-filters">
        <div class="money-filter-group" role="group" aria-label="Filter transactions by type">
          ${KIND_FILTERS.map((f) => filterButton(f.key, f.label, k === f.key, 'kind')).join('')}
        </div>
        <div class="money-filter-group" role="group" aria-label="Filter transactions by platform">
          ${PLATFORM_FILTERS.map((f) => filterButton(f.key, f.label, p === f.key, 'platform')).join('')}
        </div>
      </div>
    `;
  }

  function renderTransactions() {
    const all = _data.transactions;
    const txs = filterTransactions(all, _txFilter.kind, _txFilter.platform)
      .slice()
      .sort((a, b) => (b.ts ? b.ts.getTime() : 0) - (a.ts ? a.ts.getTime() : 0));

    const filtered = _txFilter.kind !== 'all' || _txFilter.platform !== 'all';
    const net = txs.reduce((s, t) => s + toUsd(t.amount, t.currency), 0);
    const meta = all.length
      ? `${txs.length}${filtered ? ` of ${all.length}` : ''} ${txs.length === 1 ? 'entry' : 'entries'} · net ${fmtSignedMoney(net, 'USD')}`
      : 'no entries';

    const body = txs.length
      ? txs.map((t) => {
        const cls = t.amount > 0 ? 'money-pos' : t.amount < 0 ? 'money-neg' : 'money-flat';
        return `
          <tr>
            <td class="money-mono money-subtle" style="white-space:nowrap">${esc(fmtDate(t.date))}</td>
            <td class="money-strong">${esc(t.entry)}</td>
            <td>${badge(titleCase(t.type), t.type)}</td>
            <td>${esc(platformDisplayOf(t))}</td>
            <td class="money-right money-mono ${cls}" style="white-space:nowrap">${esc(fmtMoney(t.amount, ''))}</td>
            <td><span class="money-subtle money-mono">${esc(t.currency)}</span></td>
            <td>${badge(titleCase(t.status), t.status)}</td>
            <td>${t.notes ? `<div class="money-notes" title="${esc(t.notes)}">${esc(t.notes)}</div>` : '<span class="money-subtle">—</span>'}</td>
          </tr>
        `;
      }).join('')
      : '';

    return `
      <section class="money-card" style="margin-top:18px">
        <div class="money-card-head">
          <div class="money-card-title">Transactions</div>
          <div class="money-card-meta">${esc(meta)}</div>
        </div>
        ${all.length ? renderFilters() : ''}
        ${txs.length ? `
          <div class="money-table-wrap">
            <table class="money-table" style="min-width:860px">
              <thead>
                <tr>
                  <th>Date</th>
                  <th>Entry</th>
                  <th>Type</th>
                  <th>Platform</th>
                  <th class="money-right">Amount</th>
                  <th>Currency</th>
                  <th>Status</th>
                  <th>Notes</th>
                </tr>
              </thead>
              <tbody>${body}</tbody>
            </table>
          </div>
        ` : `
          <div class="money-empty">
            ${all.length
              ? '<strong>No transactions match these filters.</strong><br>Pick another type or platform, or reset to All.'
              : '<strong>No transactions yet.</strong><br>Click “+ Transaction” to record your first entry.'}
          </div>
        `}
      </section>
    `;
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

  // ── sync actions ─────────────────────────────────────────────────────────

  // Pulls one source. The server skips the upstream call when the account was
  // synced in the last 24h and answers {cached: true}; `force` (Shift+click)
  // adds ?force=true to refresh anyway.
  async function runSync(path, label, btn, force) {
    if (!btn || btn.disabled) return;
    const original = btn.textContent;
    btn.disabled = true;
    btn.textContent = 'Syncing…';
    try {
      // Manual clicks always force-refresh — the 24h cooldown is only for
      // the automatic scheduler. No Shift+click needed.
      const out = await window.apiPost(`${path}?force=true`, {});
      const detail = (out && (out.message || out.detail || out.status)) || 'Balances refreshed.';
      window.showToast('success', `${label} sync complete`, String(detail));
      await refresh();
    } catch (e) {
      window.showToast('error', `${label} sync failed`, e && e.message ? e.message : 'Unknown error');
      btn.disabled = false;
      btn.textContent = original;
    }
  }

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

  // Every source "Sync All" walks, in order. Thndr has no API, so its endpoint
  // answers {skipped: true} unless holdings are posted (see openThndrModal);
  // "EGX prices" then reprices those holdings from delayed public quotes.
  const SYNC_ALL_STEPS = [
    { path: '/api/money/sync-binance', label: 'Binance' },
    { path: '/api/money/sync-bybit', label: 'Bybit' },
    { path: '/api/money/sync-h1', label: 'HackerOne' },
    { path: '/api/money/sync-ywh', label: 'YesWeHack' },
    { path: '/api/money/sync-thndr', label: 'Thndr' },
    { path: '/api/money/sync-egx', label: 'EGX prices' },
  ];

  // Force-syncs every source one after another. A failing or unconfigured
  // source never stops the rest; one toast summarises the run.
  async function runSyncAll(btn) {
    if (!btn || btn.disabled) return;
    const original = btn.textContent;
    btn.disabled = true;

    const synced = [];
    const skipped = [];
    const failed = [];
    let expired = false;
    for (let i = 0; i < SYNC_ALL_STEPS.length; i += 1) {
      const step = SYNC_ALL_STEPS[i];
      btn.textContent = `Syncing ${step.label}… (${i + 1}/${SYNC_ALL_STEPS.length})`;
      try {
        const out = await window.apiPost(`${step.path}?force=true`, {});
        if (out && out.skipped) skipped.push(`${step.label} (manual — use Sync ${step.label})`);
        else synced.push(step.label);
      } catch (e) {
        const msg = e && e.message ? e.message : 'Unknown error';
        if (/session expired/i.test(msg)) {
          expired = true;
          failed.push(msg);
          break;
        }
        if (/configured/i.test(msg)) skipped.push(`${step.label} (not configured)`);
        else failed.push(`${step.label}: ${msg}`);
      }
    }

    const summary = [];
    if (synced.length) summary.push(`Synced: ${synced.join(', ')}`);
    if (skipped.length) summary.push(`Skipped: ${skipped.join(', ')}`);
    if (failed.length) window.showToast('error', 'Sync All finished with errors', failed.concat(summary).join(' · '));
    else window.showToast('success', 'Sync All complete', summary.join(' · '));

    if (!expired) await refresh();
    // refresh() rebuilds the header; restore this button only if it is still on the page.
    if (document.body.contains(btn)) {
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
          <div class="money-modal-title" id="money-modal-title">Sync Thndr holdings</div>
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
          <button type="submit" class="btn btn-primary" id="money-thndr-save" form="money-thndr-form">Sync Thndr</button>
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
      if (!parsed.holdings.length && !(total > 0)) throw new Error('Nothing to sync — add at least one holding or a total value.');
      payload = { holdings: parsed.holdings };
      if (total > 0) payload.total_value = total;
    } catch (err) {
      showError(err.message);
      return;
    }

    if (save) { save.disabled = true; save.textContent = 'Syncing…'; }
    try {
      const out = await window.apiPost('/api/money/sync-thndr', payload);
      closeTxModal();
      const count = out && out.holdings !== undefined ? out.holdings : payload.holdings.length;
      window.showToast('success', 'Thndr synced',
        `${count} ${count === 1 ? 'holding' : 'holdings'} · ${fmtMoney(out && out.balance, 'EGP')}`);
      await refresh();
    } catch (err) {
      showError(err && err.message ? err.message : 'Unknown error');
      if (save) { save.disabled = false; save.textContent = 'Sync Thndr'; }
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

  function wireEvents() {
    const all = document.getElementById('money-sync-all');
    const binance = document.getElementById('money-sync-binance');
    const bybit = document.getElementById('money-sync-bybit');
    const h1 = document.getElementById('money-sync-h1');
    const thndr = document.getElementById('money-sync-thndr');
    const add = document.getElementById('money-add-tx');

    if (all) {
      all.addEventListener('click', () => runSyncAll(all));
    }
    if (binance) {
      binance.addEventListener('click', (e) => runSync('/api/money/sync-binance', 'Binance', binance, e.shiftKey));
    }
    if (bybit) {
      bybit.addEventListener('click', (e) => runSync('/api/money/sync-bybit', 'Bybit', bybit, e.shiftKey));
    }
    if (h1) {
      h1.addEventListener('click', (e) => runSync('/api/money/sync-h1', 'HackerOne', h1, e.shiftKey));
    }
    const ywh = document.getElementById('money-sync-ywh');
    if (ywh) {
      ywh.addEventListener('click', (e) => runSync('/api/money/sync-ywh', 'YesWeHack', ywh, e.shiftKey));
    }
    if (thndr) {
      thndr.addEventListener('click', openThndrModal);
    }
    if (add) {
      add.addEventListener('click', openTxModal);
    }

    const importBtn = document.getElementById('money-import-statement');
    const importFile = document.getElementById('money-import-file');
    if (importBtn && importFile) {
      importBtn.addEventListener('click', () => importFile.click());
      importFile.addEventListener('change', () => runImport(importFile, importBtn));
    }

    const recat = document.getElementById('money-recategorize');
    if (recat) {
      recat.addEventListener('click', () => runRecategorize(recat));
    }

    const exportBtn = document.getElementById('money-export-csv');
    if (exportBtn) {
      exportBtn.addEventListener('click', () => downloadCSV(exportBtn));
    }

    const addRec = document.getElementById('money-add-recurring');
    if (addRec) {
      addRec.addEventListener('click', () => openRecurringModal());
    }
    document.querySelectorAll('[data-recurring-edit]').forEach((btn) => {
      btn.addEventListener('click', () => openRecurringModal(Number(btn.getAttribute('data-recurring-edit'))));
    });
    document.querySelectorAll('[data-recurring-delete]').forEach((btn) => {
      btn.addEventListener('click', () => deleteRecurring(Number(btn.getAttribute('data-recurring-delete'))));
    });

    const budgetForm = document.getElementById('money-budget-form');
    if (budgetForm) {
      budgetForm.addEventListener('submit', saveBudget);
    }

    // Ledger filters re-render the page so every card stays in sync with the
    // table and the active button state survives the redraw.
    document.querySelectorAll('[data-filter-kind]').forEach((btn) => {
      btn.addEventListener('click', () => {
        _txFilter = { kind: btn.getAttribute('data-filter-kind') || 'all', platform: _txFilter.platform };
        render();
      });
    });
    document.querySelectorAll('[data-filter-platform]').forEach((btn) => {
      btn.addEventListener('click', () => {
        _txFilter = { kind: _txFilter.kind, platform: btn.getAttribute('data-filter-platform') || 'all' };
        render();
      });
    });
  }

  window.loadMoneyPage = loadMoneyPage;
  // Pure helpers, exported for tests/ui/money.test.js.
  window.MoneyPage = {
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
    renderSummaryCards,
    renderAnalyticsCards,
  };
})();
