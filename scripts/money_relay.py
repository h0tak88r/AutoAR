#!/usr/bin/env python3
"""Run exchange Money syncs locally and relay sanitized imports to AutoAR.

Python 3 standard library only. Credentials and financial data stay in memory;
normal output contains only import counters and synchronization timestamps.
"""

import argparse
import hashlib
import hmac
import json
import math
import os
import shlex
import subprocess
import sys
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


DAY_MS = 24 * 60 * 60 * 1000
MAX_RESPONSE_BYTES = 4 * 1024 * 1024


class RelayError(Exception):
    """An operational error whose text is safe to display."""


class _NoRedirectHandler(HTTPRedirectHandler):
    """Turn every redirect into an HTTPError before headers are forwarded."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_SECURE_OPENER = build_opener(_NoRedirectHandler())


def _open_no_redirect(request, timeout=30):
    return _SECURE_OPENER.open(request, timeout=timeout)


def binance_sign(query, secret):
    """Return Binance's HMAC-SHA256 hex signature for an encoded query/body."""
    return hmac.new(secret.encode(), query.encode(), hashlib.sha256).hexdigest()


def bybit_sign(timestamp, api_key, recv_window, query, secret):
    """Return a Bybit V5 signature over timestamp+key+recvWindow+query."""
    plaintext = timestamp + api_key + recv_window + query
    return hmac.new(secret.encode(), plaintext.encode(), hashlib.sha256).hexdigest()


def _text(value):
    return value.strip() if isinstance(value, str) else ""


def _amount(value):
    """Parse a finite positive provider amount without accepting NaN/Infinity."""
    number = _decimal(value)
    return number if number is not None and number > 0 else None


def _decimal(value):
    if isinstance(value, bool) or not isinstance(value, (str, int, float, Decimal)):
        return None
    try:
        number = Decimal(str(value).strip())
    except (InvalidOperation, ValueError):
        return None
    return number if number.is_finite() else None


def _millis_date(value):
    try:
        millis = int(str(value).strip())
        if millis <= 0:
            return ""
        # Bybit internal deposits use seconds; exchange timestamps otherwise ms.
        if millis < 100000000000:
            millis *= 1000
        return datetime.fromtimestamp(millis / 1000, timezone.utc).strftime("%Y-%m-%d")
    except (ValueError, OverflowError, OSError):
        return ""


def _date_only(value):
    value = _text(value)
    if len(value) < 10:
        return ""
    try:
        return datetime.strptime(value[:10], "%Y-%m-%d").strftime("%Y-%m-%d")
    except ValueError:
        return ""


def _transaction(source, kind, coin, amount, date, status, network, external_id):
    if not all((coin, date, external_id)):
        return None
    if (not coin.isascii() or not coin.isalnum() or not 2 <= len(coin) <= 10 or
            len(external_id.encode("utf-8")) > 200):
        return None
    account = source.capitalize()
    direction = "via" if kind == "deposit" else "to"
    entry = "%s %s %s" % (account, kind, coin)
    notes = "%s %s %s" % (kind, direction, _text(network))
    if len(entry.encode("utf-8")) > 500 or len(notes.encode("utf-8")) > 4000:
        return None
    try:
        precise = float(amount)
    except (ValueError, OverflowError):
        return None
    if precise == 0 or not math.isfinite(precise):
        return None
    return {
        "entry": entry,
        "date": date,
        "type": kind.capitalize(),
        "platform": source,
        "account": source,
        "amount": precise * (-1 if kind == "withdrawal" else 1),
        "currency": coin,
        "status": status,
        "notes": notes,
        "external_id": external_id,
    }


def normalize_binance(row, kind):
    """Normalize one Binance history row; malformed/unidentifiable rows skip."""
    if not isinstance(row, dict) or kind not in ("deposit", "withdrawal"):
        return None
    amount = _amount(row.get("amount"))
    coin = _text(row.get("coin")).upper()
    date = _millis_date(row.get("insertTime")) if kind == "deposit" else _date_only(row.get("applyTime"))
    provider_id = _text(row.get("id")) or _text(row.get("txId"))
    if amount is None or not provider_id:
        return None
    raw_status = row.get("status")
    if kind == "deposit":
        status = "Completed" if raw_status in (1, 6) else ("Pending" if raw_status in (0, 8) else "Failed")
    else:
        status = "Completed" if raw_status == 6 else ("Failed" if raw_status in (1, 3, 5) else "Pending")
    return _transaction("binance", kind, coin, amount, date, status,
                        row.get("network"), "binance:%s:%s" % (kind, provider_id))


def bybit_status(value):
    """Map both numeric deposit and textual withdrawal states to Go's labels."""
    if isinstance(value, str):
        stripped = value.strip()
        if stripped.isdigit():
            value = int(stripped)
        else:
            normalized = stripped.lower().replace(" ", "")
            if normalized in ("success", "blockchainconfirmed"):
                return "Completed"
            if normalized in ("cancel", "cancelled", "canceled", "cancelbyuser",
                              "reject", "rejected", "fail", "failed", "failure"):
                return "Failed"
            return "Pending"
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if value in (3, 70012, 10012):
            return "Completed"
        if value in (4, 70011):
            return "Failed"
    return "Pending"


def normalize_bybit(row, kind, internal=False):
    """Normalize official Bybit on-chain/internal history response shapes."""
    if not isinstance(row, dict) or kind not in ("deposit", "withdrawal"):
        return None
    amount = _amount(row.get("amount"))
    coin = _text(row.get("coin")).upper()
    if internal:
        date = _millis_date(row.get("createdTime"))
        raw_status = str(row.get("status", "")).strip()
        status = {"2": "Completed", "3": "Failed"}.get(raw_status, "Pending")
    else:
        timestamp = row.get("successAt") if kind == "deposit" else row.get("createTime")
        date = _millis_date(timestamp or row.get("createdTime") or row.get("updateTime"))
        status = bybit_status(row.get("status"))
    provider_id = _text(row.get("id")) or _text(row.get("withdrawId"))
    tx_id = _text(row.get("txID"))
    tx_index = _text(row.get("txIndex"))
    prefix = "bybit:internal-deposit" if internal else "bybit:%s" % kind
    external_id = ""
    if provider_id:
        external_id = "%s:%s" % (prefix, provider_id)
    elif tx_id:
        external_id = "%s:%s" % (prefix, tx_id)
        if tx_index:
            external_id += ":" + tx_index
    if amount is None:
        return None
    return _transaction("bybit", kind, coin, amount, date, status,
                        row.get("chain"), external_id)


def _small_int(value):
    """An int, or a string holding one; None otherwise (bools excluded)."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    text = _text(value)
    return int(text) if text.isdigit() else None


def normalize_bybit_p2p(order):
    """Normalize one finished Bybit P2P order (simplifyList item).

    Side 0 is a buy (crypto comes in), side 1 a sell (crypto goes out for
    fiat). Only status 50, a finished order, is kept.
    """
    if not isinstance(order, dict) or _small_int(order.get("status")) != 50:
        return None
    side = _small_int(order.get("side"))
    if side not in (0, 1):
        return None
    token = _text(order.get("tokenId")).upper()
    fiat = _text(order.get("currencyId")).upper()
    fiat_total, price = _amount(order.get("amount")), _amount(order.get("price"))
    quantity = _amount(order.get("notifyTokenQuantity"))
    if quantity is None and fiat_total is not None and price is not None:
        quantity = fiat_total / price
    order_id = _text(order.get("id"))
    if quantity is None or not order_id:
        return None
    kind, word, role = ("deposit", "buy", "seller") if side == 0 else ("withdrawal", "sell", "buyer")
    transaction = _transaction("bybit", kind, token, quantity, _millis_date(order.get("createDate")),
                               "Completed", "", "bybit:p2p:" + order_id)
    if transaction is None:
        return None
    note = "P2P %s" % word
    if fiat_total is not None and fiat.isascii() and fiat.isalnum():
        note += " for %s %s" % (_plain(fiat_total), fiat)
    if price is not None:
        note += " at %s" % _plain(price)
    counterparty = _text(order.get("targetNickName"))
    if counterparty and len(counterparty) <= 64 and counterparty.isprintable():
        note += " · %s %s" % (role, counterparty)
    transaction["entry"] = "Bybit P2P %s %s" % (word, token)
    transaction["notes"] = note
    return transaction


def _plain(number):
    """A Decimal without exponent or trailing zeros: 52.50 -> 52.5."""
    text = format(number, "f")
    return text.rstrip("0").rstrip(".") if "." in text else text


def request_json(method, url, headers=None, body=None, opener=None):
    """Make one bounded JSON request without exposing URLs or upstream bodies."""
    opener = opener or _open_no_redirect
    data = body.encode() if isinstance(body, str) else body
    request = Request(url, data=data, headers=headers or {}, method=method)
    try:
        with opener(request, timeout=30) as response:
            raw = response.read(MAX_RESPONSE_BYTES + 1)
    except HTTPError as exc:
        exc.close()
        raise RelayError("request failed (HTTP %d)" % exc.code) from None
    except (URLError, OSError, ValueError):
        raise RelayError("request failed (network error)") from None
    if len(raw) > MAX_RESPONSE_BYTES:
        raise RelayError("request failed (response too large)")
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise RelayError("request failed (invalid JSON response)") from None


def _windows(days, now_ms, span_days):
    """Yield non-overlapping, inclusive-millisecond provider time windows."""
    start = now_ms - days * DAY_MS
    while start <= now_ms:
        end = min(start + span_days * DAY_MS - 1, now_ms)
        yield start, end
        start = end + 1


class _Client:
    def __init__(self, api_key, api_secret, base, opener=None, clock_ms=None):
        try:
            parsed = urlsplit(base)
            valid = (parsed.scheme == "https" and bool(parsed.hostname) and
                     not parsed.username and not parsed.password and not parsed.query and
                     not parsed.fragment and not any(ord(char) < 32 or ord(char) == 127 for char in base))
        except (TypeError, ValueError):
            valid = False
        if not valid:
            raise RelayError("exchange API base must be a valid HTTPS URL")
        self.api_key = api_key
        self.api_secret = api_secret
        self.base = base.rstrip("/")
        self.opener = opener or _open_no_redirect
        self.clock_ms = clock_ms or (lambda: int(datetime.now(timezone.utc).timestamp() * 1000))

    @staticmethod
    def _account(source, balance, notes, now_ms):
        stamp = datetime.fromtimestamp(now_ms / 1000, timezone.utc).isoformat(
            timespec="seconds").replace("+00:00", "Z")
        return {"name": source.capitalize(), "balance": float(balance), "currency": "USDT",
                "type": "crypto", "notes": notes, "last_sync": stamp}


STABLECOINS = {"USDT", "USDC", "BUSD", "FDUSD", "TUSD", "DAI", "USDP", "USD"}


class BinanceClient(_Client):
    def __init__(self, api_key, api_secret, base=None, opener=None, clock_ms=None):
        super().__init__(api_key, api_secret,
                         base or os.environ.get("BINANCE_API_BASE", "https://api.binance.com"),
                         opener, clock_ms)

    def _signed(self, method, path, params=None):
        params = dict(params or {})
        params["timestamp"] = str(self.clock_ms())
        params["recvWindow"] = "5000"
        query = urlencode(params)
        query += "&signature=" + binance_sign(query, self.api_secret)
        headers = {"X-MBX-APIKEY": self.api_key, "Accept": "application/json"}
        if method == "POST":
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            return request_json(method, self.base + path, headers, query, self.opener)
        return request_json(method, self.base + path + "?" + query, headers, opener=self.opener)

    def account(self, now_ms=None):
        now_ms = self.clock_ms() if now_ms is None else now_ms
        assets = self._signed("POST", "/sapi/v3/asset/getUserAsset")
        if not isinstance(assets, list):
            raise RelayError("binance balance failed (invalid response)")
        total = Decimal(0)
        count = 0
        prices = {}
        for asset in assets:
            if not isinstance(asset, dict):
                continue
            parts = [_decimal(asset.get(key, "0")) for key in ("free", "locked", "freeze", "withdrawing")]
            if any(part is None for part in parts):
                continue
            balance = sum(parts, Decimal(0))
            coin = _text(asset.get("asset")).upper()
            if not coin or balance <= 0:
                continue
            if coin in STABLECOINS:
                price = Decimal(1)
            else:
                if coin not in prices:
                    ticker = request_json("GET", self.base + "/api/v3/ticker/price?" +
                                          urlencode({"symbol": coin + "USDT"}), opener=self.opener)
                    price = _amount(ticker.get("price")) if isinstance(ticker, dict) else None
                    if price is None:
                        raise RelayError("binance pricing failed (invalid response)")
                    prices[coin] = price
                price = prices[coin]
            total += balance * price
            count += 1
        return self._account("binance", total, "%d assets synced" % count, now_ms)

    def history(self, days, now_ms=None):
        """Fetch all <90-day windows, advancing offset after every full page."""
        now_ms = self.clock_ms() if now_ms is None else now_ms
        transactions = []
        for kind, path in (("deposit", "/sapi/v1/capital/deposit/hisrec"),
                           ("withdrawal", "/sapi/v1/capital/withdraw/history")):
            for start, end in _windows(days, now_ms, 90):
                offset = 0
                previous_rows = None
                while True:
                    rows = self._signed("GET", path, {
                        "limit": "1000", "offset": str(offset),
                        "startTime": str(start), "endTime": str(end)})
                    if not isinstance(rows, list):
                        raise RelayError("binance history failed (invalid response)")
                    if previous_rows is not None and rows == previous_rows:
                        raise RelayError("binance history pagination failed (repeated page)")
                    for row in rows:
                        transaction = normalize_binance(row, kind)
                        if transaction is not None:
                            transactions.append(transaction)
                    if len(rows) < 1000:
                        break
                    offset += len(rows)
                    previous_rows = rows
        return transactions


class BybitClient(_Client):
    def __init__(self, api_key, api_secret, base=None, opener=None, clock_ms=None):
        super().__init__(api_key, api_secret,
                         base or os.environ.get("BYBIT_API_BASE", "https://api.bybit.com"),
                         opener, clock_ms)

    def _signed(self, path, params=None):
        params = dict(params or {})
        params["recvWindow"] = "5000"
        query = urlencode(params)
        timestamp = str(self.clock_ms())
        headers = {
            "X-BAPI-API-KEY": self.api_key,
            "X-BAPI-SIGN": bybit_sign(timestamp, self.api_key, "5000", query, self.api_secret),
            "X-BAPI-TIMESTAMP": timestamp,
            "X-BAPI-RECV-WINDOW": "5000",
            "Accept": "application/json",
        }
        response = request_json("GET", self.base + path + "?" + query, headers, opener=self.opener)
        if not isinstance(response, dict):
            raise RelayError("bybit request failed (invalid response)")
        code = response.get("retCode")
        if isinstance(code, bool) or not isinstance(code, int):
            raise RelayError("bybit request failed (API error: invalid response)")
        if code != 0:
            raise RelayError("bybit request failed (API error %d)" % code)
        return response.get("result")

    def _signed_post(self, path, body):
        """Signed v5 POST with a JSON body; P2P endpoints answer ret_code."""
        raw = json.dumps(body, separators=(",", ":"))
        timestamp = str(self.clock_ms())
        headers = {
            "X-BAPI-API-KEY": self.api_key,
            "X-BAPI-SIGN": bybit_sign(timestamp, self.api_key, "5000", raw, self.api_secret),
            "X-BAPI-TIMESTAMP": timestamp,
            "X-BAPI-RECV-WINDOW": "5000",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        response = request_json("POST", self.base + path, headers, raw, opener=self.opener)
        if not isinstance(response, dict):
            raise RelayError("bybit request failed (invalid response)")
        code = response.get("retCode", response.get("ret_code"))
        if isinstance(code, bool) or not isinstance(code, int):
            raise RelayError("bybit request failed (API error: invalid response)")
        if code != 0:
            raise RelayError("bybit request failed (API error %d)" % code)
        return response.get("result")

    def p2p(self, days, now_ms=None):
        """Finished P2P orders: 90-day windows, 30 per page, at most 10 pages."""
        now_ms = self.clock_ms() if now_ms is None else now_ms
        transactions = []
        for start, end in _windows(days, now_ms, 90):
            for page in range(1, 11):
                result = self._signed_post("/v5/p2p/order/simplifyList", {
                    "page": page, "size": 30, "beginTime": str(start), "endTime": str(end)})
                items = result.get("items") if isinstance(result, dict) else None
                if items is None and isinstance(result, dict) and result.get("count") == 0:
                    items = []
                if not isinstance(items, list):
                    raise RelayError("bybit P2P failed (invalid response)")
                for order in items:
                    transaction = normalize_bybit_p2p(order)
                    if transaction is not None:
                        transactions.append(transaction)
                if len(items) < 30:
                    break
        return transactions

    def account(self, now_ms=None):
        now_ms = self.clock_ms() if now_ms is None else now_ms
        unified = self._signed("/v5/account/wallet-balance", {"accountType": "UNIFIED"})
        funding = self._signed("/v5/asset/transfer/query-account-coins-balance", {"accountType": "FUND"})
        if not isinstance(unified, dict) or not isinstance(unified.get("list"), list):
            raise RelayError("bybit balance failed (invalid UNIFIED response)")
        if not isinstance(funding, dict) or not isinstance(funding.get("balance"), list):
            raise RelayError("bybit balance failed (invalid FUND response)")

        coins = {}
        for wallet in unified["list"]:
            if not isinstance(wallet, dict) or not isinstance(wallet.get("coin"), list):
                continue
            for row in wallet["coin"]:
                if not isinstance(row, dict):
                    continue
                coin = _text(row.get("coin")).upper()
                balance, usd = _amount(row.get("walletBalance")), _decimal(row.get("usdValue"))
                if coin and balance is not None and usd is not None and usd >= 0:
                    old = coins.setdefault(coin, [Decimal(0), Decimal(0)])
                    old[0] += balance
                    old[1] += usd
        for row in funding["balance"]:
            if not isinstance(row, dict):
                continue
            coin = _text(row.get("coin")).upper()
            balance = _amount(row.get("walletBalance"))
            if not coin or balance is None:
                continue
            if coin in STABLECOINS:
                price = Decimal(1)
            else:
                ticker = request_json("GET", self.base + "/v5/market/tickers?" + urlencode(
                    {"category": "spot", "symbol": coin + "USDT"}), opener=self.opener)
                if not isinstance(ticker, dict) or ticker.get("retCode") != 0:
                    raise RelayError("bybit pricing failed (API error)")
                result = ticker.get("result")
                rows = result.get("list") if isinstance(result, dict) else None
                price = _amount(rows[0].get("lastPrice")) if isinstance(rows, list) and rows and isinstance(rows[0], dict) else None
                if price is None:
                    raise RelayError("bybit pricing failed (invalid response)")
            old = coins.setdefault(coin, [Decimal(0), Decimal(0)])
            old[0] += balance
            old[1] += balance * price
        total = sum((values[1] for values in coins.values()), Decimal(0))
        notes = ", ".join("%s: %.4f ($%.2f)" % (coin, float(values[0]), float(values[1]))
                          for coin, values in sorted(coins.items()))
        return self._account("bybit", total, notes, now_ms)

    def history(self, days, now_ms=None):
        """Fetch every <=30-day window and follow cursors until exhausted."""
        now_ms = self.clock_ms() if now_ms is None else now_ms
        transactions = []
        for kind, path, internal, extra in (
                ("deposit", "/v5/asset/deposit/query-record", False, {}),
                ("deposit", "/v5/asset/deposit/query-internal-record", True, {}),
                ("withdrawal", "/v5/asset/withdraw/query-record", False, {"withdrawType": "2"})):
            for start, end in _windows(days, now_ms, 30):
                cursor = ""
                seen_cursors = set()
                while True:
                    params = {"limit": "50", "startTime": str(start), "endTime": str(end), **extra}
                    if cursor:
                        params["cursor"] = cursor
                    result = self._signed(path, params)
                    if not isinstance(result, dict) or not isinstance(result.get("rows"), list):
                        raise RelayError("bybit history failed (invalid response)")
                    for row in result["rows"]:
                        transaction = normalize_bybit(row, kind, internal=internal)
                        if transaction is not None:
                            transactions.append(transaction)
                    cursor = _text(result.get("nextPageCursor"))
                    if not cursor:
                        break
                    if cursor in seen_cursors:
                        raise RelayError("bybit history failed (repeated cursor)")
                    seen_cursors.add(cursor)
        return transactions


def send_payload(base_url, token, source, account, transactions, opener=None):
    """POST one Money import_relay tools/call and return its parsed result."""
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
        "name": "money", "arguments": {"action": "import_relay", "payload": {
            "source": source, "account": account, "transactions": transactions}}}}
    try:
        body = json.dumps(call, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError):
        raise RelayError("MCP import failed (invalid local payload)") from None
    if len(body.encode("utf-8")) > 900000:
        raise RelayError("MCP import failed (payload too large; reduce --days)")
    response = request_json("POST", base_url.rstrip("/") + "/mcp", {
        "Authorization": "Bearer " + token, "Content-Type": "application/json",
        "Accept": "application/json"}, body, opener)
    if (not isinstance(response, dict) or response.get("jsonrpc") != "2.0" or
            response.get("id") != call["id"] or response.get("error") is not None):
        raise RelayError("MCP import failed (JSON-RPC error)")
    result = response.get("result")
    if not isinstance(result, dict):
        raise RelayError("MCP import failed (missing result)")
    if result.get("isError"):
        raise RelayError("MCP import failed (tool error)")
    content = result.get("content")
    texts = [item.get("text") for item in content if isinstance(item, dict) and item.get("type") == "text"] \
        if isinstance(content, list) else []
    if not texts or not isinstance(texts[0], str):
        raise RelayError("MCP import failed (missing tool response)")
    try:
        imported = json.loads(texts[0])
    except json.JSONDecodeError:
        raise RelayError("MCP import failed (invalid tool response)") from None
    if (not isinstance(imported, dict) or imported.get("ok") is not True or
            imported.get("source") != source):
        raise RelayError("MCP import failed (import rejected)")
    return imported


SETTING_KEYS = ("BINANCE_API_KEY", "BINANCE_API_SECRET", "BYBIT_API_KEY",
                "BYBIT_API_SECRET", "mcp_token")
SETTINGS_SQL = "SELECT COALESCE(json_object_agg(key, value), '{}'::json) FROM settings WHERE key IN (%s);" % (
    ", ".join("'%s'" % key for key in SETTING_KEYS))


def load_credentials(ssh_target, environ=None, runner=None):
    """Read settings over SSH into memory; only exchange keys use env fallback."""
    environ = os.environ if environ is None else environ
    runner = runner or subprocess.run
    psql = 'psql -U "${POSTGRES_USER:-autoar}" -d "${POSTGRES_DB:-bughunt}" -At --no-psqlrc -c ' + shlex.quote(SETTINGS_SQL)
    remote = " ".join(shlex.quote(part) for part in
                      ["docker", "exec", "autoar-postgres", "sh", "-c", psql])
    command = ["ssh", "--", ssh_target, remote]
    try:
        completed = runner(command, capture_output=True, text=True, timeout=45, check=False)
    except (subprocess.SubprocessError, OSError, UnicodeError):
        raise RelayError("credential query failed") from None
    if completed.returncode != 0:
        raise RelayError("credential query failed")
    try:
        stored = json.loads(completed.stdout)
    except (TypeError, json.JSONDecodeError):
        raise RelayError("credential query returned invalid JSON") from None
    if not isinstance(stored, dict):
        raise RelayError("credential query returned invalid JSON")
    credentials = {}
    for key in SETTING_KEYS:
        value = stored.get(key)
        value = value.strip() if isinstance(value, str) else ""
        if not value and key != "mcp_token":
            value = environ.get(key, "").strip()
        credentials[key] = value
    if not credentials["mcp_token"]:
        raise RelayError("mcp_token is not configured")
    return credentials


def _days(value):
    try:
        days = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("days must be an integer") from None
    if not 1 <= days <= 3650:
        raise argparse.ArgumentTypeError("days must be between 1 and 3650")
    return days


def _sources(value):
    sources = []
    for source in value.split(","):
        source = source.strip().lower()
        if source not in ("binance", "bybit"):
            raise argparse.ArgumentTypeError("sources must be binance,bybit")
        if source not in sources:
            sources.append(source)
    if not sources:
        raise argparse.ArgumentTypeError("at least one source is required")
    return sources


def _dashboard_url(value):
    try:
        parsed = urlsplit(value)
        valid = (parsed.scheme == "https" and bool(parsed.hostname) and
                 not parsed.username and not parsed.password and not parsed.query and not parsed.fragment)
    except ValueError:
        valid = False
    if not valid:
        raise argparse.ArgumentTypeError("url must be an HTTPS dashboard base URL")
    return value.rstrip("/")


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ssh", required=True, help="SSH target with the AutoAR Postgres container")
    parser.add_argument("--url", required=True, type=_dashboard_url,
                        help="dashboard base URL (the relay appends /mcp)")
    parser.add_argument("--days", type=_days, default=30, help="history lookback, 1..3650 (default: 30)")
    parser.add_argument("--sources", type=_sources, default=["binance", "bybit"],
                        help="comma-separated sources (default: binance,bybit)")
    return parser.parse_args(argv)


def _summary(source, result, account):
    imported, skipped = result.get("imported"), result.get("skipped")
    if type(imported) is not int or type(skipped) is not int or imported < 0 or skipped < 0:
        raise RelayError("MCP import failed (invalid import counts)")
    last_sync = result.get("last_sync", account["last_sync"])
    try:
        parsed = datetime.strptime(last_sync, "%Y-%m-%dT%H:%M:%SZ") if isinstance(last_sync, str) else None
    except ValueError:
        parsed = None
    if (parsed is None or len(last_sync) != 20 or
            parsed.strftime("%Y-%m-%dT%H:%M:%SZ") != last_sync):
        raise RelayError("MCP import failed (invalid last_sync)")
    return "%s: imported=%d skipped=%d last_sync=%s" % (source, imported, skipped, last_sync)


def main(argv=None, runner=None, opener=None, environ=None, stdout=None, stderr=None):
    args = parse_args(argv)
    environ = os.environ if environ is None else environ
    stdout = stdout or sys.stdout
    stderr = stderr or sys.stderr
    source = ""
    try:
        credentials = load_credentials(args.ssh, environ, runner)
        for source in args.sources:
            prefix = source.upper()
            if not credentials[prefix + "_API_KEY"] or not credentials[prefix + "_API_SECRET"]:
                raise RelayError(source + " credentials are not configured")
            client_class = BinanceClient if source == "binance" else BybitClient
            default_base = "https://api.binance.com" if source == "binance" else "https://api.bybit.com"
            client = client_class(credentials[prefix + "_API_KEY"], credentials[prefix + "_API_SECRET"],
                                  base=environ.get(prefix + "_API_BASE") or default_base, opener=opener)
            now_ms = client.clock_ms()
            account = client.account(now_ms)
            transactions = client.history(args.days, now_ms)
            if source == "bybit":
                # P2P needs the key's P2P read permission; without it the
                # balance and transfers still go through.
                try:
                    transactions += client.p2p(min(args.days, 180), now_ms)
                except RelayError as exc:
                    print("warning: bybit: P2P orders skipped (%s)" % exc, file=stderr)
            result = send_payload(args.url, credentials["mcp_token"], source, account,
                                  transactions, opener=opener)
            print(_summary(source, result, account), file=stdout)
        return 0
    except RelayError as exc:
        message = str(exc)
        if source and not message.startswith(source):
            message = source + ": " + message
        print("error: " + message, file=stderr)
        return 1
    except Exception:
        # Never risk a traceback containing credentials, signed URLs or payloads.
        print("error: " + (source + ": " if source else "") + "unexpected relay failure", file=stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
