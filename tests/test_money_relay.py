import hashlib
import hmac
import importlib.util
import io
import json
import os
import subprocess
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlparse


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("money_relay", ROOT / "scripts" / "money_relay.py")
relay = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(relay)


class SignatureTests(unittest.TestCase):
    def test_binance_signature_signs_exact_encoded_query(self):
        query = "limit=1000&recvWindow=5000&timestamp=1700000000000"
        expected = hmac.new(b"binance-secret", query.encode(), hashlib.sha256).hexdigest()
        self.assertEqual(relay.binance_sign(query, "binance-secret"), expected)

    def test_bybit_signature_uses_v5_plaintext(self):
        expected = hmac.new(
            b"bybit-secret", b"1700000000000bybit-key5000accountType=FUND", hashlib.sha256
        ).hexdigest()
        self.assertEqual(
            relay.bybit_sign("1700000000000", "bybit-key", "5000", "accountType=FUND", "bybit-secret"),
            expected,
        )

    def test_exchange_clients_reject_cleartext_api_bases(self):
        for client_class in (relay.BinanceClient, relay.BybitClient):
            with self.subTest(client=client_class.__name__):
                http = FakeHTTP([])
                with self.assertRaisesRegex(relay.RelayError, "HTTPS"):
                    client_class("key", "secret", base="http://exchange.invalid", opener=http)
                self.assertEqual(http.requests, [])


class NormalizationTests(unittest.TestCase):
    def test_binance_normalization_status_and_external_ids(self):
        deposit = relay.normalize_binance(
            {"id": "d-1", "txId": "chain-secret", "amount": "12.345", "coin": "usdt",
             "network": "TRX", "status": 0, "insertTime": 1704067200000},
            "deposit",
        )
        self.assertEqual(deposit["external_id"], "binance:deposit:d-1")
        self.assertEqual(deposit["amount"], 12.345)
        self.assertEqual(deposit["status"], "Pending")
        self.assertEqual(deposit["date"], "2024-01-01")
        self.assertNotIn("chain-secret", str(deposit))

        withdrawal = relay.normalize_binance(
            {"txId": "w-chain", "amount": "2", "coin": "BTC", "network": "BTC",
             "status": 6, "applyTime": "2024-02-03 04:05:06"},
            "withdrawal",
        )
        self.assertEqual(withdrawal["external_id"], "binance:withdrawal:w-chain")
        self.assertEqual(withdrawal["amount"], -2)
        self.assertEqual(withdrawal["status"], "Completed")

    def test_binance_statuses_distinguish_completed_pending_and_failed(self):
        base = {"id": "x", "amount": "1", "coin": "USDT", "insertTime": 1704067200000,
                "applyTime": "2024-01-01"}
        for raw in (1, 6):
            self.assertEqual(relay.normalize_binance(dict(base, status=raw), "deposit")["status"], "Completed")
        for raw in (0, 8):
            self.assertEqual(relay.normalize_binance(dict(base, status=raw), "deposit")["status"], "Pending")
        self.assertEqual(relay.normalize_binance(dict(base, status=7), "deposit")["status"], "Failed")
        self.assertEqual(relay.normalize_binance(dict(base, status=6), "withdrawal")["status"], "Completed")
        for raw in (0, 2, 4):
            self.assertEqual(relay.normalize_binance(dict(base, status=raw), "withdrawal")["status"], "Pending")
        for raw in (1, 3, 5):
            self.assertEqual(relay.normalize_binance(dict(base, status=raw), "withdrawal")["status"], "Failed")

    def test_subcent_cryptocurrency_amounts_are_not_rounded_or_dropped(self):
        row = {"id": "small", "amount": "0.001", "coin": "BTC", "status": 1,
               "insertTime": 1704067200000}
        self.assertEqual(relay.normalize_binance(row, "deposit")["amount"], 0.001)

    def test_bybit_status_vocabulary(self):
        cases = [(3, "Completed"), (4, "Failed"), (70011, "Failed"), (70012, "Completed"),
                 (10011, "Pending"), (10012, "Completed"), (1, "Pending"),
                 ("success", "Completed"), ("BlockChainConfirmed", "Completed"),
                 ("cancelByUser", "Failed"), ("reject", "Failed"), ("failure", "Failed"),
                 ("processing", "Pending")]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                self.assertEqual(relay.bybit_status(raw), expected)

    def test_bybit_external_id_fallbacks_and_normalization(self):
        row = {"id": "dep-id", "txID": "chain-id", "txIndex": "2", "coin": "USDC",
               "chain": "ETH", "amount": "3.21", "status": 3, "createdTime": "1704067200000"}
        tx = relay.normalize_bybit(row, "deposit")
        self.assertEqual(tx["external_id"], "bybit:deposit:dep-id")
        self.assertEqual(tx["platform"], "bybit")
        self.assertEqual(tx["account"], "bybit")

        row["id"] = ""
        self.assertEqual(relay.normalize_bybit(row, "deposit")["external_id"],
                         "bybit:deposit:chain-id:2")
        withdrawal = {"withdrawId": "wid", "txID": "unused", "coin": "BTC", "amount": "1.5",
                      "status": "success", "createTime": "1704067200000"}
        tx = relay.normalize_bybit(withdrawal, "withdrawal")
        self.assertEqual(tx["external_id"], "bybit:withdrawal:wid")
        self.assertEqual(tx["amount"], -1.5)

    def test_bybit_official_onchain_and_internal_deposit_shapes(self):
        onchain = {"txID": "chain-id", "txIndex": "0", "coin": "USDT", "chain": "ETH",
                   "amount": "3.21", "status": 3, "successAt": "1704067200000"}
        tx = relay.normalize_bybit(onchain, "deposit")
        self.assertIsNotNone(tx)
        self.assertEqual(tx["date"], "2024-01-01")

        internal = {"id": "1103", "type": 1, "coin": "ETH", "amount": "0.1", "status": 2,
                    "createdTime": "1705393280", "txID": "internal-id"}
        tx = relay.normalize_bybit(internal, "deposit", internal=True)
        self.assertIsNotNone(tx)
        self.assertEqual(tx["date"], "2024-01-16")
        self.assertEqual(tx["status"], "Completed")
        self.assertEqual(tx["external_id"], "bybit:internal-deposit:1103")
        internal["status"] = 3
        self.assertEqual(relay.normalize_bybit(internal, "deposit", internal=True)["status"], "Failed")

    def test_invalid_or_unidentifiable_rows_are_skipped(self):
        invalid = [
            {"id": "x", "amount": "0", "coin": "USDT", "insertTime": 1704067200000},
            {"id": "x", "amount": "1", "coin": "BAD!", "insertTime": 1704067200000},
            {"id": "x" * 201, "amount": "1", "coin": "USDT", "insertTime": 1704067200000},
            {"id": "x", "amount": "1", "coin": "USDT", "insertTime": 0},
            {"amount": "1", "coin": "USDT", "insertTime": 1704067200000},
        ]
        for row in invalid:
            self.assertIsNone(relay.normalize_binance(row, "deposit"))
        self.assertIsNone(relay.normalize_bybit(
            {"txID": "chain", "amount": "nan", "coin": "USDT", "createdTime": "1704067200000"},
            "deposit",
        ))


class FakeResponse:
    def __init__(self, value):
        self.body = json.dumps(value).encode() if not isinstance(value, bytes) else value

    def read(self, size=-1):
        return self.body if size < 0 else self.body[:size]

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass


class FakeHTTP:
    def __init__(self, responses):
        self.responses = list(responses)
        self.requests = []

    def __call__(self, request, timeout=0):
        self.requests.append(request)
        if not self.responses:
            raise AssertionError("unexpected HTTP request")
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return FakeResponse(response)


class BalanceTests(unittest.TestCase):
    NOW = 1705968000000

    def test_binance_balance_adds_up_all_wallets(self):
        wallets = [
            {"activate": True, "balance": "0.0001", "walletName": "Spot"},
            {"activate": True, "balance": "0", "walletName": "Funding"},
            {"activate": True, "balance": "0.5", "walletName": "Earn"},
        ]
        http = FakeHTTP([wallets, {"price": "40000"}])
        client = relay.BinanceClient("key", "secret", base="https://exchange.invalid",
                                     opener=http, clock_ms=lambda: self.NOW)
        account = client.account(self.NOW)
        self.assertEqual(account["balance"], 20004)
        self.assertEqual(account["currency"], "USDT")
        self.assertEqual(account["notes"], "Spot: $4.00, Earn: $20000.00")
        self.assertEqual(account["last_sync"], "2024-01-23T00:00:00Z")
        get = http.requests[0]
        self.assertEqual(get.get_method(), "GET")
        self.assertEqual(urlparse(get.full_url).path, "/sapi/v1/asset/wallet/balance")
        expected = relay.binance_sign("timestamp=%d&recvWindow=5000" % self.NOW, "secret")
        self.assertEqual(parse_qs(urlparse(get.full_url).query)["signature"], [expected])
        self.assertEqual(parse_qs(urlparse(http.requests[1].full_url).query)["symbol"], ["BTCUSDT"])

    def test_bybit_balance_aggregates_unified_and_priced_fund_coins(self):
        unified = {"retCode": 0, "result": {"list": [{"coin": [
            {"coin": "BTC", "walletBalance": "0.25", "usdValue": "10000"}]}]}}
        fund = {"retCode": 0, "result": {"balance": [
            {"coin": "BTC", "walletBalance": "0.25"},
            {"coin": "USDT", "walletBalance": "5"},
        ]}}
        ticker = {"retCode": 0, "result": {"list": [{"lastPrice": "20000"}]}}
        http = FakeHTTP([unified, fund, ticker])
        client = relay.BybitClient("key", "secret", base="https://exchange.invalid",
                                   opener=http, clock_ms=lambda: self.NOW)
        account = client.account(self.NOW)
        self.assertEqual(account["balance"], 15005)
        self.assertIn("BTC: 0.5000 ($15000.00)", account["notes"])
        self.assertIn("USDT: 5.0000 ($5.00)", account["notes"])
        self.assertEqual(len(http.requests), 3)
        self.assertIn("accountType=UNIFIED", http.requests[0].full_url)
        self.assertIn("accountType=FUND", http.requests[1].full_url)
        self.assertIn("symbol=BTCUSDT", http.requests[2].full_url)


class HistoryTests(unittest.TestCase):
    NOW = 1705968000000  # 2024-01-23 UTC

    def test_binance_history_uses_explicit_bounded_windows(self):
        responses = [[] for _ in range(6)]
        http = FakeHTTP(responses)
        client = relay.BinanceClient("key", "secret", base="https://exchange.invalid",
                                     opener=http, clock_ms=lambda: self.NOW)
        self.assertEqual(client.history(181, self.NOW), [])
        self.assertEqual(len(http.requests), 6)
        for request in http.requests:
            params = parse_qs(urlparse(request.full_url).query)
            self.assertEqual(params["limit"], ["1000"])
            start, end = int(params["startTime"][0]), int(params["endTime"][0])
            self.assertLess(end - start, 90 * relay.DAY_MS)
            self.assertEqual(params["endTime"][0], str(min(self.NOW, end)))
        self.assertTrue(all(req.get_header("X-mbx-apikey") == "key" for req in http.requests))

    def test_binance_full_page_advances_offset_until_a_short_page(self):
        def row(number):
            return {"id": "dep-%d" % number, "amount": "0.001", "coin": "USDT",
                    "status": 1, "insertTime": "1704067200000"}

        http = FakeHTTP([[row(i) for i in range(1000)], [row(1000)], []])
        client = relay.BinanceClient("key", "secret", base="https://exchange.invalid",
                                     opener=http, clock_ms=lambda: self.NOW)
        transactions = client.history(1, self.NOW)
        self.assertEqual(len(transactions), 1001)
        self.assertEqual(len(http.requests), 3)
        for request, expected_offset in zip(http.requests, (0, 1000, 0)):
            params = parse_qs(urlparse(request.full_url).query)
            self.assertEqual(params["offset"], [str(expected_offset)])

    def test_binance_repeated_full_page_fails_instead_of_looping(self):
        rows = [{"id": "same", "amount": "1", "coin": "USDT", "status": 1,
                 "insertTime": "1704067200000"}] * 1000
        client = relay.BinanceClient("key", "secret", base="https://exchange.invalid",
                                     opener=FakeHTTP([rows, rows]), clock_ms=lambda: self.NOW)
        with self.assertRaisesRegex(relay.RelayError, "pagination"):
            client.history(1, self.NOW)

    def test_bybit_history_pages_until_cursor_is_empty_beyond_250_rows(self):
        pages = []
        for page in range(6):
            rows = [{"id": "d-%d-%d" % (page, i), "amount": "1", "coin": "USDT",
                     "status": 3, "createdTime": "1704067200000"} for i in range(50)]
            pages.append({"retCode": 0, "result": {
                "rows": rows, "nextPageCursor": "next-%d" % page if page < 5 else ""}})
        pages.append({"retCode": 0, "result": {"rows": [], "nextPageCursor": ""}})
        pages.append({"retCode": 0, "result": {"rows": [], "nextPageCursor": ""}})
        http = FakeHTTP(pages)
        client = relay.BybitClient("key", "secret", base="https://exchange.invalid",
                                   opener=http, clock_ms=lambda: self.NOW)
        transactions = client.history(1, self.NOW)
        self.assertEqual(len(transactions), 300)
        self.assertEqual(len(http.requests), 8)
        for page, request in enumerate(http.requests[:6]):
            params = parse_qs(urlparse(request.full_url).query)
            self.assertEqual(params.get("cursor", [""])[0], "" if page == 0 else "next-%d" % (page - 1))
            self.assertLess(int(params["endTime"][0]) - int(params["startTime"][0]),
                            30 * relay.DAY_MS)
        self.assertIn("/v5/asset/deposit/query-internal-record", http.requests[6].full_url)
        self.assertEqual(parse_qs(urlparse(http.requests[7].full_url).query)["withdrawType"], ["2"])

    def test_bybit_history_uses_thirty_day_windows(self):
        http = FakeHTTP([{"retCode": 0, "result": {"rows": [], "nextPageCursor": ""}}
                         for _ in range(9)])
        client = relay.BybitClient("key", "secret", base="https://exchange.invalid",
                                   opener=http, clock_ms=lambda: self.NOW)
        self.assertEqual(client.history(61, self.NOW), [])
        self.assertEqual(len(http.requests), 9)
        for request in http.requests:
            params = parse_qs(urlparse(request.full_url).query)
            self.assertIn("startTime", params)
            self.assertIn("endTime", params)
            self.assertLess(int(params["endTime"][0]) - int(params["startTime"][0]),
                            30 * relay.DAY_MS)

    def test_bybit_p2p_orders_normalize_finished_buys_and_sells(self):
        sell = {"id": "77", "side": 1, "tokenId": "usdt", "currencyId": "egp", "amount": "5250.00",
                "price": "52.50", "notifyTokenQuantity": "100", "status": 50,
                "createDate": "1704067200000", "targetNickName": "Trader1"}
        tx = relay.normalize_bybit_p2p(sell)
        self.assertEqual(tx["type"], "Withdrawal")
        self.assertEqual(tx["amount"], -100.0)
        self.assertEqual(tx["currency"], "USDT")
        self.assertEqual(tx["date"], "2024-01-01")
        self.assertEqual(tx["external_id"], "bybit:p2p:77")
        self.assertEqual(tx["entry"], "Bybit P2P sell USDT")
        self.assertEqual(tx["notes"], "P2P sell for 5250 EGP at 52.5 · buyer Trader1")
        self.assertNotIn("internal", tx["entry"].lower() + tx["notes"].lower())

        buy = dict(sell, id="78", side="0", status="50", notifyTokenQuantity="")
        tx = relay.normalize_bybit_p2p(buy)
        self.assertEqual((tx["type"], tx["amount"]), ("Deposit", 100.0))
        self.assertTrue(tx["notes"].endswith("seller Trader1"))

        for skipped in (dict(sell, status=40), dict(sell, side=2), dict(sell, id=""),
                        dict(sell, side=True), dict(sell, notifyTokenQuantity="", price="0"), "x"):
            self.assertIsNone(relay.normalize_bybit_p2p(skipped))

    def test_bybit_p2p_posts_signed_json_in_ninety_day_windows(self):
        full = {"ret_code": 0, "ret_msg": "SUCCESS", "result": {"count": 31, "items": [
            {"id": "o-%d" % i, "side": 1, "tokenId": "USDT", "currencyId": "EGP", "amount": "50",
             "price": "50", "notifyTokenQuantity": "1", "status": 50,
             "createDate": "1704067200000"} for i in range(30)]}}
        short = {"ret_code": 0, "result": {"count": 0, "items": []}}
        http = FakeHTTP([full, short, short])
        client = relay.BybitClient("key", "secret", base="https://exchange.invalid",
                                   opener=http, clock_ms=lambda: self.NOW)
        transactions = client.p2p(120, self.NOW)
        self.assertEqual(len(transactions), 30)
        self.assertEqual(len(http.requests), 3)
        pages = []
        for request in http.requests:
            self.assertEqual(request.get_method(), "POST")
            self.assertTrue(request.full_url.endswith("/v5/p2p/order/simplifyList"))
            body = request.data.decode()
            headers = {k.lower(): v for k, v in request.header_items()}
            self.assertEqual(headers["x-bapi-sign"], relay.bybit_sign(
                headers["x-bapi-timestamp"], "key", "5000", body, "secret"))
            payload = json.loads(body)
            self.assertLessEqual(int(payload["endTime"]) - int(payload["beginTime"]),
                                 90 * relay.DAY_MS)
            pages.append(payload["page"])
        self.assertEqual(pages, [1, 2, 1])

    def test_bybit_p2p_errors_never_echo_provider_text(self):
        client = relay.BybitClient("key", "secret", base="https://exchange.invalid",
                                   opener=FakeHTTP([{"ret_code": 10005, "ret_msg": "secret-detail"}]),
                                   clock_ms=lambda: self.NOW)
        with self.assertRaises(relay.RelayError) as caught:
            client.p2p(1, self.NOW)
        self.assertIn("API error 10005", str(caught.exception))
        self.assertNotIn("secret-detail", str(caught.exception))

    def test_bybit_repeated_cursor_fails_instead_of_looping(self):
        page = {"retCode": 0, "result": {"rows": [], "nextPageCursor": "same"}}
        client = relay.BybitClient("key", "secret", base="https://exchange.invalid",
                                   opener=FakeHTTP([page, page]), clock_ms=lambda: self.NOW)
        with self.assertRaisesRegex(relay.RelayError, "cursor"):
            client.history(1, self.NOW)


class MCPTests(unittest.TestCase):
    ACCOUNT = {"name": "Binance", "balance": 1, "currency": "USDT", "type": "crypto",
               "notes": "1 assets synced", "last_sync": "2024-01-23T00:00:00Z"}

    def test_mcp_success_sends_one_import_relay_and_returns_counts(self):
        response = {"jsonrpc": "2.0", "id": 1, "result": {"content": [
            {"type": "text", "text": json.dumps(
                {"ok": True, "source": "binance", "imported": 2, "skipped": 3, "last_sync": "2024-01-23T00:00:00Z"})}
        ]}}
        http = FakeHTTP([response])
        result = relay.send_payload("https://dashboard.invalid/", "mcp-secret", "binance",
                                    self.ACCOUNT, [], opener=http)
        self.assertEqual((result["imported"], result["skipped"]), (2, 3))
        self.assertEqual(len(http.requests), 1)
        request = http.requests[0]
        self.assertEqual(request.full_url, "https://dashboard.invalid/mcp")
        self.assertEqual(request.get_header("Authorization"), "Bearer mcp-secret")
        call = json.loads(request.data)
        self.assertEqual(call["method"], "tools/call")
        self.assertEqual(call["params"]["name"], "money")
        self.assertEqual(call["params"]["arguments"]["action"], "import_relay")
        self.assertEqual(call["params"]["arguments"]["payload"], {
            "source": "binance", "account": self.ACCOUNT, "transactions": []})

    def test_mcp_rejects_jsonrpc_tool_and_application_errors(self):
        responses = [
            {"jsonrpc": "2.0", "id": 1, "error": {"message": "raw-secret"}},
            {"jsonrpc": "2.0", "id": 1, "result": {"isError": True, "content": [
                {"type": "text", "text": "raw-secret"}]}},
            {"jsonrpc": "2.0", "id": 1, "result": {"content": [
                {"type": "text", "text": '{"ok":false,"source":"binance","error":"raw-secret"}'}]}},
        ]
        for response in responses:
            with self.subTest(response=response):
                with self.assertRaises(relay.RelayError) as caught:
                    relay.send_payload("https://dashboard.invalid", "mcp-secret", "binance",
                                       self.ACCOUNT, [], opener=FakeHTTP([response]))
                self.assertNotIn("raw-secret", str(caught.exception))

    def test_mcp_requires_ok_true_and_parseable_content(self):
        for result in ({"content": []}, {"content": [{"type": "text", "text": "not-json"}]},
                       {"structuredContent": {"ok": True}}):
            response = {"jsonrpc": "2.0", "id": 1, "result": result}
            with self.assertRaises(relay.RelayError):
                relay.send_payload("https://dashboard.invalid", "mcp-secret", "binance",
                                   self.ACCOUNT, [], opener=FakeHTTP([response]))

    def test_mcp_rejects_wrong_correlation_source_and_oversized_payload(self):
        responses = [
            {"jsonrpc": "2.0", "id": 2, "result": {"content": [{"type": "text", "text":
                json.dumps({"ok": True, "source": "binance"})}]}},
            {"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text":
                json.dumps({"ok": True, "source": "bybit"})}]}},
        ]
        for response in responses:
            with self.assertRaises(relay.RelayError):
                relay.send_payload("https://dashboard.invalid", "mcp-secret", "binance",
                                   self.ACCOUNT, [], opener=FakeHTTP([response]))
        oversized = dict(self.ACCOUNT, notes="x" * 900001)
        http = FakeHTTP([])
        with self.assertRaisesRegex(relay.RelayError, "payload too large"):
            relay.send_payload("https://dashboard.invalid", "mcp-secret", "binance",
                               oversized, [], opener=http)
        self.assertEqual(http.requests, [])


class CredentialAndCLITests(unittest.TestCase):
    def test_credentials_use_settings_json_then_exchange_env_fallback(self):
        calls = []

        def runner(command, **kwargs):
            calls.append((command, kwargs))
            return subprocess.CompletedProcess(command, 0, stdout=json.dumps({
                "BINANCE_API_KEY": "db-binance-key", "BINANCE_API_SECRET": "db-binance-secret",
                "mcp_token": "db-mcp-token"}), stderr="")

        creds = relay.load_credentials("root@dashboard.invalid", environ={
            "BYBIT_API_KEY": "env-bybit-key", "BYBIT_API_SECRET": "env-bybit-secret",
            "BINANCE_API_KEY": "env-must-not-win"}, runner=runner)
        self.assertEqual(creds["BINANCE_API_KEY"], "db-binance-key")
        self.assertEqual(creds["BYBIT_API_KEY"], "env-bybit-key")
        self.assertEqual(creds["mcp_token"], "db-mcp-token")
        command, kwargs = calls[0]
        self.assertEqual(command[:3], ["ssh", "--", "root@dashboard.invalid"])
        self.assertEqual(len(command), 4)
        self.assertIn("autoar-postgres", command[3])
        self.assertIn("sh -c", command[3])
        self.assertTrue(any("json_object_agg" in part for part in command))
        self.assertTrue(kwargs["capture_output"])
        self.assertNotEqual(command[-1], "")

    def test_credential_failures_do_not_echo_stdout_or_stderr(self):
        def runner(command, **kwargs):
            return subprocess.CompletedProcess(command, 1, stdout="stdout-secret", stderr="stderr-secret")

        with self.assertRaises(relay.RelayError) as caught:
            relay.load_credentials("root@dashboard.invalid", environ={}, runner=runner)
        self.assertNotIn("stdout-secret", str(caught.exception))
        self.assertNotIn("stderr-secret", str(caught.exception))

    def test_cli_validates_days_and_sources(self):
        args = relay.parse_args(["--ssh", "root@dashboard.invalid", "--url", "https://dashboard.invalid"])
        self.assertEqual(args.days, 30)
        self.assertEqual(args.sources, ["binance", "bybit"])
        with redirect_stderr(io.StringIO()):
            for days in ("0", "3651", "nope"):
                with self.assertRaises(SystemExit):
                    relay.parse_args(["--ssh", "x", "--url", "https://dashboard.invalid", "--days", days])
            with self.assertRaises(SystemExit):
                relay.parse_args(["--ssh", "x", "--url", "https://dashboard.invalid", "--sources", "other"])
            with self.assertRaises(SystemExit):
                relay.parse_args(["--ssh", "x", "--url", "http://dashboard.invalid"])

    def test_main_prints_only_safe_summary(self):
        empty_history = []
        mcp_response = {"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text":
            json.dumps({"ok": True, "source": "binance", "imported": 0, "skipped": 0})}]}}

        def runner(command, **kwargs):
            return subprocess.CompletedProcess(command, 0, stdout=json.dumps({
                "BINANCE_API_KEY": "key-secret", "BINANCE_API_SECRET": "api-secret",
                "mcp_token": "mcp-secret"}), stderr="")

        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, {"BINANCE_API_BASE": ""}):
            code = relay.main(["--ssh", "root@dashboard.invalid", "--url", "https://dashboard.invalid",
                               "--sources", "binance"], runner=runner,
                              opener=FakeHTTP([[], empty_history, empty_history, mcp_response]),
                              environ={}, stdout=stdout, stderr=stderr)
        self.assertEqual(code, 0)
        self.assertEqual(stderr.getvalue(), "")
        output = stdout.getvalue()
        self.assertRegex(output, r"^binance: imported=0 skipped=0 last_sync=\S+\n$")
        for forbidden in ("key-secret", "api-secret", "mcp-secret", "dashboard.invalid", "balance"):
            self.assertNotIn(forbidden, output)

    def test_main_bybit_without_p2p_permission_still_imports(self):
        empty = {"retCode": 0, "result": {"rows": [], "nextPageCursor": ""}}
        unified = {"retCode": 0, "result": {"list": []}}
        funding = {"retCode": 0, "result": {"balance": []}}
        denied = HTTPError("https://exchange.invalid/v5/p2p", 403, "Forbidden", {}, io.BytesIO(b"denied"))
        mcp_response = {"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text":
            json.dumps({"ok": True, "source": "bybit", "imported": 0, "skipped": 0})}]}}

        def runner(command, **kwargs):
            return subprocess.CompletedProcess(command, 0, stdout=json.dumps({
                "BYBIT_API_KEY": "key-secret", "BYBIT_API_SECRET": "api-secret",
                "mcp_token": "mcp-secret"}), stderr="")

        http = FakeHTTP([unified, funding, empty, empty, empty, denied, mcp_response])
        stdout, stderr = io.StringIO(), io.StringIO()
        code = relay.main(["--ssh", "root@dashboard.invalid", "--url", "https://dashboard.invalid",
                           "--sources", "bybit", "--days", "1"], runner=runner, opener=http,
                          environ={}, stdout=stdout, stderr=stderr)
        self.assertEqual(code, 0)
        self.assertRegex(stdout.getvalue(), r"^bybit: imported=0 skipped=0 last_sync=\S+\n$")
        self.assertEqual(stderr.getvalue(), "warning: bybit: P2P orders skipped (request failed (HTTP 403))\n")
        self.assertTrue(http.requests[-1].full_url.endswith("/mcp"))


class LogSafetyTests(unittest.TestCase):
    def test_authenticated_requests_reject_redirects(self):
        handler = relay._NoRedirectHandler()
        request = relay.Request("https://dashboard.invalid/mcp",
                                headers={"Authorization": "Bearer mcp-secret"})
        redirected = handler.redirect_request(
            request, io.BytesIO(b""), 302, "Found", {},
            "http://attacker.invalid/collect")
        self.assertIsNone(redirected)

    def test_http_errors_never_include_signed_urls_or_response_bodies(self):
        secret_url = "https://exchange.invalid/path?signature=url-secret"
        error = HTTPError(secret_url, 451, "Denied", {}, io.BytesIO(
            b'{"token":"body-secret","amount":12345}'))
        with self.assertRaises(relay.RelayError) as caught:
            relay.request_json("GET", secret_url, opener=FakeHTTP([error]))
        message = str(caught.exception)
        self.assertIn("HTTP 451", message)
        for forbidden in ("url-secret", "body-secret", "12345", "signature="):
            self.assertNotIn(forbidden, message)

    def test_bybit_api_envelope_errors_never_echo_raw_codes(self):
        response = {"retCode": "raw-provider-secret amount=999", "result": {}}
        client = relay.BybitClient("key", "secret", base="https://exchange.invalid",
                                   opener=FakeHTTP([response]), clock_ms=lambda: 1700000000000)
        with self.assertRaises(relay.RelayError) as caught:
            client._signed("/v5/test")
        message = str(caught.exception)
        self.assertIn("API error", message)
        self.assertNotIn("raw-provider-secret", message)
        self.assertNotIn("999", message)

    def test_summary_rejects_noncanonical_or_multiline_last_sync(self):
        account = {"last_sync": "2024-01-01T00:00:00Z"}
        for value in ("2024-01-01\n00:00:00+00:00", "2024-01-01T00:00:00+00:00",
                      "2024-01-01T00:00:00.123Z", "not-a-date"):
            with self.subTest(value=value), self.assertRaises(relay.RelayError):
                relay._summary("binance", {"imported": 0, "skipped": 0, "last_sync": value}, account)
        summary = relay._summary("binance", {"imported": 0, "skipped": 0,
                                             "last_sync": "2024-01-01T00:00:00Z"}, account)
        self.assertTrue(summary.endswith("last_sync=2024-01-01T00:00:00Z"))

    def test_main_provider_failure_is_clear_and_sanitized(self):
        def runner(command, **kwargs):
            return subprocess.CompletedProcess(command, 0, stdout=json.dumps({
                "BINANCE_API_KEY": "key-secret", "BINANCE_API_SECRET": "api-secret",
                "mcp_token": "mcp-secret"}), stderr="")

        signed_url = "https://exchange.invalid/?signature=url-secret"
        error = HTTPError(signed_url, 451, "Denied", {}, io.BytesIO(b"body-secret amount=999"))
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, {"BINANCE_API_BASE": ""}):
            code = relay.main(["--ssh", "root@dashboard.invalid", "--url", "https://dashboard.invalid",
                               "--sources", "binance"], runner=runner, opener=FakeHTTP([error]),
                              environ={}, stdout=stdout, stderr=stderr)
        self.assertEqual(code, 1)
        self.assertEqual(stdout.getvalue(), "")
        message = stderr.getvalue()
        self.assertIn("binance", message)
        self.assertIn("HTTP 451", message)
        for forbidden in ("key-secret", "api-secret", "mcp-secret", "url-secret", "body-secret", "999"):
            self.assertNotIn(forbidden, message)


if __name__ == "__main__":
    unittest.main()
