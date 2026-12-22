import copy
import http.client
import json
import os
import socket
import stat
import threading

import pytest

from jepa_service import serve
from jepa_service.features import ACT_DIM, OBS_DIM, encode_act, encode_obs, validate_act, validate_obs


def assert_same_shape(actual, expected, where="$"):
    """Same key sets and value types at every level; every list element against the first expected one."""
    assert type(actual) is type(expected), where
    if isinstance(expected, dict):
        assert actual.keys() == expected.keys(), where
        for k in expected:
            assert_same_shape(actual[k], expected[k], f"{where}.{k}")
    elif isinstance(expected, list):
        for i, a in enumerate(actual):
            assert_same_shape(a, expected[0], f"{where}[{i}]")


def test_fixture_items_validate_and_encode(wire):
    for name in ("score_request.json", "observe_request.json"):
        for it in wire(name)["items"]:
            for key in ("obs", "next"):
                if key in it:
                    validate_obs(it[key])
                    assert encode_obs(it[key]).shape == (OBS_DIM,)
            validate_act(it["act"])
            assert encode_act(it["act"]).shape == (ACT_DIM,)


def test_health_matches_fixture(call, wire):
    status, body = call("GET", "/v1/health")
    assert status == 200
    assert_same_shape(body, wire("health_response.json"))
    assert body == {"v": 1, "status": "ok", "model": "untrained", "trained": False}


@pytest.mark.parametrize("n", [1, 3, 32])
def test_score_batch_matches_fixture(call, wire, n):
    req = wire("score_request.json")
    req["items"] = req["items"] * n
    status, body = call("POST", "/v1/score_batch", req)
    assert status == 200
    assert_same_shape(body, wire("score_response.json"))
    assert len(body["scores"]) == n
    assert body["model"] == "untrained" and body["trained"] is False
    assert all(v == 0.0 for s in body["scores"] for v in s.values())


@pytest.mark.parametrize("n", [1, 5])
def test_observe_matches_fixture(call, wire, n):
    req = wire("observe_request.json")
    req["items"] = req["items"] * n
    status, body = call("POST", "/v1/observe", req)
    assert status == 200
    assert_same_shape(body, wire("observe_response.json"))
    assert len(body["results"]) == n
    assert all(v == 0.0 for r in body["results"] for v in r.values())


def _bad(req):
    return [
        ("wrong v", dict(req, v=2)),
        ("v true", dict(req, v=True)),
        ("33 items", dict(req, items=req["items"] * 33)),
        ("no items", dict(req, items=[])),
        ("unknown top-level key", dict(req, extra=1)),
    ]


def _bad_item(req, path, value):
    req = copy.deepcopy(req)
    target = req["items"][0]
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    return req


@pytest.mark.parametrize("route,fixture", [("/v1/score_batch", "score_request.json"),
                                           ("/v1/observe", "observe_request.json")])
def test_invalid_requests_are_400(call, wire, route, fixture):
    req = wire(fixture)
    cases = _bad(req) + [
        ("unknown enum", _bad_item(req, ("obs", "body_kind"), "xml")),
        ("unknown action enum", _bad_item(req, ("act", "payload"), "rce")),
        ("short sketch", _bad_item(req, ("obs", "sketch"), [0.0] * 63)),
        ("long sketch", _bad_item(req, ("obs", "sketch"), [0.0] * 65)),
        ("bool as int", _bad_item(req, ("obs", "status"), True)),
        ("bool as int in action", _bad_item(req, ("act", "param_count"), False)),
        ("missing field", _bad_item(req, ("act",), {"method": "GET"})),
    ]
    for name, bad in cases:
        status, body = call("POST", route, bad)
        assert (status, body) == (400, {"error": "bad_request"}), name
    for raw in (b"{", b"[]", b'{"v":1,"items":[{"obs":NaN}]}', b"\xff\xfe"):
        assert call("POST", route, raw) == (400, {"error": "bad_request"})


def test_observe_needs_next(call, wire):
    req = wire("score_request.json")
    assert call("POST", "/v1/observe", req) == (400, {"error": "bad_request"})


def _raw_post(port, path, token, headers):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.putrequest("POST", path, skip_accept_encoding=True)
        conn.putheader("Authorization", "Bearer " + token)
        for k, v in headers.items():
            conn.putheader(k, v)
        conn.endheaders()
        resp = conn.getresponse()
        return resp.status, json.loads(resp.read())
    finally:
        conn.close()


def test_body_length_limits(tmp_path, token):
    srv = serve.make_server(token, str(tmp_path / "absent.pt"))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    try:
        assert _raw_post(port, "/v1/score_batch", token, {}) == (400, {"error": "bad_request"})
        assert _raw_post(port, "/v1/score_batch", token, {"Content-Length": "x1"}) == (400, {"error": "bad_request"})
        assert _raw_post(port, "/v1/score_batch", token, {"Content-Length": "-1"}) == (400, {"error": "bad_request"})
        big = str(serve.MAX_BODY + 1)
        assert _raw_post(port, "/v1/score_batch", token, {"Content-Length": big}) == (413, {"error": "too_large"})
        chunked = {"Transfer-Encoding": "chunked"}
        assert _raw_post(port, "/v1/score_batch", token, chunked) == (400, {"error": "bad_request"})
    finally:
        srv.shutdown()
        srv.server_close()


def test_unknown_route_and_wrong_method(call):
    assert call("GET", "/v1/nope") == (404, {"error": "not_found"})
    assert call("GET", "/v1/health?x=1") == (404, {"error": "not_found"})
    assert call("GET", "/v1/score_batch") == (405, {"error": "method_not_allowed"})
    assert call("POST", "/v1/health", b"{}") == (405, {"error": "method_not_allowed"})
    assert call("PUT", "/v1/reload", b"{}") == (405, {"error": "method_not_allowed"})


def test_reload_without_checkpoint_keeps_untrained(call):
    assert call("POST", "/v1/reload", b"") == (500, {"error": "reload_failed"})
    assert call("POST", "/v1/reload", b"{}") == (500, {"error": "reload_failed"})
    assert call("POST", "/v1/reload", b'{"x":1}') == (400, {"error": "bad_request"})
    assert call("GET", "/v1/health")[1]["trained"] is False


class _UnixConnection(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=10)
        self.unix_path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(self.unix_path)


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX") or os.name == "nt", reason="needs Unix sockets")
def test_unix_socket(tmp_path, token):
    path = str(tmp_path / "jepa.sock")
    stale = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    stale.bind(path)
    stale.close()  # leaves a stale socket file behind
    srv = serve.make_server(token, str(tmp_path / "absent.pt"), uds=path)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
        conn = _UnixConnection(path)
        conn.request("GET", "/v1/health", headers={"Authorization": "Bearer " + token})
        resp = conn.getresponse()
        assert resp.status == 200 and json.loads(resp.read())["trained"] is False
        conn.close()
    finally:
        srv.shutdown()
        srv.server_close()
    regular = tmp_path / "file"
    regular.write_text("x")
    with pytest.raises(FileExistsError):
        serve.make_server(token, str(tmp_path / "absent.pt"), uds=str(regular))
    assert regular.read_text() == "x"
