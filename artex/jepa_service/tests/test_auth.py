import logging

import pytest

from jepa_service import serve

UNAUTHORIZED = (401, {"error": "unauthorized"})


def _routes(wire):
    return [
        ("GET", "/v1/health", None),
        ("POST", "/v1/score_batch", wire("score_request.json")),
        ("POST", "/v1/observe", wire("observe_request.json")),
        ("POST", "/v1/reload", b"{}"),
    ]


def test_every_route_needs_the_token(call, wire, token):
    for method, path, body in _routes(wire):
        assert call(method, path, body, token=None) == UNAUTHORIZED, path
        assert call(method, path, body, token=None, headers={"Authorization": "Basic " + token}) == UNAUTHORIZED, path
        assert call(method, path, body, token=None, headers={"Authorization": token}) == UNAUTHORIZED, path
        assert call(method, path, body, token="x" * len(token)) == UNAUTHORIZED, path
        assert call(method, path, body, token=token[:-1]) == UNAUTHORIZED, path
        assert call(method, path, body, token=token + "x") == UNAUTHORIZED, path
        assert call(method, path, body, token=" " + token) == UNAUTHORIZED, path


def test_right_token_passes(call, wire, token):
    for method, path, body in _routes(wire):
        status, _ = call(method, path, body, token=token)
        if path == "/v1/reload":
            # Authenticated, but this server has no checkpoint to load. A
            # successful reload is covered by test_train, which needs torch.
            assert status == 500, path
        else:
            assert status == 200, path


def test_auth_comes_before_any_other_check(call):
    for path in ("/v1/score_batch", "/v1/observe", "/v1/reload", "/v1/unknown"):
        assert call("POST", path, b"{not json", token=None) == UNAUTHORIZED, path
        assert call("POST", path, b"{not json", token="wrong-token-0123456789") == UNAUTHORIZED, path
    assert call("GET", "/v1/score_batch", token=None) == UNAUTHORIZED
    assert call("DELETE", "/v1/health", token=None) == UNAUTHORIZED
    assert call("BREW", "/v1/health", token=None) == UNAUTHORIZED
    assert call("POST", "/v1/score_batch", token=None, headers={"Content-Length": "99999999"}) == UNAUTHORIZED


def test_logs_hold_neither_token_nor_body(call, token, caplog):
    caplog.set_level(logging.INFO, logger="artex-jepa")
    marker = "BODY-MARKER-55aa"
    call("POST", "/v1/score_batch", {"v": 1, "items": [marker]}, token=token)
    call("POST", "/v1/score_batch", {"v": 1, "items": [marker]}, token=token + "x")
    call("GET", "/v1/" + marker, token=token)
    assert "POST /v1/score_batch 400" in caplog.text
    assert "POST /v1/score_batch 401" in caplog.text
    assert "GET - 404" in caplog.text
    assert token not in caplog.text
    assert marker not in caplog.text


def test_short_token_is_refused(tmp_path):
    for bad in ("", "short", "x" * (serve.MIN_TOKEN - 1)):
        with pytest.raises(ValueError):
            serve.make_server(bad, str(tmp_path / "absent.pt"))


def test_main_refuses_to_start_without_token(monkeypatch):
    monkeypatch.delenv("ARTEX_JEPA_TOKEN", raising=False)
    assert serve.main() == 2
    monkeypatch.setenv("ARTEX_JEPA_TOKEN", "too-short")
    assert serve.main() == 2


# Tokens that nothing expanded. A Compose .env runs no command, and a Secret
# or an env file read as it is expands no variable either.
UNEXPANDED = ("$(openssl rand -hex 32)", "${ARTEX_JEPA_TOKEN_FROM_A_VAULT}", "0123456789abcdef$(id)")


def test_unexpanded_token_is_refused(tmp_path):
    for bad in UNEXPANDED:
        assert len(bad) >= serve.MIN_TOKEN  # long enough: only its content refuses it
        with pytest.raises(ValueError, match="unexpanded"):
            serve.make_server(bad, str(tmp_path / "absent.pt"))


def test_main_refuses_to_start_with_an_unexpanded_token(monkeypatch, caplog):
    def listen(*args, **kwargs):
        raise AssertionError("main went on to start a server")

    # Without the refusal main would listen and never return: fail instead.
    monkeypatch.setattr(serve, "make_server", listen)
    for bad in UNEXPANDED:
        monkeypatch.setenv("ARTEX_JEPA_TOKEN", bad)
        with caplog.at_level(logging.ERROR, logger="artex-jepa"):
            assert serve.main() == 2
        assert "unexpanded" in caplog.text
        assert bad not in caplog.text
        caplog.clear()


def test_parse_addr_handles_ipv4_and_bracketed_ipv6():
    assert serve._parse_addr("127.0.0.1:8790") == ("127.0.0.1", 8790)
    assert serve._parse_addr("[::1]:8790") == ("::1", 8790)
    assert serve._parse_addr("[::]:0") == ("::", 0)
    for bad in ("", "8790", ":8790", "127.0.0.1:99999", "[::1]", "[::1:8790", "::1:8790", "[]:8790"):
        assert serve._parse_addr(bad) is None, bad


def test_make_server_binds_ipv6_loopback(tmp_path, token):
    import errno
    import socket
    import pytest

    if not socket.has_ipv6:
        pytest.skip("IPv6 not supported")
    for addr in (("::1", 0), ("[::1]", 0)):
        try:
            srv = serve.make_server(token, str(tmp_path / "absent.pt"), addr)
        except OSError as err:
            if err.errno in (errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL):
                pytest.skip(f"IPv6 loopback unavailable: {err}")
            raise
        try:
            assert srv.address_family == socket.AF_INET6
            assert srv.server_address[0] == "::1"
        finally:
            srv.server_close()
