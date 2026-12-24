"""HTTP scoring service of artex-jepa (wire version 1). Inference only.

Run as: python -m jepa_service.serve, configured by the environment only.
The service answers with numbers and opens no outbound connection. Without
a usable checkpoint, or without PyTorch, it serves as untrained: every
number is zero.
"""

import hmac
import json
import logging
import math
import os
import socket
import socketserver
import stat
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import numpy as np

from .features import encode_act, encode_obs, parse_json, validate_act, validate_obs

LOG = logging.getLogger("artex-jepa")

WIRE_VERSION = 1
MAX_ITEMS = 32
MAX_BODY = 4 << 20
MIN_TOKEN = 16
MAX_VALUE = 1e6
UNTRAINED = "untrained"
DEFAULT_ADDR = "127.0.0.1:8790"
DEFAULT_CHECKPOINT = "/data/jepa/model.safetensors"

SCORE_KEYS = frozenset(("obs", "act"))
OBSERVE_KEYS = frozenset(("obs", "act", "next"))
SCORE_FIELDS = ("shift", "uncertainty", "p_block", "p_noop")
ERROR_WORDS = {
    400: "bad_request",
    401: "unauthorized",
    404: "not_found",
    405: "method_not_allowed",
    413: "too_large",
    414: "too_large",
    431: "too_large",
}
KNOWN_METHODS = frozenset(("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"))


class BadRequest(Exception):
    pass


class Model:
    """A loaded checkpoint, or the untrained stand-in when net is None."""

    def __init__(self, net=None, calib=None, model_id=UNTRAINED, device="cpu"):
        self.net, self.calib, self.model_id, self.device = net, calib, model_id, device

    @property
    def trained(self):
        return self.net is not None


def load_model(path, device):
    from .model import load_checkpoint, pick_device  # imports torch

    device = pick_device(device)
    net, calib, model_id = load_checkpoint(path, device)
    return Model(net, calib, model_id, device)


def _bounded(x, hi):
    x = float(x)
    return min(max(x, 0.0), hi) if math.isfinite(x) else 0.0


def score(model, items, with_next):
    """One dict of numbers per item, calibrated and bounded."""
    if not model.trained:
        zero = dict.fromkeys(SCORE_FIELDS + (("surprise",) if with_next else ()), 0.0)
        return [dict(zero) for _ in items]
    import torch

    def batch(key, encode):
        return torch.from_numpy(np.stack([encode(it[key]) for it in items])).to(model.device)

    raw = model.net.raw_scores(batch("obs", encode_obs), batch("act", encode_act),
                               batch("next", encode_obs) if with_next else None)
    raw = {k: v.float().cpu().numpy() for k, v in raw.items()}
    c = model.calib
    out = []
    for i in range(len(items)):
        r = {
            "shift": _bounded(float(raw["shift"][i]) / c["shift_p50"], MAX_VALUE),
            "uncertainty": _bounded(float(raw["uncertainty"][i]) / c["uncertainty_p50"], MAX_VALUE),
            "p_block": _bounded(raw["p_block"][i], 1.0),
            "p_noop": _bounded(raw["p_noop"][i], 1.0),
        }
        if with_next:
            r["surprise"] = _bounded(float(raw["surprise"][i]) / c["surprise_p95"], MAX_VALUE)
        out.append(r)
    return out


def _parse(body):
    try:
        return parse_json(body)
    except (ValueError, RecursionError):
        raise BadRequest from None


def parse_items(body, keys):
    req = _parse(body)
    if type(req) is not dict or req.keys() != {"v", "items"} or type(req["v"]) is not int or req["v"] != WIRE_VERSION:
        raise BadRequest
    items = req["items"]
    if type(items) is not list or not 1 <= len(items) <= MAX_ITEMS:
        raise BadRequest
    try:
        for it in items:
            if type(it) is not dict or it.keys() != keys:
                raise BadRequest
            validate_obs(it["obs"])
            validate_act(it["act"])
            if "next" in keys:
                validate_obs(it["next"])
    except ValueError:
        raise BadRequest from None
    return items


class App:
    """The token, the checkpoint path and the model in use."""

    def __init__(self, token, checkpoint_path, device="cpu"):
        self.token = token.encode()
        self.checkpoint_path = checkpoint_path
        self.device = device
        self.lock = threading.Lock()
        # Serialize reloads: two overlapping loads must not let an older
        # ungated checkpoint overwrite a newer gated one after installation.
        self.reload_lock = threading.Lock()
        try:
            self.model = load_model(checkpoint_path, device)
        except Exception as err:
            LOG.warning("no usable checkpoint (%s), serving untrained", type(err).__name__)
            self.model = Model()
        else:
            LOG.info("serving model %s on %s", self.model.model_id, self.model.device)

    def current(self):
        with self.lock:
            return self.model

    def reload(self):
        with self.reload_lock:
            model = load_model(self.checkpoint_path, self.device)
            with self.lock:
                self.model = model
            return model


def _info(model):
    return {"v": WIRE_VERSION, "model": model.model_id, "trained": model.trained}


def route_health(app, _body):
    return 200, dict(_info(app.current()), status="ok")


def route_score(app, body):
    items = parse_items(body, SCORE_KEYS)
    m = app.current()
    return 200, dict(_info(m), scores=score(m, items, False))


def route_observe(app, body):
    items = parse_items(body, OBSERVE_KEYS)
    m = app.current()
    return 200, dict(_info(m), results=score(m, items, True))


def route_reload(app, body):
    if body.strip() and _parse(body) != {}:
        raise BadRequest
    try:
        m = app.reload()
    except Exception as err:
        LOG.warning("reload failed (%s), keeping model %s", type(err).__name__, app.current().model_id)
        return 500, {"error": "reload_failed"}
    LOG.info("reloaded, serving model %s on %s", m.model_id, m.device)
    return 200, _info(m)


ROUTES = {
    "/v1/health": ("GET", route_health),
    "/v1/score_batch": ("POST", route_score),
    "/v1/observe": ("POST", route_observe),
    "/v1/reload": ("POST", route_reload),
}


class Handler(BaseHTTPRequestHandler):
    server_version = "artex-jepa"
    sys_version = ""
    timeout = 10  # seconds a client may take to send its request

    def __getattr__(self, name):
        # Every method, known or not, goes through the same checks, so that
        # an unauthenticated request never learns more than 401.
        if name.startswith("do_"):
            return self._handle
        raise AttributeError(name)

    def _handle(self):
        app = self.server.app
        if not self._authorized(app.token):
            return self._reply(401)
        route = ROUTES.get(self.path)
        if route is None:
            return self._reply(404)
        method, fn = route
        if self.command != method:
            return self._reply(405)
        body = b""
        if method == "POST":
            body = self._read_body()
            if body is None:
                return None
        try:
            status, obj = fn(app, body)
        except BadRequest:
            return self._reply(400)
        return self._reply(status, obj)

    def _authorized(self, token):
        values = self.headers.get_all("Authorization") or []
        if len(values) != 1:
            return False
        scheme, sep, presented = values[0].partition(" ")
        if scheme.lower() != "bearer" or not sep:
            return False
        return hmac.compare_digest(presented.encode("latin-1"), token)

    def _read_body(self):
        """The request body, or None once an error was answered. Checked before any byte is read."""
        lengths = self.headers.get_all("Content-Length") or []
        if "Transfer-Encoding" in self.headers or len(lengths) != 1:
            self._reply(400)
            return None
        raw = lengths[0].strip()
        if not (raw.isascii() and raw.isdigit()):
            self._reply(400)
            return None
        n = int(raw)
        if n > MAX_BODY:
            self._reply(413)
            return None
        body = self.rfile.read(n)
        if len(body) != n:
            self._reply(400)
            return None
        return body

    def _reply(self, status, obj=None):
        if obj is None:
            obj = {"error": ERROR_WORDS.get(status, "bad_request")}
        body = json_bytes(obj)
        self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        # Fixed words only: a method or path outside the routes is request content.
        method = self.command if self.command in KNOWN_METHODS else "OTHER"
        path = getattr(self, "path", None)
        LOG.info("%s %s %d", method, path if path in ROUTES else "-", status)

    def send_error(self, code, message=None, explain=None):
        # Protocol errors found before routing: same JSON, nothing echoed.
        self._reply(code)

    def log_message(self, format, *args):
        pass  # every request is logged by _reply, without its content


def json_bytes(obj):
    return json.dumps(obj, allow_nan=False, separators=(",", ":")).encode()


class _TCPServer(ThreadingHTTPServer):
    def server_bind(self):
        # HTTPServer.server_bind resolves the host name, which may query DNS.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


class _TCPServer6(_TCPServer):
    address_family = socket.AF_INET6


def _parse_addr(addr):
    if addr.startswith("["):
        end = addr.find("]")
        if end == -1 or end + 1 >= len(addr) or addr[end + 1] != ":":
            return None
        host, port = addr[1:end], addr[end + 2:]
    else:
        host, sep, port = addr.rpartition(":")
        if not sep or ":" in host:
            return None
    if not host or not (port.isascii() and port.isdigit()) or int(port) > 65535:
        return None
    return host, int(port)


def _unix_server(path):
    class UnixHTTPServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
        daemon_threads = True

    try:
        st = os.lstat(path)
    except FileNotFoundError:
        pass
    else:
        if not stat.S_ISSOCK(st.st_mode):
            raise FileExistsError("the socket path exists and is not a socket")
        os.unlink(path)
    srv = UnixHTTPServer(path, Handler, bind_and_activate=False)
    try:
        old = os.umask(0o177)
        try:
            srv.server_bind()
        finally:
            os.umask(old)
        os.chmod(path, 0o600)
        srv.server_activate()
    except BaseException:
        srv.server_close()
        raise
    return srv


def _unexpanded(token):
    """True for a token that still holds a command or a variable. A file that
    runs no command, such as a Compose .env, hands over $(openssl rand -hex 32)
    as written: those characters would be the token of every installation
    that copied the line."""
    return "$(" in token or "${" in token


def make_server(token, checkpoint_path, addr=("127.0.0.1", 0), device="cpu", uds=None):
    """A server ready for serve_forever, on addr or, when uds is set, on that Unix socket."""
    if type(token) is not str or len(token) < MIN_TOKEN:
        raise ValueError(f"the token must have at least {MIN_TOKEN} characters")
    if _unexpanded(token):
        raise ValueError("the token holds an unexpanded $( or ${")
    app = App(token, checkpoint_path, device)
    if uds:
        srv = _unix_server(uds)
    else:
        host = addr[0]
        if host.startswith("[") and host.endswith("]"):
            addr = (host[1:-1], addr[1])
        srv = (_TCPServer6 if ":" in addr[0] else _TCPServer)(addr, Handler)
    srv.app = app
    return srv


def _single_thread():
    """Keeps inference on one thread: a batch is a few dozen small vectors, so
    more threads add no speed, and under a CPU limit a pool sized for the whole
    host costs latency."""
    try:
        import torch
    except ImportError:
        return  # served as untrained
    torch.set_num_threads(1)


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s artex-jepa %(message)s", stream=sys.stderr)
    token = os.environ.get("ARTEX_JEPA_TOKEN", "").strip()
    if len(token) < MIN_TOKEN:
        LOG.error("ARTEX_JEPA_TOKEN must be set, with at least %d characters", MIN_TOKEN)
        return 2
    if _unexpanded(token):
        LOG.error("ARTEX_JEPA_TOKEN holds an unexpanded $( or ${: set it to what the command prints, not to the command")
        return 2
    uds = os.environ.get("ARTEX_JEPA_UDS", "").strip() or None
    addr = os.environ.get("ARTEX_JEPA_ADDR", "").strip() or DEFAULT_ADDR
    parsed = _parse_addr(addr)
    if parsed is None:
        LOG.error("ARTEX_JEPA_ADDR must be host:port")
        return 2
    host, port = parsed
    checkpoint = os.environ.get("ARTEX_JEPA_CHECKPOINT", "").strip() or DEFAULT_CHECKPOINT
    device = os.environ.get("ARTEX_JEPA_DEVICE", "").strip() or "cpu"
    _single_thread()
    try:
        srv = make_server(token, checkpoint, (host, port), device, uds)
    except OSError as err:
        LOG.error("cannot listen (%s)", type(err).__name__)
        return 2
    LOG.info("listening on %s", uds or addr)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
