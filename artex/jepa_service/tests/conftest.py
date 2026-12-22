import http.client
import json
import random
import threading
from pathlib import Path

import pytest

from jepa_service import serve

TOKEN = "test-token-0123456789abcdef"
WIRE = Path(__file__).resolve().parent / ".." / ".." / "jepa" / "testdata" / "wire"


@pytest.fixture(scope="session")
def token():
    return TOKEN


@pytest.fixture(scope="session")
def wire():
    """Loads a shared wire fixture of the Go client by file name."""
    def load(name):
        return json.loads((WIRE / name).read_text(encoding="utf-8"))
    return load


def http_call(port, method, path, body=None, token=TOKEN, headers=None):
    """(status, decoded JSON) of one request. token None sends no Authorization."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    h = {} if token is None else {"Authorization": "Bearer " + token}
    h.update(headers or {})
    if isinstance(body, (dict, list)):
        body = json.dumps(body).encode()
    try:
        conn.request(method, path, body=body, headers=h)
        resp = conn.getresponse()
        return resp.status, json.loads(resp.read())
    finally:
        conn.close()


@pytest.fixture
def serve_on():
    """Starts a server on a checkpoint path and returns a call function bound to it."""
    servers = []

    def start(checkpoint):
        srv = serve.make_server(TOKEN, str(checkpoint))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
        port = srv.server_address[1]
        return lambda *args, **kwargs: http_call(port, *args, **kwargs)

    yield start
    for srv in servers:
        srv.shutdown()
        srv.server_close()


@pytest.fixture
def call(serve_on, tmp_path):
    """Call function of an untrained server: its checkpoint does not exist."""
    return serve_on(tmp_path / "absent.safetensors")


def _unit(key):
    r = random.Random(key)
    v = [r.gauss(0.0, 1.0) for _ in range(64)]
    norm = sum(x * x for x in v) ** 0.5
    return [x / norm for x in v]


def _obs(asset, endpoint):
    return {
        "asset_id": asset, "actor": "anon", "endpoint": endpoint, "status": 0, "body_kind": "empty",
        "skeleton": "", "header_fp": "", "sketch": [0.0] * 64, "size_bucket": 0, "entropy_bucket": 0,
        "diff_ratio": 0.0, "auth_tier": 0, "block": "none", "visits": 0,
    }


ACTIONS = (
    {"method": "GET", "content_type": "none", "param_loc": "query", "payload": "none", "param_count": 1,
     "size_bucket": 0, "auth_tier": 0},
    {"method": "POST", "content_type": "form", "param_loc": "body", "payload": "sqli", "param_count": 2,
     "size_bucket": 1, "auth_tier": 0},
    {"method": "POST", "content_type": "json", "param_loc": "body", "payload": "xss", "param_count": 3,
     "size_bucket": 1, "auth_tier": 0},
    {"method": "GET", "content_type": "none", "param_loc": "query", "payload": "traversal", "param_count": 1,
     "size_bucket": 0, "auth_tier": 0},
)


def synthetic_transitions(seed=0, hosts=("alpha.test", "beta.test"), cells=30, steps=6, task_id=1):
    """Archive lines with structure: one cell in three filters payloads, the rest
    answer with a page that depends on the cell and the payload family."""
    rng = random.Random(seed)
    out, ts = [], 1_700_000_000
    for h, host in enumerate(hosts):
        for c in range(cells):
            obs = _obs(h, f"{h:02x}{c:014x}")
            for _ in range(steps):
                act = rng.choice(ACTIONS)
                nxt = dict(obs, visits=obs["visits"] + 1)
                if c % 3 == 0 and act["payload"] != "none":
                    nxt.update(status=403, body_kind="html", skeleton="f0" * 8, header_fp="0f" * 8,
                               sketch=_unit(-1), size_bucket=1, entropy_bucket=1, block="filter")
                else:
                    key = c * 16 + ACTIONS.index(act)
                    nxt.update(status=200, body_kind="json", skeleton=f"{key:016x}", header_fp="ab" * 8,
                               sketch=_unit(key), size_bucket=2, entropy_bucket=2, block="none")
                same = nxt["skeleton"] == obs["skeleton"]
                nxt["diff_ratio"] = 0.0 if same else 1.0
                noop = obs["visits"] > 0 and same and nxt["status"] == obs["status"] and nxt["header_fp"] == obs["header_fp"]
                out.append({
                    "v": 1, "ts": ts, "task_id": task_id, "host": host, "exchange_id": f"x{len(out)}",
                    "obs": obs, "act": act, "next": nxt,
                    "credentials": {"authorization": False, "cookie": False, "proxy_authorization": False,
                                    "set_cookie": False, "entropy_bucket": 0},
                    "blocked": nxt["block"] != "none", "noop": noop,
                })
                obs, ts = nxt, ts + 1
    return out


@pytest.fixture(scope="session")
def make_transitions():
    return synthetic_transitions
