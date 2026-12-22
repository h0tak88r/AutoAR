"""Checks and encodes observations and actions as fixed-length vectors.

This module uses numpy only, so the service can validate requests and start
without PyTorch. The encoders assume their input passed validation.
"""

import hashlib
import json
import math

import numpy as np

SKETCH_DIM = 64
MAX_STR = 64
MAX_INT = 2**63 - 1  # the Go side sends int64 values
FLOAT32_MAX = float(np.finfo(np.float32).max)

BODY_KINDS = ("empty", "json", "html", "text", "binary")
BLOCKS = ("none", "rate_limit", "filter", "unavailable")
METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "OTHER")
CONTENT_TYPES = ("none", "form", "json", "multipart", "xml", "text", "other")
PARAM_LOCS = ("none", "query", "body", "mixed")
PAYLOADS = ("none", "xxe", "ssrf", "traversal", "sqli", "xss", "ssti", "cmdi", "nosqli", "credential")
SIZE_BUCKETS = 5
ENTROPY_BUCKETS = 4
AUTH_TIERS = 3
STATUS_CLASSES = 6  # none or out of range, then 1xx to 5xx

STATUS_DIM = 8
SKELETON_DIM = 16
HEADER_FP_DIM = 8
ENDPOINT_DIM = 8
VISITS_SCALE = math.log1p(1000)
PARAMS_SCALE = math.log1p(64)

OBS_DIM = (
    SKETCH_DIM + STATUS_CLASSES + STATUS_DIM + len(BODY_KINDS) + SIZE_BUCKETS + ENTROPY_BUCKETS
    + AUTH_TIERS + len(BLOCKS) + 2 + SKELETON_DIM + HEADER_FP_DIM + ENDPOINT_DIM
)
ACT_DIM = len(METHODS) + len(CONTENT_TYPES) + len(PARAM_LOCS) + len(PAYLOADS) + 1 + SIZE_BUCKETS + AUTH_TIERS


def _int(lo, hi):
    return lambda x: type(x) is int and lo <= x <= hi


def _number(x):
    # NaN fails both comparisons; the bound keeps the value finite as float32.
    return type(x) in (int, float) and -FLOAT32_MAX <= x <= FLOAT32_MAX


def _string(x):
    return type(x) is str and len(x) <= MAX_STR


def _word(words):
    return lambda x: type(x) is str and x in words


_OBS_RULES = {
    "asset_id": _int(0, MAX_INT),
    "actor": _string,
    "endpoint": _string,
    "status": _int(0, 999),
    "body_kind": _word(BODY_KINDS),
    "skeleton": _string,
    "header_fp": _string,
    "sketch": lambda x: type(x) is list and len(x) == SKETCH_DIM and all(_number(v) for v in x),
    "size_bucket": _int(0, SIZE_BUCKETS - 1),
    "entropy_bucket": _int(0, ENTROPY_BUCKETS - 1),
    "diff_ratio": lambda x: _number(x) and 0 <= x <= 1,
    "auth_tier": _int(0, AUTH_TIERS - 1),
    "block": _word(BLOCKS),
    "visits": _int(0, MAX_INT),
}

_ACT_RULES = {
    "method": _word(METHODS),
    "content_type": _word(CONTENT_TYPES),
    "param_loc": _word(PARAM_LOCS),
    "payload": _word(PAYLOADS),
    "param_count": _int(0, MAX_INT),
    "size_bucket": _int(0, SIZE_BUCKETS - 1),
    "auth_tier": _int(0, AUTH_TIERS - 1),
}


def _check(obj, rules, what):
    # The messages name the field only, never the value that failed.
    if type(obj) is not dict or obj.keys() != rules.keys():
        raise ValueError(what + ": missing or unknown fields")
    for name, ok in rules.items():
        if not ok(obj[name]):
            raise ValueError(what + ": invalid " + name)


def validate_obs(obj):
    _check(obj, _OBS_RULES, "observation")


def validate_act(obj):
    _check(obj, _ACT_RULES, "action")


def _reject_constant(_name):
    raise ValueError("non-finite number")


def parse_json(data):
    """json.loads that refuses NaN and Infinity."""
    return json.loads(data, parse_constant=_reject_constant)


def _one_hot(index, size):
    v = np.zeros(size, np.float32)
    v[index] = 1.0
    return v


def _project(field, s, size):
    """Signed values in [-1, 1] from a SHA-256 of an opaque string, zeros for ""."""
    if not s:
        return np.zeros(size, np.float32)
    digest = hashlib.sha256(field.encode() + b"\0" + s.encode("utf-8", "surrogatepass")).digest()
    return np.frombuffer(digest[:size], np.uint8).astype(np.float32) / 127.5 - 1.0


def encode_obs(obs):
    """Vector of OBS_DIM float32. asset_id and actor are keys, not features."""
    status = obs["status"]
    status_class = status // 100 if 100 <= status < 600 else 0
    visits = min(math.log1p(obs["visits"]) / VISITS_SCALE, 1.0)
    return np.concatenate([
        np.asarray(obs["sketch"], np.float32),
        _one_hot(status_class, STATUS_CLASSES),
        _project("status", str(status), STATUS_DIM),
        _one_hot(BODY_KINDS.index(obs["body_kind"]), len(BODY_KINDS)),
        _one_hot(obs["size_bucket"], SIZE_BUCKETS),
        _one_hot(obs["entropy_bucket"], ENTROPY_BUCKETS),
        _one_hot(obs["auth_tier"], AUTH_TIERS),
        _one_hot(BLOCKS.index(obs["block"]), len(BLOCKS)),
        np.array([obs["diff_ratio"], visits], np.float32),
        _project("skeleton", obs["skeleton"], SKELETON_DIM),
        _project("header_fp", obs["header_fp"], HEADER_FP_DIM),
        _project("endpoint", obs["endpoint"], ENDPOINT_DIM),
    ])


def encode_act(act):
    """Vector of ACT_DIM float32."""
    params = min(math.log1p(act["param_count"]) / PARAMS_SCALE, 1.0)
    return np.concatenate([
        _one_hot(METHODS.index(act["method"]), len(METHODS)),
        _one_hot(CONTENT_TYPES.index(act["content_type"]), len(CONTENT_TYPES)),
        _one_hot(PARAM_LOCS.index(act["param_loc"]), len(PARAM_LOCS)),
        _one_hot(PAYLOADS.index(act["payload"]), len(PAYLOADS)),
        np.array([params], np.float32),
        _one_hot(act["size_bucket"], SIZE_BUCKETS),
        _one_hot(act["auth_tier"], AUTH_TIERS),
    ])
