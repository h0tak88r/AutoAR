import copy

import numpy as np
import pytest

from jepa_service import features
from jepa_service.features import ACT_DIM, OBS_DIM, encode_act, encode_obs, validate_act, validate_obs

SECRET = "SECRET-MARKER-7f3a"


@pytest.fixture
def item(wire):
    return wire("observe_request.json")["items"][0]


def test_encoding_is_deterministic_with_fixed_dimensions(item):
    for obs in (item["obs"], item["next"]):
        a, b = encode_obs(obs), encode_obs(copy.deepcopy(obs))
        assert a.dtype == np.float32 and a.shape == (OBS_DIM,)
        assert np.array_equal(a, b)
    a = encode_act(item["act"])
    assert a.dtype == np.float32 and a.shape == (ACT_DIM,)
    assert np.array_equal(a, encode_act(dict(item["act"])))
    assert np.all(np.isfinite(encode_obs(item["next"])))


def test_keys_are_not_features(item):
    other = dict(item["next"], asset_id=99, actor="admin")
    assert np.array_equal(encode_obs(item["next"]), encode_obs(other))


def test_same_structure_string_gives_same_projection(item):
    p = features._project("skeleton", "a1b2c3d4e5f60718", 16)
    assert np.array_equal(p, features._project("skeleton", "a1b2c3d4e5f60718", 16))
    assert not np.array_equal(p, features._project("skeleton", "a1b2c3d4e5f60719", 16))
    assert np.all(np.abs(p) <= 1.0)
    assert not np.any(features._project("skeleton", "", 16))
    # The same skeleton in two different observations shows up the same way:
    # only the positions of the status and its class differ.
    a = encode_obs(item["next"])
    b = encode_obs(dict(item["next"], status=201))
    changed = np.flatnonzero(a != b)
    assert len(changed) > 0
    assert changed.max() < features.SKETCH_DIM + features.STATUS_CLASSES + features.STATUS_DIM


def test_fixture_items_validate(item):
    validate_obs(item["obs"])
    validate_obs(item["next"])
    validate_act(item["act"])


@pytest.mark.parametrize("field,value", [
    ("actor", SECRET * 5),          # too long
    ("status", SECRET),             # wrong type
    ("status", True),               # a boolean is not an int
    ("body_kind", SECRET),          # unknown word
    ("sketch", [SECRET] * 64),
    ("sketch", [float("nan")] * 64),
    ("sketch", [1e39] * 64),        # not finite as float32
    ("sketch", [0.0] * 63),
    ("diff_ratio", 1.5),
    ("visits", -1),
])
def test_obs_errors_do_not_echo_the_value(item, field, value):
    obs = dict(item["next"], **{field: value})
    with pytest.raises(ValueError) as err:
        validate_obs(obs)
    assert SECRET not in str(err.value)
    assert field in str(err.value)


def test_unknown_or_missing_fields_are_refused(item):
    with pytest.raises(ValueError) as err:
        validate_obs(dict(item["obs"], **{SECRET: 1}))
    assert SECRET not in str(err.value)
    obs = dict(item["obs"])
    del obs["visits"]
    with pytest.raises(ValueError):
        validate_obs(obs)
    with pytest.raises(ValueError):
        validate_obs([SECRET])


@pytest.mark.parametrize("field,value", [
    ("method", SECRET),
    ("payload", SECRET),
    ("param_count", False),
    ("param_count", 2**63),
    ("auth_tier", 3),
])
def test_act_errors_do_not_echo_the_value(item, field, value):
    with pytest.raises(ValueError) as err:
        validate_act(dict(item["act"], **{field: value}))
    assert SECRET not in str(err.value)


def test_parse_json_refuses_non_finite_constants():
    for text in ('{"x": NaN}', '{"x": Infinity}', '{"x": -Infinity}'):
        with pytest.raises(ValueError):
            features.parse_json(text)
