"""A checkpoint is a safetensors file. Anything else, a pickle included, is
refused without being interpreted."""

import json
import os
import pickle

import pytest

torch = pytest.importorskip("torch")
pytest.importorskip("safetensors")

from safetensors.torch import save  # noqa: E402

from jepa_service import model, serve, train  # noqa: E402
from jepa_service.features import ACT_DIM, OBS_DIM  # noqa: E402

CALIB = {"shift_p50": 0.5, "uncertainty_p50": 0.25, "surprise_p95": 2.0}


@pytest.fixture(scope="module")
def net():
    torch.manual_seed(0)
    return model.WorldModel()


def info_of(**over):
    info = {"v": model.CHECKPOINT_VERSION, "model_id": "ck-20260101-0123abcd", "obs_dim": OBS_DIM,
            "act_dim": ACT_DIM, "calib": dict(CALIB)}
    info.update(over)
    return info


def write(path, state, meta):
    """A safetensors file with the given tensors and metadata, as is."""
    path.write_bytes(save(state, metadata=meta))
    return path


def test_gated_residual_checkpoint_round_trip(tmp_path):
    torch.manual_seed(0)
    net = model.WorldModel(gated_residual=True)
    out = tmp_path / "gated.safetensors"
    payload = train.checkpoint_of(net, dict(CALIB, min_dim_std=0.3, val_latent_loss=1.0))
    assert payload["gated_residual"] is True and payload["obs_dim"] == OBS_DIM
    assert "feature_version" not in payload
    train.write_checkpoint(str(out), payload)
    loaded, calib, model_id = model.load_checkpoint(str(out))
    assert model_id == payload["model_id"] and calib == CALIB
    assert loaded.gated_residual is True and loaded.predictor.gated_residual is True
    want, got = net.state_dict(), loaded.state_dict()
    assert got.keys() == want.keys() and all(torch.equal(got[k], want[k]) for k in want)


def test_legacy_metadata_defaults_gated_residual(tmp_path):
    torch.manual_seed(0)
    net = model.WorldModel()
    out = tmp_path / "legacy.safetensors"
    payload = train.checkpoint_of(net, dict(CALIB, min_dim_std=0.3, val_latent_loss=1.0))
    payload["v"] = model.CHECKPOINT_LEGACY_VERSION
    payload.pop("gated_residual")
    train.write_checkpoint(str(out), payload)
    loaded, _, _ = model.load_checkpoint(str(out))
    assert loaded.gated_residual is False and loaded.predictor.gated_residual is False


def test_legacy_version_rejects_gated_flag(tmp_path):
    torch.manual_seed(0)
    net = model.WorldModel(gated_residual=True)
    out = tmp_path / "badlegacy.safetensors"
    payload = train.checkpoint_of(net, dict(CALIB, min_dim_std=0.3, val_latent_loss=1.0))
    payload["v"] = model.CHECKPOINT_LEGACY_VERSION
    train.write_checkpoint(str(out), payload)
    with pytest.raises(ValueError, match="does not match"):
        model.load_checkpoint(str(out))


def test_round_trip(tmp_path, net):
    out = tmp_path / "model.safetensors"
    metrics = dict(CALIB, min_dim_std=0.3, val_latent_loss=float("nan"), auroc_block=None)
    payload = train.checkpoint_of(net, metrics)
    train.write_checkpoint(str(out), payload)

    # The safetensors layout: a length, then a JSON header. No pickle stream.
    raw = out.read_bytes()
    assert raw[8:9] == b"{" and int.from_bytes(raw[:8], "little") < len(raw)
    if os.name != "nt":
        assert (out.stat().st_mode & 0o777) == 0o600

    loaded, calib, model_id = model.load_checkpoint(str(out))
    assert model_id == payload["model_id"] and calib == CALIB
    assert not loaded.training
    want = net.state_dict()
    got = loaded.state_dict()
    assert got.keys() == want.keys()
    assert all(torch.equal(got[k], want[k]) for k in want)
    # NaN has no JSON form: the diagnostic is left out rather than written.
    with model.safe_open(str(out), framework="pt") as f:
        stored = json.loads(f.metadata()[model.CHECKPOINT_META])
    assert stored["metrics"] == {**CALIB, "min_dim_std": 0.3}


def test_pickle_is_refused_and_never_run(tmp_path, net, serve_on):
    marker = tmp_path / "ran"

    class Payload:
        def __reduce__(self):
            return (os.mkdir, (str(marker),))

    crafted = tmp_path / "crafted.safetensors"
    crafted.write_bytes(pickle.dumps(Payload()))
    # What an earlier format looked like: torch's own pickle archive.
    legacy = tmp_path / "legacy.safetensors"
    torch.save({"v": 1, "state": net.state_dict(), "calib": CALIB, "model_id": "ck-old"}, legacy)

    for path in (crafted, legacy):
        with pytest.raises(Exception):
            model.load_checkpoint(str(path))
        status, health = serve_on(path)("GET", "/v1/health")
        assert status == 200 and health["trained"] is False and health["model"] == "untrained"
    assert not marker.exists()


@pytest.mark.parametrize("raw", [
    json.dumps(info_of(v=1)),
    json.dumps(info_of(v=2.0)),
    json.dumps(info_of(v=True)),
    json.dumps(info_of(obs_dim=OBS_DIM + 1)),
    json.dumps(info_of(v=model.CHECKPOINT_LEGACY_VERSION, gated_residual=True)),
    json.dumps(info_of(gated_residual="yes")),
    json.dumps(info_of(act_dim=str(ACT_DIM))),
    json.dumps(info_of(model_id="two words")),
    json.dumps(info_of(model_id="x" * 65)),
    json.dumps(info_of(model_id="ck\n")),
    json.dumps(info_of(model_id=7)),
    json.dumps(info_of(calib={"shift_p50": 0.5, "uncertainty_p50": 0.25})),
    json.dumps(info_of(calib=dict(CALIB, shift_p50=0))),
    json.dumps(info_of(calib=dict(CALIB, shift_p50=-1.0))),
    json.dumps(info_of(calib=dict(CALIB, shift_p50="1"))),
    json.dumps(info_of(calib=dict(CALIB, shift_p50=True))),
    json.dumps(info_of(calib=dict(CALIB, shift_p50=1e400))),
    json.dumps(info_of()).replace("0.25", "NaN"),
    json.dumps([info_of()]),
    "not json",
    "",
])
def test_description_is_checked(tmp_path, net, raw):
    path = write(tmp_path / "m.safetensors", net.state_dict(), {model.CHECKPOINT_META: raw})
    with pytest.raises(ValueError, match="does not match"):
        model.load_checkpoint(str(path))


def test_description_is_required(tmp_path, net):
    for meta in (None, {"other": json.dumps(info_of())}):
        path = write(tmp_path / "m.safetensors", net.state_dict(), meta)
        with pytest.raises(ValueError, match="does not match"):
            model.load_checkpoint(str(path))


def test_tensors_must_be_those_of_the_model(tmp_path, net):
    meta = {model.CHECKPOINT_META: json.dumps(info_of())}
    good = dict(net.state_dict())
    assert model.load_checkpoint(str(write(tmp_path / "ok.safetensors", good, meta)))[2] == "ck-20260101-0123abcd"

    name = next(iter(good))
    missing = {k: v for k, v in good.items() if k != name}
    extra = dict(good, intruder=torch.zeros(3))
    reshaped = dict(good, **{name: torch.zeros(2, 2)})
    for i, state in enumerate((missing, extra, reshaped)):
        path = write(tmp_path / f"bad{i}.safetensors", state, meta)
        with pytest.raises(RuntimeError):
            model.load_checkpoint(str(path))


def test_size_limit(tmp_path, net, monkeypatch):
    path = write(tmp_path / "m.safetensors", net.state_dict(), {model.CHECKPOINT_META: json.dumps(info_of())})
    monkeypatch.setattr(model, "MAX_CHECKPOINT_BYTES", path.stat().st_size - 1)
    with pytest.raises(ValueError, match="too large"):
        model.load_checkpoint(str(path))


def test_service_resolves_the_auto_device(tmp_path, net, monkeypatch):
    monkeypatch.setattr(model, "pick_device", {"auto": "cpu"}.__getitem__)
    path = write(tmp_path / "m.safetensors", net.state_dict(), {model.CHECKPOINT_META: json.dumps(info_of())})
    loaded = serve.load_model(str(path), "auto")
    assert loaded.trained and loaded.device == "cpu"
