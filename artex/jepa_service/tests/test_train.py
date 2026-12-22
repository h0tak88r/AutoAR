"""Trainer tests. Reading, capping and splitting the archive need numpy only;
the end to end run needs PyTorch and is skipped without it."""

import json
import math
import os
import re
import stat
from collections import Counter

import numpy as np
import pytest

from jepa_service import train
from jepa_service.features import ACT_DIM, OBS_DIM


def test_malformed_exchange_id_is_skipped(tmp_path, make_transitions):
    records = make_transitions()
    bad = dict(records[0], exchange_id=["not", "hashable"])
    data = tmp_path / "bad"
    write_archive(data, [bad])
    got, files, skipped = train.read_archive(str(data))
    assert files == 1 and skipped == 1 and got == []


def write_archive(directory, transitions, name="transitions-20260101.jsonl", extra=()):
    directory.mkdir(parents=True, exist_ok=True)
    lines = [json.dumps(t) for t in transitions] + list(extra)
    (directory / name).write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_read_archive_skips_bad_lines_and_other_files(tmp_path, make_transitions):
    data = tmp_path / "jepa"
    good = make_transitions(cells=2, steps=3)
    bad_value = json.dumps(dict(good[0], blocked=1))
    bad_obs = json.dumps(dict(good[0], obs=dict(good[0]["obs"], status=True)))
    write_archive(data, good, extra=["{not json", "[]", bad_value, bad_obs, '{"v": NaN}'])
    write_archive(data, good, name="other-20260101.jsonl")
    write_archive(data, good, name="transitions-20260102.jsonl.tmp")
    (data / "transitions-dir.jsonl").mkdir()
    if hasattr(os, "symlink") and os.name != "nt":
        os.symlink(data / "transitions-20260101.jsonl", data / "transitions-20260103.jsonl")
    records, files, skipped = train.read_archive(str(data))
    assert files == 1
    assert len(records) == len(good)
    assert skipped == 5


def test_read_archive_preserves_date_and_numeric_shard_order(tmp_path, make_transitions):
    data = tmp_path / "jepa"
    base = make_transitions(cells=1, steps=4)
    names = [
        "transitions-20260101-10.jsonl",
        "transitions-20260101-2.jsonl",
        "transitions-20260101-1.jsonl",
        "transitions-20260101.jsonl",
        "transitions-20260102.jsonl",
    ]
    for i, name in enumerate(names):
        rec = dict(base[0], exchange_id=f"x{i}")
        write_archive(data, [rec], name=name)
    records, files, skipped = train.read_archive(str(data))
    assert files == 5 and skipped == 0
    assert [r["exchange_id"] for r in records] == ["x3", "x2", "x1", "x0", "x4"]


def test_per_host_cap(make_transitions):
    records = make_transitions(hosts=("big.test",), cells=20, steps=10) + make_transitions(hosts=("small.test",), cells=2)
    capped = train.cap_per_host(records, 50, np.random.default_rng(7))
    per_host = Counter(t["host"] for t in capped)
    assert per_host == {"big.test": 50, "small.test": 12}
    positions = [records.index(t) for t in capped]
    assert positions == sorted(positions)
    again = train.cap_per_host(records, 50, np.random.default_rng(7))
    assert again == capped
    other = train.cap_per_host(records, 50, np.random.default_rng(8))
    assert other != capped


def test_split_is_reproducible_and_by_cell(make_transitions):
    records = make_transitions()
    train_a, val_a = train.split(train.cap_per_host(records, 10**6, np.random.default_rng(3)))
    train_b, val_b = train.split(train.cap_per_host(records, 10**6, np.random.default_rng(3)))
    assert train_a == train_b and val_a == val_b
    assert len(train_a) >= train.MIN_TRAIN and len(val_a) >= train.MIN_VAL
    assert not {train.cell_of(t) for t in train_a} & {train.cell_of(t) for t in val_a}
    assert len(train_a) + len(val_a) == len(records)


def test_chain_links(make_transitions):
    data = train.to_arrays(make_transitions(hosts=("one.test",), cells=3, steps=4))
    assert data["obs"].shape == (12, OBS_DIM) and data["act"].shape == (12, ACT_DIM)
    # Each cell is a chain of 4 transitions, so 3 links in each of the 3 cells.
    assert data["link"].tolist() == [True, True, True, False] * 2 + [True, True, True]


def test_too_few_transitions_exit_2(tmp_path, make_transitions):
    data = tmp_path / "jepa"
    write_archive(data, make_transitions(cells=2, steps=2))
    out = tmp_path / "model.safetensors"
    assert train.main(["--data", str(data), "--out", str(out)]) == 2
    assert not out.exists()
    assert train.main(["--data", str(tmp_path / "missing"), "--out", str(out)]) == 2


def test_auroc():
    assert train.auroc([0.1, 0.2, 0.8, 0.9], [0, 0, 1, 1]) == 1.0
    assert train.auroc([0.9, 0.8, 0.2, 0.1], [0, 0, 1, 1]) == 0.0
    assert train.auroc([0.5, 0.5, 0.5, 0.5], [0, 1, 0, 1]) == 0.5
    assert train.auroc([0.1, 0.4, 0.35, 0.8], [0, 0, 1, 1]) == 0.75
    assert train.auroc([0.1, 0.2], [1, 1]) is None
    assert train.auroc([0.1, 0.2], [0, 0]) is None


def test_ema_schedule():
    assert train.ema_momentum(0, 100) == pytest.approx(train.EMA_START)
    assert train.ema_momentum(100, 100) == pytest.approx(1.0)
    assert train.ema_momentum(30, 100) < train.ema_momentum(60, 100)


def test_end_to_end(tmp_path, make_transitions, capsys, serve_on, wire):
    pytest.importorskip("torch")
    safe_open = pytest.importorskip("safetensors").safe_open
    from jepa_service.model import CHECKPOINT_META, CHECKPOINT_VERSION

    data = tmp_path / "jepa"
    write_archive(data, make_transitions(), extra=["{broken"])
    out = tmp_path / "model.safetensors"
    args = ["--data", str(data), "--out", str(out), "--epochs", "40", "--batch-size", "64", "--seed", "3"]
    assert train.main(args) == 0
    metrics = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert metrics["skipped_lines"] == 1
    assert metrics["min_dim_std"] >= train.COLLAPSE_STD
    if os.name != "nt":
        assert stat.S_IMODE(out.stat().st_mode) == 0o600
    assert not [p for p in tmp_path.iterdir() if p.name.endswith(".tmp")]

    with safe_open(str(out), framework="pt") as f:
        ck = json.loads(f.metadata()[CHECKPOINT_META])
    assert ck["v"] == CHECKPOINT_VERSION and ck["obs_dim"] == OBS_DIM and ck["act_dim"] == ACT_DIM
    assert re.fullmatch(r"ck-\d{8}-[0-9a-f]{8}", ck["model_id"])
    assert ck["model_id"] == metrics["model_id"]
    assert all(ck["calib"][k] > 0 for k in ("shift_p50", "uncertainty_p50", "surprise_p95"))

    call = serve_on(out)
    status, health = call("GET", "/v1/health")
    assert status == 200 and health["trained"] is True and health["model"] == ck["model_id"]
    req = wire("observe_request.json")
    req["items"] = req["items"] * 4
    status, body = call("POST", "/v1/observe", req)
    assert status == 200 and body["trained"] is True and len(body["results"]) == 4
    for r in body["results"]:
        assert all(math.isfinite(v) and v >= 0 for v in r.values())
        assert r["p_block"] <= 1 and r["p_noop"] <= 1
    status, body = call("POST", "/v1/score_batch", wire("score_request.json"))
    assert status == 200 and len(body["scores"]) == 1

    # Resume on the same archive, then reload: the service answers with the new checkpoint.
    assert train.main(args + ["--resume", str(out), "--epochs", "2"]) == 0
    new_id = json.loads(capsys.readouterr().out.strip().splitlines()[-1])["model_id"]
    assert call("POST", "/v1/reload", b"{}") == (200, {"v": 1, "model": new_id, "trained": True})

    # A checkpoint that does not load leaves the previous model in place.
    out.write_bytes(b"not a checkpoint")
    assert call("POST", "/v1/reload", b"") == (500, {"error": "reload_failed"})
    assert call("GET", "/v1/health")[1]["model"] == new_id


def test_auto_device_trains_on_the_one_it_picked(tmp_path, make_transitions, capsys, monkeypatch):
    pytest.importorskip("torch")
    pytest.importorskip("safetensors")
    from jepa_service import model

    data = tmp_path / "jepa"
    write_archive(data, make_transitions())
    out = tmp_path / "model.safetensors"
    args = ["--data", str(data), "--out", str(out), "--epochs", "1", "--batch-size", "64", "--allow-collapsed"]
    assert train._parser().parse_args(args + ["--device", "mps"]).device == "mps"
    # The selection is replaced, not what torch says of the machine: torch reads
    # those functions too, the first time it builds an optimizer.
    monkeypatch.setattr(model, "pick_device", {"auto": "cpu"}.__getitem__)
    assert train.main(args + ["--device", "auto"]) == 0
    assert json.loads(capsys.readouterr().out.strip().splitlines()[-1])["device"] == "cpu"


DIAGNOSTICS = {
    "validation_changed", "val_latent_loss_changed", "identity_latent_loss", "identity_latent_loss_changed",
    "baseline_auroc_block", "baseline_auroc_noop",
    "action_move_latent", "action_move_p_block", "action_move_p_noop",
    "obs_move_latent", "obs_move_p_block", "obs_move_p_noop",
}


def test_identity_baseline(make_transitions):
    torch = pytest.importorskip("torch")
    from jepa_service.model import WorldModel

    torch.manual_seed(0)
    net = WorldModel()
    # A new target encoder is a copy of the online one: move it, as training does.
    with torch.no_grad():
        for p in net.target.parameters():
            p.add_(0.1)
    data = train.to_arrays(make_transitions())
    n, same = len(data["obs"]), len(data["obs"]) // 3
    # The first third changes nothing at all, the rest is counted as a change.
    data["next"][:same] = data["obs"][:same]
    data["noop"][:] = 0
    data["noop"][:same] = 1
    out = train.identity_baseline(net, data, "cpu")
    assert out["validation_changed"] == n - same
    assert out["identity_latent_loss_changed"] > 0.01 and out["val_latent_loss_changed"] > 0
    # "Nothing changes" costs nothing where nothing changed, so its mean is the changed part alone.
    assert out["identity_latent_loss"] == pytest.approx(out["identity_latent_loss_changed"] * (n - same) / n, abs=1e-5)

    # With every transition a change, the model's side is the validation loss of evaluate.
    data["noop"][:] = 0
    out = train.identity_baseline(net, data, "cpu")
    assert out["validation_changed"] == n
    assert out["val_latent_loss_changed"] == pytest.approx(train.evaluate(net, data, "cpu")["val_latent_loss"], rel=1e-5)

    data["noop"][:] = 1
    out = train.identity_baseline(net, data, "cpu")
    assert out["validation_changed"] == 0
    assert out["val_latent_loss_changed"] is None and out["identity_latent_loss_changed"] is None
    assert out["identity_latent_loss"] > 0


def test_linear_probe():
    pytest.importorskip("torch")
    rng = np.random.default_rng(0)

    def part(n):
        obs = rng.normal(size=(n, OBS_DIM)).astype(np.float32)
        act = rng.normal(size=(n, ACT_DIM)).astype(np.float32)
        obs[:, 1] = 0.5  # a constant column
        return {
            "obs": obs, "act": act,
            "blocked": (obs[:, 0] > 0).astype(np.float32),
            "noop": (act[:, 0] > 0).astype(np.float32),
        }

    fit_on, val = part(600), part(300)
    block, noop = train.linear_probe(fit_on, val)
    assert block > 0.95 and noop > 0.95
    assert train.linear_probe(fit_on, val) == (block, noop)

    # A label with a single value on either side has no AUROC.
    fit_on["noop"][:] = 0
    assert train.linear_probe(fit_on, val)[1] is None
    val["blocked"][:] = 1
    assert train.linear_probe(fit_on, val) == (None, None)


def test_action_sensitivity(make_transitions):
    torch = pytest.importorskip("torch")
    from jepa_service.model import WorldModel

    torch.manual_seed(0)
    net = WorldModel()
    data = train.to_arrays(make_transitions())
    seen = train.action_sensitivity(net, data, np.random.default_rng(1), "cpu")
    assert seen == train.action_sensitivity(net, data, np.random.default_rng(1), "cpu")
    assert set(seen) <= DIAGNOSTICS and len(seen) == 6
    assert all(math.isfinite(v) and v > 1e-4 for v in seen.values())

    # A model whose action encoder answers the same for every action.
    with torch.no_grad():
        for p in net.action.net[-1].parameters():
            p.zero_()
    blind = train.action_sensitivity(net, data, np.random.default_rng(1), "cpu")
    assert max(blind["action_move_latent"], blind["action_move_p_block"], blind["action_move_p_noop"]) < 1e-6
    assert min(blind["obs_move_latent"], blind["obs_move_p_block"], blind["obs_move_p_noop"]) > 1e-4


def test_eval_only_measures_a_checkpoint_and_writes_nothing(tmp_path, make_transitions, capsys):
    pytest.importorskip("torch")
    safe_open = pytest.importorskip("safetensors").safe_open
    from jepa_service.model import CHECKPOINT_META

    data = tmp_path / "jepa"
    write_archive(data, make_transitions())
    out = tmp_path / "model.safetensors"
    args = ["--data", str(data), "--seed", "3"]
    assert train.main(args + ["--out", str(out), "--epochs", "40", "--batch-size", "64"]) == 0
    trained = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert DIAGNOSTICS <= set(trained)
    assert 0 < trained["validation_changed"] <= trained["validation"]
    assert all(v is None or math.isfinite(v) for v in trained.values() if not isinstance(v, str))

    # The diagnostics are printed only: the checkpoint holds what it held before them.
    with safe_open(str(out), framework="pt") as f:
        ck = json.loads(f.metadata()[CHECKPOINT_META])
    assert set(ck) == {"v", "model_id", "gated_residual", "obs_dim", "act_dim", "calib", "metrics"}
    assert not DIAGNOSTICS & set(ck["metrics"])

    # The same checkpoint on the same archive and seed reads the same, and nothing is written.
    before = out.read_bytes()
    assert train.main(args + ["--eval-only", str(out)]) == 0
    measured = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert set(measured) == set(trained)
    for key, value in trained.items():
        assert measured[key] == (pytest.approx(value, rel=1e-5) if isinstance(value, float) else value), key
    assert out.read_bytes() == before
    assert sorted(p.name for p in tmp_path.iterdir()) == ["jepa", "model.safetensors"]

    # The training job of the Compose overlay always passes --out: nothing is written there either.
    other = tmp_path / "other.safetensors"
    assert train.main(args + ["--out", str(other), "--eval-only", str(out)]) == 0
    assert not other.exists()

    for bad in ([], ["--eval-only", str(out), "--resume", str(out)]):
        with pytest.raises(SystemExit) as stop:
            train.main(args + bad)
        assert stop.value.code == 2


def test_eval_only_emits_strict_json_when_checkpoint_has_nan(tmp_path, make_transitions, capsys):
    torch = pytest.importorskip("torch")
    from safetensors.torch import save_file

    data = tmp_path / "jepa"
    write_archive(data, make_transitions())
    out = tmp_path / "model.safetensors"
    args = ["--data", str(data), "--seed", "3"]
    assert train.main(args + ["--out", str(out), "--epochs", "2", "--batch-size", "64"]) == 0
    capsys.readouterr()

    # Corrupt one weight with NaN while keeping valid checkpoint metadata.
    from safetensors import safe_open
    with safe_open(str(out), framework="pt") as f:
        meta = dict(f.metadata())
        tensors = {k: f.get_tensor(k) for k in f.keys()}
    first = next(iter(tensors))
    tensors[first] = tensors[first].clone()
    tensors[first].fill_(float("nan"))
    nan_ck = tmp_path / "nan.safetensors"
    save_file(tensors, str(nan_ck), metadata=meta)

    assert train.main(args + ["--eval-only", str(nan_ck)]) == 0
    raw_line = capsys.readouterr().out.strip().splitlines()[-1]
    # Strict RFC 8259 JSON rejects bare NaN/Infinity tokens.
    parsed = json.loads(raw_line, parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))
    assert parsed["val_latent_loss"] is None
    assert parsed["model_id"]



def test_gated_residual_flag_round_trip(tmp_path, make_transitions, capsys, serve_on, wire):
    pytest.importorskip("torch")
    pytest.importorskip("safetensors")
    from safetensors import safe_open
    from jepa_service.model import CHECKPOINT_META

    records = make_transitions()
    data = tmp_path / "jepa"
    write_archive(data, records)
    out = tmp_path / "gated.safetensors"
    args = ["--data", str(data), "--out", str(out), "--epochs", "2", "--batch-size", "64", "--seed", "3",
            "--gated-residual"]
    assert train.main(args) == 0
    trained = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert "val_latent_loss_noop" in trained
    with safe_open(str(out), framework="pt") as f:
        ck = json.loads(f.metadata()[CHECKPOINT_META])
    assert ck["gated_residual"] is True and ck["obs_dim"] == OBS_DIM
    assert "feature_version" not in ck

    assert train.main(["--data", str(data), "--seed", "3", "--eval-only", str(out)]) == 0
    measured = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert measured["val_latent_loss"] == pytest.approx(trained["val_latent_loss"], rel=1e-5)

    call = serve_on(out)
    status, body = call("POST", "/v1/observe", wire("observe_request.json"))
    assert status == 200 and body["trained"] is True and len(body["results"]) == 1

    resumed = tmp_path / "gated-resumed.safetensors"
    assert train.main(["--data", str(data), "--resume", str(out), "--out", str(resumed),
                       "--epochs", "1", "--batch-size", "64", "--seed", "3"]) == 0
    capsys.readouterr()
    with safe_open(str(resumed), framework="pt") as f:
        rc = json.loads(f.metadata()[CHECKPOINT_META])
    assert rc["v"] == 3 and rc["gated_residual"] is True


def test_eval_all_uses_every_record_and_probe_data(tmp_path, make_transitions, capsys):
    pytest.importorskip("torch")
    records = make_transitions()
    data = tmp_path / "jepa"
    write_archive(data, records)
    out = tmp_path / "model.safetensors"
    args = ["--data", str(data), "--seed", "3"]
    assert train.main(args + ["--out", str(out), "--epochs", "2", "--batch-size", "64"]) == 0
    capsys.readouterr()
    assert train.main(args + ["--eval-only", str(out), "--eval-all", "--probe-data", str(data)]) == 0
    measured = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert measured["validation"] == len(records)
    assert measured["val_latent_loss"] is not None
    assert measured["baseline_in_sample"] is True
    probe_dir = tmp_path / "probe"
    probe_records = [dict(rec, task_id=rec.get("task_id", 0) + 1000) for rec in records]
    write_archive(probe_dir, probe_records)
    assert train.main(args + ["--eval-only", str(out), "--eval-all", "--probe-data", str(probe_dir)]) == 0
    measured = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert measured["baseline_in_sample"] is False
    assert train.main(args + ["--eval-only", str(out), "--eval-all"]) == 0
    measured = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert measured["baseline_in_sample"] is True
    with pytest.raises(SystemExit) as stop:
        train.main(args + ["--eval-all", "--out", str(out)])
    assert stop.value.code == 2
