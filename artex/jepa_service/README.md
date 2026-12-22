# artex-jepa

An optional sidecar of the ARTEX panel: a small predictive world model
(JEPA style, PyTorch) that scores what a target web application will answer
to a request. The Go panel (package `jepa`) sends it canonical descriptions
of HTTP exchanges and reads numbers back.

What it is not:

- It is a scorer only. It answers with numbers, never with text.
- It never sees a URL, a header value, a body or a credential: the panel
  sends shapes, hashes and fixed words only.
- The service opens no outbound connection of any kind. Downloading
  published weights is a separate one-off command (`fetch_weights`) that the
  service never runs.

**The model starts untrained and is useless until it has been trained on
transitions the panel recorded, or given published weights.** Without a
checkpoint, or without PyTorch,
the service answers `"model":"untrained"`, `"trained":false` and all zeros,
and the panel does not act on it.

## Layout

- `src/jepa_service/features.py`: validation and featurizer (numpy only).
- `src/jepa_service/model.py`: the model (PyTorch).
- `src/jepa_service/train.py`: offline trainer.
- `src/jepa_service/serve.py`: HTTP service, inference only.
- `src/jepa_service/fetch_weights.py`: one-off download of a published
  checkpoint (standard library only).

The wire contract (version 1) is pinned by the fixtures in
`../jepa/testdata/wire/`, which the Go client tests and these tests share.

## Environment of the service

| Variable | Default | Meaning |
| --- | --- | --- |
| `ARTEX_JEPA_TOKEN` | (required) | Bearer token, at least 16 characters. The service refuses to start (exit code 2) without it, or with one that holds `$(` or `${`: a command or a variable that nothing expanded. |
| `ARTEX_JEPA_ADDR` | `127.0.0.1:8790` | TCP `host:port` to listen on. |
| `ARTEX_JEPA_UDS` | unset | Unix socket path; when set it is used instead of TCP. A stale socket at that path is replaced, any other file is refused. The socket is created with mode 0600. |
| `ARTEX_JEPA_CHECKPOINT` | `/data/jepa/model.safetensors` | Checkpoint to load at start and on reload. |
| `ARTEX_JEPA_DEVICE` | `cpu` | Torch device: `cpu`, `cuda`, `mps` (Apple Silicon) or `auto`, which is `cuda`, else `mps`, else `cpu`. The log names the device with the model it serves. With a device the machine does not have, the checkpoint does not load and the service stays untrained. |

Every route, `/v1/health` included, requires `Authorization: Bearer <token>`.

## Train

The panel, with recording on, appends one file a day to
`<data dir>/jepa/transitions-YYYYMMDD.jsonl`, private to the panel user. Run
the trainer as that user (or on a private copy of the directory):

```
python -m jepa_service.train --data <data dir>/jepa --out <data dir>/jepa/model.safetensors
```

Options: `--resume PATH`, `--epochs N` (30), `--batch-size N` (256),
`--lr F` (0.001), `--seed N` (0), `--per-host-cap N` (20000),
`--device auto|cpu|cuda|mps` (`cpu`), `--allow-collapsed`,
`--eval-only CHECKPOINT`.

- Only regular files named `transitions-*.jsonl` directly in `--data` are
  read; links are not followed. Lines that do not parse or validate are
  skipped and counted.
- At most `--per-host-cap` transitions are kept per host (reservoir
  sampling), so one large target cannot dominate.
- About one cell in ten, a cell being (task, asset, actor, endpoint), is held
  out for validation by a stable hash. With too few transitions for that
  split the trainer exits with code 2.
- At the end it prints one JSON line of diagnostics: `min_dim_std`,
  `val_latent_loss`, `auroc_block`, `auroc_noop` (null when a class is
  absent) and the calibration constants.
- The same line holds what the model has to beat, and whether it reads the
  action. None of it is stored in the checkpoint.
  - `identity_latent_loss` is the validation loss of predicting that nothing
    changes (the target latent of the observation as the prediction), to
    read beside `val_latent_loss`. `val_latent_loss_changed` and
    `identity_latent_loss_changed` are the two losses over the
    `validation_changed` transitions whose `noop` label is false (where the
    response status, skeleton or header fingerprint changed; on `noop` true
    transitions the response looks unchanged under that predicate, so
    "nothing changes" is a strong baseline).
  - `baseline_auroc_block` and `baseline_auroc_noop` are those of a logistic
    regression on the raw observation and action features, fitted on the
    training split, to read beside `auroc_block` and `auroc_noop`.
  - `action_move_latent`, `action_move_p_block` and `action_move_p_noop` say
    how far the predicted latent and the two probabilities move when a
    validation transition keeps its observation and is given the action of
    another one; `obs_move_*` is the same with the action kept and the
    observation replaced. The latent ones are in the unit of `shift_p50`. An
    action movement close to zero beside the observation one is a model that
    predicts from the observation alone.
- `--eval-only CHECKPOINT` prints that line for an existing checkpoint
  without training and writes nothing; `--out` is then not needed, and is
  ignored when given. It uses the validation split of `--data`, the same
  cells as a training run on that archive with the same `--seed` and
  `--per-host-cap`, and fits the logistic regression on the rest of it.
- Collapse guard: when `min_dim_std`, the smallest per-dimension standard
  deviation of the validation latents, is below 0.01 the trainer exits with
  code 3 and writes no checkpoint, unless `--allow-collapsed` is given.
- The checkpoint is written atomically with mode 0600. A service that runs
  as another user than the trainer cannot read it as written: the
  `jepa-train` job of `docker-compose.jepa.yml` runs in the group of the
  service and ends with `chmod 0640`.
- `--device mps` trains on the GPU of an Apple Silicon Mac and `cuda` on an
  NVIDIA GPU. `auto` takes `cuda` when it is available, else `mps`, else
  `cpu`, and the JSON line names the device used. A checkpoint does not
  depend on the device it was trained on: the service loads it on its own.
  `mps` needs a run on macOS itself: a container on a Mac is Linux, where
  that device does not exist, and the image holds the CPU build of PyTorch.

## Checkpoints

A checkpoint is one safetensors file: the tensors of the model plus one
metadata entry, `artex_jepa`, a JSON text with the format version (2), the
model id, the two input sizes, the calibration constants and the training
diagnostics.

Nothing here unpickles: there is no `torch.load`, no `torch.save` and no
pickle import in the package, and `tests/test_no_pickle.py` keeps it so. A
file in any other format, a pickle or a PyTorch archive included, is refused
without being interpreted. The loader also checks the version, the sizes,
the model id and the calibration constants, refuses tensors that are not
exactly those of the model, and does not open a file over 512 MiB. People
load weights they did not train: a checkpoint must stay data.

## Published weights

```
python -m jepa_service.fetch_weights --url URL --sha256 HEX --out PATH [--force]
```

Downloads a published checkpoint and installs it at `PATH` once its SHA-256
is `HEX`. The service never calls it: run it as its own short-lived process
(the `jepa-fetch` service of `docker-compose.jepa.yml`, the Job of
`jepa.weights` in the Helm chart).

- `https://` only, for the URL and every redirect (at most 5), without
  credentials in the URL. The command has no handler for another scheme.
- At most 512 MiB, checked on the announced size and on the bytes received;
  30 seconds without a byte or 15 minutes in all end it.
- The bytes go to a temporary file beside `PATH`, created with mode 0600
  before any connection. Only when the digest matches is it given mode 0640
  and renamed to `PATH`. Otherwise nothing is installed. What a killed run
  left there is removed by the next one.
- A file that is already at `PATH` is kept: with the same digest nothing is
  downloaded, with another one `--force` is needed to replace it.
- Exit code 0 when the checkpoint is installed, already there or kept, 1 on a
  refusal or a failed download, 2 on a usage error. The one line it prints
  never holds the URL.

Online learning is running the trainer again with `--resume` on the grown
archive, then calling `/v1/reload`. There is nothing else to it.

## Serve

```
ARTEX_JEPA_TOKEN=... python -m jepa_service.serve
```

Routes: `GET /v1/health`, `POST /v1/score_batch`, `POST /v1/observe`,
`POST /v1/reload`. At most 32 items a call and 4 MiB a body;
`Content-Length` is required on POST.

Reload after training:

```
curl -s -X POST -H "Authorization: Bearer $ARTEX_JEPA_TOKEN" -d '{}' http://127.0.0.1:8790/v1/reload
```

If the new checkpoint does not load, the previous model stays in place and
the answer is 500 `{"error":"reload_failed"}`.

The log has one line per request with method, path and status, never the
token, a header or a body.

## What the numbers mean

- `p_block`: probability that the target refuses the request (rate limit,
  filter, unavailable).
- `p_noop`: probability that nothing changes.
- `shift`: how far the predicted next state is from the current one, divided
  by the median of the validation transitions. 1 is the usual shift.
- `uncertainty`: disagreement of the four ensemble heads, divided by its
  validation median. 1 is the usual uncertainty; much more means the model
  has not seen anything like this pair.
- `surprise` (observe only): how far the real next state was from the
  prediction, divided by the 95th percentile on validation. 1 or more is the
  most surprising twentieth.

All are non-negative, bounded by 1e6, never NaN or infinite. An untrained
service answers zeros.

## Dependencies and locks

The project is managed with `uv` (`pyproject.toml`). Runtime needs `numpy`;
the extra `model` adds `torch` and `safetensors`; the `dev` group adds
`pytest`.

Two lock files are committed:

- `uv.lock`, for every platform. On Linux, and only there, `torch` comes from
  the CPU index of PyTorch (`sys_platform == 'linux'` in `pyproject.toml`):
  the default Linux wheel bundles the CUDA libraries, several gigabytes the
  CPU-only service never uses. Other platforms keep the wheel of the package
  index, so `uv sync --extra model` on an Apple Silicon Mac installs the
  build with Metal (MPS) support.
- `requirements.lock`, the hash-pinned export of `uv.lock` that
  `Dockerfile.jepa` installs with `pip install --require-hashes`.

After a change to `pyproject.toml`, with network access, write both again
with the version of `uv` the CI job pins (`UV_VERSION` in
`.github/workflows/ci.yml`):

```
uv lock
uv export --frozen --no-dev --extra model --no-emit-project --no-header --format requirements-txt -o requirements.lock
```

The `jepa` job of the CI fails when either file does not match.

## Tests

```
uv sync --extra model
uv run pytest
```

or, with an interpreter that already has the dependencies:

```
PYTHONDONTWRITEBYTECODE=1 python -m pytest -p no:cacheprovider
```

The tests that need PyTorch (`test_model.py`, `test_checkpoint.py`, the two
training runs of `test_train.py`) are skipped without it.
