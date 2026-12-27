# World model sidecar (artex-jepa)

`artex-jepa` is an optional control-plane sidecar that holds a small predictive "world model" (a JEPA-style network in PyTorch). For a task, the panel sends it secret-free canonical descriptions of the HTTP exchanges its recording proxy captured, and receives numbers back: how surprising an answer was, how uncertain the model was, how likely a request is to change nothing or to be refused. It is a scorer only.

This is an optional service, and it is off by default. Without it ARTEX runs exactly as before: with `ARTEX_JEPA_MODE` unset or `off` the panel never calls the service.

**The model starts untrained.** Without a checkpoint the service answers "untrained" with neutral zeros and the panel acts on nothing. A fresh install does nothing useful until transitions have been recorded and a model has been trained on them (see [Collecting data and training](#collecting-data-and-training)), or until a published checkpoint has been downloaded (see [Starting from published weights](#starting-from-published-weights)).

## Trust boundaries

- **Beside the panel only.** The service runs next to the panel, never inside a worker or a sandbox container. Only the panel talks to it. It must not be reachable from `runner-net`, `egress-net`, `capture-net` or any `artex-task-*` network, and it needs no outbound network access at all. Downloading published weights is a separate one-off command, in a container or pod of its own: the service never runs it and stays without egress.
- **A checkpoint is data, never code.** Checkpoints are [safetensors](https://github.com/huggingface/safetensors) files. Neither the service nor the trainer unpickles anything, so loading weights someone else published cannot run code (see [Checkpoints](#checkpoints)).
- **Bearer token on every route.** Every request carries `Authorization: Bearer <token>`. The panel and the service are given the same secret as `ARTEX_JEPA_TOKEN`, and the service compares it in constant time on every route, health included. The panel removes the token from the environment of every child process and never logs it or returns it from the API.
- **No secrets reach the model.** The model never sees a URL, a header value, a cookie, a token, a password or body text: only structural hashes, bucketed sizes, enums and numbers.
- **It decides nothing.** It never names a host, never widens a task's scope, never approves an interception rule, and nothing it returns is stored as a fact.
- **What it can cause, in `active` mode only:**
  - an advisory hint node in the task's exploration graph, anchored to an existing in-scope asset, with origin `jepa` and `source: "jepa_world_model"`. Its text is built from typed values only: the asset id, an opaque actor label, the id of the archived exchange, a reason code and two scores. `prove_goal` refuses a hint as evidence.
  - holding back, once, a `WebFetch` call it is confident would change nothing or be refused. `RawHTTP` and `RaceHTTP` are never held before they run: their value is a framing or concurrency differential that the model's `Action` features cannot judge; their exchanges are still scored after the fact by `Observe`. Shell commands are never parsed or held. The worker is told so, and the same call repeated is let through: the model can never forbid a request. The hold is the last step of the guard, after the Target Gate and the interception rules: it only applies to a call that would otherwise run, never to one a rule, the judge or an operator decided, and it shows in the task's guard audit as a block with the advisory text.
  - moving the ready work on the host of a surprise forward (see [Limits](#limits)).
- **Fail-open.** A call to the service has a short deadline (default 200 ms). A circuit breaker opens after three consecutive real call failures for 5 seconds, then lets one probe through; a successful call clears the consecutive-failure count. A dead or slow service never blocks or pauses a task; client failures and timeouts are counted in the status instead of silently dropped, and observation batches skipped while the breaker is open are reported separately (`observe_breaker_skips` / `observe_breaker_dropped`).

## Modes

| `ARTEX_JEPA_MODE` | What happens |
|---|---|
| `off` (default) | The service is never called. |
| `shadow` | Every recorded exchange of a task is sent to the service after the fact, the predictions are compared with what happened, and the calibration is stored per task. Nothing acts on the result: no hint, no held call, no planner wake. What would have been a hint is still listed as a surprise. |
| `active` | As `shadow`, and in addition verified surprises become advisory hints and move the ready work on their host forward, and confident predictions can hold a `WebFetch` call back once. |

An invalid value is a startup error.

**Start with `shadow` and `ARTEX_JEPA_RECORD=true`.** This is the recommended first mode: the panel records the archive a model is trained on, compares every prediction with what happened, and nothing acts on the result. The Helm chart keeps recording by default when the sidecar is enabled; with Compose, set `ARTEX_JEPA_RECORD=true` explicitly because the overlay now defaults recording to `false`. Switch to `active` only once a model is trained and the calibration of a few tasks reads well (see [Status](#status)).

`active` changes nothing while the model is untrained. As long as the service answers "untrained" (no checkpoint, or one it could not load), the panel raises no hint and holds no call, in `active` exactly as in `shadow`: it only counts the exchanges it saw.

## Enabling it (Docker Compose)

1. Generate a token in a shell:

   ```bash
   openssl rand -hex 32
   ```

   and paste what it prints into `.env`, as plain text (at least 16 characters):

   ```bash
   ARTEX_JEPA_TOKEN=<the 64 hexadecimal characters it printed>
   ```

   Compose runs no command it finds in `.env`: a line such as `ARTEX_JEPA_TOKEN=$(openssl rand -hex 32)` would make those very characters the token, the same on every installation. The panel and the service refuse to start with a token that holds `$(` or `${`.

2. Start the overlay:

   ```bash
   docker compose -f docker-compose.yml -f docker-compose.jepa.yml up -d --build
   ```

`Dockerfile.jepa` installs the Python dependencies from `jepa_service/requirements.lock` with `pip install --require-hashes --only-binary :all:`: every file is checked against a pinned hash and nothing is compiled. That file is the export of `jepa_service/uv.lock`, in which PyTorch is the CPU build on Linux. [jepa_service/README.md](../jepa_service/README.md#dependencies-and-locks) says how to change a dependency.

The overlay builds that image as `artex-jepa:local`, the way `docker-compose.yml` builds its own. Releases also publish it as `ghcr.io/baarai/artex-jepa`, starting with the first release that has the sidecar, with the tags of the panel image. To pull it instead of building, set `ARTEX_JEPA_IMAGE` in `.env` and start without `--build`, for example on the released images:

```bash
# .env: ARTEX_JEPA_IMAGE=ghcr.io/baarai/artex-jepa:<tag>
docker compose -f docker-compose.ghcr.yml -f docker-compose.jepa.yml up -d
```

Use the tag of the panel image (`ARTEX_IMAGE_TAG`): the two come from the same commit. The variable also names the image of the one-off jobs below. With `--build`, Compose builds `Dockerfile.jepa` under the name the variable gives instead of pulling it.

The overlay starts the `jepa` service on a dedicated `jepa-internal` network marked `internal: true`, which the panel also joins. Its bridge is isolated like the bridge of a task ([SANDBOX.md](SANDBOX.md)): the IPv4 and IPv6 gateway modes are `isolated` and the bridge gets no IPv4 address, so on that network the service reaches the panel and nothing else, the Docker host included. Like the task bridges, this needs Docker Engine 28 or later. The service publishes no host port and is attached to no other network. It runs as uid 10002 with `read_only: true`, a bounded `tmpfs` for `/tmp`, `cap_drop: [ALL]`, `no-new-privileges:true`, `pids_limit: 256`, `mem_limit: 2g` and `cpus: 1.0`, and mounts the checkpoint volume `jepa-model` read-only at `/data/jepa`.

The overlay sets the panel's `ARTEX_JEPA_URL=http://jepa:8790`, passes `ARTEX_JEPA_TOKEN` (Compose stops with an error when it is unset), and defaults `ARTEX_JEPA_MODE` to `shadow` and `ARTEX_JEPA_RECORD` to `false`. A value in `.env` wins. Set `ARTEX_JEPA_RECORD=true` explicitly to keep the archive for the first tasks (see [Modes](#modes)).

## Configuration

### Panel

| Variable | Meaning |
|---|---|
| `ARTEX_JEPA_MODE` | `off` (default), `shadow` or `active` (see [Modes](#modes)). Any other value is a startup error. |
| `ARTEX_JEPA_URL` | `http://host:port`, `https://host:port` or `unix:///absolute/path/to/socket`. No credentials, path or query. Required when the mode is not `off`. |
| `ARTEX_JEPA_TOKEN` | The shared secret. Required when the mode is not `off`. A value that holds `$(` or `${` is a startup error: it is a command or a variable that nothing expanded. Removed from the environment of every child process, never logged or returned by the API. |
| `ARTEX_JEPA_RECORD` | `true` or `false` (default `false`). Keep the archive of transitions the trainer reads. Works in every mode; with `ARTEX_JEPA_MODE=off` it records only when set explicitly to `true`. |
| `ARTEX_JEPA_TIMEOUT` | Deadline of one call, a Go duration from `1ms` to `1s` (default `200ms`). |
| `ARTEX_JEPA_TAU_SURPRISE` | Surprise from which a signal counts (default `1`). |
| `ARTEX_JEPA_TAU_UNCERTAIN` | Highest uncertainty at which a surprise still counts (default `0.5`). |

A surprise counts from `ARTEX_JEPA_TAU_SURPRISE` up, and only when the model's uncertainty was at most `ARTEX_JEPA_TAU_UNCERTAIN`. The service scales both scores so that an uncertainty of 1 is the usual uncertainty, and a surprise of 1 is where the most surprising twentieth of the validation transitions starts.

### Service

| Variable | Meaning |
|---|---|
| `ARTEX_JEPA_TOKEN` | Required, at least 16 characters, without `$(` or `${`. The same value as the panel's. |
| `ARTEX_JEPA_ADDR` | TCP address to listen on (default `127.0.0.1:8790`). The image sets `0.0.0.0:8790`. |
| `ARTEX_JEPA_UDS` | Optional Unix socket path, used instead of TCP. |
| `ARTEX_JEPA_CHECKPOINT` | Checkpoint to load (default `/data/jepa/model.safetensors`). |
| `ARTEX_JEPA_DEVICE` | PyTorch device: `cpu` (default), `cuda`, `mps` or `auto` (`cuda`, else `mps`, else `cpu`). The image holds the CPU build of PyTorch. |

The service runs as `python -m jepa_service.serve` and listens on TCP port 8790.

## Collecting data and training

**Record.** With `ARTEX_JEPA_RECORD=true` the panel appends one line per recorded exchange of a task to `<data dir>/jepa/transitions-YYYYMMDD.jsonl` (`./data/jepa/` with Compose). The directory has mode 0700 and the files 0600. When a shard reaches 256 MiB the writer rotates to `transitions-YYYYMMDD-1.jsonl`, then `-2`, and so on, without truncating or deleting earlier shards. On Linux and macOS the directory and every file the panel appends to must also belong to the uid the panel runs as, and such a file must have a single name: a hard link would send the same lines to a file elsewhere. A bounded queue writes them: under pressure it drops lines and counts them rather than slow the proxy down. This archive is what the trainer reads, and recording is how training data is collected before any model exists: it works in every mode, `off` included. To record without calling the service, keep the overlay and set `ARTEX_JEPA_MODE=off` and `ARTEX_JEPA_RECORD=true` in `.env`; with the mode off, recording stays off unless that explicit opt-in is set.

Traffic capture must be on, otherwise there is nothing to record (see [Limits](#limits)). A line holds the shapes the model is trained on, plus the host name and the task id, which the trainer uses to balance hosts and to tell cells apart. It holds no URL path, header value, cookie or body, but it does say which hosts a task talked to: treat the directory as engagement data. The workspace file manager does not list it. If the panel cannot create the directory or narrow it to 0700, or finds it owned by another uid, as on a restored or reused volume, it leaves it as it is, logs the reason, starts anyway and records nothing. A file of the day that another uid owns, or that has a second name, is not appended to: its lines are dropped and counted (`transitions_dropped` in the status) until the file is put right.

**Train.** Training is a one-off job:

```bash
docker compose -f docker-compose.yml -f docker-compose.jepa.yml run --rm jepa-train
```

It runs `python -m jepa_service.train --data /archive --out /data/jepa/model.safetensors` from the same image. The job sees only the archive directory (`./data/jepa`, read-only) and the `jepa-model` checkpoint volume, and has no network (`network_mode: none`). The panel writes the archive as root, readable by its owner only, so the job runs as uid 0, with every capability dropped: it reads what root owns and nothing else. The trainer writes the checkpoint with mode 0600; the job runs in the group of the service (10002) and ends with `chmod 0640`, which is how the service, uid 10002, reads it. Build the image first (`up --build`), unless `ARTEX_JEPA_IMAGE` names a released one. Arguments after the service name go to the trainer. To continue from the current model:

```bash
docker compose -f docker-compose.yml -f docker-compose.jepa.yml run --rm jepa-train --resume /data/jepa/model.safetensors
```

On an SELinux host that uses `docker-compose.selinux.yml`, the data directory carries a label private to the panel container, and the training job cannot read the archive.

**Reload.** The service loads the checkpoint at start. After training, either restart it:

```bash
docker compose -f docker-compose.yml -f docker-compose.jepa.yml restart jepa
```

or ask it to load the new checkpoint with `POST /v1/reload` and the bearer token, from the panel container (the only one that reaches it):

```bash
docker compose -f docker-compose.yml -f docker-compose.jepa.yml exec artex \
  sh -c 'curl -fsS -X POST -H "Authorization: Bearer $ARTEX_JEPA_TOKEN" http://jepa:8790/v1/reload'
```

## Checkpoints

A checkpoint is one safetensors file: the tensors of the model, and one metadata entry, `artex_jepa`, a small JSON text with the format version, the model id, the two input sizes, the calibration constants and the training diagnostics. The trainer writes that format and the service reads only that format. There is no `torch.load`, no `torch.save` and no pickle anywhere in the package, and no fallback to them: a file in any other format, a pickle or an older PyTorch archive included, is refused without being interpreted. The version, the sizes, the model id and the calibration constants are checked, the tensors must be exactly those of the model, and a file over 512 MiB is not opened.

When a checkpoint is refused, the service starts anyway and answers "untrained", and `POST /v1/reload` keeps the model that was loaded.

A checkpoint cannot run code, but it is still a model someone else trained. Run it in `shadow` and read the calibration before `active`, as for a model of your own.

## Starting from published weights

A published checkpoint, for example a release asset of the project, saves the first training run. It is downloaded by a one-off command, never by the service:

```bash
docker compose -f docker-compose.yml -f docker-compose.jepa.yml run --rm jepa-fetch \
  --url <https URL of the checkpoint> --sha256 <its SHA-256, 64 hexadecimal characters>
```

Take the SHA-256 from where the checkpoint is published, not from the same download. Build the image first (`up --build`), unless `ARTEX_JEPA_IMAGE` names a released one, and afterwards restart `jepa` or call `/v1/reload` as after training (see [Reload](#collecting-data-and-training)).

`jepa-fetch` runs `python -m jepa_service.fetch_weights --out /data/jepa/model.safetensors` with the arguments given after the service name:

- **A container of its own.** It is the only container of the overlay with outbound access, on a network (`jepa-fetch`) that neither the scoring service nor the panel joins. It runs as uid 10002 with a read-only root filesystem and every capability dropped, mounts only the checkpoint volume, and ends when the file is installed. The `jepa` service keeps no route out.
- **HTTPS only.** The URL and every redirect must be `https://`, without credentials in the URL. The command has no handler for any other scheme. It follows at most 5 redirects.
- **Bounded.** At most 512 MiB, checked on the announced size and on the bytes received. 30 seconds without a byte, or 15 minutes in all, end the download.
- **Verified before it exists.** The bytes go to a temporary file beside the checkpoint. Only when their SHA-256 equals `--sha256` is that file given mode 0640 and renamed to the checkpoint. On any failure nothing is installed and the command ends with code 1.
- **It never replaces your model.** A checkpoint that is already there is kept and the command ends with code 0 (so does a second run with the same digest, which downloads nothing). Add `--force` to replace a different checkpoint.

The command says what it did on one line and never prints the URL.

## Kubernetes (Helm)

Set `jepa.enabled: true`. The chart then needs:

- `ARTEX_JEPA_TOKEN` in the Secret named by `existingSecret` (at least 16 characters, without `$(` or `${`). The chart never takes the token as a value.
- `images.jepa`: releases publish the image as `ghcr.io/baarai/artex-jepa`, starting with the first release that has the sidecar, and `images.tag` applies to it. For an older tag, or your own build of `Dockerfile.jepa`, set its repository with a tag or digest.
- `persistence.jepa`: the checkpoint claim (`existingClaim`, or `size` and `storageClass` for a new one, 1Gi by default), mounted read-only at `/data/jepa`.

The chart adds a Deployment and a ClusterIP Service `<release>-jepa` on port 8790, scheduled on the panel's node, running as uid 10002 with a read-only root filesystem and every capability dropped. The panel gets `ARTEX_JEPA_MODE` (`jepa.mode`, `shadow` by default, or `active`), `ARTEX_JEPA_URL`, `ARTEX_JEPA_TOKEN` and `ARTEX_JEPA_RECORD` (`jepa.record`, `true` by default). `ARTEX_JEPA_TIMEOUT` and the two thresholds can be set in `panel.env`; the schema refuses there the names the chart sets. With `networkPolicy.enabled` (the default) a NetworkPolicy lets only the panel pods reach the sidecar on 8790 and gives it no egress, and the panel's egress rules gain exactly that one destination. With `networkPolicy.enabled: false` the sidecar, like the panel and the database, is not network-restricted.

**Published weights.** Set both `jepa.weights.url` and `jepa.weights.sha256` (both empty by default; the chart refuses one without the other, and any URL that is not `https://`). The chart then adds:

- a one-off Job, `<release>-jepa-fetch-<digest>`, that runs the same command as `jepa-fetch` above, as uid 10002, on the panel's node, with the checkpoint claim mounted read-write. Its name carries a digest of its pod: other weights, or another image, make a new Job on the next `helm upgrade`.
- with `networkPolicy.enabled`, a NetworkPolicy for the pods of that Job only: nothing in, and out only cluster DNS and TCP 443 on public addresses. Its address blocks are stricter than the panel's, which leave the private ranges outside the cluster open. Besides the metadata endpoints and the cluster and API server addresses, they except every range a task's egress proxy is kept away from: the private, shared, loopback, link-local, multicast and reserved IPv4 ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16` among them) and `sandbox.proxyDeniedCIDRs`, the NAT64 form of each, and in IPv6 the loopback, link-local and unique local addresses (`fc00::/7`) and the whole local-use NAT64 prefix (`64:ff9b:1::/48`). A checkpoint served from a private address is therefore out of reach of the Job, and so is an IPv4-only host on a cluster whose NAT64 uses the local-use prefix: copy the file onto the claim yourself. A URL on another port is not reachable.
- an init container on the sidecar that waits for the checkpoint file, so that the service starts with the weights loaded. It downloads nothing.

The download is not an init container of the sidecar on purpose: a NetworkPolicy applies to a whole pod, so that would have opened the internet to the scoring service as well. The sidecar's own policy is the same with or without weights: only the panel in, nothing out.

The pod of the Job has one container and ends with the command. It runs on the panel's node, like the sidecar, so a ReadWriteOnce checkpoint claim serves both: the two pods mount it together on that node, and the Job does not have to release it first. A `ReadWriteOncePod` claim given as `persistence.jepa.existingClaim` does not fit `jepa.weights`, since the two pods cannot hold it at once.

While the Job has not installed the file, the sidecar pod stays in `Init` and the panel treats it as down, which never blocks a task. `helm install --wait` waits for the download too. If the Job fails (`kubectl logs job/<name>` gives the reason on one line), correct the values, or empty them to start untrained. A checkpoint that is already on the claim is kept, so setting `jepa.weights` on a release that has a trained model changes nothing. The URL shows in the Job: do not use a signed or secret URL.

The chart does not run the trainer. Run it as a one-off pod on the panel's node, with no network, that mounts the panel's data claim read-only with `subPath: jepa` and the checkpoint claim read-write, and runs as uid 0 and gid 10002 with every capability dropped (the archive belongs to root), ending with `chmod 0640` on the checkpoint as the Compose job does. Then restart the sidecar (`kubectl rollout restart deploy/<release>-jepa`).

## Status

Two read-only endpoints, both needing an authenticated session:

- `GET /api/jepa/status`: the global state of the integration.
- `GET /api/tasks/{id}/jepa`: one task's counters, calibration and last surprises.

Migration `0039_jepa_world_model.sql` adds two small per-task tables: counters and calibration, and the surprise ledger. They are deleted with their task.

The counters and the calibration are gathered in memory and added to their table in batches. A batch the database refuses (a timeout, for instance) is not lost: the panel keeps it, adds what the task gathers meanwhile, and writes it again, 30 seconds later at the earliest or when the task's status is read. Counts are lost only when the panel stops before a write succeeds. One write can count twice: one that the database applied but answered too late.

## Limits

- **Traffic capture must be on.** The model sees only what the recording proxy captured (the existing traffic capture setting), and only exchanges attributed to a task, which means sandbox traffic.
- **Only `WebFetch` is held before execution.** The pre-execution hold covers `WebFetch` calls. `RawHTTP` and `RaceHTTP` are never blocked before they run: a race or framing differential is made of requests that are individually sequential no-ops or differ in bytes the model's `Action` cannot see, so their exchanges are scored only after the fact by `Observe`. Commands a worker runs in a shell (`Bash`) are not parsed and are never held. A call is scored only when its host already resolved to an in-scope asset of the task from recorded traffic of the last few minutes: no lookup is made on the call path. A task has at most 32 calls held back per run of the panel (the count is kept in memory, for the 32 most recently active tasks); past that, its calls are no longer put to the model.
- **No reordering.** A worker sends one call at a time, so there is no set of candidate calls to rank. The hold gate is calibrated on the model probabilities: a call is held once when `Uncertainty <= ARTEX_JEPA_TAU_UNCERTAIN` and (`PNoop >= 0.95`, or `PBlock >= 0.90` and above `PNoop`). On the 50,603-transition replay the no-op branch held 17,842 transitions with 205 false positives (98.85% precision). The `p_block` head stayed at or below 0.0104 on that checkpoint, so predicted-block holds stay dormant there.
- **No encoding feature.** An action is described by its method, content type class, where the parameters are, a payload family, a parameter count, a size bucket and an auth tier. There is deliberately no feature for the encoding: the refusal probability is used only to hold a call back or to inform, never to search for a variant of a request that gets past a filter.
- **Little influence on the order of work.** Only in `active` mode, a recorded surprise moves the ready intents and coverage cells of its host forward, as one bounded sign among others (`ARTEX_PUCT_SCHEDULER`, see [OPS.md](OPS.md)). It never adds or removes work. In `off` and `shadow` mode the order does not read the surprises.
- **Signals are rate limited.** Per route and actor (2 minutes of quiet time, at most 3), per actor on an asset (20 seconds, at most 8) and per task (at most 20). An answer with no comparable structure, or a route that changes structure at every answer, raises nothing.

## Turning it off

Set `ARTEX_JEPA_MODE=off` (or leave it unset) and the panel never calls the service; `ARTEX_JEPA_RECORD=false` (the default) stops the archive. To remove the sidecar, run the base compose file without `docker-compose.jepa.yml` (`docker compose up -d --remove-orphans` also removes the `jepa` container), or set `jepa.enabled: false` in Helm. The `jepa-model` volume, the checkpoint claim (kept on uninstall) and `./data/jepa` stay until you delete them.
