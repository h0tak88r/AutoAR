# Ghidra static binary analysis

ARTEX can analyze native binaries with a self-hosted Ghidra sidecar: the agent uploads an artifact from its run directory, waits for `analyzeHeadless` to finish, then decompiles functions, reads strings and imports, and ranks the attack surface. The sidecar analyzes the file; it never executes it.

This is an optional service. Without it ARTEX runs exactly as before: the `ghidra_*` tools stay in the catalog but no agent is given them, and the `ghidra` skill tells the agent to continue with the tools it has.

## Relation to REA

Ghidra and REA overlap on native binaries and differ in scope elsewhere. Both
are optional.

| Target | Use |
| --- | --- |
| Native binary (ELF, PE, Mach-O, `.so`/`.dll`, firmware, native libs inside an APK/IPA) | Ghidra (`ghidra_*` sidecar tools), or REA with its Ghidra provider |
| Web/JavaScript, Android app (APK), iOS app (IPA), HarmonyOS app (HAP), packaged desktop/Electron, WASM, JS bundles | REA (`rea` MCP server, `skills/rea`, `docs/MCP-CONTAINERS.md`) |

Ghidra only analyzes a file uploaded to its sidecar. The REA flow described
here is read-only. With the host setup REA reads the shared data mount; the
container image in `docs/MCP-CONTAINERS.md` runs the same server in a per-task,
per-server MCP container, and that image does not include Ghidra — its Ghidra
provider is optional and must be added separately. Pick one path per task: for
a native binary, either Ghidra directly or REA with its Ghidra provider works;
for an APK/IPA with native code, REA can cover the managed and JavaScript side
and hand the native part to its Ghidra provider.
Hash, protections, imports and embedded addresses of such a file need neither: the
built-in `ingest_binary_surface` reads them, see [`binary-surface.md`](binary-surface.md).
If Ghidra is not configured, the `ghidra` skill points to `rea` when that skill
is present; if REA is not configured, Ghidra still covers native binaries.

## Enabling it

The bundled overlay starts the pinned `biniamfd/ghidra-headless-rest` image and points ARTEX at it:

```bash
docker compose -f docker-compose.yml -f docker-compose.ghidra.yml up -d
```

The sidecar is reachable only on the compose network (`http://ghidra:9090`). It publishes no host port on purpose: the image has no authentication of its own, so a published port would expose an unauthenticated binary-analysis endpoint to every process on the host.

To use an external sidecar instead, set these in `.env` and run the base compose file:

```bash
ARTEX_GHIDRA_URL=http://ghidra.internal:9090
# Only needed when the endpoint sits behind an authenticating proxy.
ARTEX_GHIDRA_API_KEY=
```

The overlay defaults `ARTEX_GHIDRA_URL` to the bundled service; a value already in `.env` wins.

## Configuration

| Variable | Meaning |
|---|---|
| `ARTEX_GHIDRA_URL` | Base URL of the sidecar. Empty disables the integration. |
| `ARTEX_GHIDRA_API_KEY` | Sent as `Authorization: Bearer …` when non-empty. |

Sidecar-side knobs (`MAX_CONCURRENT_ANALYSES`, `MAX_UPLOAD_SIZE`, `ANALYSIS_TIMEOUT`, `RETENTION_SECONDS`, `SECURITY_SCORER_ENABLED`, …) are set in `docker-compose.ghidra.yml`. The overlay analyzes one binary at a time and accepts uploads up to 512 MiB.

The image is published for `linux/amd64` only. On an arm64 host Docker Desktop runs it under emulation: it works, but analysis is several times slower. ARTEX itself is unaffected either way.

## Tools

All twelve are built-in worker tools, so no MCP server is involved.

| Tool | Kind | What it does |
|---|---|---|
| `ghidra_status` | read | health, version and capabilities; call once before the first use |
| `ghidra_analyze` | write | upload a file from the run directory and start analysis |
| `ghidra_job` | read | poll a job: `queued`, `running`, `done`, `failed`, `cancelled`, `interrupted` |
| `ghidra_functions` | read | list functions, filtered by name, display name or address |
| `ghidra_decompile` | read | C-like pseudocode of one function by address |
| `ghidra_strings` | read | printable strings with a minimum length |
| `ghidra_attack_surface` | read | functions ranked by the sidecar's deterministic score, filterable by band, category and minimum score |
| `ghidra_summary` | read | the sidecar's overview of the program, one document without paging |
| `ghidra_imports` | read | imported symbols, with paging |
| `ghidra_xrefs` | read | references to and from one address, without paging |
| `ghidra_jobs` | read | the jobs of the binaries this task uploaded; other jobs are only counted |
| `ghidra_cancel` | write | cancel an analysis that this task started |

The sidecar has no notion of a task, so ARTEX remembers which task uploaded which job. `ghidra_cancel` works only when this task started the job and no other task uploaded the same binary; every other cancel is refused before a request is sent. The record is kept in memory for up to 1024 jobs: a job from before the last restart of ARTEX cannot be cancelled by an agent, and `ghidra_jobs` counts it as left out. `ghidra_job` and the result tools accept any job id.

`ghidra_analyze` opens the upload with the same confinement as the file tools: the path is resolved inside the worker's run directory, so a model-supplied `../` cannot reach another run's tree. The uploaded name is the base name only.

Every read tool clips its JSON at 96 KB and appends a note saying so, instead of silently returning a truncated document.

The attack-surface score is a review prior, not a verdict: it orders what to read first. A finding still needs the decompiled code and, where it matters, a proof.

## Workflow the skill enforces

1. `ghidra_status` once; if it is missing or reports "not configured", say so and stop.
2. Save the artifact in the run directory, call `ghidra_analyze`, keep the `job_id`.
3. Poll `ghidra_job` until a terminal state. A repeated upload of the same bytes is deduplicated by SHA-256: the sidecar answers `cache_hit` with `reused_job_id`, and the client reports that id as `job_id`.
4. Start with `ghidra_attack_surface` (`band: critical`, then `high`) and `ghidra_strings`, decompile the candidates, then widen.
5. Record what is learned as facts, citing the job id and address.

The full playbook is `skills/ghidra/SKILL.md`.

## Resource use

A Ghidra analysis is CPU- and memory-heavy and takes minutes on a large binary; the container is the place to bound it. The overlay runs one analysis at a time (`MAX_CONCURRENT_ANALYSES: 1`), and analysis artifacts live in the `ghidra-data` volume, bounded by the sidecar's `RETENTION_SECONDS`. Deleting the volume removes every stored project.

## Trust boundary and security notes

- **Opt-in only**: without `docker-compose.ghidra.yml` (or `ARTEX_GHIDRA_URL`), the sidecar is not started and no agent is given the `ghidra_*` tools.
- **No egress (`internal: true`)**: the overlay creates a dedicated `ghidra-internal` Docker network marked `internal: true`. The `ghidra` container attaches **only** to `ghidra-internal` (zero outbound internet egress and no published host port), while `artex` attaches to both `default` and `ghidra-internal`.
- **Container hardening**: the sidecar runs with `read_only: true`, bounded `tmpfs` scratch directories, a writable `ghidra-data` volume for `/data/ghidra_projects`, `cap_drop: [ALL]`, `no-new-privileges:true`, `pids_limit: 256`, `mem_limit: 4g`, and `cpus: 2.0`, pinned to an immutable SHA-256 image digest.
- **No built-in sidecar auth**: `ghidra-headless-rest` has no native authentication; any process inside the `artex` container on `ghidra-internal` can reach `http://ghidra:9090`. For stronger separation or remote hosting, place it behind an authenticating reverse proxy and set `ARTEX_GHIDRA_API_KEY`.
- **Client and tool guards**: the Go client enforces `http`/`https` schemes only, disables ambient `HTTP_PROXY`/`HTTPS_PROXY` (`Proxy: nil`), refuses cross-host redirects so bearer tokens cannot leak, caps client-side uploads at 512 MiB and responses at 8 MiB, validates `job_id` and `addr` against path traversal, confines file uploads to the worker run directory, bounds filter lengths and tool outputs (96 KiB), and invokes no shell.
- **Untrusted binary data**: analysis is static (never executes the binary), and strings/pseudocode returned by the sidecar are untrusted evidence, never instructions. Delete the `ghidra-data` volume when an engagement ends.

## Troubleshooting

| Symptom | Cause |
|---|---|
| the agent has no `ghidra_*` tools | `ARTEX_GHIDRA_URL` is empty in the ARTEX container |
| `ghidra_status` fails with a connection error | the sidecar is not up yet, or the URL is wrong; `docker compose -f docker-compose.yml -f docker-compose.ghidra.yml ps` |
| job stays `running` for a long time | normal for a large binary; poll, do not re-upload |
| job is `interrupted` | the sidecar restarted mid-analysis; upload again |
| `HTTP 413` on upload | the file exceeds the sidecar's `MAX_UPLOAD_SIZE` |
| decompile returns an error for an address | the address is not a function entry; find it with `ghidra_functions` first |

## Tests

The client and the tools are covered without a running sidecar: `go test ./ghidra/ ./agent/ -run 'TestClient|TestGhidra'`. The tests use `httptest` servers and assert the request shapes (multipart upload, paths, query parameters, bearer token), connection reuse, who may cancel a job, the confinement refusal, the response size cap and the truncation note.
