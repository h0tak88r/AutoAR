# Proof-Carrying PoC Bundles and Deterministic Fix Verification

ARTEX compiles bound finding traffic snapshots into secret-safe, executable proof-carrying reproduction bundles (`poc.json`, `repro.py`, and `repro.sh`) and provides a zero-LLM deterministic replay endpoint to verify whether a vulnerability still reproduces or has been fixed.

## Bundle Schema (`artex.poc_bundle.v1`)

Each finding with bound HTTP traffic compiles into a structured `PoCBundle` containing:

- **Metadata**: `schema`, `finding_id`, `title`, `vuln_class`, `severity`, `proof_basis`, `generated_at`, `target_origin`.
- **Completeness**:
  - `executable`: at least one replayable HTTP step with concrete baseline assertions and no missing external credentials.
  - `partial`: bound HTTP steps exist, but credentials were parameterized, assertions are weak, or a request body was truncated at the 256 KiB per-step cap.
  - `narrative_only`: no replayable bound HTTP traffic snapshots exist (`warnings: ["no_bound_traffic"]`).
- **Ordered Steps** (`steps`, capped at 16): baseline/control snapshots first, followed by `proof`, `verification`, and `supporting` steps. Hop-by-hop headers (`Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Proxy-*`, `Accept-Encoding`) are omitted, and non-idempotent methods (`method` not in `GET`/`HEAD`/`OPTIONS`) are marked `mutating: true`.
- **Deterministic Assertions** (`expected`): recorded status code, normalized `Content-Type` prefix, `Location` prefix for 3xx redirects, minimum response byte floor, and up to 4 short, secret-free, non-PII `body_contains` structural markers (preferring proof-only markers absent from baseline responses; emails, JWTs, secrets, UUIDs, timestamps, and request IDs are strictly filtered out).

## Secret Parameterization

Raw credentials are **never** emitted into `poc.json`, `repro.py`, `repro.sh`, or `/verify-replay` responses:

- **Secret Parameterization**:
  - Sensitive headers (`Authorization`, `Cookie`, `X-API-Key`, `X-Auth-Token`, `X-CSRF-Token`, `X-XSRF-Token`, and custom auth/secret/token headers or values carrying tokens) are replaced with `{{ARTEX_POC_*}}` placeholders and listed in `parameters`.
  - Identical credential values across steps reuse the same placeholder name; distinct identities (e.g., IDOR User A vs User B) receive distinct numbered placeholders (`ARTEX_POC_COOKIE_1`, `ARTEX_POC_COOKIE_2`).
  - Secret query parameters, URL path tokens, URL userinfo, JSON (string, numeric, and boolean), form-urlencoded, multipart form fields, and XML elements/attributes are parameterized with context-aware encoding during replay (`url_path`, `url_query`, `form`, `json_string`, `json_number`, `json_bool`, `xml_text`, `literal`).
  - Unsafe or unparseable binary/structured request bodies that cannot be proven secret-free are withheld (`non_replayable: true`, e.g. `binary_body_withheld`) instead of exporting raw secrets or literal `[REDACTED]`.

## Exporting PoC Bundles

### Single-Finding API

```text
GET /api/exploration/findings/{id}/poc-bundle?format=json|python|shell|zip
```

Requires authentication (`perm.Authenticated`).

| Format | Response |
| --- | --- |
| `json` (default) | `{ "bundle": PoCBundle, "repro_py": "...", "repro_sh": "..." }` |
| `python` | Standalone stdlib-only Python 3 script (`finding-<id>-repro.py`) |
| `shell` | Strictly POSIX-quoted `curl` script (`finding-<id>-repro.sh`) |
| `zip` | Single-finding proof-carrying archive (`finding.md`, `poc.json`, `repro.py`, `repro.sh`, and `evidence/<id>/<binding_id>/...`) |

### Findings Export ZIP (`md-zip`)

`GET /api/exploration/findings/export?format=md-zip` automatically includes `poc/<finding_id>/poc.json`, `poc/<finding_id>/repro.py`, and `poc/<finding_id>/repro.sh` alongside the existing Markdown reports and `evidence/<finding_id>/<binding_id>/` attachments for every exported finding that has bound traffic. All existing `evidence/` paths and offline `exportverify` checks remain intact.

## Running `repro.py` and `repro.sh`

`repro.py` requires only Python 3's standard library (no third-party packages) and embeds the bundle as base64-encoded JSON so untrusted HTTP payloads can never inject code.

```sh
# Re-target a finding against a staging/patched build
ARTEX_POC_COOKIE_1='session=...' python3 finding-42-repro.py \
  --base-url https://staging.example.test \
  --timeout 15 \
  --json
```

Supported flags:

- `--base-url URL`: override target origin without editing the script.
- `--timeout SECONDS`: per-request timeout (default `15`).
- `--insecure`: disable TLS certificate verification (TLS verification is **enabled by default**).
- `--allow-mutating` / `--yes`: required when the bundle contains mutating HTTP methods (`POST`, `PUT`, `PATCH`, `DELETE`).
- `--header Name:Value`: add or override request headers (repeatable).
- `--json`: emit structured JSON verdict output.

### Exit Codes

| Code | Verdict | Meaning |
| --- | --- | --- |
| `0` | `reproduced` | Baseline controls passed and all proof step assertions matched with differentiating assertions; vulnerability still reproduces. |
| `1` | `not_reproduced` | Baseline controls passed and all proof step assertions failed cleanly; fix verified. |
| `2` | `inconclusive` | Transport/timeout error, unsupported encoding, unexpected `429/502/503/504`, baseline control failure, partial proof match, baseline-indistinguishable proof assertions, missing/invalid credential env var, mutating guard refusal, non-replayable/truncated step, or `narrative_only` bundle. |

`repro.sh` uses strict POSIX single-quoting, per-step origins (overridden only when `$1` or `ARTEX_BASE_URL` is explicitly passed), `--path-as-is --globoff`, stdin body streaming (`--data-binary @-`), context-aware POSIX encoding helpers, and `${VAR:?set VAR}` guards for parameterized secrets. Set `ALLOW_MUTATING=1` to run mutating requests.

## Deterministic Zero-LLM Fix Verification API

```text
POST /api/exploration/findings/{id}/verify-replay
```

Request JSON:

```json
{
  "allow_mutating": false,
  "timeout_seconds": 15,
  "headers": {
    "Authorization": "Bearer <fresh-token>"
  }
}
```

For multi-identity bundles (e.g. `ARTEX_POC_COOKIE_1` and `ARTEX_POC_COOKIE_2`), per-placeholder values can also be provided via `"params": {"ARTEX_POC_COOKIE_1": "...", "ARTEX_POC_COOKIE_2": "..."}`. Caller-supplied header and parameter values are never logged or echoed.

### Safety and Egress Controls

- Returns **`409 Conflict`** without sending traffic if the finding is `narrative_only`, lacks proof-bearing steps (baseline only), contains any truncated or non-replayable step (`request_body_truncated`, `binary_body_withheld`, `host_header_override`, etc.), if any step is mutating and `allow_mutating` is `false`, or if any required credential parameter is missing (never silently probes unauthenticated and falsely reports a fix).
- Returns **`403 Forbidden`** if the finding has no owning task, if `target_gate` is enabled while the in-memory task handle is unavailable (fail closed), or if any target host, resolved/pinned IP, or URL is denied by the task's `SandboxEgressPolicy` (`ScopeDomains`, `ScopeCIDRs`, `DenyRules`, `NeverCIDRs`, global/task block rules including `fuzzy_ip`, or Target Gate) on either direct or sandbox tunnel paths.
- Dials strictly through the task's canonical sandbox egress dialer (`agent.SandboxScopeDialContext` -> `agent.SandboxTaskDialPinned` when `ARTEX_SANDBOX=required` is active).
- Caps decoded response reads at 256 KiB per step and disables automatic redirect following (`http.ErrUseLastResponse`).
- Returns `200 OK` with `{ finding_id, verdict, summary, verified_at, duration_ms, steps }` where `verdict` is `reproduced`, `not_reproduced`, or `inconclusive`.
