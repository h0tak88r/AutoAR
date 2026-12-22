# Comparing authorization-test traffic

`diff_identity` compares two already-recorded HTTP exchanges captured during an
authorized test with different sessions. It helps investigate object- and
function-level authorization issues without fetching the target again. The tool
is available with the other traffic tools when capture is enabled and is bound
to workers by default; agent bindings remain configurable in System → Tools.

```json
{"baseline_id":"1700000000-0001","comparison_id":"1700000000-0002"}
```

Capture a baseline using an account that owns the test resource, and a comparison
using another test account or no session, with the same method, URL and body.
Find their IDs with `traffic_search`, then call `diff_identity`. It returns:

- Both evidence IDs and status codes.
- `request_matches`: whether method, URL, non-credential headers and complete request bodies match.
- `credentials`: `same`, `different` or `not_observed`, based only on captured
  Authorization, Cookie and X-API-Key headers. Values are never returned.
- `body_equal`: complete response equality, ignoring JSON whitespace and key
  order. Large numeric JSON IDs retain their precision.
- `changed_json_fields`: at most 20 changed top-level JSON field names, without
  values. `fields_truncated` flags omitted or shortened names.
- `limitations`: incomplete evidence, different requests, possible expired
  sessions, proxy rewrites or stream handshakes. Body equality is omitted for
  incomplete or rewritten captures.

Inline, blob-backed and legacy bodies use the existing evidence reader. Request,
response and decompressed response bodies are limited to 1 MiB each. Gzip, zlib
(deflate) and Brotli responses are decoded; corrupt or unsupported encodings are
reported as limitations rather than compared as partial content.

Different credentials do not prove different users. Establish account identity,
resource ownership and expected permissions separately. Shared public content,
login pages and a pair of HTTP 200 responses are not proof of unauthorized
access. Inspect the actual request/response with `traffic_get`/`traffic_blob` and
bind the relevant evidence through the existing finding workflow. The comparison
never assigns a vulnerability verdict, verifies a finding or changes its state.

The workflow is inspired by FailSafe ARTEX's
[`diff_identity`](https://github.com/failsafe-security/artex/blob/main/traffic/traffic.go),
implemented here using ARTEX's existing evidence and tool catalog interfaces.
