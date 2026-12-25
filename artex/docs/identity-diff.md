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

## Replaying recorded requests under several identities

`diff_identity` compares what is already recorded. `AuthMatrix` records the
missing side: it sends recorded requests of the owner again without credentials
(`anon`) and as other accounts, and compares each answer with the owner's.
Workers have it whenever traffic is recorded. Like `RawHTTP` it is assembled per
run, so it has no row in System > Tools and needs no migration.

```json
{
  "endpoints": ["1700000000-0001", "1700000000-0002"],
  "identities": [{"label": "user_b", "exchange_id": "1700000000-0009"}]
}
```

- `endpoints`: exchange ids of the current task, each sent by the account that
  owns the resource.
- `identities`: up to three other accounts, each given by an exchange that
  carries its credentials, or by credential `headers`.
- `owner`: fresh credentials of the owner when the recorded session has expired.

Each answer gets one class. A class is a lead: no finding is created, and
ownership and expected permissions still have to be established.

| Class | Meaning |
| --- | --- |
| `access_gap` | Another account got the owner's content while the anonymous request was denied, the anonymous request got content with private fields, or a mutation was accepted. |
| `denied` | 401, 403, 404, 407, 410, a redirect, or a 200 that holds a refusal or a login form. Redirects of a mutation are read differently, see below. |
| `public_identical` | The anonymous request got the same content. |
| `inconclusive` | Anything else, with its reasons: other values in the same fields, a server error, an owner session that no longer works. |

Limits of one call:

- 24 endpoints, 64 requests in all, sent one at a time. It stops on a rate limit
  or a bot check, after two transport failures in a row, and after four minutes.
- One scheme, host and port for the endpoints and the exchanges that give the
  identities. The target gate and the egress policy of the task apply to every
  request, redirects are not followed, and the `Host` header comes from the URL.
- Only `GET`, `HEAD` and `OPTIONS` are sent. `allow_mutations` adds at most four
  mutating endpoints, `GET` routes such as `/orders/7/delete` included; each one
  may be sent once per identity. The owner's mutation is not repeated, and a row
  ends at the first identity whose request was accepted or may have been: a lost
  or cut answer, a server error, another redirect. Mutations take the per-host
  lease.
- Forms often answer a mutation with a redirect, so the redirect the owner got,
  with the same host, path and query, counts as accepted. Another redirect is
  `inconclusive`, or `denied` when it leads to a login or names an error.
- Logout routes, and requests that hold a credential in their URL or body, are
  never sent.

Every request that gets a response is recorded in the traffic of the task, and its
exchange id can be bound as evidence. A request without a response has no
exchange id and proves nothing. The result shows identities as a label and `auth:<8 hex>`,
path templates, status codes, sizes and names of JSON fields, never a header
value or a body.
