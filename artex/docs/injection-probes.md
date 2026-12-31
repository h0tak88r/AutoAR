# Injection and API checks decided in code

Workers have seven tools that send small, bounded sets of requests and compare
the answers in Go, whenever traffic is recorded. No model reads the pages to
reach a verdict. Like `RawHTTP` they are assembled per run, so they have no row
in System > Tools and need no migration.

| Tool | Question | Requests |
| --- | --- | --- |
| `verify_sqli` | Is this parameter open to SQL injection? | at most 16 |
| `verify_timing` | Does this delay payload run on the target? | 4 to 18 |
| `batch_probe` | Which of these values change the answer, and how? | 2, plus one per value (25 at most) |
| `probe_body_contract` | What does this JSON endpoint check in its body? | at most 60 |
| `param_mine` | Which parameters does the target read that the request does not show? | at most 16 |
| `verify_graphql` | What does this GraphQL endpoint tell, limit and check per account? | at most 25 |
| `verify_jwt_oidc` | Does this server verify the JWT it accepts, and what does its identity provider announce? | at most 24 |

All of them take the request to probe as `exchange_id`, a recorded exchange of the
task whose session is reused and never shown, or as `request` (method, URL,
headers, body). In the first three, `param` names the parameter, and `in` its place: `query`,
`form`, `json`, `path`, `cookie` or `header`. Without `in` the name is looked
for in the query, then in a form body, then in a JSON body. The value is encoded
for its place. Multipart bodies are not supported.

```json
{"exchange_id": "1700000000-0001", "param": "id"}
{"exchange_id": "1700000000-0001", "param": "id", "payload": "1 AND SLEEP({delay})", "delay_s": 2}
{"exchange_id": "1700000000-0001", "param": "q", "probes": [{"value": "{{7*7}}"}, {"value": "<i>x</i>"}]}
{"exchange_id": "1700000000-0001", "candidates": ["role", "is_admin"], "allow_mutations": true}
{"exchange_id": "1700000000-0001", "in": "header"}
{"exchange_id": "1700000000-0001", "actors": [{"label": "bob", "exchange_id": "1700000000-0002"}]}
{"exchange_id": "1700000000-0001", "authorization_exchange_id": "1700000000-0002"}
```

## Comparing two answers

An answer often repeats the value that was sent, in the text, in a link or in a
redirect. Before a comparison every written form of that value (plain, HTML,
URL, JSON, backslash) is replaced by the original value, so a page that only
echoes its input reads as unchanged. The unchanged request is sent twice when a
comparison is needed: words that differ between these two answers change by
themselves and are ignored. A page that changes too much by itself is reported
as such instead of being compared.

## `verify_sqli`

The request is sent as it is, with an unbalanced quote, and with balanced
values. A number is also tried as arithmetic (`7-` and `7-0`), and a double
quote comes last. No value reads or changes data.

| Verdict | Meaning |
| --- | --- |
| `confirmed` | The unbalanced value shows a database error that the normal page does not have, and a balanced one does not. Seen twice. |
| `likely` | No database error is shown, but the target fails on the unbalanced value and answers an expression equal to the original value (`7-0`, or the value joined with an empty string) like the original value. Seen twice. The target evaluates the value. |
| `filtered` | A filter answered the unbalanced value (403, 406 or a block page). |
| `not_detected` | Nothing broke, or nothing repaired it. A blind injection is still possible. |
| `inconclusive` | The page changes by itself, an answer was lost, the difference did not repeat, or an error stayed whatever the value was. |

## `verify_timing`

After a warm-up, a delay of 0 alternates with the delay, three times, then with
twice the delay, twice. The control uses the same payload with a delay of 0.

Each delayed answer is compared with the median of the controls sent just before
and after it, not with those of the whole run, so a target that becomes slower or
faster on the way neither hides a delay nor looks like one. How far a control
strays from its neighbours gives the noise of the target, and twice the worst
case is reported as `detectable_delay_ms`: a shorter delay would not show.

| Verdict | Meaning |
| --- | --- |
| `confirmed` | Every delayed answer was late, and twice the delay added twice the time. |
| `not_delayed` | Two answers were not late: the payload did not run as sent. |
| `noisy` | `detectable_delay_ms` is as large as the delay asks for: nothing was decided. Raise `delay_s`, or try again later. |
| `filtered` | A filter answered the delayed value. |
| `inconclusive` | An answer was lost, some delayed answers were not late, or the time did not grow with the delay. |

## `batch_probe`

The result lists the probes that answered like the normal request as numbers, and
one row for each distinct answer with its status, new text, redirect, database
error, reflection and `exchange_id`. Rows are leads, never findings.

## `probe_body_contract`

Error answers say what a JSON endpoint checks. The unchanged request is sent
twice (a third time when it creates something and is then refused as a
duplicate). Then the tool sends it without each field, with each name of
`candidates` added, and with each field holding another JSON type. `object` looks
at an object inside the body, and `fields` at some of its fields only. Every
added value is new, so that no answer rests on what an earlier request stored.
For an API with an OpenAPI description, `ingest_openapi_surface` names the
bodies worth a look and their candidates: see [API descriptions](openapi-surface.md).

Answers are compared as sets of `path=text`. Numbers, ids, dates and paths that
differ between two answers to one request are left out, and the names and values
that were sent are masked. A candidate is compared with a random name that got a
value of the same type, so an endpoint that repeats or refuses any unknown name
does not make it look known.

| Label | Meaning |
| --- | --- |
| `REQUIRED` | The request is refused without the field: 400 or 422 where the normal answer has another status, or a new error that names it. |
| `NOT_REQUIRED` | It is accepted without the field. |
| `TYPE_VALIDATED` | The other JSON types that were sent are refused. The row of a type shows `accepted` or `server_error` otherwise. |
| `RECOGNIZED` | A candidate is answered differently from a random name, twice. |
| `IGNORED` | A candidate is answered like a random name. The target can still store it: read the object back. |
| `REJECTED` | A candidate is refused as an unknown name. |
| `FILTERED` | A filter answered the candidate. |
| `UNCLEAR` | The answer decides nothing, for one because the request is already refused for another reason. |

`baseline_changed` says that the normal answer was another one at the end, as
when a quota ran out: the labels are doubtful then. What did not fit in 60
requests is listed in `not_checked`. Labels are leads, never findings. `DELETE`
requests are refused, since one without a field may delete more. An endpoint that
accepts the requests acts on them: use an object of your own.

## `param_mine`

A target can read a parameter that no page and no recorded request shows. The
tool adds names to the request and looks for the ones that change the answer.
`in` says where: `query`, `json` (the top level of the body), `form` or `header`.
Without it the JSON object or the form in the body is used, else the query.
`candidates` are up to 48 names, each with an optional value (`role=admin`). In a
JSON body `true` and `1` keep their type. Without `candidates` a built-in list of
common names is tried, one for headers and one for the other places. A name
without a value gets a random one, a path or a number where that shows more.

| Requests | What for |
| --- | --- |
| 2 | The unchanged request. What differs between the two changes by itself. |
| 1 | Random names. What they change, any unknown name does. |
| 1 per 16 names | The candidates, in groups. |
| up to 10 | A group that differs is halved down to the name that makes the difference. Each name found is then sent alone, after a random name with the same kind of value. |

Compared are the status, the content type, the names of headers and cookies, the
words of the page with its markup, and how often a sent value comes back. Dates,
times, ids and long numbers are left out, and so are the names and values that
were sent. A word counts as new when no reference answer has it, and as missing
when all of them have it, so a nonce, a clock or a counter is not a hit. When
nothing but a number changed, the name is confirmed twice.

Some targets refuse or redirect any request with an unknown name. The result then
says `unknown_names_change_the_answer`, the names go out one by one, and a
candidate has to differ from the answer to a random name.

| Field | Meaning |
| --- | --- |
| `active` | The parameters found, with what changed, the first new words and the `exchange_ids`: the first answer, then the one to the name alone and the one to the random name. |
| `unconfirmed` | An answer to the candidate, or to a group with it, differed, and narrowing or confirmation did not finish (requests ran out, a control was inconclusive, or the run stopped). Entries preserve any fixed `=value` (such as `admin=true`). Check `stopped` before retrying: call again with these entries only when `stopped` is not set, and do not repeat the call when `stopped` is set. |
| `not_tested` | Candidates without a usable result, either because the budget or run ended before they were sent or because a sent group received an incomplete answer or checkpoint response. Entries preserve any fixed `=value`; retry them only when `stopped` is not set. |
| `in_request` | Names that the request has already. `batch_probe` tries other values for them. |

A name in none of these lists made no difference with the value it had. Hits are
leads, never findings: a parameter that the target reads is not yet a flaw.

## `verify_graphql`

The tool sends `{__typename}` twice and a document with a syntax error. When
GraphQL answers, `checks` decides what follows; by default everything that
applies. Only queries are sent. A recorded mutation or subscription, a batch, or
a persisted query without its text is left out, with the reason. A `POST` needs
the baseline and the lease of the host, but no `allow_mutations` when the path or
the recorded document shows that the URL is a GraphQL endpoint and the route
itself does not look changing. Other parameters
in the URL are kept.

| Check | Verdicts |
| --- | --- |
| `introspection` | For each identity `open`, `partial` (`__type` answers and `__schema` does not), `refused` or `inconclusive`; for the session of the request also the first 5,000 bytes of the root fields of each type. |
| `suggestions` | `suggests_names`, `no_suggestions` or `inconclusive`. A random name is the control for a misspelt one. |
| `limits` | Aliases (1, 20, 100), batches (2, 10) and nesting (3, 15, 40): `limited` with the number, `not_limited_up_to`, `not_checked` or `inconclusive`. |
| `actors` | For each other account `same_as_owner`, `some_fields_same`, `own_data`, `denied`, `public` or `inconclusive`. |

The nested fields stand under `@include(if: false)`: the server validates them
and resolves none. A limit that is not there is an observation about resource
use, since a cost analysis or a time limit may stand behind it. When the last
answers to the session were refusals, one more `{__typename}` shows whether it
still works. If it does not, they decide nothing and turn `inconclusive`.

For `actors` the document is sent twice as its owner, once without credentials,
and then as each account. An account is given as in `AuthMatrix`, also by the
label of a browser session, whose credentials are not recorded. Values are compared by their path in the answer, with
the indexes of lists folded. Paths that change by themselves, type names,
booleans, enums, very short values and values of the request itself do not
count. The result shows paths, never values. An object that has more other values
than shared ones stays `own_data`, and `same_paths` names what it shares, such as
a city. `same_as_owner` and `some_fields_same` are leads: the code cannot know who
should see the data. Find out who owns it, then cite the exchange ids.

## `verify_jwt_oidc`

The recorded request is sent as it is, without its token, with a value that is
no token, and with the signature of the token changed: one byte of it, none at
all, `alg` set to none, HS256 with a random key, and HS256 with the published
key of the provider. The claims never change, so every request asks for what the
session may read already. A variant that is accepted is sent twice, and the
recorded request has to work again afterwards.

| Verdict | Meaning |
| --- | --- |
| `confirmed` | A changed token got the normal answer twice, and the requests without a token and with a value that is none did not. Cite the variant as proof and the first exchange of `negative_control` as baseline. |
| `not_detected` | Every variant that was sent was refused. |
| `not_decisive` | The answer does not depend on a valid token: the page is public, another credential decides, a value that is no token gets the same answer, or the page repeats its request. |
| `inconclusive` | The session ended, an answer was lost, the page changes by itself, or the target failed on a changed token. |

`metadata` reads the discovery document and the key set of the issuer without a
credential, and rates each property `ok`, `weak`, `info` or `unknown`. An address
out of scope is reported as `not_in_scope` and not contacted. A missing
announcement does not prove that PKCE is not enforced.

With `authorization_exchange_id`, a recorded authorization request is repeated
without a session: unchanged, with `redirect_uri` at
`https://redirect-check.invalid/callback`, with one more path segment, with an
alternate URI scheme (`web+artex`, or `http` if already `web+artex`), with
`http://localhost:8080` on the same path (when the registered host is not
already loopback), and without `code_challenge`. The result is
`redirect_uri_not_validated`, `validated` or `inconclusive` (the loopback probe
reports `loopback_accepted`, `refused` or `inconclusive` independently so a
registered development callback does not overwrite a `validated` verdict). When
the unchanged response returns HTTP 200, `authorization_cache` reports `ok` if
`Cache-Control` includes `no-store` and `cacheable` otherwise. An endpoint that
asks for a login before it checks `redirect_uri` stays `inconclusive`; a
recorded request with `prompt=none` can help. `state` is checked by the client,
so nothing here decides about it.

Tokens are looked for in headers and cookies. Encrypted tokens (JWE) cannot be
checked, `kid`, `jku` and `x5u` are described and not tested, and the published
key is tried in one PEM form.

## Limits

- One request at a time, no redirect followed, four minutes in all. A rate limit,
  a bot check or two transport failures in a row end the call.
- The target gate, the egress policy and the per-host lease apply to every
  request, and every request that gets a response is recorded.
- `POST`, `PUT`, `PATCH`, `DELETE` and routes whose path or query looks changing
  need `allow_mutations`, since every probe repeats them. A `POST` query to an
  endpoint that is known to be GraphQL does not, unless the route itself looks
  changing.
- Logout routes, method overrides and another `Host` are refused: use `RawHTTP`.
