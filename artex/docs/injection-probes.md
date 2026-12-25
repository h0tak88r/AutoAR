# Injection checks decided in code

Workers have four tools that send small, bounded sets of requests and compare
the answers in Go, whenever traffic is recorded. No model reads the pages to
reach a verdict. Like `RawHTTP` they are assembled per run, so they have no row
in System > Tools and need no migration.

| Tool | Question | Requests |
| --- | --- | --- |
| `verify_sqli` | Is this parameter open to SQL injection? | at most 16 |
| `verify_timing` | Does this delay payload run on the target? | 4 to 18 |
| `batch_probe` | Which of these values change the answer, and how? | 2, plus one per value (25 at most) |
| `probe_body_contract` | What does this JSON endpoint check in its body? | at most 60 |

All four take the request to probe as `exchange_id`, a recorded exchange of the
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

## Limits

- One request at a time, no redirect followed, four minutes in all. A rate limit,
  a bot check or two transport failures in a row end the call.
- The target gate, the egress policy and the per-host lease apply to every
  request, and every request that gets a response is recorded.
- `POST`, `PUT`, `PATCH`, `DELETE` and `GET` routes that change something need
  `allow_mutations`, since every probe repeats them.
- Logout routes, method overrides and another `Host` are refused: use `RawHTTP`.
