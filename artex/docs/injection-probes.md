# Injection checks decided in code

Workers have three tools that send small, bounded sets of requests and compare
the answers in Go, whenever traffic is recorded. No model reads the pages to
reach a verdict. Like `RawHTTP` they are assembled per run, so they have no row
in System > Tools and need no migration.

| Tool | Question | Requests |
| --- | --- | --- |
| `verify_sqli` | Is this parameter open to SQL injection? | at most 16 |
| `verify_timing` | Does this delay payload run on the target? | 4 to 18 |
| `batch_probe` | Which of these values change the answer, and how? | 2, plus one per value (25 at most) |

All three take the request to probe as `exchange_id`, a recorded exchange of the
task whose session is reused and never shown, or as `request` (method, URL,
headers, body). `param` names the parameter, and `in` its place: `query`,
`form`, `json`, `path`, `cookie` or `header`. Without `in` the name is looked
for in the query, then in a form body, then in a JSON body. The value is encoded
for its place. Multipart bodies are not supported.

```json
{"exchange_id": "1700000000-0001", "param": "id"}
{"exchange_id": "1700000000-0001", "param": "id", "payload": "1 AND SLEEP({delay})", "delay_s": 2}
{"exchange_id": "1700000000-0001", "param": "q", "probes": [{"value": "{{7*7}}"}, {"value": "<i>x</i>"}]}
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
twice the delay, twice. A verdict of `confirmed` needs every delayed answer to be
late, the controls to stay early, and the added time to double with the delay. A
target that is always slow, slow at random, slower with every request, or slow
for every payload of this kind does not pass. The control uses the same payload
with a delay of 0. Two early answers end the check with `not_delayed`.

## `batch_probe`

The result lists the probes that answered like the normal request as numbers, and
one row for each distinct answer with its status, new text, redirect, database
error, reflection and `exchange_id`. Rows are leads, never findings.

## Limits

- One request at a time, no redirect followed, four minutes in all. A rate limit,
  a bot check or two transport failures in a row end the call.
- The target gate, the egress policy and the per-host lease apply to every
  request, and every request that gets a response is recorded.
- `POST`, `PUT`, `PATCH`, `DELETE` and `GET` routes that change something need
  `allow_mutations`, since every probe repeats them.
- Logout routes, method overrides and another `Host` are refused: use `RawHTTP`.
