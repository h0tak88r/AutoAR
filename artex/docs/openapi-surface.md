# API descriptions (OpenAPI, Swagger)

Many targets serve a description of their API, for one at `/openapi.json`,
`/swagger.json` or `/v3/api-docs`. A worker that finds one hands it to
`ingest_openapi_surface`. The tool reads it in code, without a model, and sends
nothing to the target. It reads OpenAPI 3 and Swagger 2.0, as JSON or YAML.

```json
{"exchange_id": "1700000000-0001"}
{"path": "openapi.yaml", "target_url": "https://shop.example.com"}
{"path": "../shared/api.json", "target_url": "https://shop.example.com/api/v2", "actor": "alice"}
```

`exchange_id` is a recorded answer of the task. `path` is a saved file in the
directory of the worker or in `../shared`, and needs `target_url`: the origin of
the API, with its base path if it has one. With `exchange_id` the origin of the
exchange is the default. `actor` names an identity for the cells about access
control. The host has to be in the declared scope of the task, as with
`ingest_source_surface`, and this is checked before a file is opened.

## Which operations count

The base path is the path of `target_url`. Without one it is that of the first
server in the description that is relative or has the host of the target.
`base_path_from` says which (`target_url`, `servers` or `none`). Servers on other
hosts are listed in `servers_elsewhere` and never seeded, nor are operations that
have only such servers. A description fetched from the target that names only
other servers is refused until `target_url` says where the API is.

## What is written

- In a coverage task every documented operation gets the cells that
  `ingest_source_surface` gives a route: the same risk areas, methods and limits.
  Path and query parameters count as parameters. An operation that asks for a
  credential counts as protected. When the description declares no security
  scheme at all, this is left open.
- One fact with the counts, the hash of the description, the hosts elsewhere, 20
  operations and 5 hints. Operations without authentication come first, then
  those that write.

A second call with the same description writes nothing. A changed one adds what
is new and never touches a cell that exists.

## Hints for `probe_body_contract`

A hint names a `POST`, `PUT` or `PATCH` operation with a JSON body:

```json
{"method": "POST", "url": "https://shop.example.com/api/users", "object": "",
 "fields": {"email": "string email, required, max length 80", "name": "string"},
 "candidates": ["role", "verified", "created", "id"]}
```

`candidates` are names that answers about the same resource have, or that the body
marks as read-only, and that the body does not offer. Names that say who owns an
object, what it costs or what its owner may do come first. To use a hint, send one
normal request of that operation, then give its `exchange_id` with `object` and
`candidates` to [`probe_body_contract`](injection-probes.md).

## Limits

- 8 MiB, 200,000 values, 64 levels, 2,000 operations, 100 parameters of an
  operation, 200 fields of a body to depth 4, 20,000 fields and 256 KiB of
  different texts in all. `truncated` names what was cut.
- A recorded answer that is compressed and over 1 MiB is read up to 4 MiB decoded.
  Save a larger one to a file.
- References to other files or URLs are listed in `external_refs`, not followed.
  Webhooks and callbacks are not read.
- Example and default values are never kept. `credential_examples` of an operation
  names the credentials that have one: look at them in the document.
- A description says what its author wrote. An operation without authentication in
  it is a lead, not a finding.
