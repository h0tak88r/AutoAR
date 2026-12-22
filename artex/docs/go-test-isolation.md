# Repeating the Go transport and cooldown tests

Run these packages from the repository root with the Go version from `go.mod`.
The tests use local fixtures and require no live services or accounts.

```sh
go test -count=20 -shuffle=101 -cpu=1,4 -timeout=90s ./chatbridge ./mcphttp ./llmpool
go test -race -count=3 -shuffle=101 ./chatbridge ./mcphttp ./llmpool
```

In PowerShell, quote `'-cpu=1,4'`. The race detector needs a supported
platform with cgo and a C compiler. Use `-shuffle=on` to try another order
and replay the printed seed with `-shuffle=<seed>`. Repeat the whole package
first if a failure depends on a preceding test.

## Fixture boundaries

- `newLocalMCPServer` owns its loopback listener and scopes the environment
  change with `t.Setenv`. Keep tests using it serial. The suite should also
  pass when the parent environment sets `ARTEX_MCP_ALLOW_LOCAL=0`.
- The MCP timeout test performs discovery over loopback. A delayed in-memory
  response then exercises the client's deadline on the `testing/synctest`
  clock. Keep real network I/O outside that clock.
- Telegram cancellation starts when the fixture receives the poll. The
  five-second timer bounds a failure. The same fixture can abort its own
  response to produce a transport error without relying on an unused port.
- The model pool tests check the breaker one nanosecond before expiry and
  at expiry using virtual time. The callback test probes the registry lock
  directly so its result is independent of goroutine scheduling.
