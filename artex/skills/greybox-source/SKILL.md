---
name: greybox-source
description: "Deterministic grey-box web source surface extraction and coverage frontier seeding: inventory HTTP routes, auth hints, and bounded secret-redacted static sinks (sqli, rce, ssrf, path_traversal, deserialization, ssti, open_redirect, xss, hardcoded_secret) from an authorized target repository without executing application code, then seed ARTEX coverage frontier cells via ingest_source_surface."
---

# greybox-source: offline web source surface extraction

When source code for an authorized web target is present inside the worker
workspace, extract a compact, deterministic `artex.source_surface.v1` JSON
document before reading files manually, then pass it to
`ingest_source_surface`.

## Workflow

1. Run the zero-dependency offline extractor script against the workspace source
   directory. It never executes target code, skips build and dependency
   directories (`.git`, `node_modules`, `vendor`, `dist`, `build`, `.venv`,
   `__pycache__`, `target`), rejects symlinks resolving outside the source root,
   caps files/routes/sinks, and redacts matched secret literals to `[REDACTED]`:

```sh
python3 "${SKILL_DIR}/scripts/extract_source_surface.py" ./src -o source_surface.json
jq '{repo_name, languages, stats, routes_count: (.routes | length), sinks_count: (.sinks | length)}' source_surface.json
```

2. Call `ingest_source_surface` with the running target's `target_host`
   (hostname or `http(s)` base URL already in declared task scope) and exactly
   one input:
   - `surface_json` (preferred when running in a worker container where the
     panel host cannot read sandbox files directly) or workspace-relative
     `path` to consume the extracted `artex.source_surface.v1` JSON document.
   - Or, as an alternative to running the Python script and producing the JSON
     file, pass a workspace-relative `source_dir` when the source directory is
     directly accessible to the tool host (runs the Go extractor directly).

   - `target_host` is checked fail-closed against the task's declared scope.
     `ingest_source_surface` never adds `task_scope` rows or expands scope.
   - Records one framed `source_surface` fact summarizing discovered routes,
     unprotected routes, and bounded redacted `file:line` sinks.
   - In coverage mode, seeds `coverage_frontier` cells mapped to canonical ARTEX
     risk areas (`injection`, `ssrf`, `authn_authz`, `idor_bola`,
     `business_logic`, `misconfig`, `secrets_leakage`) with `source:<kind>`
     vectors for static sinks and route-level cells for endpoints, while
     preserving all existing completed verdicts.
   - Re-ingesting the same `(target_host, base_url, surface_hash, actor)`
     short-circuits with `already_ingested: true` once its fact is recorded and
     no pending frontier seeding remains. In coverage mode, if frontier
     candidates remain unseeded (for example after an earlier non-coverage run
     or a capped run that omitted candidates without recording `frontier_hash`),
     calling the tool again will attempt to seed the remaining cells rather than
     short-circuiting.

3. Use the recorded `source_surface` fact and seeded frontier cells to focus
   code review and live verification:
   - Inspect auth-unprotected routes (`auth_hint != "protected"`) and routes
     with object parameters (`idor_bola`, `authn_authz`).
   - Open only the specific `file:line` locations flagged in `sinks` to confirm
     data flow from untrusted input to sink before testing the live target.
   - Record outcomes with `record_coverage` reusing the exact seeded `surface`,
     `risk_area`, `vector`, and `actor` verbatim.

## Questions about the code

These worker tools read a source tree in the working directory or in
`../shared`. Use them before reading whole files:

- `code_symbols`: where a function is, and which functions requests reach.
- `code_callgraph`: which routes reach a function or the line of a dangerous call
  (`callers`), or what a handler does (`callees`).
- `code_taint_slice`: the way of a request value to a dangerous call, for a sink of
  the surface or one that you name.
- `code_auth_matrix`: routes without the check that their neighbours have. Pass
  `target_host` to get them as leads.
- `git_diff_surface`: what changed between two versions or in a patch, for a target
  that was updated or an advisory with a fix.

Their answers are places to read and to test. Confirm on the running target before
you report anything.

The Python script reads Go, Python, JavaScript, TypeScript, Java and PHP. For C,
C++, Rust, C# and Ruby call `ingest_source_surface` with `source_dir`.

## Safety and evidence

- Never paste raw secret values into notes, facts, or findings. All
  `hardcoded_secret` snippets are redacted to `[REDACTED]`; cite only the
  `file:line` location and symbol name.
- Run the extractor only on source trees belonging to the authorized engagement.
- Treat static sinks as high-priority review leads, not confirmed findings:
  verify reachability and impact before reporting a finding.
