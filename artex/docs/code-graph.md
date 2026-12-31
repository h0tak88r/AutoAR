# Source tools of the worker

Workers have five tools that answer questions about a source tree or a git
repository in their working directory. They only read files. Nothing is built,
run, installed or fetched, no model takes part, and the same files give the same
answer. Like the other built-in tools they have a row in System > Tools and
belong to the `worker` agent.

| Tool | Question | Writes |
| --- | --- | --- |
| `code_symbols` | Where is this function or class, and which functions do requests reach? | nothing |
| `code_callgraph` | Who calls it, or what does it call? | nothing |
| `code_taint_slice` | On which ways does a value get from this input to that call? | nothing |
| `code_auth_matrix` | Which route lacks a check that its neighbours have? | leads or one fact |
| `git_diff_surface` | Which routes, checks and risky calls does this change touch? | with `target_host`, what `ingest_source_surface` writes |

```json
{"dir": "app", "query": "parseOrder"}
{"dir": "app", "symbol": "store.go:120", "direction": "callers", "max_depth": 3}
{"dir": "app", "sources": ["r.FormValue"], "sinks": ["exec.Command"], "under": "internal/web"}
{"dir": "app", "under": "/api", "target_host": "https://app.example.test"}
{"repo_dir": "app", "base_ref": "v1.4", "head_ref": "v1.5"}
{"repo_dir": "app", "patch_file": "../shared/fix.diff"}
```

## What the answers mean

Everything here is read from the text of the source. An answer names places to
read and requests to try. It is never a finding, and nothing follows from what is
missing in it. Where a tool takes `file:line` or a path below `dir`, the name can
have `dir` in front, as leads and facts write it.

- **Edges** have a certainty. `exact`: an import, a type or the class it is in points
  to this function. A method that is replaced later, a mixin or a macro can still lead
  elsewhere. `name`: only the name fits, or the function is one of several that the
  call can reach. A call that fits too many functions has no target and the number of
  them in `candidates`. Calls through reflection, dynamic dispatch or a framework can
  be missing. In a minified JavaScript bundle, where each scope uses the same short
  names, about one `exact` edge in a hundred is wrong. Only functions of the tree are
  known: for one of a library give the `file:line` of a call to it, which stands for
  the function around that line.
- **Paths** of `code_taint_slice` have the certainty of their weakest step. Inside a
  statement every value counts, so a path can run through a variable that does not
  matter. Only what decides is left out: comparisons, and the condition of `a ? b : c`.
  Patterns that fit more than 200,000 places are refused with the name of the widest
  one. A `re:` pattern is matched in pieces of a very long statement, and `truncated`
  says so. Without `sinks` it ends at every dangerous statement that the source surface
  knows, also at SQL that binds its parameters. `checks` are conditions and calls that
  were passed on the way, `blocked` are the paths through a `sanitizers` function, and
  `unmatched` lists the patterns that were found nowhere, sources only below `under`.
  In C and C++, `strcpy`, `strncpy`, `sprintf`, `snprintf` and `memcpy` count as
  replacing all that a plain name holds.
- **Outliers** of `code_auth_matrix` are routes without a guard that at least three
  of four routes in their group have. The check can stand at a place that was not
  read. When more than five routes lack a guard that three of four have, `notes` says
  so and no outlier is named. `explained` tells what may account for the difference,
  for example a login route. Low confidence also means that the routers were not
  followed completely. A guard is known by its name or by the 401 or 403 that it
  answers. A name such as `validateUser` counts only when its function, where the tree
  has it, asks for a login or a right too.
- **`guard_changes`** of `git_diff_surface` are recognised by the name of what is called
  or handed to a route or router, so read them. `now` of a `removed` check holds the
  line when other checks on it are still there. Below it, as `file:line`, stand up to
  three lines where the change puts the name of the check, or where the class around
  the function has it: read them before you call the check lost. When the path of a
  route changes, its check is `removed`, with the new line in `now`. Commits are
  compared from their common commit on. A clone without that commit (shallow) is
  compared with the base itself, and the answer says so.

`truncated`, `partial` and `notes` tell what was not looked at, and why.

## Languages

Go, Python, JavaScript, TypeScript, Java, PHP, Ruby, C#, Rust, C and C++. The
directories of dependencies and build results that the source surface skips are
skipped here too. The Python helper of the `greybox-source` skill reads only the
first six: for the other ones give `ingest_source_surface` a `source_dir`.

## What is recorded

`code_auth_matrix` records outliers with high or medium confidence that nothing
explains. Asking again for the same source writes nothing new.

- With `target_host`, those without a login, role or tenant check become leads.
  The planner is offered them as `source_confirm_missing_authorization`, as it is
  with those of `ingest_source_surface`, once the task has recorded traffic of that
  host. They replace the ones of an earlier matrix of the same `dir` with the same
  `under`, and they are kept in memory only: at most 60, `leads_left_out` counts the
  other ones.
- The other ones, and all of them without `target_host`, become one fact. Its detail
  is a document with the schema `artex.code_invariant.v1`: `dir`, `under`,
  `invariants_total`, and up to ten `invariants` with `id`, `group`, `guard`, `kind`,
  `holds` of `of` routes, and `outliers` with `id`, `method`, `path`, `at` (file and
  line), `confidence` and `reason`. The answer of the tool has the same schema with
  more in it. The `id` of a rule and of an outlier stays the same while its group,
  its kind of guard and its route do.

A rule that a worker has checked can be recorded with `record_fact` and
`project_invariant`. The tool does not do that itself.

`git_diff_surface` with `target_host` hands the routes and risky calls of the change
to `ingest_source_surface`. `repo_name` in that fact names the two commits or the
hash of the patch, so that it is not taken for the whole application. Its leads
replace the ones of an earlier change of the same `repo_dir`, never those of a
surface of the whole source. A comparison that ran out of time is shown, but nothing
of it is recorded.

`target_host` must be in the declared scope of the task. It is checked before any
file is read, and no tool here adds to the scope.

## Limits

| What | Limit |
| --- | --- |
| Paths | relative to the working directory, or `../shared/...`; symlinks are refused; files are read with the identity of the file tools |
| Source tree | 4000 files, 512 KiB each, 32 MiB together, 60000 functions and classes, 400000 calls |
| Patch | 8 MiB |
| Time | 90 seconds for a call, waiting included, 60 of them for the index. What was found until then is returned with a note |
| Answer | 28000 bytes. The longest lists lose their last entries, and the answer names them and how to ask for less |
| Memory | an unchanged tree is read once: the last 4 indexes are kept, up to about 256 MiB, each for one task, and let go after 15 minutes without a question. The server reads one tree at a time |
| Changes | a file counts as changed when its size or its time of change is another one. An edit that keeps both is not seen |

Secrets in the shown source are replaced by `[REDACTED]`, and everything from the
repository stands in a data frame.
