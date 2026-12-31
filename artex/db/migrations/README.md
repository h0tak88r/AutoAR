# Migrations

`migrate.go` applies each file once. Up to 0049 the number is what a file is known by; from
0050 on it is the whole name, and a database appends what it does not have yet. A published
file is never changed or renamed: the engine refuses to start on a database that says
otherwise. More about it stands in `../../docs/ARCHITECTURE.md`.

AutoAR has migrations of its own, so ARTEX's later files have other numbers here:

| Here | From |
|---|---|
| 0001 to 0036 | ARTEX, with its own numbers |
| 0037 to 0043 | AutoAR |
| 0044 to 0049 | ARTEX's 0037 to 0042 |
| 0050 | AutoAR |
| 0051 to 0057 | ARTEX's 0043 to 0049 |
| 0058 to 0062 | AutoAR |
| 0063 | ARTEX's 0050_dreamer_created_lease |
| 0064 | ARTEX's 0050_finding_cvss_vector |
| 0065 to 0068 | AutoAR |
| 0069 | ARTEX's 0050_task_template_builtin |
| `worker_memory_profile`, `task_scope_port`, `expnodes_exploration_id_index`, `llm_usage_ttft`, `side_question_retention` | ARTEX, without a number there too |

To bring in a newer ARTEX (`scripts/merge-artex.sh` of AutoAR merges the rest):

1. Take the files that are new in its folder. `ls | grep _upstream_` shows those that are here.
2. Give those with a number the next free numbers here, in ARTEX's order, with the old name
   behind it: its `0043_x.sql` becomes `0051_upstream_0043_x.sql`. The content stays as it is.
   Its files without a number keep their name. When one says `-- depends-on:` a file that has
   another name here, the merge has to change that line before the file is published.
3. Add the new numbers to the table above.
4. ARTEX's tests and docs name ARTEX's numbers. A test that deletes rows of
   `schema_migrations` or looks for a file name needs the number from here
   (`rg "schema_migrations WHERE version|_upstream_" ..`).

A migration of AutoAR takes the next free number and a plain name.
