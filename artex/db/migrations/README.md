# Migrations

`migrate.go` applies each file once, in the order of the numbers. A published file is
never changed or renamed, and nothing is put in front of it: the engine refuses to start
on a database that says otherwise.

AutoAR has migrations of its own, so ARTEX's later files have other numbers here:

| Here | From |
|---|---|
| 0001 to 0036 | ARTEX, with its own numbers |
| 0037 to 0043 | AutoAR |
| 0044 to 0049 | ARTEX's 0037 to 0042 |
| 0050 | AutoAR |
| 0051 to 0057 | ARTEX's 0043 to 0049 |
| 0058 to 0062 | AutoAR |

To bring in a newer ARTEX (`scripts/merge-artex.sh` of AutoAR merges the rest):

1. Take the files that are new in its folder, that is those with a number above the last
   `_upstream_NNNN_` here.
2. Give them the next free numbers here, in ARTEX's order, with the old name behind it:
   its `0043_x.sql` becomes `0051_upstream_0043_x.sql`. The content stays as it is.
3. Add the new numbers to the table above.
4. ARTEX's tests and docs name ARTEX's numbers. A test that deletes rows of
   `schema_migrations` or looks for a file name needs the number from here
   (`rg "schema_migrations WHERE version|_upstream_" ..`).

A migration of AutoAR takes the next free number and a plain name.
