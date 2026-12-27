# Demonstration: an invented database, audited and fixed

Everything here is made up: 14 tables and two organizations, A and B. No real company, no customer data.

| File | What it is |
|---|---|
| `schema_demo.sql` | the invented database: positive and negative cases for each check |
| `cross_tenant_operations.sql` | 30 reads and writes run by ordinary roles, plus 2 role checks |
| `control_operations.sql` | 15 more operations, plus 1 role check: can organization A still work on its own rows? |
| `fixes.sql` | seven fixes; four findings are left on purpose, for the owner to classify |
| `replay.sh` | runs everything and compares with `expected/` |
| `expected/` | the outputs observed on PostgreSQL 15 |
| `reports/` | three sample reports, made from those outputs |

## Sample reports

GitHub shows the source of an HTML file; these links open the pages.

- [Audit with observed operations](https://kaiser9005.github.io/rls-readiness-audit/demo/reports/sample-report.html)
- [Catalog audit only](https://kaiser9005.github.io/rls-readiness-audit/demo/reports/sample-report-catalog-only.html)
- [After the seven fixes](https://kaiser9005.github.io/rls-readiness-audit/demo/reports/sample-report-after-fixes.html)

## Replay it

Use a fresh, **throwaway PostgreSQL 15 instance** where `rls_demo` does not exist yet, as a superuser: the
script creates two roles, `anon` and `authenticated`. The connection comes from the usual `PG*` variables.

```bash
bash demo/replay.sh
```

It stops at the first difference with `expected/`. In the operation files the columns are: number,
operation, expected, observed, kind. "Expected" is always the value before the fixes;
`expected/before_after.csv` puts both runs side by side.

## What it does not prove

- It shows what this database did. It says nothing about another one: neither that it leaks, nor that it is
  safe.
- The tenant is simulated: a role can change the `demo.current_org` setting itself. The demonstration shows
  what each policy does for a given tenant, not a trusted way to know which tenant is calling. The seven
  fixes are not a complete isolation.
- The checks on tenant columns and on `SECURITY DEFINER` functions are catalog checks only.
  `org_task_count` has a pinned `search_path`, so the audit reports nothing, and still counts the rows of any
  tenant.
