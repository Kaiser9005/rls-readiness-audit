# Demonstration: an invented database, audited and fixed

Everything here is made up: 14 tables and two organizations, A and B. No real company, no customer data.

| File | What it is |
|---|---|
| `schema_demo.sql` | the invented database: positive and negative cases for each check |
| `cross_tenant_operations.sql` | 30 reads and writes run by ordinary roles, plus 2 role checks |
| `control_operations.sql` | 15 more operations, plus 1 role check: can each organization still work on its own rows? |
| `fixes.sql` | seven fixes; four findings are left on purpose, for the owner to classify |
| `expected/` | the outputs observed on PostgreSQL 15 |
| `reports/` | three sample reports, made from those outputs |

## Sample reports

GitHub shows the source of an HTML file; these links open the pages.

- [Audit with observed operations](https://kaiser9005.github.io/rls-readiness-audit/demo/reports/sample-report.html)
- [Catalog audit only](https://kaiser9005.github.io/rls-readiness-audit/demo/reports/sample-report-catalog-only.html)
- [After the seven fixes](https://kaiser9005.github.io/rls-readiness-audit/demo/reports/sample-report-after-fixes.html)

## Replay it

Use a **throwaway PostgreSQL 15 instance**, as a superuser: the script creates two roles, `anon` and
`authenticated`. From this folder:

```bash
createdb rls_demo
run() { psql -X -q -t --csv -v ON_ERROR_STOP=1 -d rls_demo -f "$1"; }

run schema_demo.sql
run ../audit/rls_audit.sql          | diff - expected/findings.csv
run cross_tenant_operations.sql     | diff - expected/operations.csv
run control_operations.sql          | diff - expected/controls.csv

run fixes.sql
run ../audit/rls_audit.sql          | diff - expected/findings_after_fixes.csv
run cross_tenant_operations.sql     | diff - expected/operations_after_fixes.csv
run control_operations.sql          | diff - expected/controls_after_fixes.csv
```

No output from `diff` means the same result. In the operation files the columns are: number, operation,
expected, observed, kind. "Expected" is always the value before the fixes; `expected/before_after.csv`
puts both runs side by side.

## What it does not prove

It shows what this database did. It says nothing about another one: neither that it leaks, nor that it is
safe. The checks on tenant columns and on `SECURITY DEFINER` functions are catalog checks only.
