#!/usr/bin/env bash
# Replays the demonstration and compares every output with expected/. Stops at the first difference.
# Needs a fresh, THROWAWAY PostgreSQL 15 instance where rls_demo does not exist, and a superuser.
# Connection: the usual PG* variables (PGHOST, PGPORT, PGUSER).
set -euo pipefail
cd "$(dirname "$0")"

run()  { psql -X -q -t --csv -v ON_ERROR_STOP=1 -d rls_demo -f "$1"; }
same() { run "$1" | diff - "expected/$2"; echo "same: $2"; }

createdb rls_demo
run schema_demo.sql
same ../audit/rls_audit.sql       findings.csv
same cross_tenant_operations.sql  operations.csv
same control_operations.sql       controls.csv

run fixes.sql
same ../audit/rls_audit.sql       findings_after_fixes.csv
same cross_tenant_operations.sql  operations_after_fixes.csv
same control_operations.sql       controls_after_fixes.csv
echo "all six outputs are the same"
