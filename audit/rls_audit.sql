-- rls_audit.sql — multi-tenant Row-Level-Security readiness audit for Postgres / Supabase.
--
-- CHANGES since the first published version, which stopped on a syntax error and returned nothing:
--   * check 4 rewritten: a write policy WITHOUT a WITH CHECK clause is no longer reported as a leak.
--     PostgreSQL applies the USING expression to written rows when an ALL or UPDATE policy has no
--     WITH CHECK (documentation, CREATE POLICY). The real write hole is WITH CHECK (true): reported.
--   * check 2 regraded: RLS enabled with zero policies denies every row. It is a drift risk, not a
--     leak, so it no longer carries the CRITICAL grade its own definition reserves for leaks.
--   * check 3 limited to PERMISSIVE policies: a RESTRICTIVE policy USING (true) opens nothing.
--     A permissive USING (true) with a matching RESTRICTIVE expression is reported apart (HIGH, to
--     classify: the check does not establish whether that expression narrows access by tenant).
--   * policies that define no expression at all are reported apart (they admit no row).
--   * the audit now runs in one read-only transaction, with search_path set to pg_catalog, pg_temp.
--     Before that, a user allowed to create functions in a schema of your path could have had one of them run
--     with your rights when you launched the audit.
--
-- WHAT IT DOES: read-only. Inspects your live schema's RLS posture and emits one findings table.
-- It never writes, never changes a policy, never reads row DATA — only catalog metadata
-- (pg_class, pg_policies, pg_proc, information_schema). Safe to run against production.
--
-- HOW TO RUN:
--   psql "$DATABASE_URL" -X -q -f rls_audit.sql                        # human-readable
--   psql "$DATABASE_URL" -X -q -t --csv -f rls_audit.sql > findings.csv  # for the report generator
--   (--csv quotes fields properly; the older "-t -A -F','" form breaks on any comma in a policy
--    name or in a finding's text.)
--   Run it in a fresh session, outside any transaction: it opens and commits its own.
--   psql is the tested way. In a web SQL editor, remove the \set line and issue ROLLBACK after an
--   error. An editor that shows only the last statement's result will show no finding: use psql.
--
-- The 7 checks below look for catalog patterns that can expose tenant data, or that deserve a
-- review. Checks 3 and 4 each have a second variant, so the output can carry 9 check names.
-- A finding is a pattern for a human to verify, not a proven breach: this script reads the
-- catalog. It attempts no cross-tenant read or write, so it shows neither that a read is isolated
-- nor that a write goes through, and it says nothing about how often a pattern leads to an incident.
--
-- SEVERITY grades the pattern, to be verified:
--           CRITICAL = if confirmed, a tenant can read or write another tenant's data.
--           HIGH      = an isolation gap to classify, or a privilege-escalation surface.
--           MEDIUM    = a hardening gap (defense-in-depth) or a drift risk.
--           INFO      = posture metric, not a defect.

\set ON_ERROR_STOP on

-- Read-only, and only the built-in functions and operators of pg_catalog are found by name: a function
-- such as public.array_position(text[], text), created by someone else, is never called.
BEGIN TRANSACTION READ ONLY;
SET LOCAL search_path = pg_catalog, pg_temp;

-- A single UNION-ALL result set: (severity, check, object, detail, remediation).
WITH

-- CHECK 1 (CRITICAL): tables with RLS DISABLED. The Postgres default is rls=off. No RLS filter then
-- applies. What a role can do across tenants depends on its effective SELECT, INSERT, UPDATE and DELETE
-- privileges. Default grants vary by platform and configuration: check yours.
c1 AS (
  SELECT 'CRITICAL' sev, 'rls-disabled' chk,
         n.nspname||'.'||c.relname obj,
         'RLS is NOT enabled — no RLS filter applies to this table: check which roles have effective SELECT, INSERT, UPDATE or DELETE privileges on it, and what cross-tenant operations those privileges permit' detail,
         'ALTER TABLE '||quote_ident(n.nspname)||'.'||quote_ident(c.relname)||' ENABLE ROW LEVEL SECURITY;' remediation
  FROM pg_class c JOIN pg_namespace n ON c.relnamespace = n.oid
  WHERE n.nspname = 'public' AND c.relkind = 'r'
    AND NOT c.relrowsecurity
    AND c.relname <> 'spatial_ref_sys'   -- PostGIS system table — documented exemption
),

-- CHECK 2 (MEDIUM): RLS enabled but ZERO policies. RLS-on + no-policy = deny-all for every role
-- that is subject to RLS. Superusers and BYPASSRLS roles are not; a table owner is only when FORCE ROW
-- LEVEL SECURITY is set. Nothing leaks.
-- The risk is what can come next: the application cannot read the table, and a permissive
-- USING(true) added to restore access would open it to every tenant. A drift risk, graded MEDIUM
-- by the definition above.
c2 AS (
  SELECT 'MEDIUM' sev, 'rls-on-no-policy' chk,
         n.nspname||'.'||c.relname obj,
         'RLS enabled but no policy defined — roles subject to RLS get no row and can write none, whatever their grants (superusers and BYPASSRLS roles are not subject to it, nor is the table owner unless FORCE ROW LEVEL SECURITY is set): not a leak; the risk is an over-wide policy added later to restore access' detail,
         'Add a tenant-scoped policy: USING (tenant_id = <your tenant predicate>)' remediation
  FROM pg_class c JOIN pg_namespace n ON c.relnamespace = n.oid
  WHERE n.nspname = 'public' AND c.relkind = 'r' AND c.relrowsecurity
    AND NOT EXISTS (SELECT 1 FROM pg_policies p WHERE p.schemaname = n.nspname AND p.tablename = c.relname)
),

-- CHECK 3: permissive USING(true) policies. The table has RLS on AND a policy, so an "is RLS on?"
-- checkbox passes, but this policy filters no existing row for its command. An explicit WITH CHECK may
-- still limit the rows written. Detect USING that is literally `true`
-- (whitespace-tolerant).
-- Only PERMISSIVE policies are reported: a RESTRICTIVE policy is AND-ed with the others, so a
-- RESTRICTIVE USING(true) restricts nothing but opens nothing either.
-- Policies are combined: permissive ones are OR-ed, then every RESTRICTIVE one is AND-ed. So a
-- permissive USING(true) is only as open as the RESTRICTIVE policies leave it. "narrowing" counts
-- the RESTRICTIVE policies of the same table that carry an expression other than `true`, cover the
-- same command (ALL, or the very command) and apply to all the roles of the permissive policy.
-- On an ALL or UPDATE policy with no WITH CHECK, USING(true) also governs written rows (the demo
-- table "bookmarks" exercises that case).
c3_base AS (
  SELECT p.schemaname, p.tablename, p.policyname, p.cmd, p.roles,
         (SELECT count(*)
            FROM pg_policies r
           WHERE r.schemaname = p.schemaname
             AND r.tablename = p.tablename
             AND r.permissive = 'RESTRICTIVE'
             AND r.qual IS NOT NULL
             AND btrim(lower(r.qual)) NOT IN ('true', '(true)')
             AND (r.cmd = 'ALL' OR r.cmd = p.cmd)
             AND ('public' = ANY (r.roles::text[]) OR p.roles::text[] <@ r.roles::text[])
         ) AS narrowing
  FROM pg_policies p
  WHERE p.schemaname = 'public'
    AND p.permissive = 'PERMISSIVE'
    AND p.qual IS NOT NULL
    AND btrim(lower(p.qual)) IN ('true', '(true)')
),

-- CHECK 3 (CRITICAL): permissive USING(true) for which this check finds no single RESTRICTIVE
-- policy covering the same command and all its roles. Limit of the check: a permissive policy
-- shared by two roles, with one RESTRICTIVE policy per role, is filtered for both roles and still
-- lands here (narrowing = 0). Hence "verify the effective access per role and command".
c3 AS (
  SELECT 'CRITICAL' sev, 'using-true' chk,
         schemaname||'.'||tablename||' ['||policyname||']' obj,
         'Permissive '||cmd||' policy has USING (true), and no single matching RESTRICTIVE policy was found by this check (same command, all the roles: '||array_to_string(roles, ' ')||') — verify the effective access per role and command with a cross-tenant read' detail,
         'Replace USING(true) with a tenant predicate, e.g. USING (tenant_id = <tenant fn>())' remediation
  FROM c3_base
  WHERE narrowing = 0
),

-- CHECK 3, second variant (HIGH): permissive USING(true) with at least one matching RESTRICTIVE
-- expression. The catalog cannot tell whether the restrictive expression scopes by tenant (a
-- restriction on a status column separates no tenant): an isolation gap to classify, and the
-- isolation is to be verified before the table is opened to a second tenant.
c3b AS (
  SELECT 'HIGH' sev, 'using-true-restricted' chk,
         schemaname||'.'||tablename||' ['||policyname||']' obj,
         'Permissive '||cmd||' policy has USING (true); '||narrowing::text||' RESTRICTIVE policy(ies) with an expression cover the same command and roles ('||array_to_string(roles, ' ')||') — they may filter existing rows, but this check does not establish whether they narrow access, enforce tenant isolation or account for every applicable restriction: verify the isolation before a second tenant uses this table' detail,
         'Review the RESTRICTIVE expression(s); prefer a tenant predicate in the permissive policy itself' remediation
  FROM c3_base
  WHERE narrowing > 0
),

-- CHECK 4 (CRITICAL): write policies that accept ANY new row — WITH CHECK (true). USING decides
-- which existing rows a role may touch; WITH CHECK decides which NEW row versions it may write.
-- A policy can isolate reads correctly (tenant-scoped USING, or a separate SELECT policy) and
-- still carry WITH CHECK (true): the role may then INSERT a row for another tenant, or UPDATE its
-- own rows into another tenant. Read-isolation without write-isolation is a cross-tenant write hole.
-- Observed on the demo database (../demo, PostgreSQL 15, operations 10 to 14): when the statement
-- also READS the row (WHERE on a column, RETURNING), PostgreSQL checks the new row against the
-- SELECT policies too. That narrows the hole (a filtered UPDATE, an INSERT ... RETURNING are
-- refused) but does not close it (a plain INSERT, an UPDATE that reads no column are accepted).
--
-- NOT reported, on purpose: an ALL or UPDATE policy that has a USING clause and no WITH CHECK.
-- PostgreSQL then applies the USING expression to the written rows as well, so a tenant-scoped
-- USING already blocks cross-tenant writes. Those policies are only counted (INFO row below).
c4 AS (
  SELECT 'CRITICAL' sev, 'with-check-true' chk,
         schemaname||'.'||tablename||' ['||policyname||']' obj,
         'Permissive '||cmd||' policy has WITH CHECK (true) — by itself it puts no tenant condition on the rows written by ('||array_to_string(roles, ' ')||'). Whether a cross-tenant write goes through also depends on the table grants, on the statement (one that reads the row is checked against the SELECT policies too) and on any RESTRICTIVE policy: verify with a write attempt' detail,
         'Replace WITH CHECK (true) with the tenant predicate, e.g. WITH CHECK (tenant_id = <tenant fn>())' remediation
  FROM pg_policies
  WHERE schemaname = 'public'
    AND permissive = 'PERMISSIVE'
    AND cmd IN ('ALL', 'INSERT', 'UPDATE')
    AND with_check IS NOT NULL
    AND btrim(lower(with_check)) IN ('true', '(true)')
),

-- CHECK 4, second variant (MEDIUM): policies that define NO expression — an INSERT policy without
-- WITH CHECK, or any other policy with neither USING nor WITH CHECK. Such a policy admits no row
-- by itself: the command works only through another policy, or fails. It is not a leak; it is a
-- policy that does not do what its author expected, and the risk is an over-wide replacement.
-- Observed on the demo database (../demo, PostgreSQL 15, operations 8 and 9): an INSERT policy with no
-- WITH CHECK refuses every insert, own tenant included.
c4b AS (
  SELECT 'MEDIUM' sev, 'policy-no-expression' chk,
         schemaname||'.'||tablename||' ['||policyname||']' obj,
         cmd||' policy defines no expression (no USING, no WITH CHECK) — it admits no row by itself; the command works only through another policy, or is refused' detail,
         'Give the policy its tenant predicate (WITH CHECK for INSERT, USING otherwise) or drop it' remediation
  FROM pg_policies
  WHERE schemaname = 'public'
    AND permissive = 'PERMISSIVE'   -- an expression-less RESTRICTIVE policy narrows nothing: no finding
    AND qual IS NULL
    AND with_check IS NULL
),

-- CHECK 5 (HIGH): tables with none of the usual tenant discriminator columns (tenant_id /
-- organization_id / org_id / account_id / company_id / workspace_id). Catalog check only: such a
-- table is global reference data (fine), or scoped through its parent table by a policy that joins
-- the parent (fine), or it carries its tenant under another column name, or it is un-scoped tenant
-- data. The catalog cannot tell which: flag for a human to classify.
c5 AS (
  SELECT 'HIGH' sev, 'no-tenant-column' chk,
         n.nspname||'.'||c.relname obj,
         'No tenant discriminator column found (tenant_id/organization_id/org_id/account_id/company_id/workspace_id) — to classify: global reference data, a table scoped through its parent (policy joining the parent table), a tenant column under another name, or un-scoped tenant data. Catalog check only' detail,
         'If un-scoped tenant data: add a tenant column + policy. If scoped through a parent: check the joining policy. If shared reference: a read-all + admin-write policy.' remediation
  FROM pg_class c JOIN pg_namespace n ON c.relnamespace = n.oid
  WHERE n.nspname = 'public' AND c.relkind = 'r' AND c.relname <> 'spatial_ref_sys'
    AND NOT EXISTS (
      SELECT 1 FROM pg_attribute a
      WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
        AND a.attname IN ('tenant_id','organization_id','org_id','account_id','company_id','workspace_id')
    )
),

-- CHECK 6 (HIGH): SECURITY DEFINER functions without a locked search_path. A DEFINER function runs
-- with the owner's privileges; if its search_path is mutable, a caller who can create objects in a
-- schema of that path can shadow a table/function it references. A fixed search_path that holds only
-- trusted schemas, with pg_temp last, closes this. LIMIT: the check sees only that a search_path is set,
-- not which schemas it holds, nor who may create objects in them. No escalation is attempted.
c6 AS (
  SELECT 'HIGH' sev, 'definer-mutable-search-path' chk,
         n.nspname||'.'||p.proname obj,
         'SECURITY DEFINER function without a pinned search_path — privilege-escalation surface. Catalog check only: whether it can be exploited depends on who may execute it and who may create objects in a schema of its search path' detail,
         'ALTER FUNCTION '||quote_ident(n.nspname)||'.'||quote_ident(p.proname)||'(...) SET search_path = pg_catalog, pg_temp; -- then schema-qualify every reference; if another schema stays in the path, check who holds CREATE on it' remediation
  FROM pg_proc p JOIN pg_namespace n ON p.pronamespace = n.oid
  WHERE n.nspname = 'public' AND p.prosecdef
    AND NOT EXISTS (SELECT 1 FROM unnest(coalesce(p.proconfig, '{}')) cfg WHERE cfg LIKE 'search_path=%')
),

-- CHECK 7 (MEDIUM): anon role with write grants on a public table. Even with RLS, an explicit
-- INSERT/UPDATE/DELETE grant to anon is a defense-in-depth smell (and a foot-gun if a permissive
-- policy ever lands). LIMIT: only explicit table-level grants to anon that the auditing session can see;
-- privileges held through another role or through PUBLIC are outside this check. Belt-and-suspenders: revoke anon writes unless a public form genuinely needs it.
c7 AS (
  SELECT DISTINCT 'MEDIUM' sev, 'anon-write-grant' chk,
         table_schema||'.'||table_name obj,
         'anon role holds a '||privilege_type||' grant — revoke unless a public/anon flow needs it' detail,
         'REVOKE '||privilege_type||' ON '||quote_ident(table_schema)||'.'||quote_ident(table_name)||' FROM anon;' remediation
  FROM information_schema.role_table_grants
  WHERE table_schema = 'public' AND grantee = 'anon'
    AND privilege_type IN ('INSERT','UPDATE','DELETE','TRUNCATE')
),

-- INFO: posture metrics (the numerator/denominator a buyer wants on the cover page).
info AS (
  SELECT 'INFO' sev, 'posture' chk, 'public schema' obj,
    (SELECT count(*)::text FROM pg_class c JOIN pg_namespace n ON c.relnamespace=n.oid WHERE n.nspname='public' AND c.relkind='r')
    ||' tables; '||
    (SELECT count(*)::text FROM pg_class c JOIN pg_namespace n ON c.relnamespace=n.oid WHERE n.nspname='public' AND c.relkind='r' AND c.relrowsecurity)
    ||' RLS-enabled; '||
    (SELECT count(*)::text FROM pg_policies WHERE schemaname='public')||' policies' detail,
    'baseline metric' remediation
),

-- INFO: ALL / UPDATE policies that rely on USING for their write check. Counted so the reader
-- knows the audit saw them. The count says nothing about the expressions themselves: a policy
-- counted here is as good, or as bad, as its USING expression.
info_implicit AS (
  SELECT 'INFO' sev, 'implicit-with-check' chk, 'public schema' obj,
         count(*)::text||' permissive ALL/UPDATE policies have no explicit WITH CHECK — PostgreSQL reuses their USING expression as the check on written rows: each of those USING expressions is also the write rule, to be reviewed as such (a USING (true) among them is reported by check 3)' detail,
         'none by itself; review the USING expressions' remediation
  FROM pg_policies
  WHERE schemaname = 'public'
    AND permissive = 'PERMISSIVE'
    AND cmd IN ('ALL', 'UPDATE')
    AND qual IS NOT NULL
    AND with_check IS NULL
  HAVING count(*) > 0
)

SELECT sev AS severity, chk AS check, obj AS object, detail, remediation
FROM (
  SELECT * FROM info
  UNION ALL SELECT * FROM info_implicit
  UNION ALL SELECT * FROM c1
  UNION ALL SELECT * FROM c2
  UNION ALL SELECT * FROM c3
  UNION ALL SELECT * FROM c3b
  UNION ALL SELECT * FROM c4
  UNION ALL SELECT * FROM c4b
  UNION ALL SELECT * FROM c5
  UNION ALL SELECT * FROM c6
  UNION ALL SELECT * FROM c7
) findings
-- Sorted on the INPUT columns (sev, chk, obj): "check" is a reserved word, and sorting on the output
-- alias stops PostgreSQL 15 with 'syntax error at or near "check"'.
ORDER BY array_position(ARRAY['CRITICAL','HIGH','MEDIUM','INFO'], sev), chk, obj;

COMMIT;
