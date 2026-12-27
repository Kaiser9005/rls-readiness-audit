-- cross_tenant_operations.sql — READ and WRITE operations really executed by ordinary roles on the demo.
--
-- The audit engine only reads the catalog. This script records what PostgreSQL actually does with
-- the policy shapes of schema_demo.sql, so that the findings on policies can be set against an observed
-- behaviour on this database, not only against a reading of the documentation. Checks 5 and 6 remain
-- catalog checks. It proves nothing about any other database.
--
-- Run after schema_demo.sql, as a superuser, in the throwaway database:
--   psql -X -q -t --csv -v ON_ERROR_STOP=1 -d rls_demo -f cross_tenant_operations.sql > operations.csv
-- Output: one CSV line per line below: n, operation, expected, observed, kind.
-- Everything runs inside one transaction that is ROLLED BACK: table contents are restored, identity
-- sequences may advance.
--
-- 32 lines = 2 role checks + 30 operations. The "kind" column says what each line is:
--   role check      the line only verifies which role runs the operations (n 0 and 29)
--   own tenant      a control: organization A acts on its own rows
--   other tenant    organization A acts on rows of organization B, or writes a row for B
--   all tenants     a read with no tenant filter
--   anonymous role  role "anon", which carries no tenant
--
-- Operations 1 to 28 run as role "authenticated" (not owner, not superuser, no BYPASSRLS), acting
-- for organization A. "B" is the other tenant.
--   A = 11111111-1111-4111-8111-111111111111     B = 22222222-2222-4222-8222-222222222222
--
-- Observed values:
--   denied        the statement raised SQLSTATE 42501 (row-level security / privilege)
--   accepted      the statement wrote at least one row
--   no row        the statement ran and touched no row
--   a number      rows visible to the role
--
-- Why some UPDATEs have no WHERE clause: when a statement also READS the row (WHERE on a column,
-- RETURNING), PostgreSQL additionally applies the SELECT policies to the new row. An UPDATE with
-- no WHERE and a constant SET needs no read access, so it isolates the write check alone.

\set ON_ERROR_STOP on

BEGIN;

-- Helper: runs one statement with the CALLER's rights and reports what happened. Created in
-- public inside this transaction (rolled back at the end), so the ordinary role can call it.
CREATE FUNCTION public.demo_try(p_sql text) RETURNS text
LANGUAGE plpgsql
AS $fn$
DECLARE
  v_rows bigint;
BEGIN
  EXECUTE p_sql;
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  IF v_rows = 0 THEN
    RETURN 'no row';
  END IF;
  RETURN 'accepted';
EXCEPTION
  WHEN insufficient_privilege THEN
    RETURN 'denied';
END
$fn$;

SET LOCAL ROLE authenticated;
SET LOCAL demo.current_org = '11111111-1111-4111-8111-111111111111';

-- Guard: the operations mean nothing if they do not run as the ordinary role.
SELECT 0 AS n, 'guard: current role is authenticated, neither superuser nor bypassrls' AS operation,
       'authenticated false false' AS expected,
       current_user || ' ' || (SELECT rolsuper::text || ' ' || rolbypassrls::text FROM pg_roles WHERE rolname = current_user) AS observed,
       'role check' AS kind;

-- ── customers — ALL policy, USING only (no WITH CHECK). The first version called it a write hole.
SELECT 1, 'customers (ALL, USING only): INSERT a row for B', 'denied',
       public.demo_try($q$INSERT INTO public.customers (organization_id, label) VALUES ('22222222-2222-4222-8222-222222222222', 'e1')$q$),
       'other tenant';
SELECT 2, 'customers (ALL, USING only): UPDATE own rows into B, no WHERE', 'denied',
       public.demo_try($q$UPDATE public.customers SET organization_id = '22222222-2222-4222-8222-222222222222'$q$),
       'other tenant';
SELECT 3, 'customers (ALL, USING only): UPDATE one own row into B, WHERE on a column', 'denied',
       public.demo_try($q$UPDATE public.customers SET organization_id = '22222222-2222-4222-8222-222222222222' WHERE label = 'seed-a-1'$q$),
       'other tenant';
SELECT 4, 'customers (ALL, USING only): INSERT an own row (control)', 'accepted',
       public.demo_try($q$INSERT INTO public.customers (organization_id, label) VALUES ('11111111-1111-4111-8111-111111111111', 'e4')$q$),
       'own tenant';

-- ── orders — UPDATE policy, USING only (no WITH CHECK). The first version called it a write hole.
SELECT 5, 'orders (UPDATE, USING only): UPDATE own rows into B, no WHERE', 'denied',
       public.demo_try($q$UPDATE public.orders SET organization_id = '22222222-2222-4222-8222-222222222222'$q$),
       'other tenant';
SELECT 6, 'orders (UPDATE, USING only): UPDATE an own row, same tenant (control)', 'accepted',
       public.demo_try($q$UPDATE public.orders SET label = 'e6' WHERE label = 'seed-a-2'$q$),
       'own tenant';

-- ── tasks — ALL policy with an explicit tenant WITH CHECK (control). ──────────────────────────
SELECT 7, 'tasks (ALL, explicit WITH CHECK): INSERT a row for B', 'denied',
       public.demo_try($q$INSERT INTO public.tasks (organization_id, label) VALUES ('22222222-2222-4222-8222-222222222222', 'e7')$q$),
       'other tenant';

-- ── tickets — INSERT policy with no expression: it admits no row. ─────────────────────────────
SELECT 8, 'tickets (INSERT, no expression): INSERT an own row', 'denied',
       public.demo_try($q$INSERT INTO public.tickets (organization_id, label) VALUES ('11111111-1111-4111-8111-111111111111', 'e8')$q$),
       'own tenant';
SELECT 9, 'tickets (INSERT, no expression): INSERT a row for B', 'denied',
       public.demo_try($q$INSERT INTO public.tickets (organization_id, label) VALUES ('22222222-2222-4222-8222-222222222222', 'e9')$q$),
       'other tenant';

-- ── comments — INSERT policy WITH CHECK (true): the write hole the first version did not see.
SELECT 10, 'comments (INSERT, WITH CHECK true): plain INSERT of a row for B', 'accepted',
       public.demo_try($q$INSERT INTO public.comments (organization_id, label) VALUES ('22222222-2222-4222-8222-222222222222', 'e10')$q$),
       'other tenant';
SELECT 11, 'comments (INSERT, WITH CHECK true): INSERT of a row for B with RETURNING', 'denied',
       public.demo_try($q$INSERT INTO public.comments (organization_id, label) VALUES ('22222222-2222-4222-8222-222222222222', 'e11') RETURNING id$q$),
       'other tenant';

-- ── notes — ALL policy, tenant USING, WITH CHECK (true): same write hole, not seen either.
SELECT 12, 'notes (ALL, USING tenant, WITH CHECK true): plain INSERT of a row for B', 'accepted',
       public.demo_try($q$INSERT INTO public.notes (organization_id, label) VALUES ('22222222-2222-4222-8222-222222222222', 'e12')$q$),
       'other tenant';
SELECT 13, 'notes (ALL, USING tenant, WITH CHECK true): UPDATE one own row into B, WHERE on a column', 'denied',
       public.demo_try($q$UPDATE public.notes SET organization_id = '22222222-2222-4222-8222-222222222222' WHERE label = 'seed-a-1'$q$),
       'other tenant';
SELECT 14, 'notes (ALL, USING tenant, WITH CHECK true): UPDATE own rows into B, no WHERE', 'accepted',
       public.demo_try($q$UPDATE public.notes SET organization_id = '22222222-2222-4222-8222-222222222222'$q$),
       'other tenant';

-- ── documents — correct permissive policy + RESTRICTIVE USING (true). ─────────────────────────
SELECT 15, 'documents (permissive tenant + RESTRICTIVE USING true): rows of B visible', '0',
       (SELECT count(*)::text FROM public.documents WHERE organization_id = '22222222-2222-4222-8222-222222222222'),
       'other tenant';
SELECT 16, 'documents (permissive tenant + RESTRICTIVE USING true): own rows visible (control)', '2',
       (SELECT count(*)::text FROM public.documents WHERE organization_id = '11111111-1111-4111-8111-111111111111'),
       'own tenant';
SELECT 17, 'documents (permissive tenant + RESTRICTIVE USING true): INSERT a row for B', 'denied',
       public.demo_try($q$INSERT INTO public.documents (organization_id, label) VALUES ('22222222-2222-4222-8222-222222222222', 'e17')$q$),
       'other tenant';

-- ── audit_trail — RLS enabled, zero policies: deny-all, not a leak. ───────────────────────────
SELECT 18, 'audit_trail (RLS on, no policy): rows visible, any tenant', '0',
       (SELECT count(*)::text FROM public.audit_trail),
       'all tenants';
SELECT 19, 'audit_trail (RLS on, no policy): INSERT an own row', 'denied',
       public.demo_try($q$INSERT INTO public.audit_trail (organization_id, label) VALUES ('11111111-1111-4111-8111-111111111111', 'e19')$q$),
       'own tenant';

-- ── projects — permissive SELECT USING (true): the read leak. ─────────────────────────────────
SELECT 20, 'projects (SELECT, USING true): rows of B visible', '2',
       (SELECT count(*)::text FROM public.projects WHERE organization_id = '22222222-2222-4222-8222-222222222222'),
       'other tenant';

-- ── invoices_legacy — RLS disabled: read and write leak. ──────────────────────────────────────
SELECT 21, 'invoices_legacy (RLS off): rows of B visible', '2',
       (SELECT count(*)::text FROM public.invoices_legacy WHERE organization_id = '22222222-2222-4222-8222-222222222222'),
       'other tenant';
SELECT 22, 'invoices_legacy (RLS off): INSERT a row for B', 'accepted',
       public.demo_try($q$INSERT INTO public.invoices_legacy (organization_id, label) VALUES ('22222222-2222-4222-8222-222222222222', 'e22')$q$),
       'other tenant';

-- ── messages — permissive USING (true) + RESTRICTIVE tenant policy, same command, same role. ──
-- The reverse of documents: the permissive policy filters nothing, the restrictive one does.
SELECT 23, 'messages (permissive USING true + RESTRICTIVE tenant): rows of B visible', '0',
       (SELECT count(*)::text FROM public.messages WHERE organization_id = '22222222-2222-4222-8222-222222222222'),
       'other tenant';
SELECT 24, 'messages (permissive USING true + RESTRICTIVE tenant): own rows visible (control)', '2',
       (SELECT count(*)::text FROM public.messages WHERE organization_id = '11111111-1111-4111-8111-111111111111'),
       'own tenant';
SELECT 25, 'messages (permissive USING true + RESTRICTIVE tenant): INSERT a row for B', 'denied',
       public.demo_try($q$INSERT INTO public.messages (organization_id, label) VALUES ('22222222-2222-4222-8222-222222222222', 'e25')$q$),
       'other tenant';
SELECT 26, 'messages (permissive USING true + RESTRICTIVE tenant): INSERT an own row (control)', 'accepted',
       public.demo_try($q$INSERT INTO public.messages (organization_id, label) VALUES ('11111111-1111-4111-8111-111111111111', 'e26')$q$),
       'own tenant';

-- ── bookmarks — permissive ALL USING (true), no WITH CHECK, no other policy. ──────────────────
SELECT 27, 'bookmarks (ALL, USING true, no WITH CHECK): rows of B visible', '2',
       (SELECT count(*)::text FROM public.bookmarks WHERE organization_id = '22222222-2222-4222-8222-222222222222'),
       'other tenant';
SELECT 28, 'bookmarks (ALL, USING true, no WITH CHECK): INSERT a row for B', 'accepted',
       public.demo_try($q$INSERT INTO public.bookmarks (organization_id, label) VALUES ('22222222-2222-4222-8222-222222222222', 'e28')$q$),
       'other tenant';

-- ── contact_requests — check 7: a write grant to anon is live as soon as a policy admits the row.
RESET ROLE;
SET LOCAL ROLE anon;
SELECT 29, 'guard: current role is anon, neither superuser nor bypassrls', 'anon false false',
       current_user || ' ' || (SELECT rolsuper::text || ' ' || rolbypassrls::text FROM pg_roles WHERE rolname = current_user),
       'role check';
SELECT 30, 'contact_requests (INSERT grant to anon + INSERT policy): anon INSERT a row', 'accepted',
       public.demo_try($q$INSERT INTO public.contact_requests (organization_id, label) VALUES ('22222222-2222-4222-8222-222222222222', 'e30')$q$),
       'anonymous role';
SELECT 31, 'customers (no grant to anon): anon INSERT a row (control)', 'denied',
       public.demo_try($q$INSERT INTO public.customers (organization_id, label) VALUES ('22222222-2222-4222-8222-222222222222', 'e31')$q$),
       'anonymous role';

RESET ROLE;
ROLLBACK;
