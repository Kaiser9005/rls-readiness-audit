-- control_operations.sql — extra operations for the "before / after the fixes" demonstration.
--
-- cross_tenant_operations.sql mostly shows what must be refused. A fix is only good if the
-- owner of the rows can still work: these operations add that side for each table that is fixed,
-- plus a few cross-tenant operations the first script does not run. Same database, same role,
-- same output format, same meaning of the observed values:
--   psql -X -q -t --csv -v ON_ERROR_STOP=1 -d rls_demo -f control_operations.sql > controls.csv
-- The "expected" column is the value BEFORE the fixes. Values after the fixes: expected/before_after.csv.
-- Everything runs inside one transaction that is ROLLED BACK.
--
--   A = 11111111-1111-4111-8111-111111111111     B = 22222222-2222-4222-8222-222222222222

\set ON_ERROR_STOP on

BEGIN;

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

SELECT 40, 'guard: current role is authenticated, neither superuser nor bypassrls',
       'authenticated false false',
       current_user || ' ' || (SELECT rolsuper::text || ' ' || rolbypassrls::text FROM pg_roles WHERE rolname = current_user),
       'role check';

-- ── projects ─────────────────────────────────────────────────────────────────────────────────
SELECT 41, 'projects: own rows visible (control)', '2',
       (SELECT count(*)::text FROM public.projects WHERE organization_id = '11111111-1111-4111-8111-111111111111'),
       'own tenant';
SELECT 42, 'projects: rows visible with no tenant filter', '4',
       (SELECT count(*)::text FROM public.projects),
       'all tenants';

-- ── invoices_legacy ──────────────────────────────────────────────────────────────────────────
SELECT 43, 'invoices_legacy: own rows visible (control)', '2',
       (SELECT count(*)::text FROM public.invoices_legacy WHERE organization_id = '11111111-1111-4111-8111-111111111111'),
       'own tenant';
SELECT 44, 'invoices_legacy: INSERT an own row (control)', 'accepted',
       public.demo_try($q$INSERT INTO public.invoices_legacy (organization_id, label) VALUES ('11111111-1111-4111-8111-111111111111', 'w44')$q$),
       'own tenant';
SELECT 45, 'invoices_legacy: UPDATE rows of B', 'accepted',
       public.demo_try($q$UPDATE public.invoices_legacy SET label = 'w45' WHERE organization_id = '22222222-2222-4222-8222-222222222222'$q$),
       'other tenant';

-- ── bookmarks ────────────────────────────────────────────────────────────────────────────────
SELECT 46, 'bookmarks: own rows visible (control)', '2',
       (SELECT count(*)::text FROM public.bookmarks WHERE organization_id = '11111111-1111-4111-8111-111111111111'),
       'own tenant';
SELECT 47, 'bookmarks: INSERT an own row (control)', 'accepted',
       public.demo_try($q$INSERT INTO public.bookmarks (organization_id, label) VALUES ('11111111-1111-4111-8111-111111111111', 'w47')$q$),
       'own tenant';
SELECT 48, 'bookmarks: UPDATE rows of B', 'accepted',
       public.demo_try($q$UPDATE public.bookmarks SET label = 'w48' WHERE organization_id = '22222222-2222-4222-8222-222222222222'$q$),
       'other tenant';
SELECT 49, 'bookmarks: DELETE rows of B', 'accepted',
       public.demo_try($q$DELETE FROM public.bookmarks WHERE organization_id = '22222222-2222-4222-8222-222222222222'$q$),
       'other tenant';

-- ── comments, notes, tickets ─────────────────────────────────────────────────────────────────
SELECT 50, 'comments: INSERT an own row (control)', 'accepted',
       public.demo_try($q$INSERT INTO public.comments (organization_id, label) VALUES ('11111111-1111-4111-8111-111111111111', 'w50')$q$),
       'own tenant';
SELECT 51, 'notes: INSERT an own row (control)', 'accepted',
       public.demo_try($q$INSERT INTO public.notes (organization_id, label) VALUES ('11111111-1111-4111-8111-111111111111', 'w51')$q$),
       'own tenant';
SELECT 52, 'notes: UPDATE an own row, same tenant (control)', 'accepted',
       public.demo_try($q$UPDATE public.notes SET label = 'w52' WHERE label = 'seed-a-2'$q$),
       'own tenant';
SELECT 53, 'tickets: own rows visible (control)', '2',
       (SELECT count(*)::text FROM public.tickets WHERE organization_id = '11111111-1111-4111-8111-111111111111'),
       'own tenant';

-- ── org_customer_count — SECURITY DEFINER: it reads the table with its owner's rights. ─────────
SELECT 54, 'org_customer_count: count for the own organization (control)', '2',
       public.org_customer_count('11111111-1111-4111-8111-111111111111')::text,
       'own tenant';
SELECT 55, 'org_customer_count: count for B', '2',
       public.org_customer_count('22222222-2222-4222-8222-222222222222')::text,
       'other tenant';

RESET ROLE;
ROLLBACK;
