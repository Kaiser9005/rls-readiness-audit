-- fixes.sql — the fixes of the "audit with fixes" demonstration.
--
-- INVENTED database only (schema_demo.sql). Nothing here comes from a real product
-- or customer. Run as a superuser, in the throwaway database, after schema_demo.sql:
--   psql -X -q -v ON_ERROR_STOP=1 -d rls_demo -f fixes.sql
--
-- Seven findings of the audit are fixed, each by a small change that ties the policy or the function
-- to the current organization. That organization is simulated (see schema_demo.sql): the fixes do not
-- establish a trusted tenant identity, nor complete tenant isolation. The four remaining findings
-- (countries, messages, contact_requests, audit_trail) are patterns to classify with the owner:
-- they are left as they are, on purpose.

\set ON_ERROR_STOP on

BEGIN;

-- 1. invoices_legacy — RLS was never enabled.
ALTER TABLE public.invoices_legacy ENABLE ROW LEVEL SECURITY;
CREATE POLICY invoices_legacy_all ON public.invoices_legacy
  FOR ALL TO authenticated
  USING (organization_id = public.current_org())
  WITH CHECK (organization_id = public.current_org());

-- 2. bookmarks — ALL policy USING (true): reads and writes were open.
ALTER POLICY bookmarks_all ON public.bookmarks
  USING (organization_id = public.current_org())
  WITH CHECK (organization_id = public.current_org());

-- 3. projects — SELECT policy USING (true): reads were open.
ALTER POLICY projects_select ON public.projects
  USING (organization_id = public.current_org());

-- 4. comments — INSERT policy WITH CHECK (true): a row could be written for another organization.
ALTER POLICY comments_insert ON public.comments
  WITH CHECK (organization_id = public.current_org());

-- 5. notes — tenant USING, but WITH CHECK (true): same write hole, on INSERT and UPDATE.
ALTER POLICY notes_all ON public.notes
  WITH CHECK (organization_id = public.current_org());

-- 6. tickets — INSERT policy without expression: nobody could write, not even for their own organization.
ALTER POLICY tickets_insert ON public.tickets
  WITH CHECK (organization_id = public.current_org());

-- 7. org_customer_count — SECURITY DEFINER without a pinned search_path. The audit reports the
--    search_path only. Reading the function shows a second problem that the seven checks do not see:
--    any organization could count the customers of another one. Both are changed here. org_task_count has
--    the same second problem and is left as it is: its search_path is pinned, so the audit says nothing.
CREATE OR REPLACE FUNCTION public.org_customer_count(p_org uuid) RETURNS bigint
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $fn$
  SELECT count(*) FROM public.customers
  WHERE organization_id = p_org AND p_org = public.current_org()
$fn$;

COMMIT;
