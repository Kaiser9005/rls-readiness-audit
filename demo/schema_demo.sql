-- schema_demo.sql — INVENTED database to test the RLS audit script.
--
-- Every table, name and value here is made up. Nothing comes from a real product or customer.
-- Two invented tenants ("organizations"):
--   A = 11111111-1111-4111-8111-111111111111
--   B = 22222222-2222-4222-8222-222222222222
--
-- Run as a superuser, in a THROWAWAY database of a THROWAWAY PostgreSQL 15 instance:
--   psql -X -q -v ON_ERROR_STOP=1 -d rls_demo -f schema_demo.sql
-- It creates two instance-level roles (anon, authenticated): do not run it on a shared instance.
--
-- One positive case and one negative case per check of the engine, plus two combinations of
-- permissive and restrictive policies (documents, messages). The expected findings are in
-- expected/findings.csv. "First version" below is the audit script as first published, with only its
-- sort line repaired so that it could run; "This version" is ../audit/rls_audit.sql.

\set ON_ERROR_STOP on

-- ── Roles ────────────────────────────────────────────────────────────────────────────────────
DO $roles$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    CREATE ROLE anon NOLOGIN;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    CREATE ROLE authenticated NOLOGIN;
  END IF;
END
$roles$;

GRANT USAGE ON SCHEMA public TO anon, authenticated;

-- ── Tenant predicate ─────────────────────────────────────────────────────────────────────────
-- The current tenant is read from a transaction-local setting. Invoker rights: not a finding.
-- SIMULATED identity: a role can change this setting itself. The demonstration shows what each policy
-- shape does for a given tenant; it does not show a trusted way to know which tenant is calling.
CREATE FUNCTION public.current_org() RETURNS uuid
LANGUAGE sql STABLE
AS $fn$ SELECT nullif(current_setting('demo.current_org', true), '')::uuid $fn$;

-- ── Tables ───────────────────────────────────────────────────────────────────────────────────
-- customers — ALL policy, USING only (no WITH CHECK).
--   First version: HIGH no-with-check (FALSE POSITIVE). This version: no finding.
CREATE TABLE public.customers (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  organization_id uuid NOT NULL,
  label text NOT NULL
);
ALTER TABLE public.customers ENABLE ROW LEVEL SECURITY;
CREATE POLICY customers_all ON public.customers
  FOR ALL TO authenticated
  USING (organization_id = public.current_org());

-- orders — SELECT + INSERT (with check) + UPDATE policy with USING only.
--   First version: HIGH no-with-check on orders_update (FALSE POSITIVE). This version: no finding.
CREATE TABLE public.orders (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  organization_id uuid NOT NULL,
  label text NOT NULL
);
ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;
CREATE POLICY orders_select ON public.orders
  FOR SELECT TO authenticated
  USING (organization_id = public.current_org());
CREATE POLICY orders_insert ON public.orders
  FOR INSERT TO authenticated
  WITH CHECK (organization_id = public.current_org());
CREATE POLICY orders_update ON public.orders
  FOR UPDATE TO authenticated
  USING (organization_id = public.current_org());

-- tasks — ALL policy with an explicit tenant WITH CHECK. Clean in both versions (negative case).
CREATE TABLE public.tasks (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  organization_id uuid NOT NULL,
  label text NOT NULL
);
ALTER TABLE public.tasks ENABLE ROW LEVEL SECURITY;
CREATE POLICY tasks_all ON public.tasks
  FOR ALL TO authenticated
  USING (organization_id = public.current_org())
  WITH CHECK (organization_id = public.current_org());

-- comments — tenant-scoped SELECT, INSERT policy WITH CHECK (true): a REAL write hole.
--   First version: no finding (FALSE NEGATIVE). This version: CRITICAL with-check-true.
CREATE TABLE public.comments (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  organization_id uuid NOT NULL,
  label text NOT NULL
);
ALTER TABLE public.comments ENABLE ROW LEVEL SECURITY;
CREATE POLICY comments_select ON public.comments
  FOR SELECT TO authenticated
  USING (organization_id = public.current_org());
CREATE POLICY comments_insert ON public.comments
  FOR INSERT TO authenticated
  WITH CHECK (true);

-- notes — ALL policy, tenant-scoped USING but WITH CHECK (true): a REAL write hole.
--   First version: no finding (FALSE NEGATIVE). This version: CRITICAL with-check-true.
CREATE TABLE public.notes (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  organization_id uuid NOT NULL,
  label text NOT NULL
);
ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;
CREATE POLICY notes_all ON public.notes
  FOR ALL TO authenticated
  USING (organization_id = public.current_org())
  WITH CHECK (true);

-- tickets — tenant-scoped SELECT, INSERT policy with NO expression at all.
--   First version: HIGH no-with-check. This version: MEDIUM policy-no-expression (the policy admits no row).
CREATE TABLE public.tickets (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  organization_id uuid NOT NULL,
  label text NOT NULL
);
ALTER TABLE public.tickets ENABLE ROW LEVEL SECURITY;
CREATE POLICY tickets_select ON public.tickets
  FOR SELECT TO authenticated
  USING (organization_id = public.current_org());
CREATE POLICY tickets_insert ON public.tickets
  FOR INSERT TO authenticated;

-- projects — permissive SELECT policy USING (true) on tenant data: "RLS theatre".
--   Both versions: CRITICAL using-true (positive case of check 3).
CREATE TABLE public.projects (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  organization_id uuid NOT NULL,
  label text NOT NULL
);
ALTER TABLE public.projects ENABLE ROW LEVEL SECURITY;
CREATE POLICY projects_select ON public.projects
  FOR SELECT TO authenticated
  USING (true);

-- documents — a correct permissive policy plus a RESTRICTIVE policy USING (true).
--   First version: CRITICAL using-true AND HIGH no-with-check on documents_guard (two FALSE POSITIVES).
--   This version: no finding.
CREATE TABLE public.documents (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  organization_id uuid NOT NULL,
  label text NOT NULL
);
ALTER TABLE public.documents ENABLE ROW LEVEL SECURITY;
CREATE POLICY documents_all ON public.documents
  FOR ALL TO authenticated
  USING (organization_id = public.current_org())
  WITH CHECK (organization_id = public.current_org());
CREATE POLICY documents_guard ON public.documents
  AS RESTRICTIVE
  FOR ALL TO authenticated
  USING (true);

-- messages — the reverse of documents: a permissive policy USING (true), narrowed by a RESTRICTIVE
-- tenant policy that applies to the same command and the same role.
--   First version: CRITICAL using-true on messages_all, HIGH no-with-check on both policies.
--   This version: HIGH using-true-restricted on messages_all (the isolation rests on the restrictive
--   expression: to classify and verify), no CRITICAL.
CREATE TABLE public.messages (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  organization_id uuid NOT NULL,
  label text NOT NULL
);
ALTER TABLE public.messages ENABLE ROW LEVEL SECURITY;
CREATE POLICY messages_all ON public.messages
  FOR ALL TO authenticated
  USING (true);
CREATE POLICY messages_guard ON public.messages
  AS RESTRICTIVE
  FOR ALL TO authenticated
  USING (organization_id = public.current_org());

-- bookmarks — permissive ALL policy USING (true), no WITH CHECK, nothing else: reads AND writes open.
--   First version: CRITICAL using-true, HIGH no-with-check. This version: CRITICAL using-true.
CREATE TABLE public.bookmarks (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  organization_id uuid NOT NULL,
  label text NOT NULL
);
ALTER TABLE public.bookmarks ENABLE ROW LEVEL SECURITY;
CREATE POLICY bookmarks_all ON public.bookmarks
  FOR ALL TO authenticated
  USING (true);

-- invoices_legacy — RLS never enabled. Both versions: CRITICAL rls-disabled (positive case of check 1).
CREATE TABLE public.invoices_legacy (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  organization_id uuid NOT NULL,
  label text NOT NULL
);

-- audit_trail — RLS enabled, zero policies: deny-all.
--   First version: CRITICAL rls-on-no-policy (misgraded). This version: MEDIUM rls-on-no-policy.
CREATE TABLE public.audit_trail (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  organization_id uuid NOT NULL,
  label text NOT NULL
);
ALTER TABLE public.audit_trail ENABLE ROW LEVEL SECURITY;

-- countries — shared reference data, no tenant column. Policy is NOT a literal true.
--   Both versions: HIGH no-tenant-column (positive case of check 5).
CREATE TABLE public.countries (
  code text PRIMARY KEY,
  name text NOT NULL,
  active boolean NOT NULL DEFAULT true
);
ALTER TABLE public.countries ENABLE ROW LEVEL SECURITY;
CREATE POLICY countries_read ON public.countries
  FOR SELECT TO anon, authenticated
  USING (active);

-- contact_requests — public form: anon may insert.
--   Both versions: MEDIUM anon-write-grant (positive case of check 7).
CREATE TABLE public.contact_requests (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  organization_id uuid NOT NULL,
  label text NOT NULL
);
ALTER TABLE public.contact_requests ENABLE ROW LEVEL SECURITY;
CREATE POLICY contact_insert ON public.contact_requests
  FOR INSERT TO anon
  WITH CHECK (organization_id IS NOT NULL);

-- ── Functions (check 6) ──────────────────────────────────────────────────────────────────────
-- Positive case: SECURITY DEFINER, search_path not pinned. Both versions: HIGH.
CREATE FUNCTION public.org_customer_count(p_org uuid) RETURNS bigint
LANGUAGE sql STABLE SECURITY DEFINER
AS $fn$ SELECT count(*) FROM public.customers WHERE organization_id = p_org $fn$;

-- Negative case: SECURITY DEFINER with a pinned search_path. No finding, and yet the function counts the
-- tasks of any tenant it is asked for: a pinned search_path does not check the caller's tenant.
CREATE FUNCTION public.org_task_count(p_org uuid) RETURNS bigint
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $fn$ SELECT count(*) FROM public.tasks WHERE organization_id = p_org $fn$;

-- ── Grants ───────────────────────────────────────────────────────────────────────────────────
GRANT SELECT, INSERT, UPDATE, DELETE ON
  public.customers, public.orders, public.tasks, public.comments, public.notes, public.tickets,
  public.projects, public.documents, public.messages, public.bookmarks,
  public.invoices_legacy, public.audit_trail
  TO authenticated;
GRANT SELECT ON public.countries TO anon, authenticated;   -- read-only grant to anon: negative case of check 7
GRANT INSERT ON public.contact_requests TO anon;           -- write grant to anon: positive case of check 7

-- ── Seed rows (written by the superuser, which bypasses RLS) ─────────────────────────────────
INSERT INTO public.customers (organization_id, label) VALUES
  ('11111111-1111-4111-8111-111111111111', 'seed-a-1'), ('11111111-1111-4111-8111-111111111111', 'seed-a-2'),
  ('22222222-2222-4222-8222-222222222222', 'seed-b-1'), ('22222222-2222-4222-8222-222222222222', 'seed-b-2');
INSERT INTO public.orders (organization_id, label) VALUES
  ('11111111-1111-4111-8111-111111111111', 'seed-a-1'), ('11111111-1111-4111-8111-111111111111', 'seed-a-2'),
  ('22222222-2222-4222-8222-222222222222', 'seed-b-1'), ('22222222-2222-4222-8222-222222222222', 'seed-b-2');
INSERT INTO public.tasks (organization_id, label) VALUES
  ('11111111-1111-4111-8111-111111111111', 'seed-a-1'), ('11111111-1111-4111-8111-111111111111', 'seed-a-2'),
  ('22222222-2222-4222-8222-222222222222', 'seed-b-1'), ('22222222-2222-4222-8222-222222222222', 'seed-b-2');
INSERT INTO public.comments (organization_id, label) VALUES
  ('11111111-1111-4111-8111-111111111111', 'seed-a-1'), ('11111111-1111-4111-8111-111111111111', 'seed-a-2'),
  ('22222222-2222-4222-8222-222222222222', 'seed-b-1'), ('22222222-2222-4222-8222-222222222222', 'seed-b-2');
INSERT INTO public.notes (organization_id, label) VALUES
  ('11111111-1111-4111-8111-111111111111', 'seed-a-1'), ('11111111-1111-4111-8111-111111111111', 'seed-a-2'),
  ('22222222-2222-4222-8222-222222222222', 'seed-b-1'), ('22222222-2222-4222-8222-222222222222', 'seed-b-2');
INSERT INTO public.tickets (organization_id, label) VALUES
  ('11111111-1111-4111-8111-111111111111', 'seed-a-1'), ('11111111-1111-4111-8111-111111111111', 'seed-a-2'),
  ('22222222-2222-4222-8222-222222222222', 'seed-b-1'), ('22222222-2222-4222-8222-222222222222', 'seed-b-2');
INSERT INTO public.projects (organization_id, label) VALUES
  ('11111111-1111-4111-8111-111111111111', 'seed-a-1'), ('11111111-1111-4111-8111-111111111111', 'seed-a-2'),
  ('22222222-2222-4222-8222-222222222222', 'seed-b-1'), ('22222222-2222-4222-8222-222222222222', 'seed-b-2');
INSERT INTO public.documents (organization_id, label) VALUES
  ('11111111-1111-4111-8111-111111111111', 'seed-a-1'), ('11111111-1111-4111-8111-111111111111', 'seed-a-2'),
  ('22222222-2222-4222-8222-222222222222', 'seed-b-1'), ('22222222-2222-4222-8222-222222222222', 'seed-b-2');
INSERT INTO public.messages (organization_id, label) VALUES
  ('11111111-1111-4111-8111-111111111111', 'seed-a-1'), ('11111111-1111-4111-8111-111111111111', 'seed-a-2'),
  ('22222222-2222-4222-8222-222222222222', 'seed-b-1'), ('22222222-2222-4222-8222-222222222222', 'seed-b-2');
INSERT INTO public.bookmarks (organization_id, label) VALUES
  ('11111111-1111-4111-8111-111111111111', 'seed-a-1'), ('11111111-1111-4111-8111-111111111111', 'seed-a-2'),
  ('22222222-2222-4222-8222-222222222222', 'seed-b-1'), ('22222222-2222-4222-8222-222222222222', 'seed-b-2');
INSERT INTO public.invoices_legacy (organization_id, label) VALUES
  ('11111111-1111-4111-8111-111111111111', 'seed-a-1'), ('11111111-1111-4111-8111-111111111111', 'seed-a-2'),
  ('22222222-2222-4222-8222-222222222222', 'seed-b-1'), ('22222222-2222-4222-8222-222222222222', 'seed-b-2');
INSERT INTO public.audit_trail (organization_id, label) VALUES
  ('11111111-1111-4111-8111-111111111111', 'seed-a-1'), ('11111111-1111-4111-8111-111111111111', 'seed-a-2'),
  ('22222222-2222-4222-8222-222222222222', 'seed-b-1'), ('22222222-2222-4222-8222-222222222222', 'seed-b-2');
INSERT INTO public.countries (code, name) VALUES ('AA', 'Country AA'), ('BB', 'Country BB');
