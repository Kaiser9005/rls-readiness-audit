# Multi-Tenant RLS Readiness Audit — productized deliverable

A fixed-fee, read-only audit of a Postgres / Supabase multi-tenant isolation posture. This folder is
the **delivery kit**: the sales landing page, the audit engine, and the report generator. Priced
against the $1,500–5,000 security-consultant anchor as a focused **$500 audit / $1,500 audit+fix**.

## The pieces

| File | Role |
|---|---|
| `index.html` | the **landing / sales page** — outcome-framed, honest about what a finding is, priced vs the consultant anchor. CTA routes to GitHub (profile / issues, never for credentials, schema details or findings) — no email exposed; add a booking email later. Host on GitHub Pages / Netlify / anywhere static. |
| `audit/rls_audit.sql` | the **audit engine** — read-only, runs against the buyer's live DB, emits findings. Reads catalog metadata only, policy definitions included; reads no application row and changes nothing. |
| `report/generate_report.py` | the **report generator** — turns the audit's CSV output into a client-grade HTML report (→ Print-to-PDF, or `--pdf` with weasyprint/wkhtmltopdf). |
| `demo/` | the **demonstration** — an invented database, the operations run on it, the expected outputs and three sample reports. |

## Delivering an audit, end to end

```bash
# 1) Run the read-only audit against the client's DB (you, or them on a screen-share):
psql "$DATABASE_URL" -X -q -t --csv -f audit/rls_audit.sql > findings.csv

# 2) Generate the branded report:
python3 report/generate_report.py findings.csv --client "Client Name" --out client-rls-audit.html

# 3) Open client-rls-audit.html → Print → Save as PDF  (or: --pdf if weasyprint/wkhtmltopdf installed)
#    Send the PDF. For the $1,500 tier, write the remediation migrations + re-run the same checks.
```

The audit script is **safe to hand to the client to run themselves** — it's read-only: it reads catalog
metadata, policy definitions included, and no application row. That's a selling point: a security-conscious buyer doesn't have to give you DB credentials.

## The 7 checks (what each one looks for, and how it is graded)

1. **RLS disabled** (CRITICAL) — Postgres defaults RLS off → no RLS filter applies. Check which roles have effective SELECT, INSERT, UPDATE or DELETE privileges, and what cross-tenant operations those privileges permit. Default grants vary by platform and configuration.
2. **RLS on, no policy** (MEDIUM) — roles subject to RLS get no row and can write none: nothing leaks. Flagged as a drift risk: an over-wide policy added later to restore access.
3. **Permissive `USING(true)`** (CRITICAL) — RLS theatre: enabled, has a policy, and that policy filters no existing row for its command. HIGH when the check finds a matching restrictive expression. Verify the effective access, any explicit `WITH CHECK` included.
4. **Write policy that accepts any row: `WITH CHECK (true)`** (CRITICAL, to verify) — the policy puts no tenant condition on written rows. Whether a cross-tenant write goes through also depends on the table grants, on the statement and on restrictive policies. A policy with `USING` and no `WITH CHECK` is not reported: PostgreSQL reuses `USING` as the check on written rows, so that policy is as good as its `USING`. A policy with no expression at all is reported apart (MEDIUM): it admits no row.
5. **No recognized tenant column** (HIGH) — to classify: isolated through a parent table, a tenant column under another name, shared reference data, or un-scoped tenant data.
6. **SECURITY DEFINER + mutable `search_path`** (HIGH) — privilege-escalation surface. The check sees only that a `search_path` is set, not whether its schemas are trusted.
7. **anon write grants** (MEDIUM) — defense-in-depth foot-gun. Explicit table-level grants only, as seen by the auditing session.

## Honesty (the differentiator)

A finding flags a **pattern worth a human's eyes**, not a guaranteed bug. A deliberate `USING(true)`
on shared reference data is intentional, and a table with no tenant column may be isolated through
its parent — the report says so. The deliverable's value is the **triaged shortlist + suggested remediation SQL + the
judgment to tell a real leak from an intentional one**, plus a re-runnable script for CI. That candor
is what separates this from a scanner that dumps 200 false positives.

## How it was tested

Every check has a positive and a negative case on an invented two-tenant database, in [`demo/`](demo/).
Reads and writes run by ordinary roles on PostgreSQL 15 show what that database does with each policy
shape; the expected outputs are in the same folder, so anyone can replay them. Checks 5 and 6 are
catalog checks only. Nothing here was measured on a customer's database. A miniature of the
tenant-isolation pattern:
[fastapi-supabase-multitenant-starter](https://github.com/Kaiser9005/fastapi-supabase-multitenant-starter).

## To publish as a public lead-magnet (optional, you decide)

The `audit/rls_audit.sql` is genuinely useful standalone and would make a strong OSS lead-magnet
(drives the landing page). The `index.html` + `report/` are the paid-service wrapper. Suggested split
if you publish: open-source the audit SQL, keep the polished report generator as the service value-add.
