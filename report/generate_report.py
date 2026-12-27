#!/usr/bin/env python3
"""generate_report.py — turn rls_audit.sql findings into a client-grade HTML/PDF report.

Pipeline:
    psql "$DATABASE_URL" -X -q -t --csv -f audit/rls_audit.sql > findings.csv
    python3 report/generate_report.py findings.csv --client "Acme Corp" --out report.html

Optional: --attempts attempts.csv adds the "Observed behaviour" section, from read and write
operations (lines: n, operation, expected, observed, kind) run by ordinary roles on a test database
where two test tenants exist. Without it the report says the findings are catalog patterns only.
Optional: --no-credit leaves the author line out of the footer.

Produces a self-contained, brandable HTML report (no external assets). Open it in a browser and
"Print → Save as PDF" for the deliverable, OR pass --pdf if you have `weasyprint`/`wkhtmltopdf`.

Deliberately dependency-light: the stdlib does everything. The PDF step is optional + auto-detected
so the report ALWAYS generates (HTML), and upgrades to PDF only if a renderer is present.
"""
import argparse, csv, datetime, html, shutil, subprocess, sys, tempfile
from pathlib import Path

SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "INFO"]
SEV_COLOR = {"CRITICAL": "#c0392b", "HIGH": "#e67e22", "MEDIUM": "#f1c40f", "INFO": "#3498db"}
SEV_BLURB = {
    "CRITICAL": "Findings to verify: a pattern that, if confirmed, lets a tenant read or write another tenant's data. Verify, then fix before launch.",
    "HIGH": "Findings to verify: an isolation gap to classify, or a privilege-escalation surface. Verify before a second tenant onboards.",
    "MEDIUM": "A hardening gap (defense-in-depth) or drift risk. Schedule it.",
    "INFO": "Posture metric, not a defect.",
}


def load_findings(path):
    rows = []
    with open(path, newline="") as f:
        for r in csv.reader(f):
            if not r or len(r) < 4:
                continue
            # severity, check, object, detail, remediation (remediation may contain commas → rejoin)
            sev, chk, obj, detail = r[0].strip(), r[1].strip(), r[2].strip(), r[3].strip()
            remediation = ",".join(r[4:]).strip() if len(r) > 4 else ""
            if sev not in SEV_ORDER:
                continue
            rows.append(dict(severity=sev, check=chk, object=obj, detail=detail, remediation=remediation))
    return rows


ROLE_CHECK = "role check"


def breakable(s):
    """Escaped text whose long names may wrap after a dot, a slash or an underscore, never inside a word."""
    out = esc(s)
    for c in ("_", "/", "."):
        out = out.replace(c, c + "<wbr>")
    return out


def load_attempts(path):
    """Operations run on a test database: n, operation, expected, observed, kind (no header).

    kind is "role check" for a line that only verifies which role runs the operations; any other
    value (own tenant, other tenant, all tenants, anonymous role) is a read or a write. A file
    without the kind column is accepted: its lines are then counted without any breakdown.
    """
    attempts = []
    with open(path, newline="", encoding="utf-8") as f:
        for r in csv.reader(f):
            if len(r) < 4 or not r[0].strip():
                continue
            attempts.append(dict(n=r[0].strip(), attempt=r[1].strip(),
                                 expected=r[2].strip(), observed=r[3].strip(),
                                 kind=r[4].strip() if len(r) > 4 else ""))
    return attempts


def plural(n, word):
    return f"{n} {word}" + ("" if n == 1 else "s")


def esc(s):
    return html.escape(str(s or ""))


def reading(a):
    """What an operation shows, from its kind and its observed value only: (text, is it a leak)."""
    if a["expected"] != a["observed"]:
        return "unexpected", True
    if a["kind"] == ROLE_CHECK:
        return "role confirmed", False
    blocked = a["observed"] in ("denied", "no row", "0")
    return {
        "other tenant": ("blocked", False) if blocked else ("crosses tenants", True),
        "own tenant": ("own data refused", False) if blocked else ("own data served", False),
        "all tenants": ("nothing visible", False) if blocked else ("rows visible", False),
        "anonymous role": ("blocked", False) if blocked else ("open to anonymous", True),
    }.get(a["kind"], ("", False))


def build_attempts(attempts):
    if attempts is None:
        return ('<h2>Observed behaviour</h2><p class=blurb>Not run for this report: the findings above '
                'are catalog patterns to verify. No cross-tenant read or write was attempted, so no '
                'exposure is demonstrated and no isolation is demonstrated either.</p>')
    gaps = sum(1 for a in attempts if a["expected"] != a["observed"])
    classified = all(a["kind"] for a in attempts)
    if classified:
        checks = sum(1 for a in attempts if a["kind"] == ROLE_CHECK)
        kinds = {}
        for a in attempts:
            if a["kind"] != ROLE_CHECK:
                kinds[a["kind"]] = kinds.get(a["kind"], 0) + 1
        ops = sum(kinds.values())
        split = ", ".join(f"{n} {k}" for k, n in sorted(kinds.items()))
        count = f"{ops} operations: {split}; plus {plural(checks, 'role check')}; {gaps} unexpected"
    else:
        count = f"{len(attempts)} lines, {gaps} unexpected"
    body = "".join(
        f"<tr><td class=chk>{esc(a['n'])}</td><td class=obj>{esc(a['kind'])}</td><td>{esc(a['attempt'])}</td>"
        f"<td class=obj>{esc(a['expected'])}</td><td class=obj>{esc(a['observed'])}</td>"
        f"<td{' class=leak' if reading(a)[1] else ''}>{esc(reading(a)[0])}</td></tr>"
        for a in attempts
    )
    return (
        f'<h2>Observed behaviour <span class=cnt>({esc(count)})</span></h2>'
        '<p class=blurb>Reads and writes really executed on a test database by ordinary roles (no owner, '
        'no superuser, no BYPASSRLS), inside a transaction that is rolled back. "other tenant" lines are '
        'tenant A acting on tenant B; "own tenant" lines are controls; "role check" lines only verify '
        'which role runs the operations. "Expected" is what PostgreSQL should do with that policy, good or '
        'bad: read the last column to see a leak. These lines show what this database did; they prove '
        'nothing about another database.</p>'
        '<table><colgroup><col style="width:5%"><col style="width:13%"><col style="width:38%"><col style="width:14%">'
        '<col style="width:14%"><col style="width:16%"></colgroup>'
        '<thead><tr><th>#</th><th>Kind</th><th>Operation</th><th>Expected</th><th>Observed</th><th>Reading</th></tr></thead>'
        f'<tbody>{body}</tbody></table>'
    )


def load_before_after(path):
    """Header line, then: n, table, operation, kind, before, after, reading."""
    with open(path, newline="", encoding="utf-8") as f:
        return [r for r in csv.DictReader(f) if r.get("n")]


def build_before_after(lines):
    changed = [r for r in lines if r["before"] != r["after"]]
    readings = {}
    for r in changed:
        readings[r["reading"]] = readings.get(r["reading"], 0) + 1
    split = ", ".join(f"{n} {k}" for k, n in sorted(readings.items(), key=lambda kv: (-kv[1], kv[0])))
    own = sum(1 for r in lines if r["before"] == r["after"] and r["kind"] == "own tenant"
              and r["after"] not in ("denied", "no row", "0"))
    body = "".join(
        f"<tr><td class=chk>{esc(r['n'])}</td><td class=obj>{breakable(r['table'])}</td><td>{esc(r['operation'])}</td>"
        f"<td class=obj>{esc(r['kind'])}</td><td class=obj>{esc(r['before'])}</td><td class=obj>{esc(r['after'])}</td>"
        f"<td>{esc(r['reading'])}</td></tr>"
        for r in changed
    )
    return (
        f'<h2>Before and after the fixes <span class=cnt>({plural(len(changed), "line")} changed: {esc(split)})</span></h2>'
        f'<p class=blurb>The same {len(lines)} lines were run before and after the fixes, on the same test database, by '
        f'ordinary roles, in rolled-back transactions. The {len(lines) - len(changed)} others gave the same result, among '
        f'them {plural(own, "operation")} of a tenant on its own data, accepted before and after. These lines prove '
        'nothing about another database.</p>'
        '<table><colgroup><col style="width:5%"><col style="width:20%"><col style="width:29%"><col style="width:13%">'
        '<col style="width:10%"><col style="width:10%"><col style="width:13%"></colgroup>'
        '<thead><tr><th>#</th><th>Table</th><th>Operation</th><th>Kind</th><th>Before</th><th>After</th><th>Reading</th></tr></thead>'
        f'<tbody>{body}</tbody></table>'
    )


def build_html(rows, client, date_str, attempts=None, credit=True, notice=None, before_after=None):
    counts = {s: sum(1 for r in rows if r["severity"] == s and r["check"] != "posture") for s in SEV_ORDER}
    defects = counts["CRITICAL"] + counts["HIGH"] + counts["MEDIUM"]
    posture = next((r["detail"] for r in rows if r["check"] == "posture"), "")
    scope = ("read-only catalog audit (no row data accessed)" if attempts is None and before_after is None else
             "read-only catalog audit, plus operations run on a test database in a rolled-back transaction")
    credit_line = ('Audit by <a href="https://github.com/Kaiser9005">Kaiser9005</a>.' if credit else "")
    notice_html = f'<div class=notice>{esc(notice)}</div>' if notice else ""

    # verdict: it grades findings to verify, it never states an exposure the catalog cannot show
    if counts["CRITICAL"] > 0:
        verdict, vcolor = "NOT LAUNCH-READY UNTIL VERIFIED", SEV_COLOR["CRITICAL"]
        vline = (f"{plural(counts['CRITICAL'], 'CRITICAL finding')} to verify: each is a catalog pattern that, if "
                 "confirmed, exposes one tenant's data to another. Close or clear them before any tenant onboards.")
    elif counts["HIGH"] > 0:
        verdict, vcolor = "REVIEW NEEDED", SEV_COLOR["HIGH"]
        vline = (f"No CRITICAL finding on the 7 checks; {plural(counts['HIGH'], 'HIGH finding')} to classify, verify "
                 "and close before a second tenant onboards.")
    else:
        verdict, vcolor = "NO CRITICAL OR HIGH FINDING (7 checks)", "#27ae60"
        vline = ("No CRITICAL or HIGH finding on the 7 checks. This is not a full security review: "
                 "address any MEDIUM item on schedule.")

    cards = "".join(
        f'<div class="card" style="border-top:4px solid {SEV_COLOR[s]}">'
        f'<div class="n" style="color:{SEV_COLOR[s]}">{counts[s]}</div><div class="lbl">{s}</div></div>'
        for s in SEV_ORDER
    )

    sections = ""
    for s in SEV_ORDER:
        srows = [r for r in rows if r["severity"] == s and r["check"] != "posture"]
        if not srows:
            continue
        body = "".join(
            f"<tr><td class=chk>{esc(r['check'])}</td><td class=obj>{breakable(r['object'])}</td>"
            f"<td>{breakable(r['detail'])}</td><td class=fix>{breakable(r['remediation'])}</td></tr>"
            for r in srows
        )
        sections += (
            f'<h2 style="color:{SEV_COLOR[s]}">{s} <span class=cnt>({len(srows)})</span></h2>'
            f'<p class=blurb>{esc(SEV_BLURB[s])}</p>'
            '<table><colgroup><col style="width:18%"><col style="width:21%"><col style="width:36%"><col style="width:25%">'
            f'</colgroup><thead><tr><th>Check</th><th>Object</th><th>Why it matters</th><th>Suggested remediation</th></tr></thead>'
            f'<tbody>{body}</tbody></table>'
        )

    # with a before/after file and no attempts, "not run" would be false: the section below shows what was run
    behaviour = "" if attempts is None and before_after is not None else build_attempts(attempts)
    if before_after is not None:
        behaviour += build_before_after(before_after)

    return f"""<!doctype html><html lang=en><head><meta charset=utf-8>
<title>Multi-Tenant RLS Readiness Audit — {esc(client)}</title>
<style>
 body{{font:15px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;color:#1a1a2e;max-width:880px;margin:2rem auto;padding:0 1.5rem}}
 h1{{font-size:1.6rem;margin:0 0 .2rem}} .sub{{color:#666;margin:0 0 1.5rem}}
 .verdict{{background:{vcolor};color:#fff;padding:1rem 1.2rem;border-radius:8px;margin:1rem 0}}
 .verdict b{{font-size:1.15rem}} .cards{{display:flex;gap:.8rem;margin:1.2rem 0}}
 .card{{flex:1;background:#f7f7fb;border-radius:8px;padding:.9rem;text-align:center}}
 .card .n{{font-size:1.9rem;font-weight:700}} .card .lbl{{font-size:.75rem;color:#666;letter-spacing:.5px}}
 h2{{margin:1.6rem 0 .2rem;font-size:1.15rem}} .cnt{{color:#999;font-weight:400}}
 .blurb{{color:#555;margin:.1rem 0 .6rem;font-size:.9rem}}
 table{{width:100%;table-layout:fixed;border-collapse:collapse;font-size:.83rem;margin-bottom:.5rem}}
 th,td{{overflow-wrap:break-word}} tr,.blurb{{break-inside:avoid}} h2,.blurb{{break-after:avoid}}
 th{{text-align:left;background:#1a1a2e;color:#fff;padding:.4rem .5rem;font-weight:600}}
 td{{padding:.4rem .5rem;border-bottom:1px solid #eee;vertical-align:top}}
 td.chk{{font-family:ui-monospace,monospace;font-size:.78rem}}
 td.leak{{color:#c0392b;font-weight:700}}
 td.obj{{font-family:ui-monospace,monospace;font-size:.78rem}} td.fix{{font-family:ui-monospace,monospace;font-size:.75rem;color:#1a6}}
 .posture{{background:#eef;border-radius:6px;padding:.6rem .9rem;font-size:.85rem;margin:.5rem 0}}
 .notice{{border:2px dashed #1a1a2e;border-radius:6px;padding:.6rem .9rem;font-weight:600;margin:.5rem 0}}
 footer{{margin-top:2.5rem;padding-top:1rem;border-top:1px solid #eee;color:#888;font-size:.78rem}}
 @page{{size:A4;margin:13mm 12mm}}
 @media print{{html{{font-size:12px}} body{{margin:0;padding:0;max-width:none;font-size:1rem}} .verdict{{-webkit-print-color-adjust:exact;print-color-adjust:exact}}
   th,.card .n{{-webkit-print-color-adjust:exact;print-color-adjust:exact}}}}
</style></head><body>
<h1>Multi-Tenant RLS Readiness Audit</h1>
<p class=sub>Prepared for <b>{esc(client)}</b> · {esc(date_str)} · {esc(scope)}</p>
{notice_html}
<div class=verdict><b>{verdict}</b><br>{esc(vline)}</div>
<div class=posture>{esc(posture)}</div>
<div class=cards>{cards}</div>
{sections}
{behaviour}
<footer>
 <b>Method.</b> The audit inspects Postgres catalog metadata only (pg_class, pg_policies, pg_proc,
 information_schema), policy definitions included. It reads no application row and modifies nothing. The 7 checks (two
 of them in two variants) look for: RLS disabled; RLS enabled with no policy; permissive USING(true),
 with or without a matching restrictive expression; write policies with WITH CHECK (true), and policies with
 no expression; tables with no tenant column; SECURITY DEFINER functions with a mutable search_path;
 anon write grants.<br><br>
 <b>Limits.</b> Every finding is a <i>finding to verify</i>: a pattern worth a human's eyes,
 not a demonstrated exposure — e.g. a USING(true) on a deliberately-shared reference table is
 intentional, and a table with no tenant column may be isolated through its parent table. The
 catalog shows neither that a read is isolated nor that a write goes through: only the operations listed
 above, when present, report what a database really did. Whether an operation succeeds
 depends on the command, on the table grants and on the way all the policies of the table combine.
 The checks on tenant columns and on SECURITY DEFINER functions are catalog checks only. The 7 checks
 do not see every way to write a permissive policy (an expression that is always true without being
 the literal <code>true</code>, for instance). The value is the triaged shortlist and a suggested
 remediation to adapt (the tenant predicate and the function signatures are yours to fill in), not a
 verdict that replaces review. After fixes, re-run the same catalog checks, then verify the effective
 access with read and write tests per role.<br><br>
 <b>Not covered.</b> The audit does not look at: row data (never read); schemas other than
 <code>public</code>; views and materialized views, and, for the checks on RLS status and on tenant
 columns, partitioned and foreign tables; FORCE ROW LEVEL SECURITY, and what a table owner or a
 BYPASSRLS role can do; the schemas held by a pinned search_path, and who may create objects in them;
 grants other than the explicit table-level write grants to the <code>anon</code> role that the auditing
 session can see (nothing held through another role or through PUBLIC, no
 column-level grant, no grant of another role); who may execute a function; whether the expression
 of a restrictive policy scopes by tenant; a permissive policy shared by several roles and narrowed
 by one restrictive policy per role (reported as not narrowed — a known limit); storage, API keys,
 authentication settings and application code.<br><br>
 {credit_line}
</footer>
</body></html>"""


def main():
    ap = argparse.ArgumentParser(description="Generate an RLS-readiness audit report from findings.csv")
    ap.add_argument("findings", help="CSV from rls_audit.sql (severity,check,object,detail,remediation)")
    ap.add_argument("--client", default="Your Company", help="client name for the cover")
    ap.add_argument("--out", default="rls-audit-report.html", help="output HTML path")
    ap.add_argument("--pdf", action="store_true", help="also render a PDF (needs weasyprint or wkhtmltopdf)")
    ap.add_argument("--date", default=None, help="report date (default: today)")
    ap.add_argument("--attempts", default=None,
                    help="CSV of operations run on a test database (n,operation,expected,observed,kind) "
                         "for the Observed behaviour section")
    ap.add_argument("--before-after", default=None,
                    help="CSV with a header (n,table,operation,kind,before,after,reading): the same operations before "
                         "and after the fixes, on a test copy")
    ap.add_argument("--no-credit", action="store_true", help="leave the author line out of the footer")
    ap.add_argument("--notice", default=None,
                    help="a notice shown under the title (for a sample report: say that the data is invented)")
    a = ap.parse_args()

    if not Path(a.findings).exists():
        sys.exit(f"findings file not found: {a.findings}")
    rows = load_findings(a.findings)
    if not rows:
        sys.exit("no parseable findings (expected: severity,check,object,detail,remediation per line)")

    attempts = None
    if a.attempts:
        if not Path(a.attempts).exists():
            sys.exit(f"attempts file not found: {a.attempts}")
        attempts = load_attempts(a.attempts)
        if not attempts:
            sys.exit("no parseable attempts (expected: n,attempt,expected,observed per line)")

    before_after = None
    if a.before_after:
        if not Path(a.before_after).exists():
            sys.exit(f"before/after file not found: {a.before_after}")
        before_after = load_before_after(a.before_after)
        if not before_after:
            sys.exit("no parseable before/after line")

    date_str = a.date or datetime.date.today().isoformat()
    doc = build_html(rows, a.client, date_str, attempts, credit=not a.no_credit, notice=a.notice,
                     before_after=before_after)
    Path(a.out).write_text(doc, encoding="utf-8")
    info = sum(1 for r in rows if r["severity"] == "INFO")
    print(f"✅ HTML report → {a.out}  ({plural(len(rows) - info, 'finding')}, {plural(info, 'information line')})")

    if a.pdf:
        pdf_out = str(Path(a.out).with_suffix(".pdf"))
        if shutil.which("weasyprint"):
            subprocess.run(["weasyprint", a.out, pdf_out], check=True); print(f"✅ PDF → {pdf_out}")
        elif shutil.which("wkhtmltopdf"):
            subprocess.run(["wkhtmltopdf", a.out, pdf_out], check=True); print(f"✅ PDF → {pdf_out}")
        else:
            print("ℹ️  no PDF renderer found (install weasyprint or wkhtmltopdf). "
                  "Open the HTML and Print → Save as PDF instead.")


if __name__ == "__main__":
    main()
