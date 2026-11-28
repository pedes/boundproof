#!/usr/bin/env python3
"""Render a boundproof findings document as a Markdown report.

Usage:
  python3 scripts/render_report.py findings.json [-o REPORT.md]
                                   [--target REPO [--ref SHA | --use-source-ref]]

The report is derived only from findings.json, so prose can never disagree with the
structured records. It contains a summary, confirmed findings ordered by severity,
leads that need validation (without severity), rejected claims, and method and limits.

With --target, every quote is re-checked against the source first (same rules as
check_evidence.py). If any quote fails, no report is written. Without --target,
the report states that quotes were not re-checked when it was rendered.

Output is deterministic: rendering the same input twice gives identical bytes.

Exit codes: 0 = written, 1 = invalid findings or failed evidence check, 2 = usage or input error.
"""

import argparse
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_evidence  # noqa: E402
import findings_lib  # noqa: E402
from findings_lib import md, md_cell, md_code_block, md_paragraphs  # noqa: E402
from to_sarif import tool_version  # noqa: E402

SEVERITY_ORDER = ["critical", "high", "medium", "low", "informational"]
VERDICT_SHORT = {"confirmed_reproduced": "reproduced", "confirmed_source": "proven from source"}
PARTIAL_MODES = {"quick", "diff"}


def sort_confirmed(findings):
    return sorted(findings, key=lambda f: (SEVERITY_ORDER.index(f["severity"]["overall"]), f["fingerprint"]))


def location(item):
    end = item.get("end_line", item["line"])
    lines = f"{item['line']}" if end == item["line"] else f"{item['line']}-{end}"
    return md(f"{item['file']}:{lines}")


def boundary_table(boundary):
    rows = [("Actor", "actor"), ("Entry", "entry"), ("Intended control", "control"),
            ("Boundary crossed", "crossed"), ("Affected", "affected"), ("Result", "result")]
    return "\n".join(["| | |", "|---|---|"] + [f"| {label} | {md_cell(boundary[key])} |" for label, key in rows])


def trace_section(finding):
    steps = []
    for index, step in enumerate(finding["trace"], start=1):
        steps.append(f"{index}. **{step['kind']}** {location(step)}: {md_cell(step['note'])}\n\n"
                     + md_code_block(step["quote"], indent="   ", path=step["file"]))
    parts = ["**Trace**", "\n\n".join(steps)]
    if finding.get("evidence"):
        items = [f"- {location(e)}: {md_cell(e['note'])}\n\n" + md_code_block(e["quote"], indent="  ", path=e["file"])
                 for e in finding["evidence"]]
        parts += ["**Supporting evidence**", "\n\n".join(items)]
    return "\n\n".join(parts)


def classification_line(finding):
    """CWE and CAPEC IDs carry their own prefix; OWASP and ASVS IDs need a label to be unambiguous."""
    c = finding.get("classification") or {}
    parts = [md(", ".join(c["cwe"]))] if c.get("cwe") else []
    if c.get("owasp"):
        parts.append("OWASP " + md(", ".join(c["owasp"])))
    if c.get("capec"):
        parts.append(md(", ".join(c["capec"])))
    if c.get("asvs"):
        parts.append("ASVS " + md(", ".join(c["asvs"])))
    return " · ".join(parts)


def verification_line(finding):
    v = finding["verification"]
    who = md(", ".join(v["verifiers"]))
    if v["independence"] == "independent":
        return f"Independently verified by {who}."
    return f"Verified by the same agent that found it ({who}); **not independently verified**."


def render_confirmed(finding, number):
    s, c = finding["severity"], finding["confidence"]
    meta = [
        f"**Severity:** {s['overall']} (likelihood {s['likelihood']['level']}, impact {s['impact']['level']})",
        f"**Confidence:** {c['level']}",
        f"**Verdict:** {VERDICT_SHORT[finding['verdict']]}",
        f"**Classification:** {classification_line(finding)}",
        f"**Fingerprint:** {md(finding['fingerprint'])}",
    ]
    parts = [
        f"### F{number}. {md_cell(finding['title'])}",
        "  \n".join(meta),
        md_paragraphs(finding["summary"]),
        boundary_table(finding["boundary"]),
        "**Root cause:** " + md_cell(finding["root_cause"]),
        trace_section(finding),
    ]
    if finding["verdict"] == "confirmed_reproduced":
        r = finding["reproduction"]
        steps = "\n".join(f"{i}. {md_cell(step)}" for i, step in enumerate(r["steps"], start=1))
        parts += [
            f"**Reproduction** ({r['interface']})",
            "Environment: " + md_cell(r["environment"]),
            steps,
            "Input:\n\n" + md_code_block(r["input"]),
            "Observed result: " + md_cell(r["observed_result"]),
        ]
    else:
        p = finding["source_proof"]
        parts += [
            "**Why the source proves it:** " + md_cell(p["argument"]),
            "Not reproduced because: " + md_cell(p["why_not_reproduced"]),
        ]
    fix = finding["remediation"]
    fix_lines = [
        "**Fix**\n",
        "- Invariant: " + md_cell(fix["invariant"]),
        "- Change: " + md_cell(fix["fix"]),
        "- Regression test: " + md_cell(fix["regression_test"]),
    ]
    if fix.get("files"):
        fix_lines.append("- Files: " + md(", ".join(fix["files"])))
    parts += ["\n".join(fix_lines), "_" + verification_line(finding) + "_"]
    return "\n\n".join(parts)


def render_lead(finding, number):
    plan = finding["validation_plan"]
    parts = [
        f"### L{number}. {md_cell(finding['title'])}",
        f"**Classification:** {classification_line(finding)}  \n**Fingerprint:** {md(finding['fingerprint'])}",
        md_paragraphs(finding["summary"]),
        boundary_table(finding["boundary"]),
        "**Claimed root cause:** " + md_cell(finding["root_cause"]),
        trace_section(finding),
        "**What is unresolved**\n\n" + "\n".join(f"- {md_cell(b)}" for b in finding["blockers"]),
        "**How to resolve it**\n\n" + "\n".join(
            f"- {label}: {md_cell(plan[key])}" for label, key in
            (("Local check", "local"), ("Owner check", "owner_check")) if key in plan),
        "_" + verification_line(finding) + "_",
    ]
    return "\n\n".join(parts)


def summary_section(document, confirmed, leads, rejected, evidence_note):
    run, target = document["run"], document["run"]["target"]
    if target["source_ref"]:
        revision = md(target["source_ref"]) + (" (with uncommitted changes)" if target["dirty"] else "")
    else:
        revision = "not a git checkout"
    facts = [
        f"- **Target:** {md_cell(target['name'])}",
        f"- **Revision:** {revision}",
        f"- **Mode:** {run['mode']}" + (f", profile {run['profile']}" if run.get("profile") else ""),
        f"- **Run:** {md(run['run_id'])}" + (f", generated {md(run['generated_at'])}" if run.get("generated_at") else ""),
        f"- **Evidence:** {evidence_note}",
    ]
    counts = {level: 0 for level in SEVERITY_ORDER}
    for finding in confirmed:
        counts[finding["severity"]["overall"]] += 1
    table = ["| Critical | High | Medium | Low | Info | Needs validation | Rejected |",
             "|---:|---:|---:|---:|---:|---:|---:|",
             "| " + " | ".join(str(counts[level]) for level in SEVERITY_ORDER) + f" | {len(leads)} | {len(rejected)} |"]
    notes = []
    if run["mode"] in PARTIAL_MODES or run.get("profile") == "quick":
        notes.append("This is a **partial pass**. It does not cover the whole repository.")
    notes.append("One audit run does not find everything; repeated runs find more.")
    if run["agent_capability"] == "single_agent":
        notes.append("The host agent had no subagents, so **no finding was independently verified**.")
    return "\n\n".join(["## Summary", "\n".join(facts), "\n".join(table), " ".join(notes)])


def overview_table(confirmed):
    rows = ["| # | Severity | Title | CWE | Location | Verdict |", "|---|---|---|---|---|---|"]
    for number, finding in enumerate(confirmed, start=1):
        cwe = md(", ".join(finding["classification"]["cwe"]))
        rows.append(f"| F{number} | {finding['severity']['overall']} | {md_cell(finding['title'])} | {cwe} "
                    f"| {location(finding['trace'][-1])} | {VERDICT_SHORT[finding['verdict']]} |")
    return "\n".join(rows)


def method_section(document):
    capability = {
        "parallel_subagents": "The host ran parallel subagents. Each finding was checked by an agent that did not find it.",
        "sequential_subagents": "The host ran subagents one at a time. Each finding was checked by an agent that did not find it.",
        "single_agent": "The host had no subagents. The same agent found and checked every finding.",
    }[document["run"]["agent_capability"]]
    lines = [
        "- Findings come from source review plus local checks in a sandbox with no network access. No deployed system was tested.",
        "- A confirmed finding proves that a lower-trust actor crosses a trust boundary, with quoted source evidence.",
        "- Leads that need validation name the exact missing fact. They have no severity and are not confirmed vulnerabilities.",
        "- " + capability,
        "- No coverage ledger was provided, so this report makes no claim about which parts of the repository were reviewed.",
    ]
    return "## Method and limits\n\n" + "\n".join(lines)


def render(document, evidence_note):
    findings = document["findings"]
    confirmed = sort_confirmed([f for f in findings if f["verdict"] in VERDICT_SHORT])
    leads = [f for f in findings if f["verdict"] == "needs_validation"]
    rejected = [f for f in findings if f["verdict"] == "rejected"]

    sections = [
        f"# Security audit: {md_cell(document['run']['target']['name'])}",
        f"_Generated by boundproof {md(tool_version())} from findings.json. "
        "Every value below comes from the structured findings record._",
        summary_section(document, confirmed, leads, rejected, evidence_note),
    ]
    if confirmed:
        sections += ["## Confirmed findings", overview_table(confirmed)]
        sections += [render_confirmed(f, n) for n, f in enumerate(confirmed, start=1)]
    else:
        sections += ["## Confirmed findings", "No confirmed findings in this run."]
    if leads:
        sections += ["## Needs validation",
                     "These leads are grounded in source, but one decisive fact could not be checked. They are not confirmed vulnerabilities."]
        sections += [render_lead(f, n) for n, f in enumerate(leads, start=1)]
    if rejected:
        lines = [f"- **{md_cell(f['title'])}** ({md(f['fingerprint'])}): {md_cell(f['reason'])}" for f in rejected]
        sections += ["## Rejected claims",
                     "Candidates that validation disproved. Listed so later runs do not repeat them; they are not vulnerabilities.",
                     "\n".join(lines)]
    sections.append(method_section(document))
    return "\n\n".join(sections) + "\n"


def verify_evidence(document, target, ref):
    reader = check_evidence.SourceReader(target, ref)
    failures, checked = [], 0
    for finding in document["findings"]:
        for relative, item in findings_lib.locations(finding):
            checked += 1
            status, message, _ = check_evidence.check_item(reader, item)
            if status != "ok":
                failures.append(f"{finding['fingerprint']} {relative} {item['file']}:{item['line']}: {message}")
    return checked, failures


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Render a boundproof findings document as a Markdown report.",
        epilog="Exit codes: 0 written, 1 invalid findings or failed evidence check, 2 usage or input error.",
    )
    parser.add_argument("findings", help="path to findings.json")
    parser.add_argument("-o", "--output", help="write the report here (default: stdout)")
    parser.add_argument("--target", help="re-check every quote against this repository before rendering")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--ref", help="with --target: read files at this commit")
    source.add_argument("--use-source-ref", action="store_true", help="with --target: read files at run.target.source_ref")
    args = parser.parse_args(argv)

    def fail(message, code=2):
        print(f"error: {message}", file=sys.stderr)
        return code

    if (args.ref or args.use_source_ref) and not args.target:
        return fail("--ref and --use-source-ref require --target")
    if args.target and not os.path.isdir(args.target):
        return fail(f"target {args.target!r} is not a directory")
    try:
        schema = findings_lib.load_schema()
        document = findings_lib.load_json_file(args.findings)
    except findings_lib.InputError as exc:
        return fail(str(exc))
    errors = findings_lib.validate_document(document, schema)
    if errors:
        for message in errors.items:
            print(f"error: {message}", file=sys.stderr)
        return fail("findings document is invalid; run validate_findings.py and fix it first", 1)

    if args.target:
        ref = args.ref
        if args.use_source_ref:
            ref = document["run"]["target"]["source_ref"]
            if ref is None:
                return fail("run.target.source_ref is null; there is no commit to read")
        if ref is not None and not check_evidence.REF_PATTERN.match(ref):
            return fail("--ref must be a lowercase hexadecimal commit hash (7-64 characters)")
        checked, failures = verify_evidence(document, args.target, ref)
        if failures:
            for message in failures:
                print(f"error: {message}", file=sys.stderr)
            return fail(f"{len(failures)} of {checked} quotes do not match the source; no report written", 1)
        source_label = f"commit {ref}" if ref else "the working tree"
        evidence_note = f"all {checked} quotes were re-checked against {md(source_label)} when this report was rendered."
    else:
        evidence_note = "quotes were **not** re-checked against the source when this report was rendered."

    report = render(document, evidence_note)
    if args.output:
        try:
            Path(args.output).write_text(report, encoding="utf-8")
        except OSError as exc:
            return fail(f"cannot write {args.output}: {exc.strerror}")
        print(f"ok  wrote {args.output}")
    else:
        sys.stdout.write(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
