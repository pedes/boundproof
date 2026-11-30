#!/usr/bin/env python3
"""Render a boundproof findings document as a Markdown report.

Usage:
  python3 scripts/render_report.py findings.json [-o REPORT.md] [--ledger ledger.json]
                                   [--target REPO [--ref SHA | --use-source-ref]]

The report is derived only from findings.json, so prose can never disagree with the
structured records. It contains a summary, confirmed findings ordered by severity,
leads that need validation (without severity), rejected claims, and method and limits.

With --target, every quote is re-checked against the source first (same rules as
check_evidence.py). If any quote fails, no report is written. Without --target,
the report states that quotes were not re-checked when it was rendered.

With --ledger, the report gains a Coverage section built only from the coverage ledger,
after the same checks as validate_ledger.py --findings. With --target as well, it counts
the target's files by status, including files the ledger does not mention. Without a
ledger, the report makes no coverage claim.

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
import ledger_lib  # noqa: E402
from findings_lib import md, md_cell, md_code_block, md_paragraphs  # noqa: E402
from to_sarif import tool_version  # noqa: E402

SEVERITY_ORDER = ["critical", "high", "medium", "low", "informational"]
VERDICT_SHORT = {"confirmed_reproduced": "reproduced", "confirmed_source": "proven from source"}
PARTIAL_MODES = {"quick", "diff"}
STATUS_LABELS = {
    "reviewed": "Reviewed", "partial": "Partially reviewed", "skipped": "Skipped",
    "out_of_scope": "Out of scope", ledger_lib.UNRECORDED: "Not in the ledger",
}
UNRECORDED_SHOWN = 20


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


def coverage_fact(coverage):
    ledger, result = coverage["ledger"], coverage["result"]
    if result is None:
        return f"the ledger records {len(ledger['areas'])} areas; files were not counted (no --target)."
    counts = result["counts"]
    seen = counts["reviewed"] + counts["partial"]
    text = f"{seen} of {result['total_files']} files reviewed"
    if counts["partial"]:
        text += f" ({counts['partial']} partially)"
    rest = [f"{counts[s]} {STATUS_LABELS[s].lower()}" for s in ("skipped", "out_of_scope", ledger_lib.UNRECORDED)
            if counts[s]]
    return text + ("; " + ", ".join(rest) if rest else "") + "."


def summary_section(document, confirmed, leads, rejected, evidence_note, coverage=None):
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
    if coverage:
        facts.append(f"- **Coverage:** {coverage_fact(coverage)}")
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
        notes.append("This run used no subagents, so **no finding was independently verified**.")
    return "\n\n".join(["## Summary", "\n".join(facts), "\n".join(table), " ".join(notes)])


def overview_table(confirmed):
    rows = ["| # | Severity | Title | CWE | Location | Verdict |", "|---|---|---|---|---|---|"]
    for number, finding in enumerate(confirmed, start=1):
        cwe = md(", ".join(finding["classification"]["cwe"]))
        rows.append(f"| F{number} | {finding['severity']['overall']} | {md_cell(finding['title'])} | {cwe} "
                    f"| {location(finding['trace'][-1])} | {VERDICT_SHORT[finding['verdict']]} |")
    return "\n".join(rows)


def coverage_section(coverage):
    ledger, result = coverage["ledger"], coverage["result"]
    parts = ["## Coverage",
             "From the coverage ledger the auditing agents recorded. It states what was read and which "
             "domains were checked there; it does not prove that nothing was missed."]
    if result is None:
        parts.append("Files were not counted because no target was given when this report was rendered.")
    else:
        rows = ["| Status | Files |", "|---|---:|"]
        rows += [f"| {STATUS_LABELS[s]} | {result['counts'][s]} |" for s in ledger_lib.STATUSES + [ledger_lib.UNRECORDED]]
        rows.append(f"| **Total** | {result['total_files']} |")
        parts += ["\n".join(rows), f"Files were counted in {coverage['source_label']}."]
    for status in ledger_lib.STATUSES:
        areas = [a for a in ledger["areas"] if a["status"] == status]
        if not areas:
            continue
        lines = []
        for area in areas:
            line = f"- {md(area['path'])}"
            if area.get("domains"):
                line += ": checked " + md(", ".join(area["domains"]))
            if area.get("reason"):
                line += (". Limits: " if status == "partial" else ": ") + md_cell(area["reason"])
            lines.append(line)
        parts.append(f"**{STATUS_LABELS[status]}**\n\n" + "\n".join(lines))
    if result is not None and result["unrecorded"]:
        shown = result["unrecorded"][:UNRECORDED_SHOWN]
        lines = [f"- {md(path)}" for path in shown]
        if len(result["unrecorded"]) > len(shown):
            lines.append(f"- and {len(result['unrecorded']) - len(shown)} more")
        parts.append("**Not in the ledger** (no record that these were read)\n\n" + "\n".join(lines))
    return "\n\n".join(parts)


def verification_summary(findings):
    """Describe what verification actually happened, from the records rather than the declared capability."""
    if not findings:
        return "There were no records to verify."
    independent = sum(1 for f in findings if f["verification"]["independence"] == "independent")
    if independent == len(findings):
        return "Every record was checked by an agent that did not find it."
    if independent == 0:
        return "No record was checked by a separate agent; the agent that found each one also verified it."
    return (f"{independent} of {len(findings)} records were checked by an agent that did not find them; "
            "the rest were verified by the agent that found them.")


def method_section(document, coverage=None):
    findings = document["findings"]
    if any(f["verdict"] == "confirmed_reproduced" for f in findings):
        execution = ("Findings come from source review plus local checks in a sandbox with no network access. "
                     "No deployed system was tested.")
    else:
        execution = "Findings come from source review only; no target code was run. No deployed system was tested."
    lines = [
        "- " + execution,
        "- A confirmed finding proves that a lower-trust actor crosses a trust boundary, with quoted source evidence.",
        "- Leads that need validation name the exact missing fact. They have no severity and are not confirmed vulnerabilities.",
        "- " + verification_summary(findings),
    ]
    if coverage:
        lines.append("- Coverage comes from the ledger above. Every file cited as evidence lies in an area it records as reviewed or partially reviewed.")
    else:
        lines.append("- No coverage ledger was provided, so this report makes no claim about which parts of the repository were reviewed.")
    return "## Method and limits\n\n" + "\n".join(lines)


def render(document, evidence_note, coverage=None):
    """coverage, if given, is {"ledger": ..., "result": ledger_lib.coverage(...) or None, "source_label": ...}."""
    findings = document["findings"]
    confirmed = sort_confirmed([f for f in findings if f["verdict"] in VERDICT_SHORT])
    leads = [f for f in findings if f["verdict"] == "needs_validation"]
    rejected = [f for f in findings if f["verdict"] == "rejected"]

    sections = [
        f"# Security audit: {md_cell(document['run']['target']['name'])}",
        f"_Generated by boundproof {md(tool_version())} from findings.json. "
        "Every value below comes from the structured findings record._",
        summary_section(document, confirmed, leads, rejected, evidence_note, coverage),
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
    if coverage:
        sections.append(coverage_section(coverage))
    sections.append(method_section(document, coverage))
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
    parser.add_argument("--ledger", help="coverage ledger of the same run; adds a Coverage section")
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

    ledger = None
    if args.ledger:
        try:
            ledger = findings_lib.load_json_file(args.ledger)
            ledger_errors = ledger_lib.validate_ledger(ledger, ledger_lib.load_schema(), document)
        except findings_lib.InputError as exc:
            return fail(str(exc))
        if ledger_errors:
            for message in ledger_errors.items:
                print(f"error: {message}", file=sys.stderr)
            return fail("coverage ledger is invalid; run validate_ledger.py --findings and fix it first", 1)

    ref = None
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

    coverage = None
    if ledger is not None:
        result = None
        if args.target:
            try:
                result = ledger_lib.coverage(ledger, ledger_lib.list_files(args.target, ref))
            except ledger_lib.ListingError as exc:
                return fail(f"cannot list files in the target: {exc}")
            if result["empty_areas"]:
                for path in result["empty_areas"]:
                    print(f"error: ledger area {path!r} matches no file in the target", file=sys.stderr)
                return fail("coverage ledger does not match the target; no report written", 1)
        coverage = {"ledger": ledger, "result": result,
                    "source_label": md(f"commit {ref}" if ref else "the working tree")}

    report = render(document, evidence_note, coverage)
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
