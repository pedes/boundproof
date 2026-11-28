#!/usr/bin/env python3
"""Convert a boundproof findings document to SARIF 2.1.0 for GitHub code scanning.

Usage:
  python3 scripts/to_sarif.py findings.json [-o results.sarif] [--include-leads]
                              [--path-prefix DIR] [--repository-uri URL]

What is exported:
  confirmed_reproduced, confirmed_source   always, as security results
  needs_validation                         only with --include-leads, as "note" results without severity
  rejected                                 never

Each finding becomes its own rule, because GitHub reads severity, CWE, and tags from the rule.
The trace becomes a code flow ("Show paths" on GitHub), and the sink is the primary location.
Text that came from the audited repository is escaped before it enters Markdown.

Use --path-prefix when the audited target is a subdirectory of the repository you upload to,
so that paths resolve from the repository root.

Exit codes: 0 = written, 1 = invalid findings document, 2 = usage or input error.
"""

import argparse
import json
import re
import sys
from pathlib import Path
from urllib.parse import quote as url_quote

sys.path.insert(0, str(Path(__file__).resolve().parent))
import findings_lib  # noqa: E402

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFORMATION_URI = "https://github.com/pedes/boundproof"
TOOL_NAME = "boundproof"

# GitHub maps security-severity to: >= 9.0 critical, 7.0-8.9 high, 4.0-6.9 medium, 0.1-3.9 low.
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "informational": "0.5"}
LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "informational": "note"}
PRECISION = {"high": "high", "medium": "medium", "low": "low"}
VERDICT_LABEL = {
    "confirmed_reproduced": "Confirmed (reproduced locally)",
    "confirmed_source": "Confirmed (proven from source)",
    "needs_validation": "Needs validation (no severity)",
}
MD_SPECIAL = re.compile(r"([\\`*_{}\[\]()#+\-.!|~])")


def tool_version():
    """Read the skill version from SKILL.md so there is one source of truth."""
    skill_md = findings_lib.SKILL_DIR / "SKILL.md"
    try:
        match = re.search(r'^\s*version:\s*"([^"]+)"', skill_md.read_text(encoding="utf-8"), re.MULTILINE)
    except OSError:
        match = None
    return match.group(1) if match else "0.0.0"


# ---------------------------------------------------------------------------
# Markdown helpers: every value from the findings document is treated as untrusted.
# ---------------------------------------------------------------------------

def md(text):
    """Escape text for Markdown so it renders literally: no links, images, HTML, or formatting."""
    escaped = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return MD_SPECIAL.sub(r"\\\1", escaped)


def md_cell(text):
    return md(" ".join(text.split()))


def md_code_block(text, indent=""):
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    body = "\n".join(indent + line for line in text.split("\n"))
    return f"{indent}{fence}\n{body}\n{indent}{fence}"


def md_paragraphs(text):
    return "\n\n".join(md(part) for part in text.split("\n") if part.strip())


# ---------------------------------------------------------------------------
# SARIF building blocks
# ---------------------------------------------------------------------------

def artifact_uri(path, prefix):
    full = f"{prefix}/{path}" if prefix else path
    return url_quote(full, safe="/")


def physical_location(item, prefix):
    region = {"startLine": item["line"], "snippet": {"text": item["quote"]}}
    if item.get("end_line", item["line"]) != item["line"]:
        region["endLine"] = item["end_line"]
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": artifact_uri(item["file"], prefix), "uriBaseId": "%SRCROOT%"},
            "region": region,
        }
    }


def tags_for(finding):
    tags = ["security"]
    classification = finding.get("classification", {})
    for cwe in classification.get("cwe", []):
        tags.append("external/cwe/cwe-" + cwe.split("-", 1)[1].zfill(3))
    tags += ["external/owasp/" + item.lower() for item in classification.get("owasp", [])]
    tags += ["external/capec/" + item.lower() for item in classification.get("capec", [])]
    tags.append("boundproof/" + finding["verdict"].replace("_", "-"))
    return tags


def help_markdown(finding):
    verdict = finding["verdict"]
    classification = finding.get("classification", {})
    header = [f"**Verdict:** {VERDICT_LABEL[verdict]}"]
    if "severity" in finding:
        s = finding["severity"]
        header.append(f"**Severity:** {s['overall']} (likelihood {s['likelihood']['level']}, impact {s['impact']['level']})")
    if "confidence" in finding:
        header.append(f"**Confidence:** {finding['confidence']['level']}")
    tags = [", ".join(classification.get(k, [])) for k in ("cwe", "owasp")]
    header.append("**Classification:** " + md(" · ".join(t for t in tags if t)))
    parts = [" · ".join(header), md_paragraphs(finding["summary"])]

    boundary = finding.get("boundary")
    if boundary:
        rows = [("Actor", "actor"), ("Entry", "entry"), ("Intended control", "control"),
                ("Boundary crossed", "crossed"), ("Affected", "affected"), ("Result", "result")]
        table = ["| | |", "|---|---|"] + [f"| {label} | {md_cell(boundary[key])} |" for label, key in rows]
        parts.append("### Trust boundary\n\n" + "\n".join(table))

    parts.append("### Root cause\n\n" + md_paragraphs(finding["root_cause"]))

    steps = []
    for index, step in enumerate(finding["trace"], start=1):
        location = f"{step['file']}:{step['line']}"
        steps.append(f"{index}. {md(location)} ({step['kind']}): {md(' '.join(step['note'].split()))}\n"
                     + md_code_block(step["quote"], indent="   "))
    parts.append("### Trace\n\n" + "\n".join(steps))

    if "reproduction" in finding:
        r = finding["reproduction"]
        lines = [f"**Interface:** {r['interface']}", f"**Environment:** {md_cell(r['environment'])}"]
        lines += [f"{i}. {md_cell(step)}" for i, step in enumerate(r["steps"], start=1)]
        lines.append("**Input:**\n\n" + md_code_block(r["input"]))
        lines.append("**Observed result:** " + md_cell(r["observed_result"]))
        parts.append("### Reproduction\n\n" + "\n\n".join(lines))
    if "source_proof" in finding:
        p = finding["source_proof"]
        parts.append("### Why the source proves it\n\n" + md_paragraphs(p["argument"])
                     + "\n\n**Not reproduced because:** " + md_cell(p["why_not_reproduced"]))
    if "blockers" in finding:
        blockers = "\n".join(f"- {md_cell(b)}" for b in finding["blockers"])
        plan = finding["validation_plan"]
        plan_lines = [f"- **{label}:** {md_cell(plan[key])}" for label, key in
                      (("Local check", "local"), ("Owner check", "owner_check")) if key in plan]
        parts.append("### What is unresolved\n\n" + blockers + "\n\n### How to resolve it\n\n" + "\n".join(plan_lines))
    if "remediation" in finding:
        fix = finding["remediation"]
        parts.append("### Fix\n\n" + "\n\n".join([
            "**Invariant:** " + md_cell(fix["invariant"]),
            "**Change:** " + md_cell(fix["fix"]),
            "**Regression test:** " + md_cell(fix["regression_test"]),
        ]))

    verification = finding["verification"]
    who = ", ".join(verification["verifiers"])
    if verification["independence"] == "independent":
        parts.append(f"_Independently verified by {md(who)}._")
    else:
        parts.append(f"_Verified by the same agent that found it ({md(who)}); not independently verified._")
    return "\n\n".join(parts)


def help_text(finding):
    lines = [VERDICT_LABEL[finding["verdict"]], "", finding["summary"], "", "Root cause: " + finding["root_cause"]]
    if "remediation" in finding:
        lines += ["", "Fix: " + finding["remediation"]["fix"]]
    if "blockers" in finding:
        lines += ["", "Unresolved: " + " ".join(finding["blockers"])]
    return "\n".join(lines)


def build_rule(finding):
    properties = {"tags": tags_for(finding)}
    if "severity" in finding:
        properties["security-severity"] = SECURITY_SEVERITY[finding["severity"]["overall"]]
    if "confidence" in finding:
        level = finding["confidence"]["level"]
        properties["precision"] = "very-high" if (
            finding["verdict"] == "confirmed_reproduced" and level == "high") else PRECISION[level]
    else:
        properties["precision"] = "low"
    return {
        "id": finding["fingerprint"],
        "shortDescription": {"text": finding["title"]},
        "fullDescription": {"text": finding["summary"]},
        "help": {"text": help_text(finding), "markdown": help_markdown(finding)},
        "properties": properties,
    }


def build_result(finding, rule_index, prefix):
    trace = finding["trace"]
    sink = trace[-1]
    if "severity" in finding:
        level = LEVEL[finding["severity"]["overall"]]
        message = finding["title"]
    else:
        level = "note"
        message = "Needs validation: " + finding["title"]
    boundary = finding.get("boundary")
    if boundary:
        message += ". " + " ".join(boundary["result"].split())

    thread_locations = []
    for step in trace:
        location = physical_location(step, prefix)
        location["message"] = {"text": f"{step['kind']}: {' '.join(step['note'].split())}"}
        thread_locations.append({"location": location})

    result = {
        "ruleId": finding["fingerprint"],
        "ruleIndex": rule_index,
        "level": level,
        "message": {"text": message},
        "locations": [physical_location(sink, prefix)],
        "partialFingerprints": {"boundproofFingerprint/v1": finding["fingerprint"]},
        "codeFlows": [{"threadFlows": [{"locations": thread_locations}]}],
        "properties": {
            "verdict": finding["verdict"],
            "verification": finding["verification"]["independence"],
        },
    }
    related = []
    for index, item in enumerate(finding.get("evidence") or []):
        location = physical_location(item, prefix)
        location["id"] = index + 1
        location["message"] = {"text": " ".join(item["note"].split())}
        related.append(location)
    if related:
        result["relatedLocations"] = related
    return result


def to_sarif(document, include_leads=False, prefix=None, repository_uri=None):
    exported = {"confirmed_reproduced", "confirmed_source"}
    if include_leads:
        exported.add("needs_validation")
    findings = [f for f in document["findings"] if f["verdict"] in exported]

    rules, results = [], []
    for index, finding in enumerate(findings):
        rules.append(build_rule(finding))
        results.append(build_result(finding, index, prefix))

    run_info = document["run"]
    run = {
        "tool": {"driver": {
            "name": TOOL_NAME,
            "semanticVersion": tool_version(),
            "informationUri": INFORMATION_URI,
            "rules": rules,
        }},
        "automationDetails": {"id": f"boundproof/code-security-audit/{run_info['run_id']}"},
        "results": results,
        "properties": {
            "mode": run_info["mode"],
            "agentCapability": run_info["agent_capability"],
            "leadsIncluded": include_leads,
        },
    }
    source_ref = run_info["target"]["source_ref"]
    if source_ref and repository_uri:
        run["versionControlProvenance"] = [{"repositoryUri": repository_uri, "revisionId": source_ref}]
    return {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": [run]}


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Convert a boundproof findings document to SARIF 2.1.0.",
        epilog="Exit codes: 0 written, 1 invalid findings document, 2 usage or input error.",
    )
    parser.add_argument("findings", help="path to findings.json")
    parser.add_argument("-o", "--output", help="write SARIF here (default: stdout)")
    parser.add_argument("--include-leads", action="store_true",
                        help="also export needs_validation records as notes without severity")
    parser.add_argument("--path-prefix", help="repository-relative directory to prepend to every path")
    parser.add_argument("--repository-uri", help="https URL of the repository, recorded with run.target.source_ref")
    args = parser.parse_args(argv)

    def fail(message):
        print(f"error: {message}", file=sys.stderr)
        return 2

    prefix = args.path_prefix.strip("/") if args.path_prefix else None
    if prefix:
        problem = findings_lib.path_problem(prefix)
        if problem:
            return fail(f"--path-prefix: {problem}")
    if args.repository_uri and not re.match(r"^https://[^\s]+$", args.repository_uri):
        return fail("--repository-uri must be an https URL")

    try:
        schema = findings_lib.load_schema()
        document = findings_lib.load_json_file(args.findings)
    except findings_lib.InputError as exc:
        return fail(str(exc))
    errors = findings_lib.validate_document(document, schema)
    if errors:
        for message in errors.items:
            print(f"error: {message}", file=sys.stderr)
        print("FAIL  findings document is invalid; run validate_findings.py and fix it first", file=sys.stderr)
        return 1

    sarif = to_sarif(document, args.include_leads, prefix, args.repository_uri)
    text = json.dumps(sarif, indent=2, ensure_ascii=False) + "\n"
    results = len(sarif["runs"][0]["results"])
    if args.output:
        try:
            Path(args.output).write_text(text, encoding="utf-8")
        except OSError as exc:
            return fail(f"cannot write {args.output}: {exc.strerror}")
        print(f"ok  wrote {results} results to {args.output}")
    else:
        sys.stdout.write(text)
        print(f"ok  {results} results", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
