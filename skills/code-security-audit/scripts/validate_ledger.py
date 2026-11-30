#!/usr/bin/env python3
"""Validate a boundproof coverage ledger and compute file coverage.

Usage:
  python3 scripts/validate_ledger.py ledger.json [--findings findings.json]
                                     [--target REPO [--ref SHA | --use-source-ref]] [--json]

Checks structure (assets/ledger.schema.json) plus rules a schema cannot express:
safe repository-relative paths, areas sorted by path and unique, and text hygiene.

--findings  also requires the same run_id, and that every file a finding cites lies in an
            area recorded as reviewed or partial.
--target    lists the target's files (git-tracked and untracked but not ignored, or every
            file when the target is not a git checkout), fails on areas that match no file,
            and reports how many files each status covers, including files the ledger
            does not mention. Unrecorded files are reported, not treated as errors.

Exit codes: 0 = valid, 1 = validation errors, 2 = usage or input error.
"""

import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_evidence  # noqa: E402
import findings_lib  # noqa: E402
import ledger_lib  # noqa: E402

UNRECORDED_SHOWN = 20


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Validate a boundproof coverage ledger and compute file coverage.",
        epilog="Exit codes: 0 valid, 1 validation errors, 2 usage or input error.",
    )
    parser.add_argument("ledger", help="path to ledger.json")
    parser.add_argument("--findings", help="findings.json of the same run, to cross-check")
    parser.add_argument("--target", help="root directory of the audited repository")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--ref", help="with --target: list files at this commit")
    source.add_argument("--use-source-ref", action="store_true",
                        help="with --target and --findings: list files at run.target.source_ref")
    parser.add_argument("--json", action="store_true", help="print a machine-readable result on stdout")
    args = parser.parse_args(argv)

    def fail_input(message):
        if args.json:
            print(json.dumps({"valid": False, "input_error": message}))
        else:
            print(f"error: {message}", file=sys.stderr)
        return 2

    if (args.ref or args.use_source_ref) and not args.target:
        return fail_input("--ref and --use-source-ref require --target")
    if args.use_source_ref and not args.findings:
        return fail_input("--use-source-ref reads run.target.source_ref, so it requires --findings")
    if args.target and not os.path.isdir(args.target):
        return fail_input(f"target {args.target!r} is not a directory")
    try:
        schema = ledger_lib.load_schema()
        ledger = findings_lib.load_json_file(args.ledger)
        findings = None
        if args.findings:
            findings = findings_lib.load_json_file(args.findings)
            if findings_lib.validate_document(findings, findings_lib.load_schema()):
                return fail_input(f"{args.findings} is invalid; run validate_findings.py and fix it first")
    except findings_lib.InputError as exc:
        return fail_input(str(exc))

    ref = args.ref
    if args.use_source_ref:
        ref = findings["run"]["target"]["source_ref"]
        if ref is None:
            return fail_input("run.target.source_ref is null; there is no commit to read")
    if ref is not None and not check_evidence.REF_PATTERN.match(ref):
        return fail_input("--ref must be a lowercase hexadecimal commit hash (7-64 characters)")

    errors = ledger_lib.validate_ledger(ledger, schema, findings)
    result = None
    if args.target and not errors:
        try:
            files = ledger_lib.list_files(args.target, ref)
        except ledger_lib.ListingError as exc:
            return fail_input(f"cannot list files in the target: {exc}")
        result = ledger_lib.coverage(ledger, files)
        for path in result["empty_areas"]:
            errors.add("$.areas", f"{path!r} matches no file in the target")

    areas = len(ledger.get("areas", [])) if isinstance(ledger, dict) and isinstance(ledger.get("areas"), list) else 0
    if args.json:
        output = {"valid": not errors, "areas": areas, "errors": errors.items, "errors_truncated": errors.truncated}
        if result is not None:
            output["source"] = f"git:{ref}" if ref else "worktree"
            output["coverage"] = result
        print(json.dumps(output, indent=2))
    else:
        for message in errors.items:
            print(f"error: {message}", file=sys.stderr)
        if errors.truncated:
            print(f"error: stopped after {findings_lib.MAX_ERRORS} errors", file=sys.stderr)
        summary = f"{'FAIL' if errors else 'ok'}  {args.ledger} ({areas} areas, {len(errors.items)} errors)"
        if result is not None:
            counts = result["counts"]
            summary += "; files: " + ", ".join(f"{counts[s]} {s.replace('_', ' ')}"
                                               for s in ledger_lib.STATUSES + [ledger_lib.UNRECORDED])
            for path in result["unrecorded"][:UNRECORDED_SHOWN]:
                print(f"unrecorded: {path}", file=sys.stderr)
            if len(result["unrecorded"]) > UNRECORDED_SHOWN:
                print(f"unrecorded: ... and {len(result['unrecorded']) - UNRECORDED_SHOWN} more (use --json)",
                      file=sys.stderr)
        print(summary)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
