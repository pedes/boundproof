#!/usr/bin/env python3
"""Validate a boundproof findings document against the schema and semantic rules.

Usage:
  python3 scripts/validate_findings.py findings.json [--candidates] [--json]

Checks structure (assets/findings.schema.json) plus rules a schema cannot express:
sorted unique fingerprints, trace ordering, safe repository-relative paths, line ranges,
severity no higher than demonstrated impact, verification independence, and text hygiene.
It does not open the audited repository; use check_evidence.py for that.

--candidates checks a hunter's candidate file instead of final findings: every record must
say verification.independence "self", and confirmed records may not yet have an independent
verifier. Final findings.json is always checked without it.

Exit codes: 0 = valid, 1 = validation errors, 2 = usage or input error.
"""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import findings_lib  # noqa: E402


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Validate a boundproof findings document.",
        epilog="Exit codes: 0 valid, 1 validation errors, 2 usage or input error.",
    )
    parser.add_argument("findings", help="path to findings.json")
    parser.add_argument("--candidates", action="store_true",
                        help="check a hunter's candidate file: records are self-verified and not yet independently checked")
    parser.add_argument("--json", action="store_true", help="print a machine-readable result on stdout")
    args = parser.parse_args(argv)

    try:
        schema = findings_lib.load_schema()
        document = findings_lib.load_json_file(args.findings)
    except findings_lib.InputError as exc:
        if args.json:
            print(json.dumps({"valid": False, "input_error": str(exc)}))
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 2

    errors = findings_lib.validate_document(document, schema, args.candidates)
    count = len(document.get("findings", [])) if isinstance(document, dict) and isinstance(document.get("findings"), list) else 0

    if args.json:
        print(json.dumps({
            "valid": not errors,
            "findings": count,
            "errors": errors.items,
            "errors_truncated": errors.truncated,
        }, indent=2))
    else:
        for message in errors.items:
            print(f"error: {message}", file=sys.stderr)
        if errors.truncated:
            print(f"error: stopped after {findings_lib.MAX_ERRORS} errors", file=sys.stderr)
        print(f"{'FAIL' if errors else 'ok'}  {args.findings} ({count} findings, {len(errors.items)} errors)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
