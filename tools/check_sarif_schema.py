#!/usr/bin/env python3
"""Validate a SARIF file against the official SARIF 2.1.0 JSON Schema (draft-07).

Usage:
  python3 tools/check_sarif_schema.py SCHEMA.json RESULTS.sarif

Repository tooling for CI, not part of the shipped skill. Standard library only.
It implements the draft-07 keywords the SARIF schema uses and fails closed on any other
keyword, so a schema change cannot silently weaken the check. `format` is treated as an
annotation, as draft-07 allows.

Exit codes: 0 = valid, 1 = schema violations, 2 = usage or input error.
"""

import json
import re
import sys

ANNOTATIONS = {"$schema", "$id", "title", "description", "default", "format", "definitions"}
SUPPORTED = ANNOTATIONS | {
    "$ref", "type", "properties", "required", "additionalProperties", "items",
    "minItems", "uniqueItems", "minimum", "maximum", "pattern", "enum", "const", "anyOf", "oneOf",
}
MAX_ERRORS = 50


def type_ok(value, expected):
    return {
        "object": isinstance(value, dict),
        "array": isinstance(value, list),
        "string": isinstance(value, str),
        "integer": isinstance(value, int) and not isinstance(value, bool),
        "number": isinstance(value, (int, float)) and not isinstance(value, bool),
        "boolean": isinstance(value, bool),
        "null": value is None,
    }.get(expected, False)


class Validator:
    def __init__(self, schema):
        self.root = schema

    def resolve(self, ref):
        if not ref.startswith("#/"):
            raise ValueError(f"unsupported $ref {ref!r}")
        node = self.root
        for part in ref[2:].split("/"):
            node = node[part]
        return node

    def validate(self, value, schema, path, errors):
        if len(errors) >= MAX_ERRORS:
            return
        if schema is True:
            return
        if schema is False:
            errors.append(f"{path}: no value is allowed here")
            return
        unknown = set(schema) - SUPPORTED
        if unknown:
            raise ValueError(f"schema at {path} uses unsupported keywords {sorted(unknown)}")
        if "$ref" in schema:
            # In draft-07, $ref overrides sibling keywords.
            self.validate(value, self.resolve(schema["$ref"]), path, errors)
            return
        if "type" in schema:
            expected = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
            if not any(type_ok(value, t) for t in expected):
                errors.append(f"{path}: expected {' or '.join(expected)}")
                return
        if "enum" in schema and value not in schema["enum"]:
            errors.append(f"{path}: {value!r} is not one of {schema['enum']}")
        if "const" in schema and value != schema["const"]:
            errors.append(f"{path}: must equal {schema['const']!r}")
        if isinstance(value, str) and "pattern" in schema and not re.search(schema["pattern"], value):
            errors.append(f"{path}: does not match {schema['pattern']}")
        if type_ok(value, "number"):
            if "minimum" in schema and value < schema["minimum"]:
                errors.append(f"{path}: must be >= {schema['minimum']}")
            if "maximum" in schema and value > schema["maximum"]:
                errors.append(f"{path}: must be <= {schema['maximum']}")
        if isinstance(value, list):
            if "minItems" in schema and len(value) < schema["minItems"]:
                errors.append(f"{path}: needs at least {schema['minItems']} items")
            if schema.get("uniqueItems"):
                keys = [json.dumps(v, sort_keys=True) for v in value]
                if len(keys) != len(set(keys)):
                    errors.append(f"{path}: items must be unique")
            if isinstance(schema.get("items"), (dict, bool)):
                for index, item in enumerate(value):
                    self.validate(item, schema["items"], f"{path}[{index}]", errors)
        if isinstance(value, dict):
            properties = schema.get("properties", {})
            for key in schema.get("required", []):
                if key not in value:
                    errors.append(f"{path}: missing required property {key!r}")
            extra = schema.get("additionalProperties", True)
            for key, item in value.items():
                if key in properties:
                    self.validate(item, properties[key], f"{path}.{key}", errors)
                else:
                    self.validate(item, extra, f"{path}.{key}", errors)
        for keyword in ("anyOf", "oneOf"):
            if keyword in schema:
                matches = 0
                for branch in schema[keyword]:
                    trial = []
                    self.validate(value, branch, path, trial)
                    matches += 0 if trial else 1
                if (keyword == "anyOf" and matches == 0) or (keyword == "oneOf" and matches != 1):
                    errors.append(f"{path}: must match {'at least one' if keyword == 'anyOf' else 'exactly one'} "
                                  f"{keyword} branch (matched {matches})")


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 2 or args[0] in ("-h", "--help"):
        print(__doc__.strip(), file=sys.stderr)
        return 2
    try:
        with open(args[0], encoding="utf-8") as handle:
            schema = json.load(handle)
        with open(args[1], encoding="utf-8") as handle:
            sarif = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    errors = []
    try:
        Validator(schema).validate(sarif, schema, "$", errors)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for message in errors:
        print(f"error: {message}", file=sys.stderr)
    print(f"{'FAIL' if errors else 'ok'}  {args[1]} against {args[0]} ({len(errors)} errors)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
