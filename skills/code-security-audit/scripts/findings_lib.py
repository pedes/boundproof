"""Shared helpers for boundproof findings documents.

Standard library only (Python 3.9+). Provides:
- strict JSON loading (size and depth limits, duplicate keys, NaN/Infinity rejected);
- a small JSON Schema interpreter for exactly the keywords findings.schema.json uses;
- semantic checks that a schema cannot express (ordering, severity caps, safe paths, text hygiene).

Imported by the scripts in this directory; not meant to be run directly.
"""

import json
import os
import re
import unicodedata
from pathlib import Path

SKILL_DIR = Path(__file__).resolve().parent.parent
SCHEMA_PATH = SKILL_DIR / "assets" / "findings.schema.json"

MAX_INPUT_BYTES = 5 * 1024 * 1024
MAX_DEPTH = 32
MAX_ERRORS = 200
MAX_TRACE_SPAN = 200  # lines between line and end_line
MIN_QUOTE_VISIBLE = 4  # non-whitespace characters a quote needs to identify code

SUPPORTED_KEYWORDS = {
    "$schema", "$id", "$defs", "$ref", "$comment", "title", "description",
    "type", "properties", "required", "additionalProperties", "minProperties",
    "enum", "const", "pattern", "minLength", "maxLength",
    "items", "minItems", "maxItems", "uniqueItems", "minimum", "maximum", "oneOf",
}

SEVERITY_RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
IMPACT_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
CONFIRMED_VERDICTS = {"confirmed_reproduced", "confirmed_source"}

# Keys whose values must be a single line of prose.
SINGLE_LINE_KEYS = {"title", "name", "attack_class"}
# Bidirectional-control characters (Trojan Source) are rejected in prose. They are allowed in
# `quote`, because a quote must match the source exactly and may itself be the evidence.
BIDI_CONTROLS = {chr(c) for c in list(range(0x202A, 0x202F)) + list(range(0x2066, 0x206A))}
WINDOWS_DRIVE = re.compile(r"^[A-Za-z]:")


class InputError(Exception):
    """The input could not be read or parsed; maps to exit code 2 or a single error."""


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------

def _reject_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InputError(f"duplicate JSON object key {key!r}")
        result[key] = value
    return result


def _reject_constant(name):
    raise InputError(f"non-standard JSON number {name} is not allowed")


def parse_json_text(text):
    try:
        value = json.loads(text, object_pairs_hook=_reject_duplicates, parse_constant=_reject_constant)
    except InputError:
        raise
    except RecursionError:
        raise InputError(f"JSON nesting exceeds the depth limit of {MAX_DEPTH}")
    except json.JSONDecodeError as exc:
        raise InputError(f"invalid JSON: {exc.msg} at line {exc.lineno} column {exc.colno}")
    if _depth(value) > MAX_DEPTH:
        raise InputError(f"JSON nesting exceeds the depth limit of {MAX_DEPTH}")
    return value


def load_json_file(path):
    """Read a JSON file with size, encoding, and structure limits."""
    try:
        with open(path, "rb") as handle:
            size = os.fstat(handle.fileno()).st_size
            if size > MAX_INPUT_BYTES:
                raise InputError(f"{path}: file is {size} bytes; the limit is {MAX_INPUT_BYTES}")
            data = handle.read(MAX_INPUT_BYTES + 1)
    except OSError as exc:
        raise InputError(f"{path}: cannot read file: {exc.strerror}")
    if len(data) > MAX_INPUT_BYTES:
        raise InputError(f"{path}: file exceeds {MAX_INPUT_BYTES} bytes")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise InputError(f"{path}: file is not valid UTF-8")
    if text.startswith("﻿"):
        raise InputError(f"{path}: remove the UTF-8 byte order mark")
    return parse_json_text(text)


def _depth(value, level=1):
    if level > MAX_DEPTH:
        return level
    if isinstance(value, dict):
        return max([_depth(v, level + 1) for v in value.values()] or [level])
    if isinstance(value, list):
        return max([_depth(v, level + 1) for v in value] or [level])
    return level


def load_schema(path=SCHEMA_PATH):
    schema = load_json_file(path)
    problems = []
    _check_schema_keywords(schema, "schema", problems)
    if problems:
        raise InputError("unsupported schema: " + "; ".join(problems))
    return schema


def _check_schema_keywords(node, location, problems):
    if isinstance(node, dict):
        for key, value in node.items():
            if key not in SUPPORTED_KEYWORDS:
                problems.append(f"{location}: keyword {key!r} is not supported")
            if key in ("properties", "$defs"):
                for name, sub in value.items():
                    _check_schema_keywords(sub, f"{location}.{key}.{name}", problems)
            elif key in ("items", "additionalProperties") and isinstance(value, dict):
                _check_schema_keywords(value, f"{location}.{key}", problems)
            elif key == "oneOf":
                for index, sub in enumerate(value):
                    _check_schema_keywords(sub, f"{location}.oneOf[{index}]", problems)


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------

class Errors:
    def __init__(self, limit=MAX_ERRORS):
        self.items = []
        self.limit = limit
        self.truncated = False

    def add(self, location, message):
        if len(self.items) >= self.limit:
            self.truncated = True
            return
        self.items.append(f"{location}: {message}")

    def __bool__(self):
        return bool(self.items)


def child(location, key):
    if isinstance(key, int):
        return f"{location}[{key}]"
    if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", key):
        return f"{location}.{key}"
    return f"{location}[{json.dumps(key)}]"


# ---------------------------------------------------------------------------
# Schema interpreter
# ---------------------------------------------------------------------------

def _resolve(ref, root):
    if not ref.startswith("#/"):
        raise InputError(f"only local $ref values are supported, got {ref!r}")
    node = root
    for part in ref[2:].split("/"):
        node = node[part]
    return node


def _type_ok(value, expected):
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    if expected == "string":
        return isinstance(value, str)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "null":
        return value is None
    return False


def _pattern_ok(pattern, value):
    if pattern.startswith("^") and pattern.endswith("$"):
        return re.fullmatch(pattern, value) is not None
    return re.search(pattern, value) is not None


def _discriminator_key(nodes):
    """Return the property that every branch pins with `const` (such as verdict or status), or None."""
    common = None
    for node in nodes:
        keys = {k for k, v in node.get("properties", {}).items() if isinstance(v, dict) and "const" in v}
        common = keys if common is None else common & keys
    return sorted(common)[0] if common else None


def validate_schema(value, schema, root, location, errors):
    if "$ref" in schema:
        validate_schema(value, _resolve(schema["$ref"], root), root, location, errors)

    if "type" in schema:
        expected = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(_type_ok(value, t) for t in expected):
            errors.add(location, f"expected {' or '.join(expected)}")
            return

    if "const" in schema and value != schema["const"]:
        errors.add(location, f"must equal {json.dumps(schema['const'])}")
    if "enum" in schema and value not in schema["enum"]:
        errors.add(location, "must be one of " + ", ".join(json.dumps(v) for v in schema["enum"]))

    if isinstance(value, str):
        length = len(value)
        if "minLength" in schema and length < schema["minLength"]:
            errors.add(location, f"must be at least {schema['minLength']} characters")
        if "maxLength" in schema and length > schema["maxLength"]:
            errors.add(location, f"must be at most {schema['maxLength']} characters")
        if "pattern" in schema and not _pattern_ok(schema["pattern"], value):
            errors.add(location, f"does not match pattern {schema['pattern']}")

    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            errors.add(location, f"must be >= {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            errors.add(location, f"must be <= {schema['maximum']}")

    if isinstance(value, list):
        if "minItems" in schema and len(value) < schema["minItems"]:
            errors.add(location, f"must have at least {schema['minItems']} items")
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            errors.add(location, f"must have at most {schema['maxItems']} items")
            return
        if schema.get("uniqueItems"):
            seen = set()
            for index, item in enumerate(value):
                key = json.dumps(item, sort_keys=True)
                if key in seen:
                    errors.add(child(location, index), "duplicate item")
                seen.add(key)
        if "items" in schema:
            for index, item in enumerate(value):
                validate_schema(item, schema["items"], root, child(location, index), errors)

    if isinstance(value, dict):
        properties = schema.get("properties", {})
        for key in schema.get("required", []):
            if key not in value:
                errors.add(location, f"missing required field {key!r}")
        if "minProperties" in schema and len(value) < schema["minProperties"]:
            errors.add(location, f"must have at least {schema['minProperties']} field(s)")
        for key, item in value.items():
            if key in properties:
                validate_schema(item, properties[key], root, child(location, key), errors)
            elif schema.get("additionalProperties") is False:
                errors.add(location, f"unexpected field {key!r}")

    if "oneOf" in schema:
        _validate_one_of(value, schema["oneOf"], root, location, errors)


def _validate_one_of(value, branches, root, location, errors):
    nodes = [_resolve(b["$ref"], root) if "$ref" in b else b for b in branches]
    key = _discriminator_key(nodes)
    if key is not None:
        consts = [node["properties"][key]["const"] for node in nodes]
        if not isinstance(value, dict):
            errors.add(location, "expected object")
            return
        if value.get(key) not in consts:
            errors.add(location, f"{key} must be one of " + ", ".join(json.dumps(v) for v in consts))
            return
        validate_schema(value, nodes[consts.index(value[key])], root, location, errors)
        return
    matches = 0
    for branch in branches:
        trial = Errors()
        validate_schema(value, branch, root, location, trial)
        matches += 0 if trial else 1
    if matches != 1:
        errors.add(location, f"must match exactly one schema branch (matched {matches})")


# ---------------------------------------------------------------------------
# Semantic checks
# ---------------------------------------------------------------------------

def path_problem(value):
    """Return why a repository-relative path is unsafe, or None if it is acceptable."""
    if not isinstance(value, str) or not value:
        return "path must be a non-empty string"
    if "\\" in value:
        return "use forward slashes in repository-relative paths"
    if value.startswith("/") or WINDOWS_DRIVE.match(value):
        return "path must be relative to the repository root"
    if any(ch in value for ch in "\x00\r\n\t") or any(unicodedata.category(ch) == "Cc" for ch in value):
        return "path contains control characters"
    parts = value.split("/")
    if any(part in ("", ".", "..") for part in parts):
        return "path must not contain empty, '.', or '..' components"
    return None


def _text_problem(key, value):
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return "contains an unpaired surrogate"
    if "\x00" in value:
        return "contains a NUL character"
    if key == "quote":
        return None
    allowed = {"\t"} if key in SINGLE_LINE_KEYS else {"\t", "\n"}
    for ch in value:
        if ch in BIDI_CONTROLS:
            return "contains a bidirectional control character"
        if unicodedata.category(ch) == "Cc" and ch not in allowed:
            return "contains a line break" if ch in "\r\n" else "contains a control character"
    if not value.strip():
        return "must contain visible text"
    return None


def _walk_text(value, location, key, errors):
    if isinstance(value, dict):
        for k, v in value.items():
            _walk_text(v, child(location, k), k, errors)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _walk_text(item, child(location, index), key, errors)
    elif isinstance(value, str):
        problem = _text_problem(key, value)
        if problem:
            errors.add(location, problem)


def locations(finding):
    """Yield (relative location, item) for every quoted source location in a finding."""
    for index, step in enumerate(finding.get("trace") or []):
        if isinstance(step, dict):
            yield f"trace[{index}]", step
    for index, item in enumerate(finding.get("evidence") or []):
        if isinstance(item, dict):
            yield f"evidence[{index}]", item


def _check_location(item, location, errors):
    problem = path_problem(item.get("file"))
    if problem:
        errors.add(child(location, "file"), problem)
    line, end_line = item.get("line"), item.get("end_line", item.get("line"))
    if isinstance(line, int) and isinstance(end_line, int):
        if end_line < line:
            errors.add(child(location, "end_line"), "must be >= line")
        elif end_line - line > MAX_TRACE_SPAN:
            errors.add(child(location, "end_line"), f"spans more than {MAX_TRACE_SPAN} lines; cite a narrower range")
        quote = item.get("quote")
        if isinstance(quote, str) and quote.count("\n") + 1 > end_line - line + 1:
            errors.add(child(location, "quote"), "has more lines than the cited line range")
    quote = item.get("quote")
    if isinstance(quote, str) and len("".join(quote.split())) < MIN_QUOTE_VISIBLE:
        errors.add(child(location, "quote"),
                   f"must include at least {MIN_QUOTE_VISIBLE} non-whitespace characters so it identifies the code")


def _check_trace_order(trace, location, errors):
    kinds = [step.get("kind") for step in trace if isinstance(step, dict)]
    if len(kinds) != len(trace) or not kinds:
        return
    if len(kinds) == 1:
        if kinds[0] not in ("entrypoint", "sink"):
            errors.add(child(location, 0), "a one-step trace must be an entrypoint or a sink")
        return
    if kinds[0] != "entrypoint":
        errors.add(child(location, 0), "a trace must start with an entrypoint")
    if kinds[-1] != "sink":
        errors.add(child(location, len(kinds) - 1), "a trace must end with a sink")
    for index, kind in enumerate(kinds[1:-1], start=1):
        if kind not in ("propagation", "control"):
            errors.add(child(location, index), "middle trace steps must be propagation or control")


def check_semantics(document, errors, candidates=False):
    """candidates=True checks a hunter's unverified candidate file: every record must be `self`-verified,
    and the rule that confirmed records need an independent verifier is not applied yet."""
    _walk_text(document, "$", None, errors)
    if not isinstance(document, dict):
        return
    run = document.get("run") if isinstance(document.get("run"), dict) else {}
    target = run.get("target") if isinstance(run.get("target"), dict) else {}
    if "source_ref" in target and "dirty" in target:
        if (target["source_ref"] is None) != (target["dirty"] is None):
            errors.add("$.run.target", "source_ref and dirty must both be null or both be set")
    capability = run.get("agent_capability")

    findings = document.get("findings")
    if not isinstance(findings, list):
        return
    seen, previous = {}, None
    for index, finding in enumerate(findings):
        location = child("$.findings", index)
        if not isinstance(finding, dict):
            continue
        fingerprint = finding.get("fingerprint")
        if isinstance(fingerprint, str):
            if fingerprint in seen:
                errors.add(child(location, "fingerprint"), f"duplicates findings[{seen[fingerprint]}]")
            seen.setdefault(fingerprint, index)
            if previous is not None and fingerprint < previous:
                errors.add(child(location, "fingerprint"), "findings must be sorted by fingerprint")
            previous = fingerprint

        if isinstance(finding.get("trace"), list):
            _check_trace_order(finding["trace"], child(location, "trace"), errors)
        for relative, item in locations(finding):
            _check_location(item, f"{location}.{relative}", errors)
        for key in ("remediation", "reproduction"):
            section = finding.get(key)
            if isinstance(section, dict):
                for list_key in ("files", "artifacts"):
                    for item_index, value in enumerate(section.get(list_key) or []):
                        problem = path_problem(value)
                        if problem:
                            errors.add(child(child(child(location, key), list_key), item_index), problem)

        severity = finding.get("severity")
        if isinstance(severity, dict):
            overall = severity.get("overall")
            impact = severity.get("impact", {}).get("level") if isinstance(severity.get("impact"), dict) else None
            if overall in SEVERITY_RANK and impact in IMPACT_RANK and SEVERITY_RANK[overall] > IMPACT_RANK[impact]:
                errors.add(child(child(location, "severity"), "overall"), "cannot exceed the demonstrated impact level")

        verification = finding.get("verification")
        if isinstance(verification, dict):
            independence = verification.get("independence")
            if capability == "single_agent" and independence == "independent":
                errors.add(child(child(location, "verification"), "independence"),
                           "a single_agent run cannot claim independent verification")
            if candidates and independence != "self":
                errors.add(child(child(location, "verification"), "independence"),
                           "a candidate has not been verified by anyone else yet; use self")
            if (not candidates and capability in ("parallel_subagents", "sequential_subagents")
                    and finding.get("verdict") in CONFIRMED_VERDICTS and independence == "self"):
                errors.add(child(child(location, "verification"), "independence"),
                           "confirmed records need an independent verifier when the host supports subagents")


def validate_document(document, schema, candidates=False):
    """Return an Errors object with schema and semantic problems."""
    errors = Errors()
    validate_schema(document, schema, schema, "$", errors)
    check_semantics(document, errors, candidates)
    return errors


# ---------------------------------------------------------------------------
# Markdown rendering. Finding text can originate in the audited repository, so every value
# is escaped to render literally: no links, images, HTML, tables, headings, or formatting.
# ---------------------------------------------------------------------------

MD_INLINE_SPECIAL = re.compile(r"([\\`*_\[\]|~])")
MD_LINE_START_MARK = re.compile(r"^(\s*)([#+=-])")
MD_LINE_START_NUMBER = re.compile(r"^(\s*\d+)([.)])")
CODE_LANGUAGES = {
    ".py": "python", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".ts": "typescript",
    ".tsx": "tsx", ".jsx": "jsx", ".go": "go", ".rb": "ruby", ".java": "java", ".kt": "kotlin",
    ".rs": "rust", ".c": "c", ".h": "c", ".cpp": "cpp", ".cc": "cpp", ".cs": "csharp", ".php": "php",
    ".swift": "swift", ".sh": "bash", ".yml": "yaml", ".yaml": "yaml", ".json": "json", ".tf": "hcl",
    ".sql": "sql", ".html": "html", ".xml": "xml", ".toml": "toml",
}


def md(text):
    """Escape untrusted text placed inside a line (after a prefix, in a heading, or in a table cell).

    Line breaks are folded into spaces so the value cannot start a new Markdown block.
    """
    if "\n" in text or "\r" in text:
        text = " ".join(text.splitlines())
    escaped = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    escaped = MD_INLINE_SPECIAL.sub(r"\\\1", escaped)
    return escaped.replace("://", "\\://").replace("www.", "www\\.")  # no bare autolinks


def md_line_start(text):
    """Escape untrusted text that begins a line: also neutralize heading, list, and underline markers."""
    escaped = md(text)
    escaped = MD_LINE_START_MARK.sub(lambda m: m.group(1) + "\\" + m.group(2), escaped)
    return MD_LINE_START_NUMBER.sub(lambda m: m.group(1) + "\\" + m.group(2), escaped)


def md_cell(text):
    """Escape text for a single line or table cell; all whitespace runs collapse to one space."""
    return md(" ".join(text.split()))


def md_paragraphs(text):
    return "\n\n".join(md_line_start(part.strip()) for part in text.split("\n") if part.strip())


def md_code_block(text, indent="", path=None):
    """Fence untrusted code with a fence longer than any backtick run inside it."""
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    language = CODE_LANGUAGES.get(os.path.splitext(path)[1].lower(), "") if path else ""
    body = "\n".join(indent + line for line in text.split("\n"))
    return f"{indent}{fence}{language}\n{body}\n{indent}{fence}"
