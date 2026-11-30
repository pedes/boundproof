#!/usr/bin/env python3
"""Validate skills/*/SKILL.md against the agentskills.io specification.

Standard library only. Supports the frontmatter subset this repository uses:
single-line `key: value` pairs plus a one-level `metadata:` map of strings.
Anything else is rejected so that every agent's YAML parser reads it the same way.

It also checks every Markdown file in the skill for drift: relative links must resolve,
every scripts/<name>.py mentioned must exist, and every --flag written on the same line
as a script must appear in that script's --help.

Exit codes: 0 = valid, 1 = validation errors, 2 = usage error.
"""

import argparse
import re
import subprocess
import sys
from pathlib import Path

ALLOWED_KEYS = {"name", "description", "license", "compatibility", "metadata", "allowed-tools"}
REQUIRED_KEYS = {"name", "description"}
NAME_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
RESERVED_WORDS = ("anthropic", "claude")
LINK_RE = re.compile(r"\]\(([^)\s]+)\)")
MAX_BODY_LINES = 500
MAX_BODY_TOKENS_ESTIMATE = 5000  # rough heuristic: 4 characters per token
SCRIPT_RE = re.compile(r"scripts/([A-Za-z0-9_]+\.py)")
FLAG_RE = re.compile(r"(?<![\w-])(--[a-z][a-z0-9-]*)")


def unquote(value):
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def parse_frontmatter(text):
    """Return (fields, body, errors)."""
    lines = text.split("\n")
    if not lines or lines[0].strip() != "---":
        return {}, text, ["SKILL.md must start with a '---' frontmatter line"]
    try:
        end = next(i for i in range(1, len(lines)) if lines[i].strip() == "---")
    except StopIteration:
        return {}, text, ["frontmatter has no closing '---' line"]

    fields, errors, current_map = {}, [], None
    for number, raw in enumerate(lines[1:end], start=2):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indented = raw.startswith((" ", "\t"))
        key, sep, value = raw.strip().partition(":")
        if not sep or not key:
            errors.append(f"line {number}: expected 'key: value'")
            continue
        if value.strip() in ("|", ">", "|-", ">-") or value.strip().startswith(("[", "{", "&", "*")):
            errors.append(f"line {number}: unsupported YAML construct; keep values on one line")
            continue
        if indented:
            if current_map is None:
                errors.append(f"line {number}: indented key outside a map")
            else:
                current_map[key] = unquote(value)
            continue
        if key in fields:
            errors.append(f"line {number}: duplicate key '{key}'")
        if value.strip() == "":
            current_map = {}
            fields[key] = current_map
        else:
            current_map = None
            fields[key] = unquote(value)
    return fields, "\n".join(lines[end + 1:]), errors


def validate_skill(skill_md):
    errors, warnings = [], []
    fields, body, parse_errors = parse_frontmatter(skill_md.read_text(encoding="utf-8"))
    errors.extend(parse_errors)

    for key in sorted(set(fields) - ALLOWED_KEYS):
        errors.append(f"unknown frontmatter key '{key}' (allowed: {', '.join(sorted(ALLOWED_KEYS))})")
    for key in sorted(REQUIRED_KEYS - set(fields)):
        errors.append(f"missing required key '{key}'")

    name = fields.get("name")
    if isinstance(name, str):
        if not (1 <= len(name) <= 64) or not NAME_RE.match(name):
            errors.append("name must be 1-64 chars of a-z, 0-9 and single hyphens, not starting or ending with '-'")
        if name != skill_md.parent.name:
            errors.append(f"name '{name}' must match its directory '{skill_md.parent.name}'")
        for word in RESERVED_WORDS:
            if word in name:
                errors.append(f"name must not contain the reserved word '{word}'")

    description = fields.get("description")
    if isinstance(description, str):
        if not (1 <= len(description) <= 1024):
            errors.append(f"description must be 1-1024 characters (has {len(description)})")
        if "<" in description or ">" in description:
            errors.append("description must not contain angle brackets")

    compatibility = fields.get("compatibility")
    if isinstance(compatibility, str) and not (1 <= len(compatibility) <= 500):
        errors.append(f"compatibility must be 1-500 characters (has {len(compatibility)})")

    metadata = fields.get("metadata")
    if "metadata" in fields and not isinstance(metadata, dict):
        errors.append("metadata must be a map of string keys to string values")

    body_lines = body.count("\n") + 1
    if body_lines > MAX_BODY_LINES:
        errors.append(f"body has {body_lines} lines; keep SKILL.md under {MAX_BODY_LINES}")
    if len(body) / 4 > MAX_BODY_TOKENS_ESTIMATE:
        warnings.append(f"body is roughly {int(len(body) / 4)} tokens; aim for under {MAX_BODY_TOKENS_ESTIMATE}")

    for target in LINK_RE.findall(body):
        if "://" in target or target.startswith(("#", "mailto:")):
            continue
        path = target.split("#", 1)[0]
        if path and not (skill_md.parent / path).is_file():
            errors.append(f"link target '{target}' does not exist inside the skill")

    return errors, warnings


def script_flags(script, cache):
    if script not in cache:
        result = subprocess.run([sys.executable, "-I", str(script), "--help"],
                                capture_output=True, text=True, timeout=30, check=False)
        cache[script] = set(FLAG_RE.findall(result.stdout)) if result.returncode == 0 else None
    return cache[script]


def check_references(skill_dir):
    """Check links, script names, and script flags in every Markdown file of the skill."""
    errors, cache = [], {}
    for doc in sorted(skill_dir.rglob("*.md")):
        relative = doc.relative_to(skill_dir).as_posix()
        for number, line in enumerate(doc.read_text(encoding="utf-8").split("\n"), start=1):
            if doc.name != "SKILL.md":  # SKILL.md links are checked by validate_skill
                for target in LINK_RE.findall(line):
                    if "://" in target or target.startswith(("#", "mailto:")):
                        continue
                    path = target.split("#", 1)[0]
                    if path and not (doc.parent / path).is_file():
                        errors.append(f"{relative}:{number}: link target '{target}' does not exist")
            for name in SCRIPT_RE.findall(line):
                script = skill_dir / "scripts" / name
                if not script.is_file():
                    errors.append(f"{relative}:{number}: scripts/{name} does not exist")
                    continue
                if name.startswith("_") or name.endswith("_lib.py"):
                    continue
                flags = script_flags(script, cache)
                if flags is None:
                    errors.append(f"{relative}:{number}: scripts/{name} --help failed")
                    continue
                segment = line.split(f"scripts/{name}", 1)[1]
                for other in SCRIPT_RE.finditer(segment):  # stop at the next script on the same line
                    segment = segment[:other.start()]
                    break
                for flag in FLAG_RE.findall(segment):
                    if flag not in flags:
                        errors.append(f"{relative}:{number}: scripts/{name} has no option {flag}")
    return errors


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("root", nargs="?", default=".", help="repository root (default: current directory)")
    args = parser.parse_args(argv)

    skills = sorted(Path(args.root).glob("skills/*/SKILL.md"))
    if not skills:
        print(f"error: no skills/*/SKILL.md found under {args.root}", file=sys.stderr)
        return 2

    failed = False
    for skill_md in skills:
        errors, warnings = validate_skill(skill_md)
        errors += check_references(skill_md.parent)
        for message in warnings:
            print(f"warning: {skill_md}: {message}", file=sys.stderr)
        for message in errors:
            print(f"error: {skill_md}: {message}", file=sys.stderr)
        failed = failed or bool(errors)
        print(f"{'FAIL' if errors else 'ok'}  {skill_md}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
