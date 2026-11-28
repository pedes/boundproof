"""Shared test helpers. Tests use only the standard library (unittest)."""

import copy
import json
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SKILL = REPO / "skills" / "code-security-audit"
SCRIPTS = SKILL / "scripts"
EXAMPLE = SKILL / "assets" / "findings.example.json"
FIXTURE_TARGET = REPO / "tests" / "fixtures" / "target"

sys.path.insert(0, str(SCRIPTS))
import findings_lib  # noqa: E402

SCHEMA = findings_lib.load_schema()


def example():
    return copy.deepcopy(json.loads(EXAMPLE.read_text(encoding="utf-8")))


def errors_for(document):
    return findings_lib.validate_document(document, SCHEMA).items


def run_script(name, *args):
    """Run a skill script in isolated mode, as an agent would."""
    return subprocess.run(
        [sys.executable, "-I", str(SCRIPTS / name), *map(str, args)],
        capture_output=True, text=True, check=False,
    )
