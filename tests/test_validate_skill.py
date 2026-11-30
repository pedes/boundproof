import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from helpers import REPO

VALIDATOR = REPO / "tools" / "validate_skill.py"


def run(root):
    return subprocess.run([sys.executable, "-I", str(VALIDATOR), str(root)],
                          capture_output=True, text=True, check=False)


def make_skill(root, directory, frontmatter, body="# Skill\n"):
    skill = Path(root) / "skills" / directory
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text(f"---\n{frontmatter}\n---\n{body}", encoding="utf-8")


class ValidateSkillTests(unittest.TestCase):
    def test_repository_skill_is_valid(self):
        result = run(REPO)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_name_must_match_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            make_skill(tmp, "right-name", "name: wrong-name\ndescription: Does a thing.")
            result = run(tmp)
        self.assertEqual(result.returncode, 1)
        self.assertIn("must match its directory", result.stderr)

    def test_reserved_word(self):
        with tempfile.TemporaryDirectory() as tmp:
            make_skill(tmp, "claude-helper", "name: claude-helper\ndescription: Does a thing.")
            result = run(tmp)
        self.assertIn("reserved word", result.stderr)

    def test_unknown_key_and_multiline_value(self):
        with tempfile.TemporaryDirectory() as tmp:
            make_skill(tmp, "a-skill", "name: a-skill\ndescription: >\n  folded\nversion: 1")
            result = run(tmp)
        self.assertIn("unsupported YAML construct", result.stderr)
        self.assertIn("unknown frontmatter key 'version'", result.stderr)

    def test_broken_link(self):
        with tempfile.TemporaryDirectory() as tmp:
            make_skill(tmp, "a-skill", "name: a-skill\ndescription: Does a thing.", "See [ref](references/missing.md)\n")
            result = run(tmp)
        self.assertIn("does not exist", result.stderr)

    def test_reference_drift(self):
        with tempfile.TemporaryDirectory() as tmp:
            make_skill(tmp, "a-skill", "name: a-skill\ndescription: Does a thing.")
            skill = Path(tmp) / "skills" / "a-skill"
            (skill / "scripts").mkdir()
            (skill / "scripts" / "tool.py").write_text(
                "import argparse\nargparse.ArgumentParser().add_argument('--known')\n"
                "p = argparse.ArgumentParser(); p.add_argument('--known'); p.parse_args()\n", encoding="utf-8")
            (skill / "references").mkdir()
            (skill / "references" / "guide.md").write_text(
                "Run `python3 scripts/tool.py --known --unknown`.\n"
                "Then `python3 scripts/missing.py`.\n"
                "See [other](other.md) and [skill](../SKILL.md).\n", encoding="utf-8")
            result = run(tmp)
        self.assertEqual(result.returncode, 1)
        self.assertIn("scripts/tool.py has no option --unknown", result.stderr)
        self.assertNotIn("--known", result.stderr)
        self.assertIn("scripts/missing.py does not exist", result.stderr)
        self.assertIn("link target 'other.md' does not exist", result.stderr)
        self.assertNotIn("SKILL.md' does not exist", result.stderr)

    def test_no_skills_is_usage_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = run(tmp)
        self.assertEqual(result.returncode, 2)


if __name__ == "__main__":
    unittest.main()
