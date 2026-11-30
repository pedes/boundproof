import json
import tempfile
import unittest
from pathlib import Path

from helpers import EXAMPLE, FIXTURE_TARGET, REPO, SCRIPTS, SKILL, example, run_script

import importlib.util
import sys

sys.path.insert(0, str(SCRIPTS))
_spec = importlib.util.spec_from_file_location("render_report", SCRIPTS / "render_report.py")
render_report = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(render_report)

GOLDEN = REPO / "docs" / "examples" / "REPORT.example.md"
LEDGER_EXAMPLE = SKILL / "assets" / "ledger.example.json"
NOTE = "quotes were not re-checked"


def render(document=None):
    return render_report.render(document or example(), NOTE)


def section(text, heading):
    start = text.index(heading)
    following = text.find("\n## ", start + len(heading))
    return text[start:following if following >= 0 else len(text)]


class ContentTests(unittest.TestCase):
    def test_sections_present(self):
        text = render()
        for heading in ["# Security audit:", "## Summary", "## Confirmed findings", "## Needs validation",
                        "## Rejected claims", "## Method and limits"]:
            self.assertIn(heading, text)

    def test_counts_table(self):
        self.assertIn("| 0 | 2 | 0 | 0 | 0 | 1 | 1 |", render())

    def test_confirmed_sorted_by_severity(self):
        doc = example()
        doc["findings"][0]["severity"]["overall"] = "medium"  # SQL injection drops below the delete bug
        text = render(doc)
        self.assertLess(text.index("### F1. Any logged-in user can delete"), text.index("### F2. Note search"))

    def test_leads_have_no_severity(self):
        leads = section(render(), "## Needs validation")
        self.assertNotIn("**Severity:**", leads)
        self.assertIn("What is unresolved", leads)

    def test_rejected_are_not_findings(self):
        text = render()
        self.assertIn("they are not vulnerabilities", section(text, "## Rejected claims"))
        self.assertNotIn("Reflected title", section(text, "## Confirmed findings"))

    def test_no_confirmed_findings(self):
        doc = example()
        doc["findings"] = [f for f in doc["findings"] if f["verdict"] not in ("confirmed_reproduced", "confirmed_source")]
        self.assertIn("No confirmed findings in this run.", render(doc))

    def test_partial_pass_and_single_agent_disclosed(self):
        doc = example()
        doc["run"]["mode"] = "diff"
        doc["run"]["agent_capability"] = "single_agent"
        for finding in doc["findings"]:
            finding["verification"]["independence"] = "self"
        text = render(doc)
        self.assertIn("**partial pass**", text)
        self.assertIn("no finding was independently verified", text)
        self.assertIn("not independently verified", section(text, "## Confirmed findings"))

    def test_method_lines_follow_the_records_not_the_capability(self):
        doc = example()
        doc["findings"] = [f for f in doc["findings"] if f["verdict"] == "confirmed_source"]
        method = section(render(doc), "## Method and limits")
        self.assertIn("no target code was run", method)
        self.assertNotIn("sandbox", method)
        self.assertIn("Every record was checked by an agent that did not find it.", method)
        doc["findings"] = []  # declared parallel_subagents, but nothing was verified
        method = section(render(doc), "## Method and limits")
        self.assertIn("There were no records to verify.", method)
        self.assertNotIn("did not find it", method)

    def test_mixed_verification_is_counted(self):
        doc = example()
        doc["findings"][3]["verification"]["independence"] = "self"  # the rejected record
        self.assertIn("3 of 4 records were checked by an agent that did not find them",
                      section(render(doc), "## Method and limits"))

    def test_code_blocks_use_language_from_extension(self):
        self.assertIn("```python\n", render())


class InjectionTests(unittest.TestCase):
    def test_title_cannot_create_heading_or_link(self):
        doc = example()
        doc["findings"][0]["title"] = "## Fake section [click](https://evil.example)"
        text = render(doc)
        self.assertNotIn("\n## Fake section", text)
        self.assertNotIn("](https://evil.example", text)

    def test_summary_cannot_start_block_elements(self):
        doc = example()
        doc["findings"][0]["summary"] = "# heading\n1. list\n- bullet\n<script>alert(1)</script>"
        text = render(doc)
        self.assertIn("\\# heading", text)
        self.assertIn("1\\. list", text)
        self.assertIn("\\- bullet", text)
        self.assertNotIn("<script>", text)

    def test_bare_urls_do_not_autolink(self):
        doc = example()
        doc["findings"][0]["summary"] = "see https://evil.example and www.evil.example"
        text = render(doc)
        self.assertNotIn("https://evil.example", text)
        self.assertNotIn("www.evil.example", text)

    def test_quote_fence_cannot_be_closed_early(self):
        doc = example()
        doc["findings"][0]["trace"][0]["quote"] = "a ``` b"
        self.assertIn("````python", render(doc))


def ledger():
    return json.loads(LEDGER_EXAMPLE.read_text(encoding="utf-8"))


class CoverageTests(unittest.TestCase):
    def coverage(self, files=None, doc=None):
        doc = doc or ledger()
        result = render_report.ledger_lib.coverage(doc, files) if files is not None else None
        return {"ledger": doc, "result": result, "source_label": "the working tree"}

    def test_no_ledger_makes_no_claim(self):
        text = render()
        self.assertNotIn("## Coverage", text)
        self.assertIn("makes no claim about which parts", text)

    def test_counts_and_areas(self):
        files = ["README.md", "app/db.py", "app/routes.py", "app/templating.py", "setup.py"]
        text = render_report.render(example(), NOTE, self.coverage(files))
        self.assertIn("- **Coverage:** 3 of 5 files reviewed (1 partially); 1 out of scope, 1 not in the ledger.", text)
        cov = section(text, "## Coverage")
        self.assertIn("| Not in the ledger | 1 |", cov)
        self.assertIn("| **Total** | 5 |", cov)
        self.assertIn("**Not in the ledger** (no record that these were read)\n\n- setup.py", cov)
        self.assertIn("Limits: Checked only for output escaping", cov)
        self.assertNotIn("makes no claim", text)

    def test_without_target_files_not_counted(self):
        text = render_report.render(example(), NOTE, self.coverage())
        self.assertIn("files were not counted (no --target)", text)
        self.assertNotIn("| **Total** |", text)

    def test_unrecorded_list_is_truncated(self):
        files = ["README.md", "app/db.py", "app/routes.py", "app/templating.py"] + [f"z/{i:02}.py" for i in range(25)]
        cov = section(render_report.render(example(), NOTE, self.coverage(files)), "## Coverage")
        self.assertIn("- z/19.py", cov)
        self.assertNotIn("- z/20.py", cov)
        self.assertIn("- and 5 more", cov)

    def test_ledger_text_cannot_inject_markdown(self):
        doc = ledger()
        doc["areas"][0]["reason"] = "## Fake [x](https://evil.example)"
        text = render_report.render(example(), NOTE, self.coverage(doc=doc))
        self.assertNotIn("\n## Fake", text)
        self.assertNotIn("](https://evil.example", text)


class CliTests(unittest.TestCase):
    def test_golden_example_is_current(self):
        result = run_script("render_report.py", EXAMPLE, "--ledger", LEDGER_EXAMPLE, "--target", FIXTURE_TARGET)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout, GOLDEN.read_text(encoding="utf-8"),
            "docs/examples/REPORT.example.md is stale; regenerate it with: python3 "
            "skills/code-security-audit/scripts/render_report.py skills/code-security-audit/assets/"
            "findings.example.json --ledger skills/code-security-audit/assets/ledger.example.json "
            "--target tests/fixtures/target -o docs/examples/REPORT.example.md")

    def test_invalid_ledger_writes_nothing(self):
        doc = ledger()
        doc["areas"][1]["status"] = "skipped"
        del doc["areas"][1]["domains"], doc["areas"][1]["reviewers"]
        doc["areas"][1]["reason"] = "ran out of time"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ledger.json"
            path.write_text(json.dumps(doc), encoding="utf-8")
            output = Path(tmp) / "REPORT.md"
            result = run_script("render_report.py", EXAMPLE, "--ledger", path, "-o", output)
            self.assertEqual(result.returncode, 1)
            self.assertFalse(output.exists())
            self.assertIn("recorded as skipped", result.stderr)

    def test_ledger_area_missing_from_target_writes_nothing(self):
        doc = ledger()
        doc["areas"].append({"path": "zzz/", "status": "skipped", "reason": "not present"})
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ledger.json"
            path.write_text(json.dumps(doc), encoding="utf-8")
            result = run_script("render_report.py", EXAMPLE, "--ledger", path, "--target", FIXTURE_TARGET)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, "")

    def test_deterministic(self):
        first = run_script("render_report.py", EXAMPLE).stdout
        second = run_script("render_report.py", EXAMPLE).stdout
        self.assertEqual(first, second)
        self.assertIn("**not** re-checked", first)

    def test_failed_evidence_writes_nothing(self):
        doc = example()
        doc["findings"][0]["trace"][0]["quote"] = "this text is not in the file"
        with tempfile.TemporaryDirectory() as tmp:
            findings = Path(tmp) / "findings.json"
            findings.write_text(json.dumps(doc), encoding="utf-8")
            output = Path(tmp) / "REPORT.md"
            result = run_script("render_report.py", findings, "--target", FIXTURE_TARGET, "-o", output)
            self.assertEqual(result.returncode, 1)
            self.assertFalse(output.exists())
            self.assertIn("no report written", result.stderr)

    def test_ref_requires_target(self):
        self.assertEqual(run_script("render_report.py", EXAMPLE, "--ref", "a" * 40).returncode, 2)

    def test_invalid_findings_exit_one(self):
        doc = example()
        doc["findings"].reverse()
        with tempfile.TemporaryDirectory() as tmp:
            findings = Path(tmp) / "findings.json"
            findings.write_text(json.dumps(doc), encoding="utf-8")
            self.assertEqual(run_script("render_report.py", findings).returncode, 1)


if __name__ == "__main__":
    unittest.main()
