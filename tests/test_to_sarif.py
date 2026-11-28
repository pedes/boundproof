import json
import re
import tempfile
import unittest
from pathlib import Path

from helpers import EXAMPLE, SCRIPTS, example, run_script

import importlib.util

_spec = importlib.util.spec_from_file_location("to_sarif", SCRIPTS / "to_sarif.py")
to_sarif = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(to_sarif)


def convert(document=None, **options):
    return to_sarif.to_sarif(document or example(), **options)


def run_of(sarif):
    return sarif["runs"][0]


class StructureTests(unittest.TestCase):
    def test_top_level(self):
        sarif = convert()
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertIn("sarif-2.1.0", sarif["$schema"])
        driver = run_of(sarif)["tool"]["driver"]
        self.assertEqual(driver["name"], "boundproof")
        self.assertRegex(driver["semanticVersion"], r"^\d+\.\d+\.\d+")

    def test_only_confirmed_by_default(self):
        verdicts = [r["properties"]["verdict"] for r in run_of(convert())["results"]]
        self.assertEqual(sorted(verdicts), ["confirmed_reproduced", "confirmed_source"])

    def test_leads_included_on_request_and_rejected_never(self):
        verdicts = [r["properties"]["verdict"] for r in run_of(convert(include_leads=True))["results"]]
        self.assertIn("needs_validation", verdicts)
        self.assertNotIn("rejected", verdicts)

    def test_rule_index_matches_rule_id(self):
        run = run_of(convert(include_leads=True))
        rules = run["tool"]["driver"]["rules"]
        for result in run["results"]:
            self.assertEqual(rules[result["ruleIndex"]]["id"], result["ruleId"])

    def test_github_security_properties(self):
        run = run_of(convert())
        for rule in run["tool"]["driver"]["rules"]:
            properties = rule["properties"]
            self.assertIn("security", properties["tags"])
            score = float(properties["security-severity"])
            self.assertTrue(0.0 <= score <= 10.0)
            self.assertIn(properties["precision"], {"very-high", "high", "medium", "low"})
            self.assertTrue(any(re.fullmatch(r"external/cwe/cwe-\d{3,}", t) for t in properties["tags"]))

    def test_severity_and_level_mapping(self):
        doc = example()
        doc["findings"][0]["severity"]["overall"] = "medium"
        run = run_of(convert(doc))
        self.assertEqual(run["results"][0]["level"], "warning")
        self.assertEqual(run["tool"]["driver"]["rules"][0]["properties"]["security-severity"], "5.5")

    def test_cwe_tag_is_zero_padded(self):
        tags = run_of(convert())["tool"]["driver"]["rules"][0]["properties"]["tags"]
        self.assertIn("external/cwe/cwe-089", tags)

    def test_needs_validation_has_no_severity(self):
        run = run_of(convert(include_leads=True))
        lead = next(r for r in run["results"] if r["properties"]["verdict"] == "needs_validation")
        rule = run["tool"]["driver"]["rules"][lead["ruleIndex"]]
        self.assertEqual(lead["level"], "note")
        self.assertNotIn("security-severity", rule["properties"])
        self.assertTrue(lead["message"]["text"].startswith("Needs validation:"))


class LocationTests(unittest.TestCase):
    def test_primary_location_is_the_sink(self):
        doc = example()
        result = run_of(convert(doc))["results"][0]
        sink = doc["findings"][0]["trace"][-1]
        region = result["locations"][0]["physicalLocation"]["region"]
        self.assertEqual(result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], sink["file"])
        self.assertEqual(region["startLine"], sink["line"])
        self.assertEqual(region["snippet"]["text"], sink["quote"])

    def test_code_flow_follows_the_trace(self):
        doc = example()
        flow = run_of(convert(doc))["results"][0]["codeFlows"][0]["threadFlows"][0]["locations"]
        self.assertEqual(len(flow), len(doc["findings"][0]["trace"]))
        self.assertTrue(flow[0]["location"]["message"]["text"].startswith("entrypoint:"))

    def test_evidence_becomes_related_locations(self):
        result = run_of(convert())["results"][0]
        self.assertEqual(result["relatedLocations"][0]["id"], 1)

    def test_stable_fingerprint(self):
        doc = example()
        result = run_of(convert(doc))["results"][0]
        self.assertEqual(result["partialFingerprints"]["boundproofFingerprint/v1"], doc["findings"][0]["fingerprint"])

    def test_path_prefix(self):
        result = run_of(convert(prefix="services/notes"))["results"][0]
        uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        self.assertEqual(uri, "services/notes/app/db.py")

    def test_uri_is_percent_encoded(self):
        doc = example()
        doc["findings"][0]["trace"][-1]["file"] = "app/my db.py"
        result = run_of(convert(doc))["results"][0]
        self.assertEqual(result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "app/my%20db.py")

    def test_end_line_only_when_multi_line(self):
        doc = example()
        doc["findings"][0]["trace"][-1]["end_line"] = 8
        region = run_of(convert(doc))["results"][0]["locations"][0]["physicalLocation"]["region"]
        self.assertEqual(region["endLine"], 8)

    def test_provenance_needs_source_ref_and_uri(self):
        doc = example()
        self.assertNotIn("versionControlProvenance", run_of(convert(doc, repository_uri="https://github.com/o/r")))
        doc["run"]["target"]["source_ref"] = "a" * 40
        doc["run"]["target"]["dirty"] = False
        provenance = run_of(convert(doc, repository_uri="https://github.com/o/r"))["versionControlProvenance"]
        self.assertEqual(provenance[0]["revisionId"], "a" * 40)


class MarkdownSafetyTests(unittest.TestCase):
    def help_for(self, document):
        return run_of(convert(document))["tool"]["driver"]["rules"][0]["help"]["markdown"]

    def test_links_and_images_are_neutralized(self):
        doc = example()
        doc["findings"][0]["summary"] = "See ![x](https://evil.example/pixel.png) and [click](https://evil.example)"
        text = self.help_for(doc)
        self.assertNotIn("](https://evil.example", text)
        self.assertIn("\\[click\\]", text)

    def test_html_is_escaped(self):
        doc = example()
        doc["findings"][0]["root_cause"] = "<img src=x onerror=alert(1)>"
        text = self.help_for(doc)
        self.assertNotIn("<img", text)
        self.assertIn("&lt;img", text)

    def test_table_cells_cannot_break_out(self):
        doc = example()
        doc["findings"][0]["boundary"]["actor"] = "a | b\n| injected | row |"
        text = self.help_for(doc)
        actor_line = next(line for line in text.split("\n") if line.startswith("| Actor"))
        self.assertEqual(actor_line.count("|") - actor_line.count("\\|"), 3)

    def test_code_fence_longer_than_quote_backticks(self):
        doc = example()
        doc["findings"][0]["trace"][0]["quote"] = "x = ```injected```"
        text = self.help_for(doc)
        self.assertIn("````\n", text)

    def test_self_verification_is_disclosed(self):
        doc = example()
        doc["run"]["agent_capability"] = "single_agent"
        for finding in doc["findings"]:
            finding["verification"]["independence"] = "self"
        self.assertIn("not independently verified", self.help_for(doc))


class CliTests(unittest.TestCase):
    def test_writes_file_and_is_deterministic(self):
        with tempfile.TemporaryDirectory() as tmp:
            first, second = Path(tmp) / "a.sarif", Path(tmp) / "b.sarif"
            self.assertEqual(run_script("to_sarif.py", EXAMPLE, "-o", first).returncode, 0)
            self.assertEqual(run_script("to_sarif.py", EXAMPLE, "-o", second).returncode, 0)
            self.assertEqual(first.read_bytes(), second.read_bytes())
            json.loads(first.read_text(encoding="utf-8"))

    def test_stdout_output(self):
        result = run_script("to_sarif.py", EXAMPLE, "--include-leads")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(json.loads(result.stdout)["runs"][0]["results"]), 3)

    def test_invalid_findings_exit_one(self):
        doc = example()
        doc["findings"].reverse()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "findings.json"
            path.write_text(json.dumps(doc), encoding="utf-8")
            result = run_script("to_sarif.py", path)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")

    def test_unsafe_prefix_exit_two(self):
        result = run_script("to_sarif.py", EXAMPLE, "--path-prefix", "../outside")
        self.assertEqual(result.returncode, 2)

    def test_non_https_repository_uri_exit_two(self):
        result = run_script("to_sarif.py", EXAMPLE, "--repository-uri", "javascript:alert(1)")
        self.assertEqual(result.returncode, 2)


if __name__ == "__main__":
    unittest.main()
