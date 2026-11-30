import json
import tempfile
import unittest
from pathlib import Path

from helpers import EXAMPLE, errors_for, example, findings_lib, run_script


def first(document, verdict):
    return next(f for f in document["findings"] if f["verdict"] == verdict)


class ExampleTests(unittest.TestCase):
    def test_example_is_valid(self):
        self.assertEqual(errors_for(example()), [])

    def test_example_covers_every_verdict(self):
        verdicts = {f["verdict"] for f in example()["findings"]}
        self.assertEqual(verdicts, {"confirmed_reproduced", "confirmed_source", "needs_validation", "rejected"})


class SchemaTests(unittest.TestCase):
    def assertError(self, document, fragment):
        messages = errors_for(document)
        self.assertTrue(any(fragment in m for m in messages), f"expected {fragment!r} in {messages}")

    def test_unknown_field_rejected(self):
        doc = example()
        doc["findings"][0]["exploit"] = "x"
        self.assertError(doc, "unexpected field 'exploit'")

    def test_cwe_required(self):
        doc = example()
        del doc["findings"][0]["classification"]["cwe"]
        self.assertError(doc, "missing required field 'cwe'")

    def test_cwe_pattern(self):
        doc = example()
        doc["findings"][0]["classification"]["cwe"] = ["89"]
        self.assertError(doc, "does not match pattern")

    def test_owasp_pattern(self):
        doc = example()
        doc["findings"][0]["classification"]["owasp"] = ["Injection"]
        self.assertError(doc, "does not match pattern")

    def test_unknown_verdict(self):
        doc = example()
        doc["findings"][0]["verdict"] = "confirmed"
        self.assertError(doc, "verdict must be one of")

    def test_needs_validation_cannot_have_severity(self):
        doc = example()
        first(doc, "needs_validation")["severity"] = first(doc, "confirmed_reproduced")["severity"]
        self.assertError(doc, "unexpected field 'severity'")

    def test_confirmed_reproduced_requires_reproduction(self):
        doc = example()
        del first(doc, "confirmed_reproduced")["reproduction"]
        self.assertError(doc, "missing required field 'reproduction'")

    def test_confirmed_source_cannot_carry_reproduction(self):
        doc = example()
        first(doc, "confirmed_source")["reproduction"] = first(doc, "confirmed_reproduced")["reproduction"]
        self.assertError(doc, "unexpected field 'reproduction'")

    def test_validation_plan_needs_a_step(self):
        doc = example()
        first(doc, "needs_validation")["validation_plan"] = {}
        self.assertError(doc, "at least 1 field")

    def test_line_must_be_integer_not_bool(self):
        doc = example()
        doc["findings"][0]["trace"][0]["line"] = True
        self.assertError(doc, "expected integer")

    def test_source_ref_must_be_full_hash(self):
        doc = example()
        doc["run"]["target"]["source_ref"] = "abc123"
        doc["run"]["target"]["dirty"] = False
        self.assertError(doc, "does not match pattern")


class SemanticTests(unittest.TestCase):
    def assertError(self, document, fragment):
        messages = errors_for(document)
        self.assertTrue(any(fragment in m for m in messages), f"expected {fragment!r} in {messages}")

    def test_duplicate_fingerprint(self):
        doc = example()
        doc["findings"][1]["fingerprint"] = doc["findings"][0]["fingerprint"]
        self.assertError(doc, "duplicates findings[0]")

    def test_findings_must_be_sorted(self):
        doc = example()
        doc["findings"].reverse()
        self.assertError(doc, "sorted by fingerprint")

    def test_trace_must_start_with_entrypoint(self):
        doc = example()
        doc["findings"][0]["trace"][0]["kind"] = "propagation"
        self.assertError(doc, "must start with an entrypoint")

    def test_trace_must_end_with_sink(self):
        doc = example()
        doc["findings"][0]["trace"][-1]["kind"] = "propagation"
        self.assertError(doc, "must end with a sink")

    def test_severity_cannot_exceed_impact(self):
        doc = example()
        doc["findings"][0]["severity"]["overall"] = "critical"
        self.assertError(doc, "cannot exceed the demonstrated impact")

    def test_unsafe_paths(self):
        for bad in ["../etc/passwd", "/etc/passwd", "app\\db.py", "C:/app/db.py", "app//db.py", "./app/db.py"]:
            with self.subTest(path=bad):
                doc = example()
                doc["findings"][0]["trace"][0]["file"] = bad
                self.assertTrue(any(".file:" in m for m in errors_for(doc)))

    def test_unsafe_remediation_path(self):
        doc = example()
        doc["findings"][0]["remediation"]["files"] = ["../outside.py"]
        self.assertError(doc, "remediation.files[0]")

    def test_end_line_before_line(self):
        doc = example()
        doc["findings"][0]["trace"][0]["end_line"] = 1
        self.assertError(doc, "must be >= line")

    def test_quote_longer_than_range(self):
        doc = example()
        doc["findings"][0]["trace"][0]["quote"] += "\nextra line"
        self.assertError(doc, "more lines than the cited line range")

    def test_trivial_quote_rejected(self):
        doc = example()
        doc["findings"][0]["trace"][0]["quote"] = " } "
        self.assertError(doc, "non-whitespace characters")

    def test_single_agent_cannot_claim_independence(self):
        doc = example()
        doc["run"]["agent_capability"] = "single_agent"
        self.assertError(doc, "cannot claim independent verification")

    def test_confirmed_needs_independent_verifier_when_possible(self):
        doc = example()
        first(doc, "confirmed_reproduced")["verification"]["independence"] = "self"
        self.assertError(doc, "need an independent verifier")

    def test_single_agent_self_verification_is_allowed(self):
        doc = example()
        doc["run"]["agent_capability"] = "single_agent"
        for finding in doc["findings"]:
            finding["verification"]["independence"] = "self"
        self.assertEqual(errors_for(doc), [])

    def test_bidi_control_in_prose_rejected(self):
        doc = example()
        doc["findings"][0]["summary"] = "safe \u202e text"
        self.assertError(doc, "bidirectional control character")

    def test_bidi_control_in_quote_allowed_by_validator(self):
        doc = example()
        doc["findings"][0]["trace"][0]["quote"] = "term = \u202erequest"
        self.assertFalse(any("bidirectional" in m for m in errors_for(doc)))

    def test_title_is_single_line(self):
        doc = example()
        doc["findings"][0]["title"] = "two\nlines"
        self.assertError(doc, "contains a line break")

    def test_source_ref_and_dirty_together(self):
        doc = example()
        doc["run"]["target"]["dirty"] = False
        self.assertError(doc, "both be null or both be set")


class LoaderTests(unittest.TestCase):
    def test_duplicate_keys_rejected(self):
        with self.assertRaisesRegex(findings_lib.InputError, "duplicate JSON object key"):
            findings_lib.parse_json_text('{"a": 1, "a": 2}')

    def test_nan_rejected(self):
        with self.assertRaisesRegex(findings_lib.InputError, "NaN"):
            findings_lib.parse_json_text('{"a": NaN}')

    def test_depth_limit(self):
        with self.assertRaisesRegex(findings_lib.InputError, "depth limit"):
            findings_lib.parse_json_text("[" * 40 + "]" * 40)

    def test_size_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            big = Path(tmp) / "big.json"
            big.write_bytes(b" " * (findings_lib.MAX_INPUT_BYTES + 1))
            with self.assertRaisesRegex(findings_lib.InputError, "limit"):
                findings_lib.load_json_file(big)


def candidates():
    """The example as a hunter would hand it over: every record self-verified by the hunter."""
    doc = example()
    for finding in doc["findings"]:
        finding["verification"] = {"independence": "self", "verifiers": ["hunter-app-01"]}
    return doc


class CandidateTests(unittest.TestCase):
    def test_self_verified_confirmed_allowed_in_candidates(self):
        self.assertEqual(findings_lib.validate_document(candidates(), findings_lib.load_schema(), True).items, [])

    def test_same_file_fails_as_final_findings(self):
        self.assertTrue(any("need an independent verifier" in e for e in errors_for(candidates())))

    def test_candidates_cannot_claim_independence(self):
        errors = findings_lib.validate_document(example(), findings_lib.load_schema(), True).items
        self.assertTrue(any("use self" in e for e in errors))

    def test_cli_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "candidates.json"
            path.write_text(json.dumps(candidates()), encoding="utf-8")
            self.assertEqual(run_script("validate_findings.py", path, "--candidates").returncode, 0)
            self.assertEqual(run_script("validate_findings.py", path).returncode, 1)
            self.assertEqual(run_script("check_evidence.py", path, "--candidates", "--target",
                                        findings_lib.SKILL_DIR.parent.parent / "tests" / "fixtures" / "target").returncode, 0)


class CliTests(unittest.TestCase):
    def test_valid_exit_zero(self):
        result = run_script("validate_findings.py", EXAMPLE)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_invalid_exit_one_with_json(self):
        doc = example()
        doc["findings"].reverse()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "findings.json"
            path.write_text(json.dumps(doc), encoding="utf-8")
            result = run_script("validate_findings.py", path, "--json")
        self.assertEqual(result.returncode, 1)
        payload = json.loads(result.stdout)
        self.assertFalse(payload["valid"])
        self.assertTrue(payload["errors"])

    def test_missing_file_exit_two(self):
        result = run_script("validate_findings.py", "/nonexistent/findings.json")
        self.assertEqual(result.returncode, 2)


if __name__ == "__main__":
    unittest.main()
