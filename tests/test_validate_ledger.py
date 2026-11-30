import copy
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from helpers import EXAMPLE, FIXTURE_TARGET, REPO, SKILL, example, run_script

import ledger_lib

LEDGER_EXAMPLE = SKILL / "assets" / "ledger.example.json"
LEDGER_SCHEMA = ledger_lib.load_schema()


def ledger():
    return copy.deepcopy(json.loads(LEDGER_EXAMPLE.read_text(encoding="utf-8")))


def errors_for(document, findings=None):
    return ledger_lib.validate_ledger(document, LEDGER_SCHEMA, findings).items


def area(path, status="reviewed", **extra):
    base = {"path": path, "status": status}
    if status in ("reviewed", "partial"):
        base.update(domains=["injection"], reviewers=["hunter-01"])
    if status != "reviewed":
        base["reason"] = "budget ran out"
    base.update(extra)
    return base


class SchemaTests(unittest.TestCase):
    def test_example_is_valid_and_matches_example_findings(self):
        self.assertEqual(errors_for(ledger(), example()), [])

    def test_reason_required_unless_reviewed(self):
        for index in (0, 2):  # out_of_scope and partial entries
            doc = ledger()
            del doc["areas"][index]["reason"]
            self.assertTrue(any("missing required field 'reason'" in e for e in errors_for(doc)))

    def test_reviewed_must_not_carry_reason(self):
        doc = ledger()
        doc["areas"][1]["reason"] = "anything"
        self.assertTrue(any("unexpected field 'reason'" in e for e in errors_for(doc)))

    def test_skipped_cannot_claim_domains(self):
        doc = ledger()
        doc["areas"][0] = area("README.md", "skipped", domains=["injection"])
        self.assertTrue(any("unexpected field 'domains'" in e for e in errors_for(doc)))

    def test_unknown_status(self):
        doc = ledger()
        doc["areas"][0]["status"] = "glanced"
        self.assertTrue(any("status must be one of" in e for e in errors_for(doc)))

    def test_domain_and_reviewer_patterns(self):
        doc = ledger()
        doc["areas"][1]["domains"] = ["SQL Injection"]
        doc["areas"][1]["reviewers"] = []
        errors = errors_for(doc)
        self.assertTrue(any("does not match pattern" in e for e in errors))
        self.assertTrue(any("at least 1 items" in e for e in errors))

    def test_empty_areas_rejected(self):
        doc = ledger()
        doc["areas"] = []
        self.assertTrue(errors_for(doc))

    def test_control_characters_in_reason(self):
        doc = ledger()
        doc["areas"][0]["reason"] = "fine\x1b[31m"
        self.assertTrue(any("control character" in e for e in errors_for(doc)))


class PathRuleTests(unittest.TestCase):
    def test_unsafe_paths(self):
        for bad in ("../outside", "/etc/passwd", "app//db.py", "app/./db.py", "C:/x", "app\\db.py", "app//"):
            doc = ledger()
            doc["areas"] = [area(bad)]
            self.assertTrue(errors_for(doc), bad)

    def test_directory_paths_allowed(self):
        doc = ledger()
        doc["areas"] = [area("app/"), area("app/sub/dir/")]
        self.assertEqual(errors_for(doc), [])

    def test_sorted_and_unique(self):
        doc = ledger()
        doc["areas"].reverse()
        self.assertTrue(any("sorted by path" in e for e in errors_for(doc)))
        doc = ledger()
        doc["areas"].insert(1, copy.deepcopy(doc["areas"][1]))
        self.assertTrue(any("duplicates areas[1]" in e for e in errors_for(doc)))


class CrossCheckTests(unittest.TestCase):
    def test_run_id_must_match(self):
        doc = ledger()
        doc["run_id"] = "another-run"
        self.assertTrue(any("$.run_id" in e for e in errors_for(doc, example())))

    def test_cited_file_in_excluded_area(self):
        doc = ledger()
        doc["areas"][1] = area("app/", "out_of_scope")
        errors = errors_for(doc, example())
        self.assertTrue(any("recorded as out_of_scope" in e and "app/routes.py" in e for e in errors))
        self.assertFalse(any("app/templating.py" in e for e in errors))  # not cited

    def test_cited_file_not_recorded(self):
        doc = ledger()
        doc["areas"] = [doc["areas"][0]]
        self.assertTrue(any("not recorded in the ledger" in e for e in errors_for(doc, example())))

    def test_more_specific_area_wins(self):
        doc = ledger()
        doc["areas"].insert(2, area("app/db.py", "skipped"))
        self.assertTrue(any("app/db.py is cited" in e and "skipped" in e for e in errors_for(doc, example())))

    def test_partial_area_satisfies_cross_check(self):
        doc = ledger()
        doc["areas"][1] = area("app/", "partial")
        self.assertEqual(errors_for(doc, example()), [])


class CoverageTests(unittest.TestCase):
    def test_match_area(self):
        areas = [area("app/"), area("app/db.py", "skipped"), area("lib.py")]
        self.assertEqual(ledger_lib.match_area(areas, "app/db.py")["path"], "app/db.py")
        self.assertEqual(ledger_lib.match_area(areas, "app/x/y.py")["path"], "app/")
        self.assertIsNone(ledger_lib.match_area(areas, "application.py"))
        self.assertIsNone(ledger_lib.match_area(areas, "lib.pyc"))

    def test_counts_and_unrecorded(self):
        files = ["README.md", "app/db.py", "app/routes.py", "app/templating.py", "setup.py", "tools/x.sh"]
        result = ledger_lib.coverage(ledger(), files)
        self.assertEqual(result["counts"], {"reviewed": 2, "partial": 1, "skipped": 0, "out_of_scope": 1,
                                            "unrecorded": 2})
        self.assertEqual(result["unrecorded"], ["setup.py", "tools/x.sh"])
        self.assertEqual(result["empty_areas"], [])

    def test_empty_area_detected(self):
        result = ledger_lib.coverage(ledger(), ["README.md", "app/db.py"])
        self.assertEqual(result["empty_areas"], ["app/templating.py"])

    def test_shadowed_directory_is_not_empty(self):
        doc = {"areas": [area("app/"), area("app/db.py", "skipped")]}
        self.assertEqual(ledger_lib.coverage(doc, ["app/db.py"])["empty_areas"], [])


class ListingTests(unittest.TestCase):
    EXPECTED = ["README.md", "app/db.py", "app/routes.py", "app/templating.py"]

    def test_worktree_inside_git(self):
        self.assertEqual(ledger_lib.list_files(FIXTURE_TARGET), self.EXPECTED)

    def test_at_commit(self):
        head = subprocess.run(["git", "-C", str(REPO), "rev-parse", "HEAD"], capture_output=True, text=True)
        if head.returncode != 0:
            self.skipTest("not a git checkout")
        self.assertEqual(ledger_lib.list_files(FIXTURE_TARGET, head.stdout.strip()), self.EXPECTED)

    def test_plain_directory_does_not_follow_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as outside:
            Path(outside, "secret.txt").write_text("x")
            Path(tmp, "src").mkdir()
            Path(tmp, "src", "a.py").write_text("x")
            Path(tmp, ".git").mkdir()  # an empty .git is skipped, and is not a repository
            Path(tmp, ".git", "config").write_text("x")
            try:
                os.symlink(outside, os.path.join(tmp, "linked"))
                os.symlink(os.path.join(outside, "secret.txt"), os.path.join(tmp, "link.txt"))
            except OSError:
                self.skipTest("symlinks unsupported")
            files = ledger_lib.list_files(tmp)
            self.assertEqual(files, ["link.txt", "src/a.py"])


class CliTests(unittest.TestCase):
    def write(self, tmp, name, value):
        path = Path(tmp) / name
        path.write_text(json.dumps(value), encoding="utf-8")
        return path

    def test_example_ok_with_counts(self):
        result = run_script("validate_ledger.py", LEDGER_EXAMPLE, "--findings", EXAMPLE, "--target", FIXTURE_TARGET)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("2 reviewed, 1 partial, 0 skipped, 1 out of scope, 0 unrecorded", result.stdout)

    def test_json_output(self):
        result = run_script("validate_ledger.py", LEDGER_EXAMPLE, "--target", FIXTURE_TARGET, "--json")
        data = json.loads(result.stdout)
        self.assertTrue(data["valid"])
        self.assertEqual(data["coverage"]["total_files"], 4)
        self.assertEqual(data["source"], "worktree")

    def test_errors_exit_one(self):
        doc = ledger()
        doc["areas"].reverse()
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(run_script("validate_ledger.py", self.write(tmp, "l.json", doc)).returncode, 1)

    def test_area_missing_from_target_exit_one(self):
        doc = ledger()
        doc["areas"].append(area("zzz/"))
        with tempfile.TemporaryDirectory() as tmp:
            result = run_script("validate_ledger.py", self.write(tmp, "l.json", doc), "--target", FIXTURE_TARGET)
            self.assertEqual(result.returncode, 1)
            self.assertIn("matches no file", result.stderr)

    def test_usage_errors_exit_two(self):
        self.assertEqual(run_script("validate_ledger.py", LEDGER_EXAMPLE, "--ref", "a" * 40).returncode, 2)
        self.assertEqual(run_script("validate_ledger.py", LEDGER_EXAMPLE, "--target", FIXTURE_TARGET,
                                    "--use-source-ref").returncode, 2)
        self.assertEqual(run_script("validate_ledger.py", "missing.json").returncode, 2)

    def test_invalid_findings_exit_two(self):
        doc = example()
        doc["findings"].reverse()
        with tempfile.TemporaryDirectory() as tmp:
            result = run_script("validate_ledger.py", LEDGER_EXAMPLE, "--findings", self.write(tmp, "f.json", doc))
            self.assertEqual(result.returncode, 2)


if __name__ == "__main__":
    unittest.main()
