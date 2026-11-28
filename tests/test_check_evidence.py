import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from helpers import EXAMPLE, FIXTURE_TARGET, example, run_script

HAS_GIT = shutil.which("git") is not None


def write_findings(directory, document):
    path = Path(directory) / "findings.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def check(findings, target, *extra):
    result = run_script("check_evidence.py", findings, "--target", target, "--json", *extra)
    payload = json.loads(result.stdout) if result.stdout.strip() else {}
    return result.returncode, payload


class WorktreeTests(unittest.TestCase):
    def test_example_quotes_match_fixture(self):
        code, payload = check(EXAMPLE, FIXTURE_TARGET)
        self.assertEqual(code, 0, payload)
        self.assertEqual(payload["failed"], 0)
        self.assertEqual(payload["checked"], 12)

    def test_wrong_quote_is_a_mismatch(self):
        doc = example()
        doc["findings"][0]["trace"][0]["quote"] = "term = request.args.get(\"query\")"
        with tempfile.TemporaryDirectory() as tmp:
            code, payload = check(write_findings(tmp, doc), FIXTURE_TARGET)
        self.assertEqual(code, 1)
        failed = [r for r in payload["results"] if r["status"] != "ok"]
        self.assertEqual(len(failed), 1)
        self.assertIn("not found anywhere", failed[0]["message"])

    def test_moved_quote_reports_new_line(self):
        doc = example()
        doc["findings"][0]["trace"][0]["line"] = 3
        with tempfile.TemporaryDirectory() as tmp:
            code, payload = check(write_findings(tmp, doc), FIXTURE_TARGET)
        self.assertEqual(code, 1)
        failed = [r for r in payload["results"] if r["status"] != "ok"][0]
        self.assertEqual(failed["found_at_line"], 8)

    def test_line_past_end_of_file(self):
        doc = example()
        doc["findings"][0]["trace"][0]["line"] = 999
        with tempfile.TemporaryDirectory() as tmp:
            code, payload = check(write_findings(tmp, doc), FIXTURE_TARGET)
        self.assertEqual(code, 1)
        self.assertTrue(any("past the end" in r["message"] for r in payload["results"]))

    def test_missing_file(self):
        doc = example()
        doc["findings"][0]["trace"][0]["file"] = "app/missing.py"
        with tempfile.TemporaryDirectory() as tmp:
            code, payload = check(write_findings(tmp, doc), FIXTURE_TARGET)
        self.assertEqual(code, 1)
        self.assertTrue(any(r["message"] == "file does not exist" for r in payload["results"]))

    def test_crlf_source_still_matches(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "target"
            shutil.copytree(FIXTURE_TARGET, target)
            routes = target / "app" / "routes.py"
            routes.write_bytes(routes.read_bytes().replace(b"\n", b"\r\n"))
            code, payload = check(EXAMPLE, target)
        self.assertEqual(code, 0, payload)

    @unittest.skipIf(os.name == "nt", "symlinks need privileges on Windows")
    def test_symlink_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "target"
            shutil.copytree(FIXTURE_TARGET, target)
            outside = Path(tmp) / "outside.py"
            shutil.copy(target / "app" / "db.py", outside)
            (target / "app" / "db.py").unlink()
            (target / "app" / "db.py").symlink_to(outside)
            code, payload = check(EXAMPLE, target)
        self.assertEqual(code, 1)
        self.assertTrue(any("symlink" in r["message"] for r in payload["results"]))

    def test_invalid_findings_are_not_checked(self):
        doc = example()
        doc["findings"].reverse()
        with tempfile.TemporaryDirectory() as tmp:
            code, payload = check(write_findings(tmp, doc), FIXTURE_TARGET)
        self.assertEqual(code, 1)
        self.assertFalse(payload["findings_valid"])

    def test_missing_target_is_usage_error(self):
        code, payload = check(EXAMPLE, "/nonexistent/target")
        self.assertEqual(code, 2)
        self.assertIn("not a directory", payload["input_error"])

    def test_bad_ref_is_usage_error(self):
        code, payload = check(EXAMPLE, FIXTURE_TARGET, "--ref", "--upload-pack=evil")
        self.assertEqual(code, 2)


@unittest.skipUnless(HAS_GIT, "git is not installed")
class GitRefTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.target = Path(self.tmp.name) / "target"
        shutil.copytree(FIXTURE_TARGET, self.target)
        env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
        git = ["git", "-C", str(self.target), "-c", "user.name=test", "-c", "user.email=test@example.invalid"]
        subprocess.run([*git, "init", "-q"], check=True, env=env)
        subprocess.run([*git, "add", "-A"], check=True, env=env)
        subprocess.run([*git, "commit", "-q", "-m", "fixture"], check=True, env=env)
        self.commit = subprocess.run([*git, "rev-parse", "HEAD"], check=True, env=env,
                                     capture_output=True, text=True).stdout.strip()
        # Change the working tree after the commit, so worktree checks fail but the commit still matches.
        (self.target / "app" / "db.py").write_text("# rewritten\n", encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def test_worktree_mode_sees_the_change(self):
        code, _ = check(EXAMPLE, self.target)
        self.assertEqual(code, 1)

    def test_ref_mode_reads_the_commit(self):
        code, payload = check(EXAMPLE, self.target, "--ref", self.commit)
        self.assertEqual(code, 0, payload)
        self.assertEqual(payload["source"], f"git:{self.commit}")

    def test_use_source_ref(self):
        doc = example()
        doc["run"]["target"]["source_ref"] = self.commit
        doc["run"]["target"]["dirty"] = True
        findings = write_findings(self.tmp.name, doc)
        code, payload = check(findings, self.target, "--use-source-ref")
        self.assertEqual(code, 0, payload)

    def test_head_mismatch_warning(self):
        doc = example()
        doc["run"]["target"]["source_ref"] = "0" * 40
        doc["run"]["target"]["dirty"] = False
        (self.target / "app" / "db.py").unlink()
        subprocess.run(["git", "-C", str(self.target), "checkout", "-q", "--", "app/db.py"], check=True)
        findings = write_findings(self.tmp.name, doc)
        code, payload = check(findings, self.target)
        self.assertEqual(code, 0, payload)
        self.assertTrue(any("use --use-source-ref" in w for w in payload["warnings"]))

    def test_hooks_in_target_do_not_run(self):
        marker = Path(self.tmp.name) / "hook-ran"
        hook = self.target / ".git" / "hooks" / "post-checkout"
        hook.write_text(f"#!/bin/sh\ntouch {marker}\n", encoding="utf-8")
        hook.chmod(0o755)
        subprocess.run(["git", "-C", str(self.target), "config", "core.fsmonitor", f"touch {marker}"], check=True)
        check(EXAMPLE, self.target, "--ref", self.commit)
        check(EXAMPLE, self.target)
        self.assertFalse(marker.exists())


if __name__ == "__main__":
    unittest.main()
