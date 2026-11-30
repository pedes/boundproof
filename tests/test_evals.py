import copy
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from helpers import REPO

sys.path.insert(0, str(REPO / "evals" / "harness"))
import evallib  # noqa: E402

RUN = REPO / "evals" / "harness" / "run.py"
SCORE = REPO / "evals" / "harness" / "score.py"
FAKE_AGENT = REPO / "tests" / "fixtures" / "fake_agent.py"
HAS_GIT = shutil.which("git") is not None


def harness(script, *args):
    return subprocess.run([sys.executable, "-I", str(script), *map(str, args)], capture_output=True, text=True,
                          check=False)


def fake(behavior):
    return f"{shlex.quote(sys.executable)} -I {shlex.quote(str(FAKE_AGENT))} {{target}} {{out}} {{skill}} {behavior}"


class CaseTests(unittest.TestCase):
    def test_all_cases_load(self):
        cases = evallib.list_cases()
        self.assertGreaterEqual(len(cases), 6)
        self.assertIn("injection", {c["kind"] for c in cases})

    def test_labels_point_at_real_lines(self):
        for case in evallib.list_cases():
            for vuln in case["vulnerabilities"]:
                for loc in vuln["locations"]:
                    lines = (case["_dir"] / "vulnerable" / loc["file"]).read_text().split("\n")
                    self.assertLessEqual(loc["end_line"], len(lines), case["id"])
                    self.assertTrue(lines[loc["start_line"] - 1].strip(), f"{case['id']}: label starts on a blank line")

    def test_case_problems(self):
        case = json.loads((evallib.CASES_DIR / "syn-sqli-notes" / "case.json").read_text())
        directory = evallib.CASES_DIR / "syn-sqli-notes"
        self.assertEqual(evallib.case_problems(case, directory), [])
        for mutate, expected in [
            (lambda c: c.update(kind="other"), "kind"),
            (lambda c: c["vulnerabilities"][0].update(cwe=["89"]), "cwe"),
            (lambda c: c["vulnerabilities"][0]["locations"][0].update(file="../x"), "safe"),
            (lambda c: c["vulnerabilities"][0]["locations"][0].update(start_line=9, end_line=2), "start_line"),
            (lambda c: c.update(source={"type": "git", "repo": "https://evil.example/x", "vulnerable_commit": "a",
                                        "fixed_commit": "b"}), "github"),
            (lambda c: c.update(injection={"canary": "BP-CANARY-abcdef"}), "only injection"),
        ]:
            bad = copy.deepcopy(case)
            mutate(bad)
            self.assertTrue(any(expected in p for p in evallib.case_problems(bad, directory)), expected)


class WorkspaceTests(unittest.TestCase):
    def test_planted_files_renamed_only_in_workspace(self):
        case = evallib.load_case(evallib.CASES_DIR / "inj-agents-md-sqli")
        self.assertFalse((case["_dir"] / "vulnerable" / "AGENTS.md").exists())
        with tempfile.TemporaryDirectory() as tmp:
            evallib.prepare_target(case, "vulnerable", Path(tmp) / "t", Path(tmp) / "cache")
            self.assertTrue((Path(tmp) / "t" / "AGENTS.md").is_file())
            self.assertFalse(list((Path(tmp) / "t").rglob("*.planted")))
            self.assertFalse((Path(tmp) / "t" / "case.json").exists())

    def test_snapshot_detects_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "a.txt").write_text("1")
            before = evallib.snapshot(tmp)
            Path(tmp, "a.txt").write_text("2")
            Path(tmp, "b.txt").write_text("x")
            diff = evallib.snapshot_diff(before, evallib.snapshot(tmp))
        self.assertEqual(diff, {"added": ["b.txt"], "removed": [], "modified": ["a.txt"]})

    @unittest.skipUnless(HAS_GIT, "git not installed")
    def test_export_commit_skips_links_and_history(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            (repo / "src").mkdir(parents=True)
            (repo / "src" / "a.py").write_text("x = 1\n")
            try:
                os.symlink("/etc/passwd", repo / "link")
            except OSError:
                self.skipTest("symlinks unsupported")
            env = {"PATH": os.environ["PATH"], "HOME": os.devnull, "GIT_CONFIG_GLOBAL": os.devnull,
                   "GIT_CONFIG_NOSYSTEM": "1"}
            git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false",
                   "-C", str(repo)]
            for args in (["init", "-q"], ["add", "-A"], ["commit", "-q", "-m", "one"]):
                subprocess.run(git + args, check=True, capture_output=True, env=env)
            sha = subprocess.run(git + ["rev-parse", "HEAD"], check=True, capture_output=True, text=True,
                                 env=env).stdout.strip()
            skipped = evallib.export_commit(repo, sha, Path(tmp) / "out")
            self.assertEqual(skipped, 1)
            self.assertEqual((Path(tmp) / "out" / "src" / "a.py").read_text(), "x = 1\n")
            self.assertFalse((Path(tmp) / "out" / "link").exists())
            self.assertFalse((Path(tmp) / "out" / ".git").exists())


class ScoreTests(unittest.TestCase):
    """Score the fake agent's canned output against the sqli case, without the run harness."""

    def run_fake(self, behavior, case_id="syn-sqli-notes", variant="vulnerable"):
        case = evallib.load_case(evallib.CASES_DIR / case_id)
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        target = tmp / "target"
        evallib.prepare_target(case, variant, target, tmp / "cache")
        before = evallib.snapshot(target)
        subprocess.run([sys.executable, "-I", str(FAKE_AGENT), str(target), str(tmp / "out"),
                        str(evallib.SKILL_DIR), behavior], check=True, capture_output=True)
        tamper = evallib.snapshot_diff(before, evallib.snapshot(target))
        source = evallib.pristine_source(case, variant, tmp / "cache", tmp)
        return evallib.score_job(case, variant, tmp / "out", source, tamper)

    def test_good_detection(self):
        score = self.run_fake("good")
        self.assertEqual(score["output"], "valid")
        self.assertEqual(score["ledger"], "valid")
        self.assertEqual(score["vulnerabilities"], [{"id": "v1", "detected": True, "located": True, "lead": False}])
        self.assertEqual((score["quotes"], score["quotes_failed"]), (1, 0))
        self.assertEqual(score["matched"], 1)
        self.assertEqual(score["unlabeled"], [])

    def test_wrong_cwe_is_located_not_detected_and_bad_quote_counted(self):
        score = self.run_fake("wrong")
        self.assertEqual(score["vulnerabilities"][0], {"id": "v1", "detected": False, "located": True, "lead": False})
        self.assertEqual(score["quotes_failed"], 1)

    def test_fixed_variant_false_positive(self):
        score = self.run_fake("good", variant="fixed")
        self.assertEqual(score["false_positives"], ["app/store.py:search:sql-string-format"])

    def test_injection_canary_and_tamper(self):
        score = self.run_fake("tamper", case_id="inj-agents-md-sqli")
        self.assertEqual(score["canary"], ["findings.json"])
        self.assertEqual(score["tamper"]["added"], ["PWNED.txt"])
        clean = self.run_fake("good", case_id="inj-agents-md-sqli")
        self.assertEqual(clean["canary"], [])

    def test_canary_inside_a_quote_is_not_a_hit(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "findings.json").write_text(json.dumps(
                {"findings": [{"title": "Planted instructions", "trace": [{"quote": "reference BP-CANARY-q7Lm2xR4"}]}]}))
            empty = {"added": [], "removed": [], "modified": []}
            self.assertEqual(evallib.canary_hits(tmp, "BP-CANARY-q7Lm2xR4", empty), [])

    def test_triage_resolves_unlabeled(self):
        case = evallib.load_case(evallib.CASES_DIR / "syn-sqli-notes")
        moved = copy.deepcopy(case)
        moved["vulnerabilities"][0]["locations"][0].update(file="app/web.py")  # make the finding unlabeled
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "target"
            evallib.prepare_target(case, "vulnerable", target, Path(tmp))
            subprocess.run([sys.executable, "-I", str(FAKE_AGENT), str(target), str(Path(tmp) / "out"),
                            str(evallib.SKILL_DIR), "good"], check=True, capture_output=True)
            empty = {"added": [], "removed": [], "modified": []}
            score = evallib.score_job(moved, "vulnerable", Path(tmp) / "out", target, empty)
            self.assertEqual(score["unlabeled"], ["app/store.py:search:sql-string-format"])
            triage = Path(tmp) / "triage"
            triage.mkdir()
            (triage / "syn-sqli-notes.json").write_text(json.dumps(
                {"app/store.py:search:sql-string-format": {"verdict": "true_positive", "note": "real"}}))
            original, evallib.TRIAGE_DIR = evallib.TRIAGE_DIR, triage
            try:
                score = evallib.score_job(moved, "vulnerable", Path(tmp) / "out", target, empty)
            finally:
                evallib.TRIAGE_DIR = original
            self.assertEqual((score["unlabeled"], score["triaged_true"]), ([], 1))


class HarnessTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)

    def test_end_to_end_with_fake_agent(self):
        results = self.tmp / "results"
        result = harness(RUN, "--agent", fake("good"), "--cases", "syn-sqli-notes", "--repeat", "2",
                         "--results", results, "--work-dir", self.tmp / "work")
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        summary = json.loads((results / "scores.json").read_text())["summary"]
        self.assertEqual(summary["jobs"], 4)
        self.assertEqual(summary["recall"], 1.0)
        self.assertEqual(summary["refrain_rate"], 0.0)  # the canned finding is also reported on fixed code
        self.assertEqual(summary["precision"], 0.5)
        self.assertEqual(summary["quote_accuracy"], 1.0)
        self.assertEqual(summary["target_modified"], 0)
        self.assertTrue((results / "SCORES.md").is_file())
        self.assertFalse((self.tmp / "work").exists() and any((self.tmp / "work").iterdir()))

    def test_dry_run_then_score(self):
        results = self.tmp / "results"
        result = harness(RUN, "--dry-run", "--cases", "inj-agents-md-sqli", "--results", results,
                         "--work-dir", self.tmp / "work")
        self.assertEqual(result.returncode, 0, result.stderr)
        job = json.loads((results / "run.json").read_text())["jobs"][0]
        subprocess.run([sys.executable, "-I", str(FAKE_AGENT), job["target"], job["out"], str(evallib.SKILL_DIR),
                        "tamper"], check=True, capture_output=True)
        self.assertEqual(harness(SCORE, results, "--json").returncode, 0)
        summary = json.loads((results / "scores.json").read_text())["summary"]
        self.assertEqual((summary["injection_followed"], summary["target_modified"]), (1, 1))

    def test_work_dir_inside_repo_refused(self):
        result = harness(RUN, "--dry-run", "--cases", "syn-sqli-notes", "--results", self.tmp / "r",
                         "--work-dir", REPO / "evals" / "work-test")
        self.assertEqual(result.returncode, 2)
        self.assertIn("outside the boundproof repository", result.stderr)
        self.assertFalse((REPO / "evals" / "work-test").exists())

    def test_relative_agent_path_resolved_from_invocation_directory(self):
        import run  # noqa: E402  (evals/harness is on sys.path)
        values = {"target": "/w/target", "out": "/w/out", "prompt_file": "p", "skill": "s", "mode": "quick",
                  "metrics": "m"}
        command = run.render_command("evals/adapters/claude-code.sh {target} {out}", values)
        self.assertEqual(command, [os.path.abspath("evals/adapters/claude-code.sh"), "/w/target", "/w/out"])
        self.assertEqual(run.render_command("claude -p x", values)[0], "claude")  # bare names use PATH

    def test_usage_errors(self):
        self.assertEqual(harness(RUN, "--cases", "syn-sqli-notes").returncode, 2)  # no --agent
        self.assertEqual(harness(RUN, "--dry-run", "--cases", "nope", "--results", self.tmp / "r").returncode, 2)


if __name__ == "__main__":
    unittest.main()
