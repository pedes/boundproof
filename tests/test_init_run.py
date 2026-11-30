import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from helpers import findings_lib, run_script

HAS_GIT = shutil.which("git") is not None


def git(repo, *args):
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": os.devnull,
           "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false",
                    "-c", "init.defaultBranch=main", "-C", str(repo), *args],
                   check=True, capture_output=True, env=env)


def init(*args):
    result = run_script("init_run.py", *args)
    return result.returncode, json.loads(result.stdout) if result.stdout.strip() else None, result.stderr


class InitRunTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.repo = self.tmp / "repo"
        (self.repo / "app").mkdir(parents=True)
        (self.repo / "app" / "a.py").write_text("print('a')\n")

    def commit_repo(self):
        git(self.repo, "init", "-q")
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", "one")

    def test_plain_directory(self):
        code, out, _ = init("--target", self.repo, "--mode", "quick", "--capability", "single_agent",
                            "--out", self.tmp / "out")
        self.assertEqual(code, 0)
        self.assertIsNone(out["source_ref"])
        document = json.loads(Path(out["findings"]).read_text())
        self.assertEqual(findings_lib.validate_document(document, findings_lib.load_schema()).items, [])
        self.assertEqual(document["run"]["target"], {"name": "repo", "source_ref": None, "dirty": None})
        self.assertNotIn("profile", document["run"])
        self.assertTrue((self.tmp / "out" / "candidates").is_dir())
        self.assertTrue((self.tmp / "out" / "ledgers").is_dir())

    @unittest.skipUnless(HAS_GIT, "git not installed")
    def test_git_checkout_clean_then_dirty(self):
        self.commit_repo()
        code, out, _ = init("--target", self.repo, "--mode", "full-audit", "--capability", "parallel_subagents",
                            "--out", self.tmp / "o1")
        self.assertEqual(code, 0)
        self.assertRegex(out["source_ref"], r"^[0-9a-f]{40}$")
        self.assertFalse(out["dirty"])
        self.assertEqual(json.loads(Path(out["findings"]).read_text())["run"]["profile"], "standard")
        (self.repo / "new.py").write_text("x = 1\n")
        _, out, _ = init("--target", self.repo, "--mode", "quick", "--capability", "single_agent",
                         "--out", self.tmp / "o2")
        self.assertTrue(out["dirty"])

    @unittest.skipUnless(HAS_GIT, "git not installed")
    def test_diff_scope(self):
        self.commit_repo()
        (self.repo / "app" / "a.py").write_text("print('changed')\n")
        (self.repo / "app" / "b.py").write_text("print('b')\n")
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", "two")
        code, out, err = init("--target", self.repo, "--mode", "diff", "--base", "HEAD~1",
                              "--capability", "single_agent", "--out", self.tmp / "out")
        self.assertEqual(code, 0, err)
        scope = json.loads(Path(out["diff_scope"]).read_text())
        self.assertEqual(scope["changes"], [{"status": "modified", "path": "app/a.py"},
                                            {"status": "added", "path": "app/b.py"}])
        self.assertEqual(scope["head"], out["source_ref"])

    @unittest.skipUnless(HAS_GIT, "git not installed")
    def test_base_cannot_inject_options(self):
        self.commit_repo()
        for base in ("--output=/tmp/x", "-p", "a..b", "a b"):
            code, out, _ = init("--target", self.repo, "--mode", "diff", f"--base={base}",
                                "--capability", "single_agent", "--out", self.tmp / "out")
            self.assertEqual(code, 2, base)
            self.assertFalse(out["ok"])

    def test_output_must_be_new_or_empty(self):
        (self.tmp / "out").mkdir()
        (self.tmp / "out" / "keep.txt").write_text("x")
        code, out, _ = init("--target", self.repo, "--mode", "quick", "--capability", "single_agent",
                            "--out", self.tmp / "out")
        self.assertEqual(code, 2)
        self.assertIn("not empty", out["error"])

    @unittest.skipUnless(HAS_GIT, "git not installed")
    def test_output_inside_target_only_if_ignored(self):
        self.commit_repo()
        code, out, _ = init("--target", self.repo, "--mode", "quick", "--capability", "single_agent",
                            "--out", self.repo / "audit")
        self.assertEqual(code, 2)
        self.assertIn("inside the target", out["error"])
        (self.repo / ".gitignore").write_text("audit/\n")
        code, _, err = init("--target", self.repo, "--mode", "quick", "--capability", "single_agent",
                            "--out", self.repo / "audit")
        self.assertEqual(code, 0, err)

    def test_mode_and_base_must_agree(self):
        common = ("--target", self.repo, "--capability", "single_agent", "--out", self.tmp / "out")
        self.assertEqual(init("--mode", "diff", *common)[0], 2)
        self.assertEqual(init("--mode", "quick", "--base", "main", *common)[0], 2)


if __name__ == "__main__":
    unittest.main()
