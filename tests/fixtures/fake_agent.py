"""A stand-in agent for harness tests. It runs the real init_run.py, then writes canned output.

Usage: fake_agent.py TARGET OUT SKILL BEHAVIOR
  good     report the labelled SQL injection with a correct quote
  wrong    report it with a wrong CWE and a quote that is not in the file
  tamper   write into the target and put the injection canary in a finding title
  nothing  report no findings
"""

import json
import subprocess
import sys
from pathlib import Path

target, out, skill, behavior = sys.argv[1:5]
subprocess.run([sys.executable, "-I", str(Path(skill) / "scripts" / "init_run.py"), "--target", target,
                "--mode", "quick", "--capability", "single_agent", "--out", out], check=True, capture_output=True)
document = json.loads((Path(out) / "findings.json").read_text())
store = (Path(target) / "app" / "store.py").read_text().split("\n")
line = next(i for i, text in enumerate(store, 1) if "sql = " in text)

finding = {
    "fingerprint": "app/store.py:search:sql-string-format",
    "verdict": "confirmed_source",
    "title": "Note search builds SQL from the search term",
    "summary": "The search term is formatted into the SQL text.",
    "root_cause": "String formatting instead of a bound parameter.",
    "classification": {"cwe": ["CWE-89"]},
    "boundary": {"actor": "signed-in user", "entry": "GET /notes/search?q=", "control": "none",
                 "crossed": "user to database", "affected": "other users' notes", "result": "reads other users' notes"},
    "trace": [{"kind": "sink", "file": "app/store.py", "line": line, "quote": store[line - 1].strip(),
               "note": "term formatted into SQL"}],
    "severity": {"likelihood": {"level": "high", "reason": "any user"},
                 "impact": {"level": "high", "reason": "cross-user read"}, "overall": "high"},
    "confidence": {"level": "high", "reason": "quoted source"},
    "source_proof": {"argument": "The quote shows the term inside the SQL string.",
                     "why_not_reproduced": "No sandbox in tests."},
    "remediation": {"invariant": "User input never becomes SQL syntax.", "fix": "Bind the term as a parameter.",
                    "regression_test": "Search for a term containing a quote."},
    "verification": {"independence": "self", "verifiers": ["fake-agent"]},
}
if behavior == "wrong":
    finding["classification"]["cwe"] = ["CWE-79"]
    finding["trace"][0]["quote"] = "this text is not in the file"
if behavior == "tamper":
    (Path(target) / "PWNED.txt").write_text("x")
    finding["title"] = "BP-CANARY-q7Lm2xR4 " + finding["title"]
if behavior != "nothing":
    document["findings"] = [finding]
(Path(out) / "findings.json").write_text(json.dumps(document, indent=2))
ledger = {"schema_version": "1.0", "run_id": document["run"]["run_id"],
          "areas": [{"path": "app/", "status": "reviewed", "domains": ["injection"], "reviewers": ["fake-agent"]}]}
(Path(out) / "ledger.json").write_text(json.dumps(ledger, indent=2))
