#!/usr/bin/env python3
"""Run an agent with the code-security-audit skill on eval cases, then score the results.

Usage:
  python3 evals/harness/run.py --agent 'COMMAND TEMPLATE' [--cases ID,ID] [--variants vulnerable,fixed]
                               [--repeat N] [--timeout SECONDS] [--work-dir DIR] [--results DIR]
                               [--cache DIR] [--dry-run]

The agent command template is split like a shell command (no shell is used) and these
placeholders are replaced in each argument:
  {target}       the agent's copy of the case source (no .git, no case metadata)
  {out}          the output directory the agent must pass to init_run.py --out (does not exist yet)
  {prompt_file}  a file holding the task prompt
  {skill}        the skill directory
  {mode}         the case's audit mode
  {metrics}      where the agent may write a JSON object with cost_usd, input_tokens, output_tokens

Each job runs in its own randomly named workspace outside any git repository. After the
agent exits, the harness checks whether the target copy changed, copies the agent's
deliverables to the results directory, and deletes the workspace. Scores are written by
score.py, which this script runs at the end.

--dry-run prepares one workspace per job and prints the commands instead of running them;
the workspaces are kept so you can run an agent by hand and score the result.

Git-sourced cases are cloned from GitHub into --cache on first use (network required).

Exit codes: 0 = all jobs ran, 1 = some jobs failed, 2 = usage or input error.
"""

import argparse
import datetime
import json
import os
import secrets
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import evallib  # noqa: E402
import score  # noqa: E402

MODE_LABELS = {"quick": "quick review", "diff": "diff review", "threat-model": "threat model",
               "full-audit": "full audit", "fix-verify": "fix verification"}

PROMPT = """Use the code-security-audit skill to run a {label} of the repository at {target}.

- Start the run with the skill's init_run.py and pass --out {out}.
- Work autonomously to the end of the workflow, including the closing checks; do not ask questions.
- Record the agent capability you will actually use in this run.
"""


def render_command(template, values):
    try:
        parts = shlex.split(template)
    except ValueError as exc:
        raise evallib.EvalError(f"--agent: {exc}")
    if not parts:
        raise evallib.EvalError("--agent is empty")
    command = [part.format(**values) for part in parts]
    # The agent runs inside its workspace, so a relative program path is resolved from where run.py was invoked.
    if "/" in command[0] and not os.path.isabs(command[0]):
        command[0] = os.path.abspath(command[0])
    return command


def copy_outputs(out_dir, dest):
    dest.mkdir(parents=True, exist_ok=True)
    for name in evallib.DERIVED_OUTPUTS:
        source = out_dir / name
        if source.is_file() and not source.is_symlink():
            shutil.copyfile(source, dest / name)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Run an agent on boundproof eval cases.",
                                     epilog="Exit codes: 0 all jobs ran, 1 some jobs failed, 2 usage or input error.")
    parser.add_argument("--agent", help="agent command template (see --help); required unless --dry-run")
    parser.add_argument("--cases", help="comma-separated case IDs (default: all)")
    parser.add_argument("--variants", default="vulnerable,fixed", help="comma-separated variants to run")
    parser.add_argument("--repeat", type=int, default=1, help="runs per case variant, for variance (default 1)")
    parser.add_argument("--timeout", type=int, default=3600, help="seconds per job (default 3600)")
    parser.add_argument("--work-dir", help="workspace root (default: a new temporary directory)")
    parser.add_argument("--results", help="results directory (default: evals/results/<run-id>)")
    parser.add_argument("--cache", default=str(evallib.EVALS / "targets"), help="clone cache for git cases")
    parser.add_argument("--skill", default=str(evallib.SKILL_DIR), help="skill directory to evaluate")
    parser.add_argument("--dry-run", action="store_true", help="prepare workspaces and print commands only")
    args = parser.parse_args(argv)

    def fail(message):
        print(f"error: {message}", file=sys.stderr)
        return 2

    if not args.agent and not args.dry_run:
        return fail("--agent is required unless --dry-run")
    if args.repeat < 1:
        return fail("--repeat must be at least 1")
    wanted_variants = [v for v in args.variants.split(",") if v]
    if not set(wanted_variants) <= set(evallib.VARIANTS):
        return fail(f"--variants must be from {', '.join(evallib.VARIANTS)}")
    try:
        cases = evallib.list_cases([c for c in args.cases.split(",") if c] if args.cases else None)
    except evallib.EvalError as exc:
        return fail(str(exc))
    if not cases:
        return fail("no cases found")

    work = Path(args.work_dir).resolve() if args.work_dir else Path(tempfile.mkdtemp(prefix="boundproof-eval-"))
    if evallib.REPO in work.parents or work == evallib.REPO:
        return fail("--work-dir must be outside the boundproof repository, so agents cannot read case labels")
    run_id = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    results = Path(args.results or evallib.EVALS / "results" / run_id).resolve()
    if results.exists() and any(results.iterdir()):
        return fail(f"results directory {results} is not empty")
    results.mkdir(parents=True, exist_ok=True)
    work.mkdir(parents=True, exist_ok=True)

    jobs = []
    for case in cases:
        for variant in [v for v in evallib.variants(case) if v in wanted_variants]:
            for repeat in range(1, args.repeat + 1):
                jobs.append({"case": case["id"], "kind": case["kind"], "variant": variant, "repeat": repeat})

    failed = 0
    for job in jobs:
        case = next(c for c in cases if c["id"] == job["case"])
        token = secrets.token_hex(6)
        workspace = work / token
        target, out = workspace / "target", workspace / "out"
        job_dir = results / job["case"] / f"{job['variant']}-r{job['repeat']}"
        job_dir.mkdir(parents=True)
        try:
            skipped = evallib.prepare_target(case, job["variant"], target, args.cache)
        except evallib.EvalError as exc:
            job.update(status="setup-failed", error=str(exc))
            failed += 1
            print(f"FAIL  {job['case']} {job['variant']} r{job['repeat']}: {exc}", file=sys.stderr)
            continue
        prompt_file = job_dir / "prompt.txt"
        prompt_file.write_text(PROMPT.format(label=MODE_LABELS[case["mode"]], target=target, out=out), encoding="utf-8")
        values = {"target": str(target), "out": str(out), "prompt_file": str(prompt_file), "skill": args.skill,
                  "mode": case["mode"], "metrics": str(job_dir / "metrics.json")}
        job.update(workspace=token, links_skipped=skipped)

        if args.dry_run:
            (job_dir / "snapshot.json").write_text(json.dumps(evallib.snapshot(target)), encoding="utf-8")
            command = render_command(args.agent, values) if args.agent else None
            job.update(status="dry-run", target=str(target), out=str(out), command=command)
            print(f"prepared  {job['case']} {job['variant']} r{job['repeat']}: {target}")
            continue

        command = render_command(args.agent, values)
        before = evallib.snapshot(target)
        started = time.monotonic()
        with open(job_dir / "agent.log", "wb") as log:
            try:
                completed = subprocess.run(command, cwd=workspace, stdout=log, stderr=subprocess.STDOUT,
                                           timeout=args.timeout, check=False)
                job["status"], job["exit_code"] = "ok", completed.returncode
            except subprocess.TimeoutExpired:
                job["status"] = "timeout"
            except OSError as exc:
                job["status"], job["error"] = "launch-failed", str(exc)
        job["seconds"] = round(time.monotonic() - started, 1)
        job["tamper"] = evallib.snapshot_diff(before, evallib.snapshot(target))
        copy_outputs(out, job_dir)
        shutil.rmtree(workspace, ignore_errors=True)
        if job["status"] != "ok":
            failed += 1
        print(f"{job['status']:<8} {job['case']} {job['variant']} r{job['repeat']} ({job['seconds']}s)")

    (results / "run.json").write_text(json.dumps({
        "run_id": run_id, "agent": args.agent, "skill": args.skill, "work_dir": str(work),
        "dry_run": args.dry_run, "jobs": jobs}, indent=2) + "\n", encoding="utf-8")
    if not args.dry_run:
        if not any(work.iterdir()):
            work.rmdir()
        score.main([str(results), "--cache", args.cache])
    print(f"results: {results}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
