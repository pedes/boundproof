#!/usr/bin/env python3
"""Start an audit run: record the audited revision and create the output directory.

Usage:
  python3 scripts/init_run.py --target REPO --mode MODE --capability CAPABILITY
                              [--profile PROFILE] [--name NAME] [--base REF] [--out DIR]

Writes <out>/findings.json with a complete `run` block and no findings, and creates
<out>/candidates/ and <out>/ledgers/ for hunter output. With --base (diff mode), also
writes <out>/diff-scope.json listing the files changed between REF and HEAD.

The default output directory is ~/boundproof-audits/<target-name>/<run-id>. It must be
new or empty, and it may sit inside the target only if git ignores it there.

The target is untrusted. git runs with hooks, fsmonitor, external diff drivers, and
textconv disabled, without optional locks, and never through commands that run clean or
smudge filters, so reading the revision cannot execute code configured by the target.

Prints a JSON summary on stdout. Exit codes: 0 = created, 2 = usage or input error.
"""

import argparse
import datetime
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_evidence  # noqa: E402
import findings_lib  # noqa: E402

MODES = ["quick", "diff", "threat-model", "full-audit", "fix-verify"]
CAPABILITIES = ["parallel_subagents", "sequential_subagents", "single_agent"]
PROFILES = ["quick", "standard", "deep"]
SAFE_REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/@{}^~-]{0,199}$")
DIFF_STATUS = {"A": "added", "M": "modified", "D": "deleted", "R": "renamed", "C": "copied", "T": "type_changed"}


class RunError(Exception):
    pass


def git(target, *args):
    try:
        return check_evidence.git_command(target, *args).decode("utf-8")
    except check_evidence.SourceError as exc:
        raise RunError(str(exc))
    except UnicodeDecodeError:
        raise RunError("git printed output that is not UTF-8")


def revision(target):
    """Return (source_ref, dirty), or (None, None) when the target is not inside a git work tree."""
    try:
        if git(target, "rev-parse", "--is-inside-work-tree").strip() != "true":
            return None, None
    except RunError:
        return None, None
    try:
        head = git(target, "rev-parse", "--verify", "HEAD^{commit}").strip()
    except RunError:
        raise RunError("the target is a git work tree with no commits; commit first or audit a copy without .git")
    # Not `git status`: it refreshes the index and can run clean filters configured by the target.
    # diff-index without a refresh only compares stat data, so it may report a clean file as changed,
    # which errs toward dirty: true.
    changed = git(target, "diff-index", "--name-only", "-z", "--no-ext-diff", "--no-textconv", "HEAD", "--", ".")
    untracked = git(target, "ls-files", "-z", "--others", "--exclude-standard", "--", ".")
    return head, bool(changed or untracked)


def diff_scope(target, base):
    if not SAFE_REF.match(base) or ".." in base:
        raise RunError("--base must be a branch, tag, or commit name (no leading '-', spaces, or '..')")
    base_sha = git(target, "rev-parse", "--verify", "--end-of-options", f"{base}^{{commit}}").strip()
    output = git(target, "diff", "--no-ext-diff", "--no-textconv", "--no-color", "--relative",
                 "--name-status", "-z", "-M", base_sha, "HEAD", "--", ".")
    fields = [f for f in output.split("\0") if f]
    changes, index = [], 0
    while index < len(fields):
        code = fields[index]
        kind = DIFF_STATUS.get(code[:1], "unknown")
        if code[:1] in ("R", "C"):
            changes.append({"status": kind, "path": fields[index + 2], "old_path": fields[index + 1]})
            index += 3
        else:
            changes.append({"status": kind, "path": fields[index + 1]})
            index += 2
    for change in changes:
        for key in ("path", "old_path"):
            if key in change and findings_lib.path_problem(change[key]):
                raise RunError(f"git reported an unusable path {change[key]!r}")
    return {"base": base_sha, "changes": sorted(changes, key=lambda c: c["path"])}


def slug(text):
    value = re.sub(r"[^A-Za-z0-9._-]+", "-", text).strip("-.")
    return value[:64] or "target"


def inside(path, root):
    try:
        Path(path).relative_to(root)
        return True
    except ValueError:
        return False


def prepare_output(out, target):
    out = Path(os.path.realpath(os.path.expanduser(out)))
    if inside(out, target):
        relative = out.relative_to(target).as_posix()
        try:
            git(target, "check-ignore", "-q", "--no-index", "--", relative + "/")
        except RunError:
            raise RunError(f"output directory {out} is inside the target and git does not ignore it; "
                           "choose a directory outside the target")
    if out.exists() and (not out.is_dir() or any(out.iterdir())):
        raise RunError(f"output directory {out} already exists and is not empty")
    for sub in ("candidates", "ledgers"):
        (out / sub).mkdir(parents=True, exist_ok=True)
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Start a boundproof audit run: record the revision and create the output directory.",
        epilog="Exit codes: 0 created, 2 usage or input error.",
    )
    parser.add_argument("--target", required=True, help="root directory of the repository to audit")
    parser.add_argument("--mode", required=True, choices=MODES)
    parser.add_argument("--capability", required=True, choices=CAPABILITIES,
                        help="what this run will actually use (not what the host could do)")
    parser.add_argument("--profile", choices=PROFILES, help="full-audit depth (default: standard for full-audit)")
    parser.add_argument("--name", help="display name of the target (default: its directory name)")
    parser.add_argument("--base", help="diff mode: the base branch, tag, or commit to compare HEAD against")
    parser.add_argument("--out", help="output directory (default: ~/boundproof-audits/<name>/<run-id>)")
    args = parser.parse_args(argv)

    def fail(message):
        print(json.dumps({"ok": False, "error": message}))
        print(f"error: {message}", file=sys.stderr)
        return 2

    target = Path(os.path.realpath(args.target))
    if not target.is_dir():
        return fail(f"target {args.target!r} is not a directory")
    if args.mode == "diff" and not args.base:
        return fail("diff mode needs --base")
    if args.base and args.mode != "diff":
        return fail("--base is only used in diff mode")
    profile = args.profile or ("standard" if args.mode == "full-audit" else None)

    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    run_id = f"{now.strftime('%Y%m%dT%H%M%SZ')}-{args.mode}"
    name = " ".join((args.name or target.name).split())[:300] or "target"

    try:
        source_ref, dirty = revision(target)
        scope = None
        if args.base:
            if source_ref is None:
                raise RunError("diff mode needs a git checkout")
            scope = diff_scope(target, args.base)
            scope["head"] = source_ref
        out = prepare_output(args.out or Path("~/boundproof-audits") / slug(name) / run_id, target)
    except RunError as exc:
        return fail(str(exc))

    run = {"run_id": run_id, "target": {"name": name, "source_ref": source_ref, "dirty": dirty},
           "mode": args.mode, "agent_capability": args.capability, "generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ")}
    if profile:
        run["profile"] = profile
    document = {"schema_version": "1.0", "run": run, "findings": []}
    errors = findings_lib.validate_document(document, findings_lib.load_schema())
    if errors:
        return fail("could not build a valid run record: " + "; ".join(errors.items))

    (out / "findings.json").write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    summary = {"ok": True, "output_dir": str(out), "run_id": run_id, "source_ref": source_ref, "dirty": dirty,
               "findings": str(out / "findings.json"), "diff_scope": None, "warnings": []}
    if scope is not None:
        (out / "diff-scope.json").write_text(json.dumps(scope, indent=2) + "\n", encoding="utf-8")
        summary["diff_scope"] = str(out / "diff-scope.json")
        summary["changed_files"] = len(scope["changes"])
        if dirty:
            summary["warnings"].append("the work tree has uncommitted changes; the diff scope covers committed HEAD only")
    if source_ref is None:
        summary["warnings"].append("the target is not a git checkout; quotes will be checked against the working tree")
    elif dirty:
        summary["warnings"].append("the work tree has uncommitted changes; findings.json records dirty: true")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
