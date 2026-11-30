#!/usr/bin/env python3
"""Verify that every quoted trace and evidence location matches the audited source.

Usage:
  python3 scripts/check_evidence.py findings.json --target /path/to/repo [--ref SHA | --use-source-ref]
                                    [--candidates] [--json]

For each trace step and evidence item, the script reads the cited file and confirms
that `quote` appears, byte for byte (after normalizing CRLF line endings), within
lines `line`..`end_line`. When the quote has moved, it reports where it now appears.

Sources:
  default           the working tree under --target
  --ref SHA         the file contents at that commit (read with `git cat-file`)
  --use-source-ref  the commit recorded in run.target.source_ref

The target is untrusted. Paths must stay inside it, symlinks are refused, only regular
files up to 10 MiB are read, and git runs with hooks and fsmonitor disabled.

Exit codes: 0 = all quotes match, 1 = mismatches or invalid findings, 2 = usage or input error.
"""

import argparse
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import findings_lib  # noqa: E402

MAX_SOURCE_BYTES = 10 * 1024 * 1024
REF_PATTERN = re.compile(r"^[0-9a-f]{7,64}$")
GIT_TIMEOUT_SECONDS = 30


class SourceError(Exception):
    """A cited file could not be read safely."""


def git_command(target, *args):
    """Run git in the untrusted target with code-executing settings disabled."""
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_OPTIONAL_LOCKS": "0",
        "HOME": os.devnull,
    }
    command = [
        "git", "--no-pager",
        "-c", "core.fsmonitor=false",
        "-c", f"core.hooksPath={os.devnull}",
        "-c", "protocol.allow=never",
        "-c", "diff.external=",
        "-c", "core.attributesFile=" + os.devnull,
        "-C", str(target),
        *args,
    ]
    try:
        completed = subprocess.run(command, capture_output=True, env=env,
                                   timeout=GIT_TIMEOUT_SECONDS, check=False)
    except FileNotFoundError:
        raise SourceError("git is not installed")
    except subprocess.TimeoutExpired:
        raise SourceError("git timed out")
    if completed.returncode != 0:
        message = completed.stderr.decode("utf-8", "replace").strip().splitlines()
        raise SourceError(f"git failed: {message[-1] if message else 'unknown error'}")
    return completed.stdout


class SourceReader:
    def __init__(self, target, ref=None):
        self.target = Path(target)
        self.real_target = os.path.realpath(target)
        self.ref = ref
        self.cache = {}

    def lines(self, relative):
        if relative not in self.cache:
            try:
                self.cache[relative] = self._read(relative)
            except SourceError as exc:
                self.cache[relative] = exc
        result = self.cache[relative]
        if isinstance(result, SourceError):
            raise result
        return result

    def _read(self, relative):
        problem = findings_lib.path_problem(relative)
        if problem:
            raise SourceError(problem)
        data = self._read_git(relative) if self.ref else self._read_worktree(relative)
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            raise SourceError("file is not UTF-8 text")
        return text.replace("\r\n", "\n").split("\n")

    def _read_worktree(self, relative):
        current = self.real_target
        parts = relative.split("/")
        for index, part in enumerate(parts):
            current = os.path.join(current, part)
            try:
                info = os.lstat(current)
            except FileNotFoundError:
                raise SourceError("file does not exist")
            except OSError as exc:
                raise SourceError(f"cannot stat path: {exc.strerror}")
            if stat.S_ISLNK(info.st_mode):
                raise SourceError("path contains a symlink; cite the real file")
            if index < len(parts) - 1 and not stat.S_ISDIR(info.st_mode):
                raise SourceError("a parent path component is not a directory")
        if not stat.S_ISREG(info.st_mode):
            raise SourceError("not a regular file")
        if info.st_size > MAX_SOURCE_BYTES:
            raise SourceError(f"file is larger than {MAX_SOURCE_BYTES} bytes")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            descriptor = os.open(current, flags)
        except OSError as exc:
            raise SourceError(f"cannot open file: {exc.strerror}")
        with os.fdopen(descriptor, "rb") as handle:
            opened = os.fstat(handle.fileno())
            if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                raise SourceError("file changed while it was being opened")
            data = handle.read(MAX_SOURCE_BYTES + 1)
        if len(data) > MAX_SOURCE_BYTES:
            raise SourceError(f"file is larger than {MAX_SOURCE_BYTES} bytes")
        return data

    def _read_git(self, relative):
        # "./" makes git resolve the path from --target, which may be a subdirectory of the repository.
        spec = f"{self.ref}:./{relative}"
        kind = git_command(self.target, "cat-file", "-t", spec).decode().strip()
        if kind != "blob":
            raise SourceError(f"not a file at {self.ref} (git object type {kind})")
        size = int(git_command(self.target, "cat-file", "-s", spec).decode().strip())
        if size > MAX_SOURCE_BYTES:
            raise SourceError(f"file is larger than {MAX_SOURCE_BYTES} bytes")
        return git_command(self.target, "cat-file", "blob", spec)


def find_line(lines, quote):
    """Return the 1-based line where quote starts anywhere in the file, or None."""
    text = "\n".join(lines)
    index = text.find(quote)
    if index < 0:
        return None
    return text.count("\n", 0, index) + 1


def check_item(reader, item):
    """Return (status, message, found_at_line)."""
    relative, line, quote = item["file"], item["line"], item["quote"]
    end_line = item.get("end_line", line)
    try:
        lines = reader.lines(relative)
    except SourceError as exc:
        return "error", str(exc), None
    if end_line > len(lines):
        found = find_line(lines, quote)
        return "mismatch", f"line {end_line} is past the end of the file ({len(lines)} lines)", found
    window = "\n".join(lines[line - 1:end_line])
    if quote in window:
        return "ok", "quote matches", None
    found = find_line(lines, quote)
    if found is None:
        return "mismatch", "quote not found anywhere in the file", None
    return "mismatch", f"quote not found at lines {line}-{end_line}; it appears at line {found}", found


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Verify quoted evidence in a boundproof findings document against the audited source.",
        epilog="Exit codes: 0 all quotes match, 1 mismatches or invalid findings, 2 usage or input error.",
    )
    parser.add_argument("findings", help="path to findings.json")
    parser.add_argument("--target", required=True, help="root directory of the audited repository")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--ref", help="read files at this commit hash instead of the working tree")
    source.add_argument("--use-source-ref", action="store_true", help="read files at run.target.source_ref")
    parser.add_argument("--candidates", action="store_true",
                        help="check a hunter's candidate file: records are self-verified and not yet independently checked")
    parser.add_argument("--json", action="store_true", help="print a machine-readable result on stdout")
    args = parser.parse_args(argv)

    def fail_input(message):
        if args.json:
            print(json.dumps({"ok": False, "input_error": message}))
        else:
            print(f"error: {message}", file=sys.stderr)
        return 2

    if not os.path.isdir(args.target):
        return fail_input(f"target {args.target!r} is not a directory")
    try:
        schema = findings_lib.load_schema()
        document = findings_lib.load_json_file(args.findings)
    except findings_lib.InputError as exc:
        return fail_input(str(exc))

    errors = findings_lib.validate_document(document, schema, args.candidates)
    if errors:
        if args.json:
            print(json.dumps({"ok": False, "findings_valid": False, "errors": errors.items}, indent=2))
        else:
            for message in errors.items:
                print(f"error: {message}", file=sys.stderr)
            print("FAIL  findings document is invalid; run validate_findings.py and fix it first")
        return 1

    source_ref = document["run"]["target"]["source_ref"]
    ref = args.ref
    if args.use_source_ref:
        if source_ref is None:
            return fail_input("run.target.source_ref is null; there is no commit to read")
        ref = source_ref
    if ref is not None and not REF_PATTERN.match(ref):
        return fail_input("--ref must be a lowercase hexadecimal commit hash (7-64 characters)")

    warnings = []
    if ref is None and source_ref is not None:
        try:
            head = git_command(args.target, "rev-parse", "HEAD").decode().strip()
            if head != source_ref:
                warnings.append(f"working tree HEAD is {head} but the findings record {source_ref}; "
                                "use --use-source-ref to check the audited revision")
        except SourceError as exc:
            warnings.append(f"could not compare HEAD with run.target.source_ref ({exc})")

    reader = SourceReader(args.target, ref)
    results = []
    for finding in document["findings"]:
        for relative, item in findings_lib.locations(finding):
            status, message, found = check_item(reader, item)
            results.append({
                "fingerprint": finding["fingerprint"],
                "location": relative,
                "file": item["file"],
                "line": item["line"],
                "end_line": item.get("end_line", item["line"]),
                "status": status,
                "message": message,
                "found_at_line": found,
            })

    failed = [r for r in results if r["status"] != "ok"]
    if args.json:
        print(json.dumps({
            "ok": not failed,
            "source": f"git:{ref}" if ref else "worktree",
            "checked": len(results),
            "failed": len(failed),
            "warnings": warnings,
            "results": results,
        }, indent=2))
    else:
        for warning in warnings:
            print(f"warning: {warning}", file=sys.stderr)
        for r in failed:
            print(f"{r['status']}: {r['fingerprint']} {r['location']} {r['file']}:{r['line']}: {r['message']}",
                  file=sys.stderr)
        source_label = f"commit {ref}" if ref else "working tree"
        print(f"{'FAIL' if failed else 'ok'}  {len(results) - len(failed)}/{len(results)} quotes match ({source_label})")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
