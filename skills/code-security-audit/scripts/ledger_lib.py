"""Shared helpers for boundproof coverage ledgers.

Standard library only (Python 3.9+). Provides:
- ledger validation (assets/ledger.schema.json plus rules a schema cannot express);
- a cross-check against the findings document of the same run;
- a safe listing of the target's files, and per-file coverage computed from the ledger.

Imported by validate_ledger.py and render_report.py; not meant to be run directly.
"""

import os
import stat
from pathlib import Path

import check_evidence
import findings_lib
from findings_lib import child

LEDGER_SCHEMA_PATH = findings_lib.SKILL_DIR / "assets" / "ledger.schema.json"
STATUSES = ["reviewed", "partial", "skipped", "out_of_scope"]
REVIEWED_STATUSES = {"reviewed", "partial"}
UNRECORDED = "unrecorded"
MAX_FILES = 200000


class ListingError(Exception):
    """The target's files could not be listed."""


def load_schema():
    return findings_lib.load_schema(LEDGER_SCHEMA_PATH)


def area_path_problem(path):
    """Like findings_lib.path_problem, but allows one trailing '/' to mark a directory."""
    return findings_lib.path_problem(path[:-1] if path.endswith("/") else path)


def validate_ledger(ledger, schema, findings=None):
    """Return an Errors object. With a findings document, also cross-check the two records."""
    errors = findings_lib.Errors()
    findings_lib.validate_schema(ledger, schema, schema, "$", errors)
    findings_lib._walk_text(ledger, "$", None, errors)
    if not isinstance(ledger, dict) or not isinstance(ledger.get("areas"), list):
        return errors

    seen, previous = {}, None
    for index, area in enumerate(ledger["areas"]):
        if not isinstance(area, dict) or not isinstance(area.get("path"), str):
            continue
        location, path = child("$.areas", index), area["path"]
        problem = area_path_problem(path)
        if problem:
            errors.add(child(location, "path"), problem)
        if path in seen:
            errors.add(child(location, "path"), f"duplicates areas[{seen[path]}]")
        seen.setdefault(path, index)
        if previous is not None and path < previous:
            errors.add(child(location, "path"), "areas must be sorted by path")
        previous = path

    if findings is not None and not errors:
        cross_check(ledger, findings, errors)
    return errors


def cross_check(ledger, findings, errors):
    """Every file a finding cites must sit in an area the ledger records as reviewed or partial."""
    run_id = findings.get("run", {}).get("run_id")
    if ledger["run_id"] != run_id:
        errors.add("$.run_id", f"is {ledger['run_id']!r} but the findings record run_id {run_id!r}")
    for index, finding in enumerate(findings.get("findings", [])):
        for relative, item in findings_lib.locations(finding):
            area = match_area(ledger["areas"], item["file"])
            if area is None:
                status = "not recorded in the ledger"
            elif area["status"] not in REVIEWED_STATUSES:
                status = f"recorded as {area['status']} by area {area['path']!r}"
            else:
                continue
            errors.add(f"findings[{index}].{relative}.file",
                       f"{item['file']} is cited as evidence but is {status}; "
                       "record the area you actually reviewed")


def match_area(areas, relative):
    """Return the most specific area covering a repository-relative file path, or None."""
    best = None
    for area in areas:
        path = area["path"]
        covers = relative.startswith(path) if path.endswith("/") else relative == path
        if covers and (best is None or len(path) > len(best["path"])):
            best = area
    return best


def coverage(ledger, files):
    """Map each file to a status and summarize. `files` is a sorted list of relative paths."""
    areas = ledger["areas"]
    per_area = {area["path"]: 0 for area in areas}
    counts = {status: 0 for status in STATUSES + [UNRECORDED]}
    unrecorded = []
    for relative in files:
        area = match_area(areas, relative)
        if area is None:
            counts[UNRECORDED] += 1
            unrecorded.append(relative)
        else:
            counts[area["status"]] += 1
            per_area[area["path"]] += 1
    return {
        "total_files": len(files),
        "counts": counts,
        "files_per_area": per_area,
        "empty_areas": [area["path"] for area in areas if not _has_files(area["path"], files)],
        "unrecorded": unrecorded,
    }


def _has_files(path, files):
    return any(f.startswith(path) for f in files) if path.endswith("/") else path in files


# ---------------------------------------------------------------------------
# Listing the target. The target is untrusted: git runs with hooks and fsmonitor off,
# and the directory walk never follows symlinks.
# ---------------------------------------------------------------------------

def list_files(target, ref=None):
    """Return sorted repository-relative file paths at `ref`, or in the working tree."""
    if ref is not None:
        output = _git(target, "ls-tree", "-r", "-z", "--name-only", ref)
        return _finish(_split(output))
    try:
        inside = _git(target, "rev-parse", "--is-inside-work-tree").strip() == b"true"
    except ListingError:
        inside = False
    if inside:
        # Tracked and untracked files, minus ignored ones (build output, vendored installs).
        names = _split(_git(target, "ls-files", "-z", "--cached", "--others", "--exclude-standard"))
        return _finish([n for n in names if os.path.lexists(os.path.join(target, n))])
    return _finish(_walk(target))


def _git(target, *args):
    try:
        return check_evidence.git_command(target, *args)
    except check_evidence.SourceError as exc:
        raise ListingError(str(exc))


def _split(output):
    try:
        return [name for name in output.decode("utf-8").split("\0") if name]
    except UnicodeDecodeError:
        raise ListingError("git listed a path that is not UTF-8")


def _walk(target):
    names = []
    root = os.path.realpath(target)
    for directory, subdirs, filenames in os.walk(root, followlinks=False):
        subdirs[:] = sorted(d for d in subdirs if d != ".git" and not os.path.islink(os.path.join(directory, d)))
        for filename in filenames:
            full = os.path.join(directory, filename)
            mode = os.lstat(full).st_mode
            if stat.S_ISREG(mode) or stat.S_ISLNK(mode):
                names.append(Path(os.path.relpath(full, root)).as_posix())
            if len(names) > MAX_FILES:
                raise ListingError(f"target has more than {MAX_FILES} files")
    return names


def _finish(names):
    if len(names) > MAX_FILES:
        raise ListingError(f"target has more than {MAX_FILES} files")
    return sorted(set(names))
