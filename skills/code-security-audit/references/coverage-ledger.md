# Coverage ledger

Read this file before writing `ledger.json`. The authoritative contract is `assets/ledger.schema.json`, and `assets/ledger.example.json` shows every status that needs a reason.

The ledger records what this run actually read. The report states coverage only from it. Without a ledger, the report makes no coverage claim.

## Document

```json
{ "schema_version": "1.0", "run_id": "<same as run.run_id in findings.json>", "areas": [ ... ] }
```

Each area is a file path, or a directory path ending in `/` that covers every file under it. Paths follow the same rules as findings paths: relative to the repository root, forward slashes, no `..`. Sort `areas` by `path` and list each path once.

When areas overlap, the most specific one decides a file's status. For example, `app/` can be `reviewed` while `app/vendor/` is `out_of_scope`.

## Choosing a status

| Status | Use when | Must include | Must not include |
|---|---|---|---|
| `reviewed` | Every file was read, and every listed domain was traced to a conclusion | `domains`, `reviewers` | `reason` |
| `partial` | Only some files or some domains were covered | `domains`, `reviewers`, `reason` (what was left out) | |
| `skipped` | In scope but not reviewed, for example because the budget ran out | `reason` | `domains`, `reviewers` |
| `out_of_scope` | Deliberately excluded, for example vendored, generated, or fixture code | `reason` | `domains`, `reviewers` |

- `domains` lists the vulnerability domains actually checked in that area, in kebab-case. Examples: `injection`, `access-control`, `ssrf`, `xss`, `secrets`, `supply-chain`. List only domains you traced; skimming a file for one domain does not cover the others.
- `reviewers` lists the agent IDs that read the area. These are the same kind of ID as `verification.verifiers` in the findings.
- Never mark an area `reviewed` to make the numbers look better. A truthful `partial` or `skipped` is more useful to the owner.

## Rules the validator enforces

- `run_id` equals `run.run_id` in the findings.
- Every file a finding cites, in its trace or evidence, lies in a `reviewed` or `partial` area. If a finding cites a file, you read it, so record it.
- With `--target`, every area matches at least one file in the target.

Files that no area covers are not errors. They are reported as **not in the ledger**, which tells the reader that the run has no record of reading them.

## Run the check

```sh
python3 scripts/validate_ledger.py <output-dir>/ledger.json --findings <output-dir>/findings.json --target <repo> --use-source-ref
```

- Omit `--use-source-ref` when `run.target.source_ref` is null. Files are then listed from the working tree. In a git checkout, the listing covers tracked files plus untracked files that are not ignored.
- The summary counts files by status. Add `--json` for the full per-area counts and the list of unrecorded files.
- Exit codes: `0` valid, `1` problems found, `2` usage or input error.

## In the report

Pass the ledger to the renderer:

```sh
python3 scripts/render_report.py <output-dir>/findings.json --ledger <output-dir>/ledger.json --target <repo> --use-source-ref -o <output-dir>/REPORT.md
```

The report then gains a coverage line in the summary and a Coverage section. The section has a table of files by status, the areas grouped by status with their domains and reasons, and up to 20 files that are not in the ledger. If the ledger fails any check, no report is written.
