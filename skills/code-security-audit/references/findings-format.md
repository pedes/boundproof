# Findings format

Read this file before writing `findings.json`. The authoritative contract is `assets/findings.schema.json`. A complete example of all four verdicts is in `assets/findings.example.json`; copy its shape.

## Document

```json
{ "schema_version": "1.0", "run": { ... }, "findings": [ ... ] }
```

`run` records:
- `run_id`, `mode`, and optionally `profile` and `generated_at`.
- `agent_capability`: `parallel_subagents`, `sequential_subagents`, or `single_agent`. Record what the host agent could actually do.
- `target.name`.
- `target.source_ref`: the full commit hash, or `null` if the target is not a git checkout.
- `target.dirty`: whether the worktree had uncommitted changes, or `null` together with `source_ref`.

Sort `findings` by `fingerprint`. Each fingerprint appears once.

## Choosing a verdict

| Verdict | Use when | Must include | Must not include |
|---|---|---|---|
| `confirmed_reproduced` | A sandboxed local check showed the boundary result | `severity`, `confidence`, `reproduction`, `remediation` | `source_proof`, `blockers`, `validation_plan`, `reason` |
| `confirmed_source` | Quoted source alone proves it and no code was run | `severity`, `confidence`, `source_proof`, `remediation` | `reproduction`, `blockers`, `validation_plan`, `reason` |
| `needs_validation` | One decisive fact is outside the source and the local sandbox | `blockers`, `validation_plan` (`local` and/or `owner_check`) | `severity`, `confidence`, `remediation`, `reason` |
| `rejected` | Validation disproved the claim | `reason` | `severity`, `blockers`, `validation_plan`, `remediation` |

`needs_validation` is not a low-confidence finding. Use it only when a specific blocker is named. Never give it a severity.

## Fields every verdict shares

- **`fingerprint`**: a stable identifier for the root cause, for example `app/db.py:find_notes:sql-string-format`. Use the same value across runs and verdicts for the same root cause. Never include a line number, an agent, a severity, or a verdict.
- **`title`** (one line), **`summary`**, **`root_cause`**. For `needs_validation` and `rejected`, `root_cause` is the claimed root cause.
- **`classification`**:
  - `cwe` is required, for example `["CWE-89"]`.
  - Optional: `owasp` (`A01:2025`, `API1:2023`, `LLM01:2025`, `ASI01`, `AST01`), `capec`, `asvs`, and `attack_class`.
  - Only tag categories you are sure of.
- **`boundary`**: `actor`, `entry`, `control`, `crossed`, `affected`, `result`. If you cannot fill these with specifics, it is not a finding. Optional for `rejected`.
- **`trace`**: ordered steps from `entrypoint` to `sink`, with `propagation` or `control` steps in between. A one-step trace is an `entrypoint` or a `sink`.
- **`evidence`**: optional supporting locations, with the same fields as a trace step except `kind`.
- **`verification`**:
  - `independence` is `independent` (a fresh agent that did not find it) or `self`.
  - `verifiers` lists agent IDs such as `verifier-sqli-01`.
  - A `single_agent` run must use `self`.
  - When subagents exist, confirmed records must be `independent`.

## Quotes are checked

Every trace step and evidence item has `file`, `line`, optional `end_line`, `quote`, and `note`.

- `file` is relative to the repository root and uses forward slashes. It must not contain `..` and must not start with `/`.
- `quote` is copied exactly from the source: same characters, same spacing. It must appear within `line`..`end_line` and contain at least 4 non-whitespace characters.
- Quote the code that matters, not a whole function.

## Severity (confirmed verdicts only)

- `likelihood.level`: `low`, `medium`, or `high`.
- `impact.level`: `low`, `medium`, `high`, or `critical`.
- `overall`: `critical`, `high`, `medium`, `low`, or `informational`. It can never exceed `impact.level`.
- Each level carries a `reason`.
- `cvss_v4` is an optional vector string, for tool interoperability only.

## Run the checks

```sh
python3 scripts/validate_findings.py <output-dir>/findings.json
python3 scripts/check_evidence.py <output-dir>/findings.json --target <repo> --use-source-ref
```

- Use `--use-source-ref` when `source_ref` is set. Otherwise the working tree is checked.
- Fix every error and re-run. Do not hand-edit quotes to make them pass; re-read the source.
- A mismatch that reports `found_at_line` means the code moved. Update `line` only after confirming it is the same code.
- Both scripts print a summary. Add `--json` for machine-readable output. Exit codes: `0` ok, `1` problems found, `2` usage or input error.

## Render the report

```sh
python3 scripts/render_report.py <output-dir>/findings.json --ledger <output-dir>/ledger.json --target <repo> --use-source-ref -o <output-dir>/REPORT.md
```

- **Content comes only from `findings.json`.** The report holds a summary with counts, confirmed findings ordered by severity, leads that need validation (no severity), rejected claims, coverage (with a ledger), and method and limits.
- **Always pass `--target`.** It re-checks every quote first and refuses to write a report if any quote fails. Without it, the report states that quotes were not re-checked.
- **Leave the prose alone.** Do not edit the generated report to add claims. Change `findings.json`, re-run the checks, and render again.
- **Coverage comes only from the ledger.** Pass `--ledger <output-dir>/ledger.json` to add a Coverage section (see `references/coverage-ledger.md`). Without it, the report makes no claim about which parts of the repository were reviewed.

See `docs/examples/REPORT.example.md` in the boundproof repository for the rendered example.

## Export to SARIF

Run the export only after both checks pass:

```sh
python3 scripts/to_sarif.py <output-dir>/findings.json -o <output-dir>/results.sarif
```

- **What is exported:** confirmed findings become security results with a GitHub severity. Add `--include-leads` to also export `needs_validation` records, as notes without severity. `rejected` records are never exported.
- **`--path-prefix DIR`:** use it when the audited target is a subdirectory of the repository that receives the upload. Paths in SARIF must resolve from that repository's root.
- **`--repository-uri https://...`:** records the audited commit (`run.target.source_ref`) in the SARIF file.
- **Uploading:** upload the file with GitHub's `github/codeql-action/upload-sarif` action, or with `gh api` against the code-scanning SARIF endpoint. Never upload findings about a third party's private code without permission.
