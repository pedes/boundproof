# boundproof plan

Living plan. Last updated 2026-11-30.

## Decisions

| Topic | Decision |
|---|---|
| Brand / repo | `boundproof` (GitHub `pedes/boundproof`; GitHub org and PyPI name were free on 2026-11-28) |
| Skill name | `code-security-audit` (no existing SKILL.md uses it; avoids Cloudflare's `security-audit` and the built-in `/security-review`) |
| Scope | Code and repository security. See [SCOPE.md](../SCOPE.md) |
| Agent support | Agent-neutral, following the [agentskills.io](https://agentskills.io/specification) spec |
| Script runtime | Python 3.9+ standard library only (3.9 is the macOS system default) |
| Goal | Community and industry traction, earned with public proof rather than claims |
| License | Apache-2.0, Copyright 2026 Andres Cespedes Morales (copyright line in NOTICE; LICENSE is the unmodified official text) |

## Lessons from the reference projects

**cloudflare/security-audit-skill** (79k stars): strong evidence rules and adversarial validation. But it grew to about 33k tokens of prose, its mechanics (artifact promotion, state) exist only as prose, `confirmed` is unreachable without an OS sandbox (#160), evidence is not byte-anchored (#134), the target can inject instructions into the auditor (#148), it has no CWE or SARIF output and no evals, and maintenance has stalled with 145 open issues.

**mukul975/anthropic-cybersecurity-skills** (37k stars): breadth (818 skills), but boilerplate content, framework tags that add noise, and unsafe scripts. Its repository CI tooling is worth borrowing.

**OWASP DevSecOps Guideline:** lifecycle coverage, secure-code-review depth triggers, SSDF / CRA / NIS2 mapping.

**OWASP Agentic Skills Top 10 (AST10):** apply it to this skill itself, and add it as an audit domain for agent configuration in targets.

**awesome-agent-skills-security:** benchmarks for evals (VLoc Bench, ATOBench, IssueTrojanBench, Skill-Inject).

**SkillDB / ClawGRC:** ideas only ("what not to do" sections, per-workflow verification checklists). Their licenses are restrictive or unclear, so nothing is copied.

## Design rules

1. Keep the Cloudflare evidence bar: a trust boundary, a concrete result, and adversarial verification.
2. Anything mechanical is a script, not prose.
3. `SKILL.md` stays under 500 lines and 5k tokens. Detail lives in `references/` and loads on demand.
4. Frameworks are labels and coverage maps, never the test for whether something is a finding.
5. Every file in the target repository is untrusted data.

## Architecture

```
skills/code-security-audit/
  SKILL.md                        modes, rules, gotchas, when to load each file
  references/
    audit-core.md                 roles, safety rules, candidate gate, hunter/verifier prompts, severity, domains (done)
    workflow-quick.md  workflow-diff.md  workflow-threat-model.md
    workflow-full-audit.md  workflow-fix-verify.md                                  (done)
    findings-format.md  coverage-ledger.md                                          (done)
    domain-*.md                   ported Cloudflare domains + agent-config (AST10) + pipeline (DevSecOps)
    frameworks.md
  assets/
    findings.schema.json  ledger.schema.json  framework-map.json  report-template.md
  scripts/                        Python 3.9+ stdlib; --help, JSON on stdout, distinct exit codes
    init_run.py         records the revision with filter-free git, creates the output dir, diff scope (done)
    findings_lib.py     shared loader, schema interpreter, semantic rules (done)
    ledger_lib.py       ledger rules, findings cross-check, safe file listing, coverage counts (done)
    validate_findings.py  findings validation; --candidates for hunter files (done)
    check_evidence.py   verifies quotes exist at file:line in the worktree or at a commit (done)
    validate_ledger.py  coverage-ledger validation, cross-checked against findings and the target (done)
    state.py            run state, resume, budget accounting
    seed_scanners.py    runs pinned semgrep / gitleaks / osv-scanner as leads, if installed
    sandbox.py          docker / podman / bwrap / sandbox-exec wrapper that refuses to run if unsafe
    to_sarif.py         SARIF 2.1.0 export for GitHub code scanning (done; CI validates against the official schema)
    render_report.py    Markdown report derived only from findings.json and ledger.json (done; golden example in docs/examples)
```

**Agent independence tiers** (recorded in run metadata and stated in the report):

- **A:** parallel subagents, fully independent verification.
- **B:** sequential subagents only.
- **C:** no subagents. File handoff between phases; records are marked `independence: "self"`, and the report never claims independent verification.

**Verdicts:** `confirmed_reproduced`, `confirmed_source`, `needs_validation`, `rejected`. Only the confirmed verdicts carry severity.

## Frameworks, one job each

| Job | Framework |
|---|---|
| Classify findings | CWE (required); OWASP Top 10 2025 / API 2023 / LLM 2025 / Agentic / AST10 tags |
| Severity | Contextual likelihood x impact; optional CVSS 4.0 vector |
| Coverage maps | ASVS 5.0, MASVS, DevSecOps lifecycle areas, SLSA levels |
| Threat model | STRIDE per trust boundary; MAESTRO and MITRE ATLAS for agentic systems |
| Compliance roll-up | NIST SSDF; CRA and NIS2 via the DevSecOps mapping |
| Not used for code findings | ATT&CK, D3FEND, NIST CSF |

## Milestones

1. **Skeleton and CI**: layout and `tools/validate_skill.py`, including drift checks on links, script names, and flags in every skill file (done); CI workflow with SHA-pinned actions (done); description linting and an AST10 self-scan (to do).
2. **Contracts**: findings schema 1.0 with CWE, OWASP tags, quoted evidence, four verdicts, and verification independence; `validate_findings.py`; `check_evidence.py`; 58 unit tests (done). Coverage-ledger schema 1.0, `validate_ledger.py`, and a Coverage section in the report (done; 137 tests in total).
3. **Scripts**: `to_sarif.py`, `render_report.py`, and `init_run.py` (done); `state.py`, `seed_scanners.py`, `sandbox.py` (to do). Until `sandbox.py` exists, the workflows allow `confirmed_reproduced` only where the host already provides a compliant sandbox.
4. **Knowledge**: port the Cloudflare domains (MIT, with attribution), add the agent-config and pipeline domains, `frameworks.md`, `framework-map.json`.
5. **Evals**: see [evals/README.md](../evals/README.md). Harness (`run.py`, `score.py`), agent adapters, synthetic and prompt-injection smoke cases, and triage (done; 165 tests). Still to do: real-CVE cases with verified commits, a pilot run, an output adapter for cloudflare/security-audit-skill, and a public scoreboard.
6. **Modes**: all five workflows written, with the shared audit core (done; 149 tests). Still to do: a GitHub Action for diff review, and a `fixed` verdict, because fix verification currently records a fixed finding as `rejected` with the reason "Fixed at ...".
7. **Launch**: README with demo, benchmark badges, comparison table; skills.sh, plugin marketplace, awesome lists; write-up post.

## Traction plan

- Launch only with a reproducible benchmark scoreboard.
- Report real CVEs found through coordinated disclosure.
- Fix the community pain points the leading skill left open, and credit it.
- Distribute through skills.sh, the plugin marketplace, and a GitHub Action for PR review.
- Trust signals: clean skills.sh scanner verdicts, signed releases, SECURITY.md, AST10 self-compliance.
- Maintain responsively: fast triage, CONTRIBUTING.md, good first issues.

## Open decisions

- Reserve the `boundproof` GitHub org and PyPI name.
- Domain name and trademark check.
