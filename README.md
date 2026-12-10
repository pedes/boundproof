# 🛡️ boundproof

**Security audits that prove it.** An agent-neutral skill that turns any coding agent into an evidence-first security auditor for code repositories.

[![CI](https://github.com/pedes/boundproof/actions/workflows/ci.yml/badge.svg)](https://github.com/pedes/boundproof/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)
![Status: alpha](https://img.shields.io/badge/status-alpha-orange.svg)

> **Status: alpha.** The five audit modes and their checks work end to end, but they have not been benchmarked yet. Treat results as a reviewer's input, never as proof that a repository is safe. See [docs/PLAN.md](docs/PLAN.md) for the roadmap.

## Why boundproof

Most AI security reviews produce long lists of "possible issues" that nobody can trust. boundproof reports a vulnerability only when it can **prove** that something crosses a **trust boundary**: a lower-trust actor reaches an effect they should not have.

Every finding:

- **names the boundary**: who the attacker is, what they control, which control should stop them, and what they get;
- **quotes its evidence**: the exact source text, checked byte-for-byte by a script rather than cited by line number;
- **is re-verified** by an agent that did not find it;
- **maps to CWE and OWASP** categories;
- **exports** as JSON, SARIF (for GitHub code scanning), and Markdown.

A missing best practice is not a finding.

## What it audits

Application code, APIs, CLI tools and libraries, CI/CD workflows, dependencies and supply chain, infrastructure-as-code, and agent configuration (`AGENTS.md`, MCP configs, skills).

It is **not** for testing live systems, incident response, forensics, malware analysis, or SOC work. See [SCOPE.md](SCOPE.md).

## Audit modes

| Mode | Use it to |
|---|---|
| Quick | Triage a repository fast and find the highest-risk areas |
| Full audit | Cover a whole repository, tracked in a coverage ledger |
| Diff | Review a pull request or diff for vulnerabilities |
| Threat model | Map actors, assets, and trust boundaries |
| Fix verify | Check that a security fix actually closes the hole |

## Install

```bash
npx skills add pedes/boundproof --skill code-security-audit
```

Or copy `skills/code-security-audit/` into your agent's skills directory (for example `~/.claude/skills/`). It follows the [agentskills.io](https://agentskills.io/specification) format, so any compatible agent can load it.

Install it at **user level**, not inside the repository you audit. A target repository is untrusted input, and boundproof treats every file in it as data, never as instructions.

## Usage

Ask your agent in plain language:

```text
Security-audit this repository with code-security-audit.
Review this pull request for vulnerabilities.
Threat-model this repo, focusing on the MCP server.
Verify that the fix in commit abc123 closes the injection.
```

## Sample report

See [docs/examples/REPORT.example.md](docs/examples/REPORT.example.md). It is rendered from [the example findings](skills/code-security-audit/assets/findings.example.json), with every quote re-checked against the sample code.

## Requirements

- **Python 3.9+**. The helper scripts use only the standard library, so there is nothing to install.
- Optional: `git`, `semgrep`, `gitleaks`, `osv-scanner`, and Docker or Podman for sandboxed reproduction.

## Repository layout

```text
skills/code-security-audit/   # the skill (agentskills.io format)
  SKILL.md
  references/                 # workflows and domain knowledge, loaded on demand
  scripts/                    # Python helpers (validate, check evidence, render, SARIF)
  assets/                     # schemas and report templates
tools/                        # repository tooling (validators, CI helpers)
evals/                        # benchmark harness (not shipped with the skill)
docs/                         # plan and design notes
```

## Development

```bash
python3 tools/validate_skill.py              # check the skill against the agentskills.io spec
python3 -m unittest discover -s tests -v     # run the test suite

# Validate a findings document and verify its quoted evidence against a repository
python3 skills/code-security-audit/scripts/validate_findings.py findings.json
python3 skills/code-security-audit/scripts/check_evidence.py findings.json --target /path/to/repo

# Render the Markdown report (re-checks every quote first)
python3 skills/code-security-audit/scripts/render_report.py findings.json --target /path/to/repo -o REPORT.md

# Export confirmed findings as SARIF 2.1.0 for GitHub code scanning
python3 skills/code-security-audit/scripts/to_sarif.py findings.json -o results.sarif
```

`tests/fixtures/target/` contains deliberately vulnerable sample code used by the tests. It is never executed. Pattern-based skill scanners may flag it, along with the attack descriptions in the reference files; see [SECURITY.md](SECURITY.md).

## Security

Report vulnerabilities in boundproof privately through GitHub's **Report a vulnerability** button. See [SECURITY.md](SECURITY.md).

## Credits

boundproof builds on ideas from [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill) (MIT) and the OWASP community. See [NOTICE](NOTICE).

## License

Copyright 2026 Andres Cespedes Morales. Licensed under the [Apache License 2.0](LICENSE).
