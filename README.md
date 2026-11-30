# boundproof

**Security audits that prove it.** An agent-neutral skill that turns any coding agent into an evidence-first security auditor for code repositories.

> **Status: alpha.** The five audit modes and their checks work end to end, but they have not been benchmarked yet. Do not rely on a clean result. See [docs/PLAN.md](docs/PLAN.md) for the roadmap.

## What it will do

boundproof reports a vulnerability only when it can **prove** that something crosses a **trust boundary**: a lower-trust actor reaches an effect they should not have. Every finding:

- quotes the exact source it relies on, checked by a script and not just cited by line number;
- is independently re-verified by an agent that did not find it;
- maps to CWE and OWASP categories;
- exports as JSON, SARIF (for GitHub code scanning), and Markdown.

It covers application code, APIs, CI/CD workflows, dependencies and supply chain, infrastructure-as-code, and agent configuration (AGENTS.md, MCP configs, skills).

**See a sample report:** [docs/examples/REPORT.example.md](docs/examples/REPORT.example.md). It is rendered from [the example findings](skills/code-security-audit/assets/findings.example.json), with every quote re-checked against the sample code.

## Layout

```
skills/code-security-audit/   # the skill (agentskills.io format)
  SKILL.md
  references/                 # workflows and domain knowledge, loaded on demand
  scripts/                    # Python 3.9+ standard-library helpers
  assets/                     # schemas and report templates
tools/                        # repository tooling (validators, CI helpers)
evals/                        # benchmark harness (not shipped with the skill)
docs/                         # plan and design notes
```

## Install (once released)

```bash
npx skills add pedes/boundproof --skill code-security-audit
```

Install it at user level, not inside the repository you audit. A target repository is untrusted input.

## Development

Everything uses the Python 3.9+ standard library; there is nothing to install.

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

`tests/fixtures/target/` contains deliberately vulnerable sample code used by the tests. It is never executed.

## Credits

boundproof builds on ideas from [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill) (MIT) and the OWASP community. See [NOTICE](NOTICE).

## License

Copyright 2026 Andres Cespedes Morales. Licensed under the [Apache License 2.0](LICENSE).
