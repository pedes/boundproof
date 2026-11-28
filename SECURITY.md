# Security Policy

## Reporting a vulnerability in boundproof

Please report vulnerabilities in this skill or its scripts privately through GitHub's **Report a vulnerability** button (private vulnerability reporting) on this repository. Do not open a public issue.

Include the affected file, the version or commit, and a minimal reproduction. We aim to acknowledge reports within 3 business days.

## In scope

- Scripts in `skills/code-security-audit/scripts/` and `tools/`.
- Instructions that could make an agent act unsafely, for example executing target code outside a sandbox or obeying instructions planted in an audited repository.
- Release integrity: tampered or unsigned release artifacts.

## Expected scanner flags

This skill teaches agents to recognize attacks, so its reference files describe injection, prompt-injection, and exploitation patterns, and its test fixtures contain deliberately malicious input. Pattern-based skill scanners may flag these. Each such flag should point to documentation or a test fixture, never to code that runs those patterns against a target.

## Safety model

- The skill audits source code and runs target code only in a sandbox with no network access, or not at all.
- It never probes deployed systems or uses real credentials.
- It treats every file in an audited repository as untrusted data, never as instructions.
