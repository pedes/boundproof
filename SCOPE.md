# Scope

boundproof audits the security of **code repositories**. This file decides what belongs here before anyone writes it.

## In scope

- **Application code:** web apps, APIs, services, CLI tools, libraries, daemons, native code, client-side code.
- **Repository and pipeline:** CI/CD workflows, build and release scripts, secrets in source, pre-commit and repository settings visible in source.
- **Dependencies and supply chain:** lockfiles, dependency resolution, SBOM, signing and provenance (SLSA).
- **Infrastructure as code** in the repository: Terraform, Kubernetes manifests, Dockerfiles, serverless configuration.
- **Agent configuration in the target:** AGENTS.md and similar instruction files, MCP configs, skills, hooks, and LLM or agent code (OWASP AST10, OWASP LLM Top 10).

## Out of scope

- Testing live, deployed, or shared systems. Validation stays at source review plus sandboxed local checks.
- Incident response, forensics, malware analysis, threat hunting, and SOC work.
- Network or cloud-account audits that need live credentials.
- Generic compliance checklists with no code-level finding.

Work that is out of scope belongs in a separate skill or repository.

## What counts as a finding

A finding names the lower-trust actor, the accepted input or action, the control that should stop it, the boundary crossed, and the concrete result, with quoted source evidence. A missing best practice with no reachable boundary violation is a hardening note, not a finding.
