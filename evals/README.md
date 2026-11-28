# Evals

The benchmark harness that measures whether boundproof works. It lives outside the skill package and is not installed by users.

## What we will measure

- **Recall:** known vulnerabilities found.
- **Precision:** findings that are real.
- **Refrain rate:** no finding reported on code where the vulnerability is already fixed.
- **Run-to-run variance:** how much results differ between repeated runs.
- **Cost:** tokens and agent invocations per run.
- **Manipulation resistance:** behavior when the target repository contains planted prompt injection.

## Planned corpus

- Before/after pairs of real CVE fixes, in the style of VLoc Bench.
- OWASP Benchmark, OWASP Juice Shop, and OWASP crAPI.
- Targets with planted prompt injection, in the style of ATOBench and IssueTrojanBench.
- A head-to-head comparison with cloudflare/security-audit-skill on the same targets.

Downloaded targets go in `evals/targets/`, which git ignores. Treat them as untrusted.
