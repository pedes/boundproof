# Threat model

Map a repository's actors, assets, and trust boundaries, check each boundary against STRIDE, and turn every source-proven gap into a verified finding. Use it when the user asks for a threat model or a design-level security review.

Read [audit-core.md](audit-core.md) first.

## Steps

1. **Start the run.**

   ```sh
   python3 scripts/init_run.py --target <repo> --mode threat-model --capability <capability>
   ```

2. **Map the system from source.** Every claim about a control needs a `file:line` reference. Use subagents for this step where the host allows, with one agent per question:
   - what the software does, who uses and operates it, and how it is deployed, as far as the repository shows;
   - the actors and their trust levels: anonymous users, signed-in users, tenants, administrators, other services, CI, plugins, and AI agents and their tools;
   - the assets: data, credentials, money, compute, and the integrity of code and releases;
   - every place data crosses from a lower-trust actor to a higher-trust component, and the control at that crossing.

3. **Write `<out>/threat-model.md`** with exactly these sections:
   - **System:** one paragraph.
   - **Actors:** a table with columns Actor, Trust level, and How they reach the system.
   - **Assets:** a table with columns Asset, Where it lives (`file:line`), and Who may read or change it.
   - **Trust boundaries:** a table with columns ID (`TB1`, `TB2`, ...), From, To, What crosses, Control (`file:line`), and Source-visible (yes, or the deployment fact it depends on).
   - **STRIDE by boundary:** for each boundary, the categories that apply out of spoofing, tampering, repudiation, information disclosure, denial of service, and elevation of privilege. For each, give the control that addresses it with `file:line`, or "gap".
   - **Questions for owners:** facts the repository cannot answer, such as the proxy configuration, network policy, or identity-provider settings. Write each one as a specific question.

   This document records design facts. It holds no severity and no findings.

4. **Turn gaps into candidates.** For each "gap" whose threat a lower-trust actor can reach, write a candidate and apply the candidate gate. Hunt it with the hunter prompt, assigning the boundary's files and the matching domains. A gap that fails the gate stays in the threat model only. If it depends on an unanswered owner question, it becomes a `needs_validation` candidate with that question as its blocker.

5. **Verify** every candidate as described in audit-core.md.

6. **Ledger.** Record the files you read to map each boundary as `partial`, with the domains you checked and the reason "mapped for the threat model; not hunted in depth". Use `reviewed` only for areas a hunter covered fully.

7. **Close the run** as described in audit-core.md. Name `threat-model.md` next to `REPORT.md` when you tell the user.

## STRIDE prompts per boundary

- **Spoofing:** can the caller claim another identity? Check unsigned tokens, trusted headers, and missing peer authentication.
- **Tampering:** can the caller change data or state it should not? Check mass assignment, unsigned state, and missing integrity checks.
- **Repudiation:** do security-relevant actions leave an attributable record? Report this only when the lack of a record crosses a boundary.
- **Information disclosure:** can the caller read beyond their scope? Check responses, errors, logs, caches, and timing.
- **Denial of service:** can the caller trigger unbounded work or block other users?
- **Elevation of privilege:** can the caller reach an action reserved for a higher trust level?

For AI agents and tool use, also ask whether untrusted content can reach instructions or tool arguments, and whether a tool's authority exceeds what the user granted. OWASP AST10 and MITRE ATLAS name these patterns.
