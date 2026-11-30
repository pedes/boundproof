# Full audit

A complete, coverage-led audit of a repository. Use it only when the user explicitly asks for a full, comprehensive, or end-to-end audit or pen test of a codebase. No single run finds everything; this mode makes what was and was not covered explicit.

Read [audit-core.md](audit-core.md) first.

## Profiles and budget

| Profile | Use for | Difference |
|---|---|---|
| `standard` (default) | Most repositories | Hunting waves continue until a coverage critic finds no gap |
| `deep` | High-stakes or large targets | Two consecutive clean critic passes are needed, and every confirmed high or critical finding gets a second independent verifier |

Profiles change how much is covered, never the evidence bar.

If the user sets a budget, count it in agent invocations: hunters, verifiers, and critics. Before each hunting wave, reserve one verifier for each expected candidate (at least 30% of the remaining budget) plus one critic. Do not spend those reserves on hunters. When the budget cannot fund another wave, mark the unassigned areas `skipped` with the reason "budget exhausted" and close the run.

## Steps

1. **Start the run.**

   ```sh
   python3 scripts/init_run.py --target <repo> --mode full-audit --profile <standard|deep> --capability <capability>
   ```

2. **Read prior runs** if the user names a previous output directory, or one exists under `~/boundproof-audits/<name>/`.
   - Reuse fingerprints for the same root causes.
   - A prior **confirmed** finding is re-verified against the current code, never copied forward.
   - A prior **rejected** claim is not re-hunted unless its code changed.
   - A prior **needs_validation** lead is current work.
   - Prior coverage only sets priorities: an area reviewed last time is still reviewed again or left unrecorded, never marked reviewed by inheritance.

3. **Reconnaissance.** Answer four questions, using one research subagent per question where the host allows. Recon agents read only; they do not hunt.
   - **Product and stack:** what the software does, its languages, frameworks, build system, and deployment models as visible in the repository, its subsystems, and its test commands. Do not run the test commands.
   - **Actors and controls:** each lower-trust actor and what it may do, and where authentication, authorization, tenant isolation, and privilege changes are decided (`file:line`).
   - **Entry points and sinks:** every place input enters, for each of HTTP, RPC, messages, files, CLI, environment, CI triggers, plugins, and agent tools, and the security-relevant sinks it reaches.
   - **Execution and deployment facts:** whether an OS sandbox that meets the safety rules is available here, which controls depend on deployment facts the source does not show, and which commands would touch the network or shared state. Those commands are prohibited.

   Write `<out>/architecture.md` from the answers. It has a short system summary, an actors-and-boundaries table, the entry-point inventory, and an **Assignments** table.

4. **Plan assignments.** One assignment is one hunter's work: a set of paths, a few related domains, and the entry points to start from.
   - Every entry point in the inventory belongs to at least one assignment.
   - Every in-scope directory belongs to at least one assignment, or is listed as `out_of_scope` with a reason. Typical out-of-scope code is vendored, generated, test-fixture, or documentation-only.
   - Order assignments by exposure to the least-trusted actor, then by the impact of the sinks they reach.

5. **Hunting waves.** Send hunters with the audit-core hunter prompt, in parallel where the host allows. After each wave:
   - read each hunter's one-line summary;
   - make sure its candidate and ledger files exist and pass their checks; if a file is missing or invalid, re-assign that work to a fresh hunter;
   - when a confirmed high or critical candidate reveals a root cause that probably repeats, add an assignment to search the other areas for variants.

6. **Coverage critic.** After each wave, send a fresh agent that receives `architecture.md`, the merged ledger fragments, and the list of candidate fingerprints. Ask it to return JSON only:

   ```json
   {"missing": [{"paths": ["..."], "domains": ["..."], "reason": "source-backed gap"}],
    "redo": [{"agent_id": "...", "reason": "assignment closed without evidence"}]}
   ```

   It looks for entry points nobody traced, domains the architecture makes relevant but no assignment covered, sibling paths to a confirmed sink, and ledger areas marked `reviewed` with too little evidence. Turn each accepted `missing` item into a new assignment, and each accepted `redo` item into a fresh hunter. Repeat waves until the critic returns nothing (twice in a row for `deep`), or the budget stops you.

7. **Verify** every candidate with a fresh verifier, using the audit-core verifier prompt. Verify in fingerprint order, so a budget stop leaves a predictable remainder. For `deep`, send each confirmed high or critical finding to a second verifier, and record both verifier IDs. If the two disagree, read both arguments against the cited source. When one argument is wrong on the source, the other verdict stands. When the dispute rests on a fact the source cannot settle, the record becomes `needs_validation` with that fact as the blocker. Never settle it by picking the more convenient verdict.

8. **Close the run** as described in audit-core.md. Name `architecture.md` next to `REPORT.md` when you tell the user.

## Never

- Stop silently in the middle of a phase. If you must stop, mark the remaining areas `skipped` with the reason, close the run, and say what remains.
- Claim complete coverage. The report states coverage from the ledger only.
- Let hunters or verifiers write `findings.json` or `ledger.json` directly.
