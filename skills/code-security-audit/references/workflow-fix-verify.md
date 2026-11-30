# Fix verification

Check whether a change fixes a known finding, and whether the fix can be bypassed. The input is a prior `findings.json` with the fingerprints to check, and the target checked out at the fixed revision.

Read [audit-core.md](audit-core.md) first.

## Steps

1. **Start the run** at the fixed revision:

   ```sh
   python3 scripts/init_run.py --target <repo> --mode fix-verify --capability <capability>
   ```

2. **Load the original records.** For each fingerprint, read its `boundary`, `trace`, `root_cause`, and `remediation.invariant` from the prior `findings.json`. Then check whether the old evidence still matches the code:

   ```sh
   python3 scripts/check_evidence.py <prior>/findings.json --target <repo>
   ```

   Mismatches are expected where the code changed. They show which steps of each trace the fix touched.

3. **Judge the fix against the invariant, not the patch.** For each finding, check four things:
   - **Placement:** is the new check at the last trusted decision point before the sink, or can a path reach the sink without passing it?
   - **Siblings:** do other entry points reach the same sink or action, such as batch, legacy, admin, retry, or error paths? Search for every caller of the sink.
   - **Equivalence:** does the check hold for every input form the old trace accepted? Consider encodings, case, Unicode normalization, arrays where scalars are expected, empty and null values, and alternate content types.
   - **Regression test:** is there a test that would fail on the old code? Read it. Run it only inside a sandbox that meets the audit-core safety rules.

4. **Hunt for bypasses.** Use one hunter per finding, assigned the files of the original trace, the fix, and all callers of the sink. Give it the original record and the fix's location, so it can attack that specific fix.

5. **Decide each fingerprint**, and verify every decision with a fresh verifier as described in audit-core.md:

   | Outcome | Record |
   |---|---|
   | Still exploitable on the original path | Same fingerprint, a confirmed verdict, and a trace quoting the current code |
   | Fixed | Same fingerprint, `rejected`. Start `reason` with "Fixed at <short commit>:" and name the check that now enforces the invariant, with its location |
   | Fixed, but a variant bypasses it | The original as `rejected` ("Fixed at ..."), plus a new fingerprint for the bypass, confirmed |
   | Depends on a fact outside the source | Same fingerprint, `needs_validation`, with that fact as the blocker |

6. **Ledger.** Record the trace files, the fix files, and every sink caller you read as `reviewed`, with the original finding's domains.

7. **Close the run** as described in audit-core.md. Tell the user the outcome for each fingerprint.
