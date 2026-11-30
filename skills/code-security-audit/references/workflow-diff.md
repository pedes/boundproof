# Diff review

Review a change (a pull request, a branch, or a commit range) for vulnerabilities it introduces or makes reachable. The scope is the change and the code it touches; the rest of the repository is not covered, and the report says so.

Read [audit-core.md](audit-core.md) first.

## Steps

1. **Check out the head of the change** in the target, then start the run against the base:

   ```sh
   python3 scripts/init_run.py --target <repo> --mode diff --base <base-branch-or-commit> --capability <capability>
   ```

   `<out>/diff-scope.json` lists every changed path with its status (`added`, `modified`, `deleted`, `renamed`, `copied`), relative to the target. Do not run `git diff` yourself: the script disables the diff drivers and filters a target can configure.

2. **Read the change in full.** For each changed file, compare it with the base. Read the base version with `git --no-pager -C <repo> cat-file blob <base-sha>:./<path>`, where `<base-sha>` is `base` in `diff-scope.json`. `cat-file blob` never runs the diff drivers, textconv, or filters that a target can configure; avoid `git show` and `git diff` on the target. Classify what each change does to security:
   - a new or changed **entry point**: a route, handler, CLI flag, message type, or workflow trigger;
   - a new or changed **control**: an authorization check, validation, escaping, a rate limit, or a permission;
   - a new or changed **sink**: a query, shell call, file path, fetch, deserialization, template, or crypto call;
   - a **removed** control or test;
   - a change to dependencies, CI workflows, infrastructure as code, or agent configuration.

   Changes that touch none of these need no further work. Record them as `reviewed` in the ledger, with the domains you checked.

3. **Trace beyond the diff where it matters.** A changed sink needs its callers, and a changed control needs every path that relies on it. Read those files only as far as the trace requires. Record them as `partial`, with the reason "read only to trace changed code".

4. **Hunt and verify** using the audit-core prompts. For a large change, split it by subsystem with one hunter per subsystem; a small change needs one hunter.
   - Report issues that the change introduces or makes reachable.
   - A pre-existing issue that you happened to see is reportable only if it passes the gate and is verified. Start its `summary` with "Pre-existing:".

5. **Ledger.**
   - Deleted files no longer exist at head, so they cannot be ledger areas; deleted code is reviewed as part of its callers.
   - Do not record unchanged files you did not read. The report lists them as not in the ledger, which is accurate.

6. **Close the run** as described in audit-core.md. For a GitHub pull request, offer the SARIF export: `to_sarif.py` with `--path-prefix` when the target is a subdirectory of the repository that receives the upload.

## What a diff review cannot say

It cannot say the repository is safe, or that a vulnerability elsewhere is not reachable through the new code by a path no one traced. State the base and head commits when you report, and recommend a full audit for changes to authentication, authorization, or tenancy logic.
