# Quick review

A bounded first look at the riskiest parts of a repository. Use it when the user asks for a quick check, a first pass, or a review of a small repository. It is a partial pass, and the report says so.

Read [audit-core.md](audit-core.md) first.

## Steps

1. **Start the run.**

   ```sh
   python3 scripts/init_run.py --target <repo> --mode quick --capability <capability>
   ```

   Use the printed `output_dir` as `<out>` from here on.

2. **Map in one pass, at most about 15 minutes of reading.** Find:
   - what the software is and who uses it;
   - the entry points: HTTP routes, RPC handlers, CLI parsing, file and archive input, message consumers, and webhooks;
   - where authentication and authorization are decided;
   - the dangerous sinks: queries, shell, file paths, outbound fetches, deserialization, templates, and crypto;
   - CI workflows that untrusted triggers can start (`pull_request_target`, `issue_comment`, `workflow_run`);
   - agent configuration: AGENTS.md, MCP configs, skills, and hooks.

   Do not write an architecture document. Keep the map in your working notes.

3. **Pick at most five areas.** Rank them by exposure to a lower-trust actor multiplied by the impact of the sink, and choose the top five. Assign each area only the domains its code can actually reach. Good first picks:
   - a request handler that reaches a query or file path;
   - the authorization check behind a write or delete;
   - a workflow that runs on untrusted pull requests;
   - an outbound fetch with a user-supplied URL.

4. **Hunt.**
   - With subagents, send one hunter per area using the hunter prompt, in parallel where the host allows.
   - Without subagents, hunt each area yourself and write the same candidate and ledger files under your own agent ID.

5. **Verify.**
   - With subagents, every candidate gets one fresh verifier.
   - Without subagents, do the separate self-verification pass described in audit-core.md.

   Never skip verification to save time. Leave out a candidate rather than report it unverified.

6. **Close the run** as described in audit-core.md. In the merged ledger, record the areas you read. Leave everything else unrecorded, because the report lists unrecorded files as not read. Mark only vendored, generated, or third-party code `out_of_scope`.

## Limits to tell the user

A quick review checks a few areas for a few domains. If it finds nothing, that does not mean the repository is safe. Offer a full audit when the quick review shows a large attack surface, or when it finds a confirmed high or critical issue whose root cause probably repeats elsewhere.
