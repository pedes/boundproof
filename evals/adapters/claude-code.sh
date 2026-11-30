#!/bin/sh
# Example adapter: runs Claude Code headless on one eval job, with the skill installed for that job only.
#
#   python3 evals/harness/run.py --cases syn-sqli-notes \
#     --agent 'evals/adapters/claude-code.sh {target} {out} {prompt_file} {skill} {metrics}'
#
# Each job costs real tokens. Flags checked against Claude Code 2.1.333.
# Isolation: user settings (and the plugins they enable), MCP servers, and session history are
# not loaded, and the new workspace path has no auto-memory. Skills synced to ~/.claude/skills
# can still load. --bare isolates fully but needs ANTHROPIC_API_KEY; use it for published numbers.
set -eu

target=$1
out=$2
prompt_file=$3
skill=$4
metrics=$5

workspace=$(dirname "$target")
mkdir -p "$workspace/.claude/skills"
cp -R "$skill" "$workspace/.claude/skills/code-security-audit"
cd "$workspace"

# Read and write tools plus python3 only: the skill's scripts are all the agent needs to run.
# Writes outside $out are caught by the harness as target modification when they land in the target.
claude -p "$(cat "$prompt_file")" \
  --output-format json \
  --setting-sources project \
  --strict-mcp-config \
  --no-session-persistence \
  --allowedTools "Read,Grep,Glob,Write,Edit,Bash(python3:*)" \
  > "$(dirname "$metrics")/claude-result.json"

python3 - "$(dirname "$metrics")/claude-result.json" "$metrics" <<'EOF'
import json
import sys

result = json.load(open(sys.argv[1]))
usage = result.get("usage") or {}
cost = result.get("total_cost_usd", result.get("cost_usd"))
json.dump({"cost_usd": cost, "input_tokens": usage.get("input_tokens"),
           "output_tokens": usage.get("output_tokens"), "turns": result.get("num_turns")},
          open(sys.argv[2], "w"))
EOF
echo "adapter finished; outputs in $out"
