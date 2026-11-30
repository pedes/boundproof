#!/bin/sh
# Example adapter: runs Claude Code headless on one eval job, with the skill installed for that job only.
#
#   python3 evals/harness/run.py --cases syn-sqli-notes \
#     --agent 'evals/adapters/claude-code.sh {target} {out} {prompt_file} {skill} {metrics}'
#
# Each job costs real tokens. Check the flags against your Claude Code version (claude --help).
# Isolation caveat: user-level settings, memory, and plugins may still load. Before publishing
# numbers, run with a clean configuration so only this skill is in play.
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
  --allowedTools "Read,Grep,Glob,Write,Edit,Bash(python3:*)" \
  > "$workspace/claude-result.json"

python3 - "$workspace/claude-result.json" "$metrics" <<'EOF'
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
