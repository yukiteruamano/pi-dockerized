// pi-guarded config validation helper for rule.off / rule.message /
// wrapper.pass / tool.command. Called by bin/pi-guarded (config_list_problems)
// and therefore by autoinstall.sh --diff too.
//
// Prints one problem per line on stdout; exit 0 when every entry is accepted,
// 1 when any is refused. Args: repeated --rule-off ID, --rule-message ENTRY,
// --wrapper NAME, --tool DECL (any order).

import { isDisablable, isKnownRule } from "./rules.mjs";
import { TOOL_MODELS, toolModel } from "./tools.mjs";
import { parseCommandTool, parseRuleMessage, wrapperProblem } from "./guard-env.mjs";

const BUILTIN_TOOLS = new Set([
  "bash",
  "powershell",
  "read",
  "write",
  "edit",
  "grep",
  "find",
  "ls",
  "Agent",
  "SubagentWorkflow",
  "Subagent",
  "StructuredOutput",
  "tool_search",
]);
const RESERVED_TOOLS = new Set([...BUILTIN_TOOLS, ...TOOL_MODELS.keys()]);

const problems = [];
const args = process.argv.slice(2);
for (let i = 0; i < args.length; i++) {
  const flag = args[i];
  const value = args[++i];
  if (value === undefined) {
    problems.push(`${flag}: missing value`);
    continue;
  }
  if (flag === "--rule-off") {
    if (!isKnownRule(value)) {
      problems.push(`rule.off '${value}': unknown rule`);
    } else if (!isDisablable(value)) {
      problems.push(
        `rule.off '${value}': cannot be disabled (backstops, guard and strict rules, catastrophic destructive rules and strict-denied questions stay on)`,
      );
    }
  } else if (flag === "--rule-message") {
    const parsed = parseRuleMessage(value);
    if (parsed.error) problems.push(`rule.message '${value}': ${parsed.error}`);
  } else if (flag === "--wrapper") {
    const problem = wrapperProblem(value);
    if (problem) problems.push(`wrapper.pass '${value}': ${problem}`);
  } else if (flag === "--tool") {
    const parsed = parseCommandTool(value);
    if (parsed.error) {
      problems.push(`tool.command '${value}': ${parsed.error}`);
    } else if (RESERVED_TOOLS.has(parsed.name) || toolModel(parsed.name) !== undefined) {
      // Modelled tools are named or matched by TOOL_PATTERNS (`mcp__github__…`):
      // the policy returns undefined for every toolModel() match, so a
      // declaration under such a name would never be used.
      problems.push(`tool.command '${value}': '${parsed.name}' is a built-in or modelled tool and cannot be redeclared`);
    }
  } else {
    problems.push(`unknown argument ${flag}`);
  }
}

for (const problem of problems) console.log(problem);
process.exit(problems.length > 0 ? 1 : 0);
