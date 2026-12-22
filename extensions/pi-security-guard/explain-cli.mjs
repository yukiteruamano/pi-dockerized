// pi-guarded --explain: explain one shell command's verdict offline.
//
// Usage: node explain-cli.mjs [--json] [--cwd DIR] [--tool NAME] [--help] <command>
//
// Exit: 0 when the command was judged (allow, ask and deny all succeed),
//       2 usage error, 1 unexpected error. The launcher checks the guard's
//       integrity (system mode) and passes the effective policy and allow
//       file through PI_DOCKERIZED_* before running this.

import { statSync } from "node:fs";
import { resolve } from "node:path";

import { explainCall, formatExplanation } from "./explain.mjs";

const USAGE = `usage: pi-guarded --explain [--json] [--cwd DIR] [--tool NAME] <command>

Explain what the guard would decide for one shell command, using the current
configuration and policy mode (--policy M before --explain changes it).

  --json       print one JSON object
  --cwd DIR    evaluate relative paths against DIR (default: the current directory)
  --tool NAME  judge the command as tool NAME (default: bash)
  --help       this text`;

function usage(message) {
  if (message) console.error(`explain: ${message}`);
  console.error(USAGE);
  process.exit(2);
}

let json = false;
let cwd;
let tool = "bash";
const words = [];
const args = process.argv.slice(2);
for (let i = 0; i < args.length; i++) {
  const arg = args[i];
  if (arg === "--json") json = true;
  else if (arg === "--cwd") {
    if (i + 1 >= args.length) usage("--cwd needs a directory");
    cwd = args[++i];
  } else if (arg === "--tool") {
    if (i + 1 >= args.length) usage("--tool needs a tool name");
    tool = args[++i];
  } else if (arg === "--help" || arg === "-h") {
    console.log(USAGE);
    process.exit(0);
  } else if (arg === "--") {
    words.push(...args.slice(i + 1));
    break;
  } else if (arg.startsWith("--")) {
    usage(`unknown option: ${arg}`);
  } else {
    words.push(arg);
  }
}
if (words.length !== 1) usage(words.length === 0 ? "give the command to explain" : "give exactly one command argument (quote it)");
const command = words[0];
if (command.trim() === "") usage("the command is empty");
if (tool.trim() === "") usage("--tool needs a tool name");
let resolvedCwd = process.cwd();
if (cwd !== undefined) {
  resolvedCwd = resolve(cwd);
  let stat;
  try {
    stat = statSync(resolvedCwd);
  } catch {
    usage(`--cwd: not a directory: ${cwd}`);
  }
  if (!stat.isDirectory()) usage(`--cwd: not a directory: ${cwd}`);
}

try {
  const explanation = explainCall({ tool, command, cwd: resolvedCwd });
  console.log(json ? JSON.stringify(explanation, null, 2) : formatExplanation(explanation));
  process.exit(0);
} catch (error) {
  console.error(`explain: ${error?.message ?? error}`);
  process.exit(1);
}
