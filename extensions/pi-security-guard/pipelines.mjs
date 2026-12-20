// pi-security-guard — xargs / GNU parallel child command analyzer.
//
// Finds the command xargs or GNU parallel runs on its input, reconstructs
// its words as a command line and reports recursive deletes / dynamic shell
// runs (the strict fail-closed layer uses `dynamic`). The caller decides what
// a static child command means (backstops, destructive actions).
//
// Pure, no I/O.

import { joinWords, lexCommand } from "./lex.mjs";
import { baseName } from "./words.mjs";

const MAX_COMMANDS = 16;
const MAX_DYNAMIC = 8;
const WRAPPERS = new Set(["env", "command", "exec", "nohup", "time", "timeout", "nice", "stdbuf", "setsid", "ionice", "chrt", "taskset"]);
const XARGS_VALUE_SHORT = new Set("adEILlnPs".split(""));
const XARGS_VALUE_LONG = new Set([
  "arg-file",
  "delimiter",
  "eof",
  "replace",
  "max-args",
  "max-lines",
  "max-procs",
  "max-chars",
  "process-slot-var",
]);
const PARALLEL_VALUE_SHORT = new Set("jPsSNXIU".split(""));
const PARALLEL_VALUE_LONG = new Set([
  "jobs",
  "max-args",
  "max-replace-args",
  "max-chars",
  "max-lines",
  "replace",
  "sshlogin",
  "sshloginfile",
  "tagstring",
  "results",
  "joblog",
  "load",
  "delay",
  "timeout",
  "retries",
  "nice",
  "basefile",
  "transferfile",
  "return",
  "workdir",
  "wd",
  "env",
  "rpl",
  "header",
  "plus",
  "controlmaster",
]);

function pipelineIndex(tokens) {
  for (let i = 0; i < tokens.length; i++) {
    const word = tokens[i];
    if (/^[A-Za-z_]\w*=/.test(word)) continue;
    const name = baseName(word);
    if (name === "xargs" || name === "parallel") return { index: i, name };
    if (name === "busybox" || name === "toybox") {
      let j = i + 1;
      while (j < tokens.length && tokens[j].startsWith("-")) {
        if (tokens[j] === "--") {
          j++;
          break;
        }
        j++;
      }
      if (j < tokens.length) {
        const applet = baseName(tokens[j]);
        if (applet === "xargs" || applet === "parallel") return { index: j, name: applet };
      }
      return undefined;
    }
    if (!WRAPPERS.has(name)) return undefined;
    // Skip the wrapper's options and its own operand (`timeout 5`, `env -u X`).
    while (i + 1 < tokens.length) {
      const next = tokens[i + 1];
      if (next.startsWith("-") || next.includes("=") || /^[\d.]+[smhd]?$/.test(next)) i++;
      else break;
    }
  }
  return undefined;
}

function skipOptions(tokens, start, valueShort, valueLong) {
  let i = start;
  for (; i < tokens.length; i++) {
    const token = tokens[i];
    if (token === "--") return i + 1;
    if (token.startsWith("--")) {
      const name = token.slice(2).split("=")[0];
      if (!token.includes("=") && valueLong.has(name)) i++;
      continue;
    }
    if (token.startsWith("-") && token.length > 1) {
      let takesNext = false;
      for (let j = 1; j < token.length; j++) {
        if (valueShort.has(token[j])) {
          if (j === token.length - 1) takesNext = true;
          break;
        }
      }
      if (takesNext) i++;
      continue;
    }
    break;
  }
  return i;
}

function childOf(tokens, at, name) {
  const valueShort = name === "xargs" ? XARGS_VALUE_SHORT : PARALLEL_VALUE_SHORT;
  const valueLong = name === "xargs" ? XARGS_VALUE_LONG : PARALLEL_VALUE_LONG;
  const start = skipOptions(tokens, at + 1, valueShort, valueLong);
  let end = tokens.length;
  if (name === "parallel") {
    for (let i = start; i < tokens.length; i++) {
      if (tokens[i].startsWith(":::")) {
        end = i;
        break;
      }
    }
  }
  const child = tokens.slice(start, end);
  return child.length > 0 ? child : undefined;
}

function recursiveDelete(child) {
  const command = baseName(child[0] ?? "");
  if (command !== "rm") return false;
  return child.slice(1).some((word) => word === "--recursive" || /^-[A-Za-z]*[rR]/.test(word));
}

const SHELL = /^(?:r?ba|da|z|k|mk|tc|c|a)?sh$|^ksh93$|^fish$|^pwsh$|^xonsh$/;

function dynamicShell(child) {
  const command = baseName(child[0] ?? "");
  if (!SHELL.test(command)) return undefined;
  const flag = child.findIndex((word, i) => i > 0 && /^-[A-Za-z]*c[A-Za-z]*$/.test(word));
  if (flag < 0) return undefined;
  const payload = child[flag + 1];
  if (payload === undefined) return "the shell script is supplied on stdin";
  if (/[$`]/.test(payload) || payload.includes("{}")) return "the shell runs a script built at run time";
  return undefined;
}

/**
 * @param {string} command
 * @returns {{ commands: string[], dynamic: { kind: string, reason: string }[] }}
 */
export function extractPipelines(command) {
  const commands = [];
  const dynamic = [];
  for (const tokens of lexCommand(command)) {
    const found = pipelineIndex(tokens);
    if (!found) continue;
    const child = childOf(tokens, found.index, found.name);
    if (!child) continue;
    const joined = joinWords(child);
    if (!commands.includes(joined)) commands.push(joined);
    if (recursiveDelete(child) && dynamic.length < MAX_DYNAMIC) {
      dynamic.push({
        kind: `${found.name}-delete`,
        reason: `${found.name} feeds recursive delete targets from its input`,
      });
    }
    const dynamicReason = dynamicShell(child);
    if (dynamicReason && dynamic.length < MAX_DYNAMIC) {
      dynamic.push({ kind: `${found.name}-shell`, reason: dynamicReason });
    }
    if (commands.length >= MAX_COMMANDS) break;
  }
  return { commands: commands.slice(0, MAX_COMMANDS), dynamic: dynamic.slice(0, MAX_DYNAMIC) };
}
