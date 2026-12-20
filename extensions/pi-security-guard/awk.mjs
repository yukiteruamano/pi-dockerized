// pi-security-guard — AWK analyzer.
//
// Extracts the shell commands an awk program runs: `system("…")`, output
// pipes (`print … | "…"`) and `"…" | getline`. A string literal that is only
// printed or compared stays data. `system(variable)` is reported as a dynamic
// command (strict's fail-closed layer uses it; balanced still allows it).
//
// Pure, no I/O. Reads raw commands with `lexCommand` so quoted programs stay
// whole.

import { lexCommand } from "./lex.mjs";
import { baseName, commandIndex } from "./words.mjs";

const AWK_NAME = /^(?:g|m|n)?awk$/;
const MAX_COMMANDS = 64;
const MAX_DYNAMIC = 8;

const unescapeAwk = (text) =>
  text.replace(/\\(.)/g, (_, c) => (c === "n" ? "\n" : c === "t" ? "\t" : c === "r" ? "\r" : c));

/** The awk program arguments of one awk invocation (rest = tokens after awk). */
function awkPrograms(rest) {
  const programs = [];
  let fromFile = false;
  for (let i = 0; i < rest.length; i++) {
    const token = rest[i];
    if (token === "--") {
      if (i + 1 < rest.length && !fromFile) programs.push(rest[i + 1]);
      break;
    }
    if (token === "-f" || token === "--file") {
      fromFile = true;
      i++;
      continue;
    }
    if (token.startsWith("-f") && token.length > 2) {
      fromFile = true;
      continue;
    }
    if (token.startsWith("--file=")) {
      fromFile = true;
      continue;
    }
    if (token === "-F" || token === "-v" || token === "--field-separator" || token === "--assign") {
      i++;
      continue;
    }
    if (token.startsWith("-F") || token.startsWith("-v")) continue;
    if (token === "-e" || token === "--source") {
      if (i + 1 < rest.length) programs.push(rest[++i]);
      continue;
    }
    if (token.startsWith("--source=")) {
      programs.push(token.slice("--source=".length));
      continue;
    }
    if (token.startsWith("-e") && token.length > 2) {
      programs.push(token.slice(2));
      continue;
    }
    if (token.startsWith("-")) continue;
    if (!fromFile) programs.push(token);
    break;
  }
  return programs;
}

function analyzeProgram(program, commands, dynamic) {
  for (const match of program.matchAll(/\bsystem\s*\(\s*"((?:\\.|[^"\\])*)"/g)) {
    commands.push(unescapeAwk(match[1]));
  }
  for (const match of program.matchAll(/\|\s*"((?:\\.|[^"\\])*)"/g)) {
    commands.push(unescapeAwk(match[1]));
  }
  for (const match of program.matchAll(/"((?:\\.|[^"\\])*)"\s*\|\s*getline/g)) {
    commands.push(unescapeAwk(match[1]));
  }
  // `system(cmd)`: a command that is not a literal string. Blank string
  // literals first so `print "system(x)"` is not a dynamic call.
  const stripped = program.replace(/"(?:\\.|[^"\\])*"/g, "\x02");
  if (/\bsystem\s*\(\s*[^\s)\x02]/.test(stripped) && dynamic.length < MAX_DYNAMIC) {
    dynamic.push({ kind: "awk-system", reason: "awk system() takes a command built at run time" });
  }
}

/**
 * @param {string} command
 * @returns {{ commands: string[], dynamic: { kind: string, reason: string }[] }}
 */
export function extractAwk(command) {
  const commands = [];
  const dynamic = [];
  for (const tokens of lexCommand(command)) {
    let index = commandIndex(tokens);
    if (index < 0) continue;
    let name = baseName(tokens[index]);
    if (name === "busybox" && AWK_NAME.test(baseName(tokens[index + 1] ?? ""))) {
      index++;
      name = baseName(tokens[index]);
    }
    if (!AWK_NAME.test(name)) continue;
    for (const program of awkPrograms(tokens.slice(index + 1))) {
      analyzeProgram(program, commands, dynamic);
      if (commands.length >= MAX_COMMANDS) break;
    }
    if (commands.length >= MAX_COMMANDS) break;
  }
  return {
    commands: [...new Set(commands.slice(0, MAX_COMMANDS))],
    dynamic: dynamic.slice(0, MAX_DYNAMIC),
  };
}
