// pi-security-guard — dynamic shell execution detection (strict layer).
//
// Recognizes shell commands that run a command chosen at run time: a command
// word built from a variable or substitution (`$cmd -rf`, `$(which rm)`),
// `sh -c` / `bash -c` with a dynamic payload, `eval` with a dynamic string,
// and `source`/`.` of a dynamic path. Balanced allows these (the user may
// have approved the script); strict refuses them fail-closed.
//
// Pure, no I/O.

import { lexCommand } from "./lex.mjs";
import { baseName, commandIndex } from "./words.mjs";

const SHELL = /^(?:r?ba|da|z|k|mk|tc|c|a)?sh$|^ksh93$|^fish$|^pwsh$|^xonsh$/;
const DYNAMIC_WORD = /\$|`/;
const POSITIONAL = /^\$(?:@|\*|\{[@*]\}|\d+)$/;

// `eval "$(literal-command)"`: a single literal local generator (ssh-agent -s,
// kubectl completion bash, opam env) is the shell-init idiom the guard has
// always allowed; remote fetchers, shell heads, operators and expansions stay
// dynamic.
function safeGeneratorEval(text) {
  const match = /^\s*\$\(([^()`]*)\)\s*$/.exec(text);
  if (!match) return false;
  const inner = match[1];
  if (/[$`;|&<>(){}]/.test(inner.replace(/\s+/g, " "))) return false;
  const words = inner.trim().split(/\s+/);
  const head = baseName(words[0] ?? "");
  if (!head) return false;
  return !/^(?:curl|wget|nc|ncat|socat|ssh|scp|rsync|eval|source|\.|(?:ba|da|z|k)?sh|fish|pwsh|python[0-9.]*|node|bun|deno|ruby|perl|php)$/.test(head);
}

/**
 * Why this command runs a command built at run time, or undefined.
 * @param {string} command
 */
export function dynamicExecReason(command) {
  if (typeof command !== "string") return undefined;
  for (const tokens of lexCommand(command)) {
    const index = commandIndex(tokens);
    if (index < 0) continue;
    const word = tokens[index];
    if (DYNAMIC_WORD.test(word) && !POSITIONAL.test(word)) return "the command name is built at run time";
    const name = baseName(word);
    const rest = tokens.slice(index + 1);
    if (name === "eval") {
      const text = rest.join(" ");
      if (text === "") return "eval runs a command built at run time";
      if (DYNAMIC_WORD.test(text) && !safeGeneratorEval(text)) return "eval runs a command built at run time";
      continue;
    }
    if (name === "." || name === "source") {
      const target = rest.find((token) => !token.startsWith("-"));
      if (target !== undefined && DYNAMIC_WORD.test(target)) {
        return `${name} reads a script chosen at run time`;
      }
      continue;
    }
    if (SHELL.test(name)) {
      const flag = rest.findIndex((token) => /^-[A-Za-z]*c[A-Za-z]*$/.test(token));
      if (flag < 0) continue;
      const payload = rest[flag + 1];
      if (payload === undefined || (DYNAMIC_WORD.test(payload) && !POSITIONAL.test(payload))) {
        return "the shell runs a command built at run time";
      }
    }
  }
  return undefined;
}
