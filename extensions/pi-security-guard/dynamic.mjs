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

// `eval "$(literal-command)"`: a small explicit allowlist of known literal
// local generators (ssh-agent -s, opam env, kubectl completion bash/zsh/fish)
// is the shell-init idiom the guard has always allowed. Any other command
// substitution (a script, a downloader, an echo) is dynamic in strict.
function safeGeneratorEval(text) {
  const match = /^\s*\$\(([^()`]*)\)\s*$/.exec(text);
  if (!match) return false;
  const inner = match[1].trim();
  if (inner === "" || /[$`\x00-\x1f;|&<>(){}]/.test(inner)) return false;
  const words = inner.split(/\s+/);
  const command = words[0] ?? "";
  // A plain local tool name, never a path that could point at another binary.
  if (command.includes("/") || command === "") return false;
  if (command === "ssh-agent") return words.slice(1).includes("-s");
  if (command === "opam") return words[1] === "env";
  if (command === "kubectl") {
    return words[1] === "completion" && /^(?:bash|zsh|fish)$/.test(words[2] ?? "");
  }
  return false;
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
