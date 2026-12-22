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
import { SHELL_NAME, baseName, commandIndex } from "./words.mjs";

const DYNAMIC_WORD = /\$|`/;
const POSITIONAL = /^\$(?:@|\*|\{[@*]\}|[1-9]\d*)$/;
// A shell `-c` payload that is only the positional list is a pass-through
// (`sh -c "$@"`); a single `$1` payload is still a command built at run time.
// Exported for pipelines.mjs.
export const POSITIONAL_PAYLOAD = /^\$(?:@|\*|\{[@*]\})$/;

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

function commandSubEnd(command, start) {
  let depth = 0;
  let quote = "";
  for (let i = start; i < command.length; i++) {
    const c = command[i];
    if (quote) {
      if (c === quote) quote = "";
      else if (quote === '"' && c === "\\" && i + 1 < command.length) i++;
      continue;
    }
    if (c === "'" || c === '"') {
      quote = c;
      continue;
    }
    if (c === "\\" && i + 1 < command.length) {
      i++;
      continue;
    }
    if (c === "(") depth++;
    else if (c === ")") {
      depth--;
      if (depth === 0) return i + 1;
    }
  }
  return command.length;
}

// Unquoted `eval $(ssh-agent -s)` reaches lexCommand split at `$(`, so check
// the raw command for command-position eval arguments and require every one
// that is an unquoted command substitution to be a safe generator.
function unquotedEvalSafe(command) {
  let i = 0;
  let atCommand = true;
  let found = false;
  const n = command.length;
  while (i < n) {
    const c = command[i];
    if (c === " " || c === "\t" || c === "\r") {
      i++;
      continue;
    }
    if (c === "\n" || c === ";" || c === "&" || c === "|" || c === "(" || c === ")") {
      atCommand = true;
      i++;
      continue;
    }
    if (c === "#") {
      while (i < n && command[i] !== "\n") i++;
      continue;
    }
    const start = i;
    let word = "";
    while (i < n) {
      const d = command[i];
      if (d === " " || d === "\t" || d === "\r" || d === "\n" || d === ";" || d === "&" || d === "|") break;
      if (d === "'" || d === '"') {
        const q = d;
        i++;
        while (i < n) {
          if (q === '"' && command[i] === "\\" && i + 1 < n) {
            i += 2;
            continue;
          }
          if (command[i] === q) {
            i++;
            break;
          }
          i++;
        }
        word += "\u0000";
        continue;
      }
      if (d === "$" && command[i + 1] === "(") {
        i = commandSubEnd(command, i + 1);
        word += "$()";
        continue;
      }
      if (d === "\\" && i + 1 < n) {
        i += 2;
        continue;
      }
      word += d;
      i++;
    }
    if (word === "" && i === start) {
      i++;
      continue;
    }
    if (atCommand) {
      if (word === "eval") {
        while (i < n && (command[i] === " " || command[i] === "\t")) i++;
        const argStart = i;
        let j = i;
        let quote = "";
        while (j < n) {
          const e = command[j];
          if (quote) {
            if (e === quote) quote = "";
            else if (quote === '"' && e === "\\" && j + 1 < n) j++;
            j++;
            continue;
          }
          if (e === "'" || e === '"') {
            quote = e;
            j++;
            continue;
          }
          if (e === "\\" && j + 1 < n) {
            j += 2;
            continue;
          }
          if (e === "$" && command[j + 1] === "(") {
            j = commandSubEnd(command, j + 1);
            continue;
          }
          if (e === "\n" || e === ";" || e === "&" || e === "|") break;
          j++;
        }
        const arg = command.slice(argStart, j).trim();
        i = j;
        if (arg.startsWith("$(")) {
          found = true;
          if (!safeGeneratorEval(arg)) return false;
        }
        atCommand = false;
        continue;
      }
      if (/^[A-Za-z_]\w*=/.test(word)) continue;
      if (["if", "then", "else", "elif", "do", "while", "until", "!", "{"].includes(word)) continue;
      atCommand = false;
    }
  }
  return found;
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
      if (DYNAMIC_WORD.test(text) && !safeGeneratorEval(text) && !(text === "$" && unquotedEvalSafe(command))) {
        return "eval runs a command built at run time";
      }
      continue;
    }
    if (name === "." || name === "source") {
      const target = rest.find((token) => !token.startsWith("-"));
      if (target !== undefined && DYNAMIC_WORD.test(target)) {
        return `${name} reads a script chosen at run time`;
      }
      continue;
    }
    if (SHELL_NAME.test(name)) {
      const flag = rest.findIndex((token) => /^-[A-Za-z]*c[A-Za-z]*$/.test(token));
      if (flag < 0) continue;
      let payloadIndex = flag + 1;
      if (rest[payloadIndex] === "--") payloadIndex++;
      const payload = rest[payloadIndex];
      if (payload === undefined || (DYNAMIC_WORD.test(payload) && !POSITIONAL_PAYLOAD.test(payload))) {
        return "the shell runs a command built at run time";
      }
    }
  }
  return undefined;
}
