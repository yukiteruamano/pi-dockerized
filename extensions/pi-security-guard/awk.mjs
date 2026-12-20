// pi-security-guard — AWK analyzer.
//
// Extracts the shell commands an awk program runs: `system("…")`, output
// pipes (`print … | "…"`) and `"…" | getline`. A string literal that is only
// printed or compared stays data. `system(variable)` and commands built at
// run time are reported as dynamic (strict's fail-closed layer uses it;
// balanced still allows them). Output piped to a shell or interpreter carries
// the printed literal as a command/code too.
//
// Pure, no I/O. Reads raw commands with `lexCommand` so quoted programs stay
// whole.

import { analyzeInterpreterCode } from "./interpreters.mjs";
import { lexCommand } from "./lex.mjs";
import { baseName, commandIndex } from "./words.mjs";

const AWK_NAME = /^(?:g|m|n)?awk$/;
const MAX_COMMANDS = 64;
const MAX_DYNAMIC = 8;

const unescapeAwk = (text) =>
  text.replace(/\\(x[0-9a-fA-F]{1,2}|[0-7]{1,3}|[\s\S])/g, (_, esc) => {
    if (esc[0] === "x") return String.fromCharCode(parseInt(esc.slice(1), 16));
    if (/^[0-7]/.test(esc)) return String.fromCharCode(parseInt(esc, 8) & 0xff);
    switch (esc) {
      case "n":
        return "\n";
      case "t":
        return "\t";
      case "r":
        return "\r";
      case "b":
        return "\b";
      case "f":
        return "\f";
      case "v":
        return "\v";
      case "a":
        return "\x07";
      case "\\":
        return "\\";
      case '"':
        return '"';
      case "/":
        return "/";
      default:
        return esc;
    }
  });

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

function tokenizeAwk(program) {
  const tokens = [];
  const n = program.length;
  let i = 0;
  let prev = null;
  const push = (type, value) => {
    const token = { type, value };
    tokens.push(token);
    prev = token;
  };
  const regexCanStart = (token) => {
    if (!token) return true;
    if (token.type === "ident") return token.value === "return" || token.value === "in";
    if (token.type === "punct") return !(token.value === ")" || token.value === "]");
    return false;
  };
  while (i < n) {
    const c = program[i];
    if (c === " " || c === "\t" || c === "\r") {
      i++;
      continue;
    }
    if (c === "\\" && program[i + 1] === "\n") {
      i += 2;
      continue;
    }
    if (c === "\\" && program[i + 1] === "\r" && program[i + 2] === "\n") {
      i += 3;
      continue;
    }
    if (c === "\n") {
      push("punct", "\n");
      prev = null;
      i++;
      continue;
    }
    if (c === "#") {
      while (i < n && program[i] !== "\n") i++;
      continue;
    }
    if (c === '"') {
      let j = i + 1;
      let raw = "";
      while (j < n) {
        const ch = program[j];
        if (ch === "\\" && j + 1 < n) {
          raw += ch + program[j + 1];
          j += 2;
          continue;
        }
        if (ch === '"') break;
        raw += ch;
        j++;
      }
      if (j < n && program[j] === '"') j++;
      push("string", unescapeAwk(raw));
      i = j;
      continue;
    }
    if (c === "/" && regexCanStart(prev)) {
      let j = i + 1;
      let inClass = false;
      while (j < n) {
        const ch = program[j];
        if (ch === "\\" && j + 1 < n) {
          j += 2;
          continue;
        }
        if (ch === "[") {
          inClass = true;
          j++;
          continue;
        }
        if (ch === "]") {
          inClass = false;
          j++;
          continue;
        }
        if (ch === "/" && !inClass) {
          j++;
          break;
        }
        if (ch === "\n") break;
        j++;
      }
      push("regex", program.slice(i, j));
      i = j;
      continue;
    }
    if (/[A-Za-z_]/.test(c)) {
      let j = i + 1;
      while (j < n && /[A-Za-z0-9_]/.test(program[j])) j++;
      push("ident", program.slice(i, j));
      i = j;
      continue;
    }
    if (/[0-9]/.test(c) || (c === "." && /[0-9]/.test(program[i + 1] ?? ""))) {
      let j = i + 1;
      while (j < n && /[0-9A-Za-z_.]/.test(program[j])) j++;
      push("number", program.slice(i, j));
      i = j;
      continue;
    }
    const two = program.slice(i, i + 2);
    if (["!~", "==", "!=", "<=", ">=", "&&", "||", "++", "--", "+=", "-=", "*=", "/=", "%=", "^=", ">>"].includes(two)) {
      push("punct", two);
      i += 2;
      continue;
    }
    push("punct", c);
    i++;
  }
  return tokens;
}

const BOUNDARY_PUNCT = new Set([
  ";", "\n", "{", "}", "(", ")", ",", "=", "+=", "-=", "*=", "/=", "%=", "^=", "?", ":",
  "&&", "||", "!", "~", "!~", "==", "!=", "<", "<=", ">", ">=",
]);
const BOUNDARY_WORDS = new Set(["if", "else", "while", "for", "do", "return", "print", "printf", "in"]);

function isBoundary(t) {
  return (t.type === "punct" && BOUNDARY_PUNCT.has(t.value)) || (t.type === "ident" && BOUNDARY_WORDS.has(t.value));
}

function addDynamic(dynamic, kind, reason) {
  if (dynamic.length >= MAX_DYNAMIC) return;
  if (dynamic.some((entry) => entry.kind === kind && entry.reason === reason)) return;
  dynamic.push({ kind, reason });
}

function literalBeforePipe(tokens, pipeIndex) {
  let value = "";
  let found = false;
  for (let j = pipeIndex - 1; j >= 0; j--) {
    const t = tokens[j];
    if (t.type === "string") {
      value = t.value + value;
      found = true;
      continue;
    }
    if (isBoundary(t)) break;
    return undefined;
  }
  return found ? value : undefined;
}

function evaluatePrintTokens(tokens) {
  let out = "";
  let sawString = false;
  for (const t of tokens) {
    if (t.type === "string") {
      out += t.value;
      sawString = true;
      continue;
    }
    if (t.type === "punct" && t.value === ",") {
      out += " ";
      continue;
    }
    if (t.type === "punct" && t.value === "\n") continue;
    return undefined;
  }
  return sawString ? out : undefined;
}

function applyAwkPrintf(format, args) {
  let out = "";
  let ai = 0;
  for (let i = 0; i < format.length; i++) {
    const c = format[i];
    if (c !== "%") {
      out += c;
      continue;
    }
    if (format[i + 1] === "%") {
      out += "%";
      i++;
      continue;
    }
    const m = /^%[-+ #0']*[0-9*]*(?:\.[0-9*]+)?[a-zA-Z]/.exec(format.slice(i));
    if (!m || m[0].slice(-1) !== "s") return undefined;
    out += ai < args.length ? args[ai++] : "";
    i += m[0].length - 1;
  }
  return out;
}

function evaluatePrintfTokens(tokens) {
  const parts = [];
  let current = [];
  let depth = 0;
  for (const t of tokens) {
    if (t.type === "punct") {
      if (t.value === "(" || t.value === "[") {
        depth++;
        current.push(t);
        continue;
      }
      if (t.value === ")" || t.value === "]") {
        depth = Math.max(0, depth - 1);
        current.push(t);
        continue;
      }
      if (t.value === "," && depth === 0) {
        parts.push(current);
        current = [];
        continue;
      }
      if (t.value === "\n") continue;
    }
    current.push(t);
  }
  parts.push(current);
  const values = [];
  for (const part of parts) {
    let text = "";
    let saw = false;
    for (const t of part) {
      if (t.type === "string") {
        text += t.value;
        saw = true;
      } else return undefined;
    }
    if (!saw && part.length > 0) return undefined;
    values.push(text);
  }
  if (values.length === 0) return undefined;
  return applyAwkPrintf(values[0], values.slice(1));
}

function findPrintStart(tokens, pipeIndex) {
  let depth = 0;
  for (let i = pipeIndex - 1; i >= 0; i--) {
    const t = tokens[i];
    if (t.type === "punct") {
      if (t.value === ")" || t.value === "]") {
        depth++;
        continue;
      }
      if (t.value === "(" || t.value === "[") {
        if (depth === 0) return undefined;
        depth--;
        continue;
      }
      if (depth === 0 && (t.value === ";" || t.value === "\n" || t.value === "{" || t.value === "}")) return undefined;
    }
    if (depth === 0 && t.type === "ident" && (t.value === "print" || t.value === "printf")) return i;
  }
  return undefined;
}

const SHELL_TARGET = /^(?:r?ba|da|z|k|mk|tc|c|a)?sh$|^ksh93$|^fish$|^pwsh$|^xonsh$/;
const INTERPRETER_TARGET = /^(?:python[0-9.]*|node|nodejs|bun|deno|perl|ruby|php|lua|luajit|Rscript|R)$/;

function isInlineInterpreterFlag(name, token) {
  if (name === "python" || /^python[0-9.]*$/.test(name)) return /^-[bBdEiIOqsSuvVx]*c/.test(token);
  if (name === "node" || name === "nodejs" || name === "bun") {
    return token === "--eval" || token === "--print" || token.startsWith("--eval=") || token.startsWith("--print=") ||
      (/^-[ep]/.test(token) && token.length >= 2);
  }
  if (name === "perl") return /^-[0-7lnapw]*[eE]/.test(token);
  if (name === "ruby") return /^-[0-7lnapw]*e/.test(token);
  if (name === "php") return /^-r/.test(token);
  if (name === "lua" || name === "luajit" || name === "R" || name === "Rscript") return /^-e/.test(token);
  return false;
}

function targetReadsPayload(target) {
  const tokens = lexCommand(target)[0] ?? [];
  if (tokens.length === 0) return undefined;
  const index = commandIndex(tokens);
  if (index < 0) return undefined;
  const name = baseName(tokens[index]);
  const rest = tokens.slice(index + 1);
  if (SHELL_TARGET.test(name)) {
    let reads = true;
    for (const token of rest) {
      if (/^-[A-Za-z]*c[A-Za-z]*$/.test(token) || token === "--command") return undefined;
      if (!token.startsWith("-")) reads = false;
    }
    return reads ? "shell" : undefined;
  }
  if (INTERPRETER_TARGET.test(name)) {
    for (let i = 0; i < rest.length; i++) {
      const token = rest[i];
      if (token === "--") {
        for (i++; i < rest.length; i++) {
          if (!rest[i].startsWith("-")) return undefined;
        }
        break;
      }
      if (token === "-") continue;
      if (token.startsWith("-")) {
        if (isInlineInterpreterFlag(name, token)) return undefined;
        continue;
      }
      return undefined;
    }
    return "interpreter";
  }
  return undefined;
}

function analyzeProgram(program, commands, dynamic) {
  const tokens = tokenizeAwk(program);
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i];
    if (token.type === "ident" && token.value === "system") {
      const open = tokens[i + 1];
      if (!open || open.type !== "punct" || open.value !== "(") continue;
      let depth = 1;
      let literal = "";
      let dynamicArg = false;
      let j = i + 2;
      for (; j < tokens.length; j++) {
        const t = tokens[j];
        if (t.type === "punct" && t.value === "(") {
          depth++;
          dynamicArg = true;
          continue;
        }
        if (t.type === "punct" && t.value === ")") {
          depth--;
          if (depth === 0) break;
          dynamicArg = true;
          continue;
        }
        if (t.type === "string" && !dynamicArg) {
          literal += t.value;
          continue;
        }
        if (t.type === "punct" && t.value === "\n") continue;
        dynamicArg = true;
      }
      if (j < tokens.length) {
        if (dynamicArg) addDynamic(dynamic, "awk-system", "awk system() takes a command built at run time");
        else if (literal !== "") commands.push(literal);
      }
      i = j;
      continue;
    }
    if (token.type === "punct" && token.value === "|") {
      const next = tokens[i + 1];
      if (next && next.type === "ident" && next.value === "getline") {
        const literal = literalBeforePipe(tokens, i);
        if (literal !== undefined) {
          if (literal !== "") commands.push(literal);
        } else {
          addDynamic(dynamic, "awk-getline", "awk getline runs a command built at run time");
        }
        i++;
        continue;
      }
      if (next && next.type === "string") {
        let target = "";
        let k = i + 1;
        while (k < tokens.length && tokens[k].type === "string") {
          target += tokens[k].value;
          k++;
        }
        const after = tokens[k];
        const targetComplete =
          !after ||
          (after.type === "punct" && (after.value === ";" || after.value === "\n" || after.value === "}" || after.value === ")")) ||
          (after.type === "ident" && (after.value === "else" || after.value === "while"));
        if (!targetComplete) {
          addDynamic(dynamic, "awk-pipe", "awk pipes output to a command built at run time");
          i = k - 1;
          continue;
        }
        if (target !== "") commands.push(target);
        const kind = targetReadsPayload(target);
        if (kind) {
          const printIndex = findPrintStart(tokens, i);
          let payload;
          if (printIndex !== undefined) {
            const exprTokens = tokens.slice(printIndex + 1, i);
            payload = tokens[printIndex].value === "print" ? evaluatePrintTokens(exprTokens) : evaluatePrintfTokens(exprTokens);
          }
          if (payload === undefined) {
            addDynamic(dynamic, "awk-pipe", "awk pipes output built at run time into a command");
          } else if (payload !== "") {
            if (kind === "shell") {
              commands.push(payload);
            } else {
              const analyzed = analyzeInterpreterCode(payload);
              for (const command of analyzed.commands) commands.push(command);
              for (const entry of analyzed.dynamic) {
                if (dynamic.length < MAX_DYNAMIC) dynamic.push(entry);
              }
            }
          }
        }
        i = k - 1;
        continue;
      }
    }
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
