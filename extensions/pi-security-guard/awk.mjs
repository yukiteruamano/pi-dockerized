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
import { lexCommand, quoteWord } from "./lex.mjs";
import { INTERPRETER_NAME, MAX_DYNAMIC, MULTICALL, SHELL_NAME, baseName, blankCommand, commandIndex } from "./words.mjs";

const AWK_NAME = /^(?:g|m|n)?awk$/;
// MAX_DYNAMIC is the shared cap from words.mjs (the local 32-entry cap is
// deleted).
const MAX_COMMANDS = 256;
const MAX_STATIC_STRING = 4096;
const MAX_VARIABLES = 64;
const MAX_VARIABLE_VALUES = 16;
const MAX_EVAL_VALUES = 16;
const MAX_EXPR_TERMS = 64;
const MAX_EXPR_DEPTH = 64;
const MAX_ENV_PASSES = 64;

const unescapeAwk = (text) =>
  text.replace(/\\(x[0-9a-fA-F]{1,2}|[0-7]{1,3}|[\s\S])/g, (_, esc) => {
    if (esc[0] === "x") return String.fromCharCode(parseInt(esc.slice(1), 16));
    if (/^[0-7]/.test(esc)) return String.fromCharCode(parseInt(esc, 8) & 0xff);
    switch (esc) {
      case "\n":
        return "";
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
      if (i + 1 < rest.length && !fromFile && programs.length === 0) programs.push(rest[i + 1]);
      break;
    }
    // -f/--file and gawk's -E/--exec name a program file: not inline program text.
    if (token === "-f" || token === "--file" || token === "-E" || token === "--exec") {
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
    if (token.startsWith("-E") && token.length > 2) {
      fromFile = true;
      continue;
    }
    if (token.startsWith("--exec=")) {
      fromFile = true;
      continue;
    }
    if (
      token === "-F" ||
      token === "-v" ||
      token === "-i" ||
      token === "-l" ||
      token === "--field-separator" ||
      token === "--assign" ||
      token === "--include" ||
      token === "--load"
    ) {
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
    // A positional program only when none was given (`-e` already named one):
    // `awk -e 'prog' data.txt` must not read `data.txt` as a second program.
    if (!fromFile && programs.length === 0) programs.push(token);
    break;
  }
  return programs;
}

const REGEX_AFTER_KEYWORDS = new Set(["print", "printf", "return", "in", "else", "do", "case"]);
const CONTROL_PARENS = new Set(["if", "while", "for", "switch"]);

function tokenizeAwk(program) {
  const tokens = [];
  const parenStack = [];
  const n = program.length;
  let i = 0;
  let prev = null;
  const push = (type, value) => {
    const token = { type, value };
    if (type === "punct") {
      if (value === "(") {
        parenStack.push(prev && prev.type === "ident" ? prev.value : null);
      } else if (value === ")") {
        token.closes = parenStack.pop() ?? null;
      }
    }
    tokens.push(token);
    prev = token;
  };
  const regexCanStart = (token) => {
    if (!token) return true;
    if (token.type === "ident") return REGEX_AFTER_KEYWORDS.has(token.value);
    if (token.type === "punct") {
      if (token.value === ")") return CONTROL_PARENS.has(token.closes);
      return !(token.value === "]" || token.value === "++" || token.value === "--");
    }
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
          const next = program[j + 1];
          if (next === "\n") {
            j += 2;
            continue;
          }
          if (next === "\r" && program[j + 2] === "\n") {
            j += 3;
            continue;
          }
          raw += ch + next;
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
    if (["!~", "==", "!=", "<=", ">=", "&&", "||", "++", "--", "+=", "-=", "*=", "/=", "%=", "^=", ">>", "|&"].includes(two)) {
      push("punct", two);
      i += 2;
      continue;
    }
    push("punct", c);
    i++;
  }
  return tokens;
}

const ASSIGNMENT_END = new Set([";", "\n", "}", ")", ","]);
const COMPOUND_ASSIGN = new Set(["+=", "-=", "*=", "/=", "%=", "^="]);
const AWK_KEYWORDS = new Set([
  "BEGIN", "END", "break", "continue", "delete", "do", "else", "exit", "for", "func", "function",
  "getline", "if", "in", "next", "nextfile", "print", "printf", "return", "while",
]);

function createCollector() {
  const commands = [];
  const commandSet = new Set();
  const dynamic = [];
  const dynamicSet = new Set();
  let truncated = false;
  return {
    addCommand(value) {
      if (blankCommand(value) || commandSet.has(value)) return;
      if (commands.length >= MAX_COMMANDS) {
        truncated = true;
        return;
      }
      commandSet.add(value);
      commands.push(value);
    },
    addDynamic(kind, reason) {
      const key = `${kind}\0${reason}`;
      if (dynamicSet.has(key)) return;
      if (dynamic.length >= MAX_DYNAMIC) {
        truncated = true;
        return;
      }
      dynamicSet.add(key);
      dynamic.push({ kind, reason });
    },
    markTruncated() {
      truncated = true;
    },
    result() {
      const out = { commands, dynamic };
      if (truncated) out.truncated = true;
      return out;
    },
  };
}

function collectFunctions(tokens) {
  const names = new Set();
  const scopes = new Array(tokens.length).fill(null);
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (t.type !== "ident" || (t.value !== "function" && t.value !== "func")) continue;
    const nameTok = tokens[i + 1];
    if (!nameTok || nameTok.type !== "ident") continue;
    names.add(nameTok.value);
    let j = i + 2;
    const params = new Set();
    if (tokens[j] && tokens[j].type === "punct" && tokens[j].value === "(") {
      j++;
      while (j < tokens.length && !(tokens[j].type === "punct" && tokens[j].value === ")")) {
        if (tokens[j].type === "ident") params.add(tokens[j].value);
        j++;
      }
      if (j < tokens.length) j++;
    }
    while (j < tokens.length) {
      const tj = tokens[j];
      if (tj.type === "punct" && tj.value === "{") break;
      if (tj.type === "ident" && (tj.value === "function" || tj.value === "func")) break;
      j++;
    }
    if (j >= tokens.length || !(tokens[j].type === "punct" && tokens[j].value === "{")) continue;
    const start = j;
    let depth = 1;
    let k = j + 1;
    for (; k < tokens.length; k++) {
      const tk = tokens[k];
      if (tk.type === "punct") {
        if (tk.value === "{") depth++;
        else if (tk.value === "}") {
          depth--;
          if (depth === 0) break;
        }
      }
    }
    const end = Math.min(k, tokens.length - 1);
    for (let p = start; p <= end; p++) scopes[p] = params;
    if (k >= tokens.length) break;
  }
  return { names, scopes };
}

function envEntry(env, name) {
  let entry = env.get(name);
  if (!entry) {
    if (env.size >= MAX_VARIABLES) return null;
    entry = { values: [], dynamic: false };
    env.set(name, entry);
  }
  return entry;
}

function addEnvValue(env, name, value) {
  const entry = envEntry(env, name);
  if (!entry) return false;
  let changed = false;
  if (typeof value !== "string") return false;
  if (value.length > MAX_STATIC_STRING) {
    if (!entry.dynamic) {
      entry.dynamic = true;
      changed = true;
    }
    return changed;
  }
  if (entry.values.includes(value)) return false;
  if (entry.values.length >= MAX_VARIABLE_VALUES) {
    if (!entry.dynamic) {
      entry.dynamic = true;
      changed = true;
    }
    return changed;
  }
  entry.values.push(value);
  return true;
}

function markEnvDynamic(env, name) {
  const entry = envEntry(env, name);
  if (!entry || entry.dynamic) return false;
  entry.dynamic = true;
  return true;
}

function callArguments(tokens, openIndex) {
  const args = [];
  let depth = 0;
  let start = openIndex + 1;
  for (let j = openIndex + 1; j < tokens.length; j++) {
    const t = tokens[j];
    if (t.type !== "punct") continue;
    if (t.value === "(") {
      depth++;
      continue;
    }
    if (t.value === ")") {
      if (depth === 0) {
        args.push([start, j]);
        return args;
      }
      depth--;
      continue;
    }
    if (t.value === "," && depth === 0) {
      args.push([start, j]);
      start = j + 1;
    }
  }
  return undefined;
}

// Evaluates a static string expression into every possible value: string and
// number literals, variables with all their collected values (flow-insensitive,
// bounded), parentheses and implicit concatenation. `dynamic` marks that some
// part cannot be known statically (unknown variable, function call, runtime
// value); known values are still returned alongside it.
function evalExpr(tokens, start, end, env, shadow, depth) {
  let i = start;
  let acc = [""];
  let dyn = false;
  let terms = 0;
  const combine = (termValues, termDynamic) => {
    if (termDynamic) dyn = true;
    const next = [];
    if (acc.length > 0 && termValues.length > 0) {
      for (const a of acc) {
        for (const v of termValues) {
          if (next.length >= MAX_EVAL_VALUES) {
            dyn = true;
            break;
          }
          const combined = a + v;
          if (combined.length > MAX_STATIC_STRING) {
            dyn = true;
            continue;
          }
          if (!next.includes(combined)) next.push(combined);
        }
        if (next.length >= MAX_EVAL_VALUES) break;
      }
    }
    acc = next;
  };
  const parseTerm = () => {
    if (i >= end) return false;
    const t = tokens[i];
    if (t.type === "string" || t.type === "number") {
      i++;
      combine([t.value], false);
      terms++;
      return true;
    }
    if (t.type === "ident") {
      if (AWK_KEYWORDS.has(t.value)) return false;
      const next = tokens[i + 1];
      if (next && next.type === "punct" && next.value === "(") return false;
      if (shadow && shadow.has(t.value)) {
        i++;
        combine([], true);
        terms++;
        return true;
      }
      const entry = env ? env.get(t.value) : undefined;
      if (!entry) {
        i++;
        combine([], true);
        terms++;
        return true;
      }
      i++;
      combine(entry.values, entry.dynamic);
      terms++;
      return true;
    }
    if (t.type === "punct" && t.value === "(") {
      if (depth >= MAX_EXPR_DEPTH) return false;
      const saved = i;
      i++;
      const innerStart = i;
      let paren = 1;
      while (i < end && paren > 0) {
        if (tokens[i].type === "punct") {
          if (tokens[i].value === "(") paren++;
          else if (tokens[i].value === ")") paren--;
        }
        if (paren > 0) i++;
      }
      if (paren !== 0) {
        i = saved;
        return false;
      }
      const close = i;
      const sub = evalFull(tokens, innerStart, close, env, shadow, depth + 1);
      if (sub === undefined) {
        i = saved;
        return false;
      }
      i = close + 1;
      combine(sub.values, sub.dynamic);
      terms++;
      return true;
    }
    return false;
  };
  while (i < end) {
    if (terms > MAX_EXPR_TERMS) return undefined;
    const before = i;
    if (!parseTerm()) break;
    if (i === before) break;
  }
  if (terms === 0) return undefined;
  return { values: acc, dynamic: dyn, next: i };
}

function evalFull(tokens, start, end, env, shadow, depth = 0) {
  if (start >= end) return undefined;
  const parsed = evalExpr(tokens, start, end, env, shadow, depth);
  if (!parsed || parsed.next !== end) return undefined;
  return { values: parsed.values, dynamic: parsed.dynamic };
}

function buildEnv(tokens, scopes) {
  const env = new Map();
  for (let pass = 0; pass < MAX_ENV_PASSES; pass++) {
    let changed = false;
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i];
      if (token.type !== "ident") continue;
      const shadow = scopes[i] ?? null;
      const isShadow = shadow && shadow.has(token.value);
      if (token.value === "getline") {
        const next = tokens[i + 1];
        if (next && next.type === "ident" && !AWK_KEYWORDS.has(next.value) && !(shadow && shadow.has(next.value))) {
          changed = markEnvDynamic(env, next.value) || changed;
        }
        continue;
      }
      if (token.value === "sub" || token.value === "gsub") {
        const open = tokens[i + 1];
        if (open && open.type === "punct" && open.value === "(") {
          const args = callArguments(tokens, i + 1);
          if (args && args.length >= 3) {
            const [start, end] = args[2];
            if (end - start === 1) {
              const target = tokens[start];
              if (target.type === "ident" && !AWK_KEYWORDS.has(target.value) && !(shadow && shadow.has(target.value))) {
                changed = markEnvDynamic(env, target.value) || changed;
              }
            }
          }
        }
        continue;
      }
      if (AWK_KEYWORDS.has(token.value)) continue;
      const next = tokens[i + 1];
      if (next && next.type === "punct") {
        if (next.value === "=") {
          if (!isShadow) {
            const parsed = evalExpr(tokens, i + 2, tokens.length, env, shadow, 0);
            const after = parsed ? tokens[parsed.next] : undefined;
            const complete =
              parsed &&
              (parsed.next >= tokens.length ||
                (after && after.type === "punct" && ASSIGNMENT_END.has(after.value)));
            if (!complete || parsed.dynamic) changed = markEnvDynamic(env, token.value) || changed;
            if (complete) {
              for (const value of parsed.values) changed = addEnvValue(env, token.value, value) || changed;
            }
          }
        } else if (COMPOUND_ASSIGN.has(next.value)) {
          if (!isShadow) changed = markEnvDynamic(env, token.value) || changed;
        } else if (next.value === "++" || next.value === "--") {
          if (!isShadow) changed = markEnvDynamic(env, token.value) || changed;
        }
      }
      if (i > 0) {
        const before = tokens[i - 1];
        if (before.type === "punct" && (before.value === "++" || before.value === "--") && !isShadow) {
          changed = markEnvDynamic(env, token.value) || changed;
        }
      }
    }
    if (!changed) break;
  }
  return env;
}

// Index of the token that ends the statement starting at `start` (the first
// token of the statement's body): `;`, newline or `}` at depth 0, or an
// unmatched closing paren.
function statementEnd(tokens, start) {
  let depth = 0;
  for (let i = start; i < tokens.length; i++) {
    const t = tokens[i];
    if (t.type !== "punct") continue;
    if (t.value === "(" || t.value === "[") {
      depth++;
      continue;
    }
    if (t.value === ")" || t.value === "]") {
      if (depth === 0) return i;
      depth--;
      continue;
    }
    if (depth === 0 && (t.value === ";" || t.value === "\n" || t.value === "}")) return i;
  }
  return tokens.length;
}

function exprStartBefore(tokens, pipeIndex) {
  let depth = 0;
  for (let j = pipeIndex - 1; j >= 0; j--) {
    const t = tokens[j];
    if (t.type === "punct") {
      if (t.value === ")" || t.value === "]") {
        depth++;
        continue;
      }
      if (t.value === "(" || t.value === "[") {
        if (depth === 0) return j + 1;
        depth--;
        continue;
      }
      if (depth === 0 && (t.value === ";" || t.value === "\n" || t.value === "{" || t.value === "}" || t.value === ",")) {
        return j + 1;
      }
    }
    if (depth === 0 && t.type === "ident" && (t.value === "print" || t.value === "printf")) return j + 1;
  }
  return 0;
}

function splitAwkArgs(tokens) {
  const parts = [[]];
  let depth = 0;
  for (const t of tokens) {
    if (t.type === "punct") {
      if (t.value === "(" || t.value === "[") {
        depth++;
        parts[parts.length - 1].push(t);
        continue;
      }
      if (t.value === ")" || t.value === "]") {
        depth = Math.max(0, depth - 1);
        parts[parts.length - 1].push(t);
        continue;
      }
      if (t.value === "," && depth === 0) {
        parts.push([]);
        continue;
      }
      if (t.value === "\n") continue;
    }
    parts[parts.length - 1].push(t);
  }
  return parts;
}

function evaluatePrintTokens(tokens, env, shadow) {
  const parts = splitAwkArgs(tokens);
  let acc = [""];
  let dyn = false;
  let first = true;
  for (const part of parts) {
    if (part.length === 0) return undefined;
    const res = evalFull(part, 0, part.length, env, shadow, 0);
    if (!res) return undefined;
    if (res.dynamic) dyn = true;
    const next = [];
    if (acc.length > 0 && res.values.length > 0) {
      for (const a of acc) {
        for (const v of res.values) {
          if (next.length >= MAX_EVAL_VALUES) {
            dyn = true;
            break;
          }
          const combined = first ? v : `${a} ${v}`;
          if (combined.length > MAX_STATIC_STRING) {
            dyn = true;
            continue;
          }
          if (!next.includes(combined)) next.push(combined);
        }
        if (next.length >= MAX_EVAL_VALUES) break;
      }
    }
    acc = next;
    first = false;
  }
  return { values: acc, dynamic: dyn };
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
    const spec = m[0];
    ai += (spec.match(/\*/g) ?? []).length;
    out += ai < args.length ? args[ai++] : "";
    i += spec.length - 1;
  }
  return out;
}

function evaluatePrintfTokens(tokens, env, shadow) {
  const parts = splitAwkArgs(tokens);
  if (parts.length > MAX_EXPR_TERMS) return { values: [], dynamic: true };
  const evaluated = [];
  let dyn = false;
  for (const part of parts) {
    if (part.length === 0) return undefined;
    const res = evalFull(part, 0, part.length, env, shadow, 0);
    if (!res) return undefined;
    if (res.dynamic) dyn = true;
    evaluated.push(res.values);
  }
  const out = [];
  const formats = evaluated[0] ?? [];
  if (formats.length === 0) return { values: [], dynamic: true };
  for (const format of formats) {
    const build = (idx, args) => {
      if (out.length >= MAX_EVAL_VALUES) {
        dyn = true;
        return;
      }
      if (idx >= evaluated.length) {
        const applied = applyAwkPrintf(format, args);
        if (applied === undefined) {
          dyn = true;
          return;
        }
        if (!out.includes(applied)) out.push(applied);
        return;
      }
      const vals = evaluated[idx];
      if (vals.length === 0) {
        dyn = true;
        return;
      }
      for (const v of vals) {
        build(idx + 1, [...args, v]);
        if (out.length >= MAX_EVAL_VALUES) {
          dyn = true;
          break;
        }
      }
    };
    build(1, []);
  }
  return { values: out, dynamic: dyn };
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
  if (SHELL_NAME.test(name)) {
    // `sh -c '…'` runs its own inline payload, not the printed text. `sh`,
    // `sh -s` and `sh -s x` read the printed text on stdin (a trailing operand
    // is a positional parameter, not a script that replaces the payload).
    for (const token of rest) {
      if (/^-[A-Za-z]*c[A-Za-z]*$/.test(token) || token === "--command" || token.startsWith("--command=")) {
        return undefined;
      }
    }
    return "shell";
  }
  if (INTERPRETER_NAME.test(name)) {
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
    // The interpreter's name: the payload is analyzed in its own language.
    return name;
  }
  return undefined;
}

// `print`/`printf` write to a file with `> expr` / `>> expr` at the top level
// of the statement. The target is evaluated as a static expression (with every
// collected variable value) and reported as a synthetic write command, so the
// policy judges the target exactly as a shell redirect would be judged.
function analyzePrintRedirections(tokens, printIndex, collector, env, shadow) {
  const end = statementEnd(tokens, printIndex + 1);
  let depth = 0;
  for (let i = printIndex + 1; i < end; i++) {
    const t = tokens[i];
    if (t.type !== "punct") continue;
    if (t.value === "(" || t.value === "[") {
      depth++;
      continue;
    }
    if (t.value === ")" || t.value === "]") {
      depth = Math.max(0, depth - 1);
      continue;
    }
    if (depth !== 0 || (t.value !== ">" && t.value !== ">>")) continue;
    const append = t.value === ">>";
    const res = evalFull(tokens, i + 1, end, env, shadow, 0);
    if (!res || res.dynamic) {
      collector.addDynamic("awk-write", "awk writes to a file chosen at run time");
    }
    if (res) {
      for (const target of res.values) {
        if (target !== "") collector.addCommand(`echo x ${append ? ">>" : ">"} ${quoteWord(target)}`);
      }
    }
    return;
  }
}

function analyzeProgram(program, collector) {
  const tokens = tokenizeAwk(program);
  const { names: userFunctions, scopes } = collectFunctions(tokens);
  const env = buildEnv(tokens, scopes);
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i];
    const shadow = scopes[i] ?? null;
    if (token.type === "ident") {
      if (token.value === "print" || token.value === "printf") {
        analyzePrintRedirections(tokens, i, collector, env, shadow);
        continue;
      }
      if (token.value === "system" && !userFunctions.has("system")) {
        const open = tokens[i + 1];
        if (!open || open.type !== "punct" || open.value !== "(") continue;
        let depth = 1;
        let j = i + 2;
        for (; j < tokens.length; j++) {
          const t = tokens[j];
          if (t.type === "punct" && t.value === "(") depth++;
          else if (t.type === "punct" && t.value === ")") {
            depth--;
            if (depth === 0) break;
          }
        }
        if (j >= tokens.length) continue;
        if (j > i + 2) {
          const res = evalFull(tokens, i + 2, j, env, shadow, 0);
          if (!res || res.dynamic) collector.addDynamic("awk-system", "awk system() takes a command built at run time");
          if (res) {
            for (const value of res.values) {
              if (value !== "") collector.addCommand(value);
            }
          }
        }
        i = j;
        continue;
      }
      continue;
    }
    if (token.type !== "punct" || (token.value !== "|" && token.value !== "|&")) continue;
    const next = tokens[i + 1];
    if (next && next.type === "ident" && next.value === "getline") {
      // Variables stay unresolved here: a command held in a variable is
      // reported dynamic (strict refuses it) rather than guessed.
      const start = exprStartBefore(tokens, i);
      const left = evalFull(tokens, start, i, null, null, 0);
      if (!left || left.dynamic) {
        collector.addDynamic("awk-getline", "awk getline runs a command built at run time");
      } else {
        for (const value of left.values) {
          if (value !== "") collector.addCommand(value);
        }
      }
      i++;
      continue;
    }
    const end = statementEnd(tokens, i + 1);
    const targetRes = evalFull(tokens, i + 1, end, env, shadow, 0);
    if (!targetRes || targetRes.dynamic) {
      collector.addDynamic("awk-pipe", "awk pipes output to a command built at run time");
    }
    const targets = targetRes ? targetRes.values.filter((value) => value !== "") : [];
    for (const target of targets) collector.addCommand(target);
    const kinds = new Set();
    for (const target of targets) {
      const kind = targetReadsPayload(target);
      if (kind) kinds.add(kind);
    }
    if (kinds.size > 0) {
      const printIndex = findPrintStart(tokens, i);
      let payloadRes;
      if (printIndex !== undefined) {
        const exprTokens = tokens.slice(printIndex + 1, i);
        payloadRes =
          tokens[printIndex].value === "print"
            ? evaluatePrintTokens(exprTokens, env, shadow)
            : evaluatePrintfTokens(exprTokens, env, shadow);
      }
      if (!payloadRes || payloadRes.dynamic) {
        collector.addDynamic("awk-pipe", "awk pipes output built at run time into a command");
      }
      if (payloadRes) {
        for (const payload of payloadRes.values) {
          if (payload === "") continue;
          for (const kind of kinds) {
            if (kind === "shell") {
              collector.addCommand(payload);
            } else {
              const analyzed = analyzeInterpreterCode(payload, kind);
              for (const command of analyzed.commands ?? []) collector.addCommand(command);
              for (const entry of analyzed.dynamic ?? []) collector.addDynamic(entry.kind, entry.reason);
              if (analyzed.truncated) collector.markTruncated();
            }
          }
        }
      }
    }
    i = Math.max(i, end - 1);
  }
}

/**
 * @param {string} command
 * @returns {{ commands: string[], dynamic: { kind: string, reason: string }[], truncated?: true }}
 */
export function extractAwk(command) {
  const collector = createCollector();
  for (const tokens of lexCommand(command)) {
    let index = commandIndex(tokens);
    if (index < 0) continue;
    let name = baseName(tokens[index]);
    if (MULTICALL.has(name) && AWK_NAME.test(baseName(tokens[index + 1] ?? ""))) {
      index++;
      name = baseName(tokens[index]);
    }
    if (!AWK_NAME.test(name)) continue;
    for (const program of awkPrograms(tokens.slice(index + 1))) {
      analyzeProgram(program, collector);
    }
  }
  return collector.result();
}
