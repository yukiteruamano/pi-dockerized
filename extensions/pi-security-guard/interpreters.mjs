// pi-security-guard — interpreter inline-code analyzer.
//
// Finds shell commands an interpreter's inline program hands to an execution
// API (`os.system("rm -rf /")`, `subprocess.run(["rm", "-rf"])`,
// `child_process.execSync("...")`, heredoc programs, code echoed into an
// interpreter on stdin), so the shell backstops and the destructive catalog
// judge the command as if it were typed. A string only printed or compared is
// not extracted as a command. Calls whose command is an expression are
// reported as dynamic (strict's fail-closed layer uses that).
//
// Pure, no I/O.

import { arithmeticEnd, joinWords, lexCommand } from "./lex.mjs";
import { INTERPRETER_NAME, MAX_DYNAMIC, WRAPPERS, baseName, blankCommand, commandIndex } from "./words.mjs";

// MAX_DYNAMIC is the shared cap from words.mjs (the local 8-entry cap is
// deleted).
const MAX_COMMANDS = 1024;
const MAX_CODE = 64 * 1024;
const MAX_PARSE_DEPTH = 64;
const MAX_VARS = 64;
const MAX_VAR_STRING = 1024;
const MAX_VAR_ASSIGNMENTS = 16;
const MAX_VAR_CONTEXTS = 32;
const MAX_EVAL_DEPTH = 8;
const MAX_LITERAL_DEPTH = 32;
const MAX_ENV_DEPTH = 8;
const DENO_EVAL_ARG_OPTS = new Set([
  "--ext",
  "--config",
  "--import-map",
  "--lock",
  "--log-level",
  "--v8-flags",
  "--seed",
  "--location",
  "--cert",
  "--env-file",
]);

const SHELL_KEYWORDS = new Set(["if", "then", "elif", "else", "do", "while", "until", "!", "{"]);
// Wrapper options that take a separate argument (`env -u HOME`, `timeout -s KILL`).
// The wrapper names are shared (`WRAPPERS`, words.mjs); these tables keep the
// long forms and the wrappers the interpreter layer peels.
const WRAPPER_ARG_OPTS = {
  env: /^(?:-[A-Za-z]*[uCS]|--unset|--chdir|--split-string)$/,
  timeout: /^(?:-[A-Za-z]*[sk]|--signal|--kill-after)$/,
  nice: /^(?:-n|--adjustment)$/,
  ionice: /^(?:-[A-Za-z]*[cnp]|--class|--classdata|--pid)$/,
  exec: /^-[A-Za-z]*a$/,
  stdbuf: /^(?:-[ioe]|--input|--output|--error)$/,
  xargs: /^(?:-[A-Za-z0-9]*[InPLdEsa]|--max-args|--max-procs|--replace|--delimiter|--arg-file|--max-lines|--max-chars|--eof)$/,
  chrt: /^(?:-[A-Za-z]*[pT])$/,
  taskset: /^(?:-[A-Za-z]*[pc]|--cpu-list)$/,
  sudo: /^(?:-[A-Za-z]*[ugCDhprRtTU]|--(?:user|group|chdir|host|prompt|role|type|close-from|command-timeout|other-user))$/,
  doas: /^-[A-Za-z]*[uC]$/,
};
const WRAPPER_OPERAND = {
  timeout: /^[\d.]+[smhd]?$/,
  nice: /^[\d.]+$/,
  chrt: /^\d+$/,
  taskset: /^(?:0x)?[\da-fA-F,-]+$/,
};

const NODE_CHILD = "(?:exec|execSync|execFile|execFileSync|spawn|spawnSync)";
const PHP_FUNCS = "(?:shell_exec|passthru|proc_open|popen|system|system2)";
const PYTHON_OS = "(?:system|popen|execute|exec[vl](?:pe|p|e)?|spawn[vl](?:pe|p|e)?|posix_spawnp?)";

// Calls that hand a command to the OS. The API name is followed by the `(`;
// the argument parser starts right after it.
const EXEC_CALL_RE = new RegExp(
  "(?:" +
    `\\bos\\s*\\.\\s*${PYTHON_OS}\\b` +
    "|\\bsubprocess\\s*\\.\\s*(?:run|call|check_call|check_output|Popen|getoutput|getstatusoutput)\\b" +
    "|\\bio\\s*\\.\\s*popen\\b" +
    `|\\b(?:child_process|cp|nodeChildProcess)\\s*\\.\\s*${NODE_CHILD}\\b` +
    `|(?:require\\s*\\(\\s*['"](?:node:)?child_process['"]\\s*\\)|process\\s*\\.\\s*getBuiltinModule\\s*\\(\\s*['"](?:node:)?child_process['"]\\s*\\))\\s*\\.\\s*${NODE_CHILD}\\b` +
    "|\\bDeno\\s*\\.\\s*(?:run|Command)\\b" +
    "|\\bBun\\s*\\.\\s*(?:spawn|spawnSync)\\b" +
    "|\\bKernel\\s*\\.\\s*(?:system|exec|spawn)\\b" +
    `|(?<![.\\w$>])${PHP_FUNCS}\\b` +
    "|(?<![.\\w$>])(?:exec|spawn|execSync|execFileSync|spawnSync|execFile)\\b" +
    ")\\s*\\(",
  "g",
);

function commandStart(tokens) {
  let i = 0;
  while (i < tokens.length) {
    const word = tokens[i];
    if (SHELL_KEYWORDS.has(word)) {
      i++;
      continue;
    }
    if (/^[A-Za-z_]\w*=/.test(word)) {
      i++;
      continue;
    }
    const name = baseName(word);
    if (!WRAPPERS.has(name)) return i;
    i++;
    while (i < tokens.length) {
      const token = tokens[i];
      if (token.startsWith("-") && token !== "-") {
        if (WRAPPER_ARG_OPTS[name]?.test(token)) i += 2;
        else i++;
        continue;
      }
      if (token.includes("=")) {
        i++;
        continue;
      }
      if (WRAPPER_OPERAND[name]?.test(token) || /^[\d.]+[smhd]?$/.test(token)) {
        i++;
        continue;
      }
      break;
    }
  }
  return -1;
}

function inlineCode(interpreter, rest) {
  const isPython = interpreter === "python" || /^python[0-9.]+$/.test(interpreter);
  const isRubyPerl = interpreter === "ruby" || interpreter === "perl";
  for (let i = 0; i < rest.length; i++) {
    const token = rest[i];
    if (token === "--") return undefined;
    if (isPython) {
      if (token === "-c") return rest[i + 1];
      const m = /^-[bBdEiIOPqsSuvVx]*c([\s\S]*)$/.exec(token);
      if (m) return m[1] !== "" ? m[1] : rest[i + 1];
      continue;
    }
    if (interpreter === "node" || interpreter === "nodejs") {
      if (token === "-e" || token === "-p" || token === "--eval" || token === "--print") return rest[i + 1];
      if (token.startsWith("--eval=")) return token.slice("--eval=".length);
      if (token.startsWith("--print=")) return token.slice("--print=".length);
      if ((token.startsWith("-e") || token.startsWith("-p")) && token.length > 2) return token.slice(2);
      continue;
    }
    if (interpreter === "bun") {
      if (token === "-e" || token === "--eval" || token === "--print") return rest[i + 1];
      if (token.startsWith("--eval=")) return token.slice("--eval=".length);
      if (token.startsWith("--print=")) return token.slice("--print=".length);
      if ((token.startsWith("-e") || token.startsWith("-p")) && token.length > 2) return token.slice(2);
      continue;
    }
    if (interpreter === "deno") {
      if (token === "eval") {
        for (let j = i + 1; j < rest.length; j++) {
          const t = rest[j];
          if (t === "--") return rest[j + 1];
          if (DENO_EVAL_ARG_OPTS.has(t)) {
            j++;
            continue;
          }
          if (t.startsWith("-") && t !== "-") continue;
          return t;
        }
        return undefined;
      }
      continue;
    }
    if (isRubyPerl) {
      const m = /^-[0-7lnapws]*([eE])([\s\S]*)$/.exec(token);
      if (m && (m[1] === "e" || interpreter === "perl")) return m[2] !== "" ? m[2] : rest[i + 1];
      if (token.startsWith("-e") && token.length > 2) return token.slice(2);
      continue;
    }
    if (interpreter === "lua" || interpreter === "luajit") {
      if (token === "-e") return rest[i + 1];
      if (token.startsWith("-e") && token.length > 2) return token.slice(2);
      continue;
    }
    if (interpreter === "Rscript" || interpreter === "R") {
      if (token === "-e") return rest[i + 1];
      if (token.startsWith("-e") && token.length > 2) return token.slice(2);
      continue;
    }
    if (interpreter === "php") {
      if (token === "-r") return rest[i + 1];
      if (token.startsWith("-r") && token.length > 2) return token.slice(2);
      continue;
    }
  }
  return undefined;
}

function unescapeString(text, raw = false) {
  if (raw) return text;
  return text.replace(
    /\\(x[0-9a-fA-F]{1,2}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|[0-7]{1,3}|[\s\S])/g,
    (_, esc) => {
      switch (esc[0]) {
        case "x":
          return String.fromCharCode(parseInt(esc.slice(1), 16));
        case "u":
          return String.fromCharCode(parseInt(esc.slice(1), 16));
        case "U": {
          const cp = parseInt(esc.slice(1), 16);
          return cp <= 0x10ffff ? String.fromCodePoint(cp) : "";
        }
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
        case "e":
          return "\x1b";
        case "\\":
          return "\\";
        case "'":
          return "'";
        case '"':
          return '"';
        case "`":
          return "`";
        case "\n":
          return "";
        default:
          if (/^[0-7]/.test(esc)) return String.fromCharCode(parseInt(esc, 8) & 0xff);
          return esc;
      }
    },
  );
}

const isJsLang = (lang) => lang === "node" || lang === "nodejs" || lang === "bun" || lang === "deno";

function looksLikeString(code, pos, lang = "") {
  const c = code[pos];
  if (c === "'" || c === '"') return true;
  if (c === "`") return isJsLang(lang);
  if (!c || !/[rbuRBUfF]/.test(c)) return false;
  let j = pos + 1;
  while (j < code.length && j - pos < 2 && /[rbuRBUfF]/.test(code[j])) j++;
  return code[j] === "'" || code[j] === '"';
}

/** True when a raw string body carries an unescaped interpolation marker. */
function hasInterpolation(value, lang) {
  for (let i = 0; i < value.length; i++) {
    const c = value[i];
    if (c === "\\") {
      i++;
      continue;
    }
    const next = value[i + 1] ?? "";
    if (lang === "ruby" && c === "#" && (next === "{" || next === "@" || next === "$")) return true;
    if ((lang === "php" || lang === "perl") && c === "$" && /[A-Za-z_{#\d$]/.test(next)) return true;
    if (lang === "perl" && c === "@" && /[A-Za-z_{]/.test(next)) return true;
  }
  return false;
}

/** Parse one string literal at `pos` (returns value, end, raw, interpolation flags). */
function parseString(code, pos, lang = "") {
  let i = pos;
  let prefix = "";
  while (i < code.length && /[rbuRBUfF]/.test(code[i]) && i - pos < 2) {
    prefix += code[i];
    i++;
  }
  const quote = code[i];
  if (quote !== "'" && quote !== '"' && quote !== "`") return undefined;
  if (quote === "`") {
    if (!isJsLang(lang)) return undefined;
    let value = "";
    let j = i + 1;
    let interpolated = false;
    while (j < code.length) {
      const c = code[j];
      if (c === "\\") {
        if (j + 1 < code.length) value += `\\${code[++j]}`;
        j++;
        continue;
      }
      if (c === "`") return { value, end: j + 1, raw: false, interpolated, fstring: false, template: true, prefix };
      if (c === "$" && code[j + 1] === "{") {
        interpolated = true;
        const close = findInterpEnd(code, j + 2, code.length, "js", 0);
        if (close < 0) return undefined;
        value += code.slice(j, close + 1);
        j = close + 1;
        continue;
      }
      value += c;
      j++;
    }
    return undefined;
  }
  // Python triple-quoted strings (`'''…'''`, `"""…"""`) are one literal; the
  // value is the inner text, as for a single-quoted one.
  const python = lang === "python" || /^python[0-9.]*$/.test(lang);
  const delim = python && code.startsWith(quote.repeat(3), i) ? quote.repeat(3) : quote;
  let value = "";
  for (let j = i + delim.length; j < code.length; j++) {
    const c = code[j];
    if (c === "\\") {
      if (j + 1 < code.length) {
        const next = code[++j];
        value += `\\${next}`;
      }
      continue;
    }
    if (c === delim[0] && code.startsWith(delim, j)) {
      const fstring = /f/i.test(prefix);
      const interpolated =
        fstring || (quote === '"' && (lang === "ruby" || lang === "php" || lang === "perl") && hasInterpolation(value, lang));
      return { value, end: j + delim.length, raw: /r/i.test(prefix), interpolated, fstring, prefix };
    }
    value += c;
  }
  return undefined;
}

function skipSpace(code, pos) {
  let i = pos;
  while (i < code.length && /\s/.test(code[i])) i++;
  return i;
}

function skipHorizontal(code, pos) {
  let i = pos;
  while (i < code.length && /[ \t\r]/.test(code[i])) i++;
  return i;
}

/** Resolve an interpolated string literal from simple local string variables, or undefined. */
function resolveStringTemplate(str, lang, vars) {
  if (!str.interpolated) return unescapeString(str.value, str.raw);
  if (!vars || vars.size === 0) return undefined;
  const value = str.value;
  let out = "";
  if (str.template) {
    for (let i = 0; i < value.length; i++) {
      const c = value[i];
      if (c === "\\") {
        out += c;
        if (i + 1 < value.length) out += value[++i];
        continue;
      }
      if (c === "$" && value[i + 1] === "{") {
        const close = value.indexOf("}", i + 2);
        if (close < 0) return undefined;
        const name = value.slice(i + 2, close).trim();
        if (!/^[A-Za-z_$][\w$]*$/.test(name) || !vars.has(name)) return undefined;
        out += vars.get(name);
        i = close;
        continue;
      }
      out += c;
    }
    return unescapeString(out, str.raw);
  }
  if (str.fstring) {
    for (let i = 0; i < value.length; i++) {
      const c = value[i];
      if (c === "\\") {
        out += c;
        if (i + 1 < value.length) out += value[++i];
        continue;
      }
      if (c === "{" && value[i + 1] === "{") {
        out += "{";
        i++;
        continue;
      }
      if (c === "}" && value[i + 1] === "}") {
        out += "}";
        i++;
        continue;
      }
      if (c === "{") {
        const close = value.indexOf("}", i + 1);
        if (close < 0) return undefined;
        const name = value.slice(i + 1, close).trim();
        if (!/^[A-Za-z_]\w*$/.test(name) || !vars.has(name)) return undefined;
        out += vars.get(name);
        i = close;
        continue;
      }
      out += c;
    }
    return unescapeString(out, str.raw);
  }
  if (lang !== "ruby" && lang !== "php" && lang !== "perl") return undefined;
  for (let i = 0; i < value.length; i++) {
    const c = value[i];
    if (c === "\\") {
      out += c;
      if (i + 1 < value.length) out += value[++i];
      continue;
    }
    if (lang === "ruby" && c === "#" && (value[i + 1] === "{" || value[i + 1] === "@" || value[i + 1] === "$")) {
      if (value[i + 1] !== "{") return undefined;
      const close = value.indexOf("}", i + 2);
      if (close < 0) return undefined;
      const name = value.slice(i + 2, close).trim();
      if (!/^[A-Za-z_]\w*$/.test(name) || !vars.has(name)) return undefined;
      out += vars.get(name);
      i = close;
      continue;
    }
    if (lang === "php" && c === "{" && value[i + 1] === "$") {
      const close = value.indexOf("}", i + 2);
      if (close < 0) return undefined;
      const name = value.slice(i + 1, close).trim();
      if (!vars.has(name)) return undefined;
      out += vars.get(name);
      i = close;
      continue;
    }
    if (lang === "php" && c === "$" && /[A-Za-z_{]/.test(value[i + 1] ?? "")) {
      if (value[i + 1] === "{") {
        const close = value.indexOf("}", i + 2);
        if (close < 0) return undefined;
        const inner = value.slice(i + 2, close).trim();
        const name = inner.startsWith("$") ? inner : `$${inner}`;
        if (!vars.has(name)) return undefined;
        out += vars.get(name);
        i = close;
        continue;
      }
      let j = i + 1;
      while (j < value.length && /[A-Za-z0-9_]/.test(value[j])) j++;
      const name = value.slice(i, j);
      if (!vars.has(name)) return undefined;
      out += vars.get(name);
      i = j - 1;
      continue;
    }
    if (lang === "perl" && (c === "$" || c === "@") && /[A-Za-z_{#\d$]/.test(value[i + 1] ?? "")) {
      if (value[i + 1] === "{") {
        const close = value.indexOf("}", i + 2);
        if (close < 0) return undefined;
        const name = `${c}${value.slice(i + 2, close).trim()}`;
        if (!vars.has(name)) return undefined;
        out += vars.get(name);
        i = close;
        continue;
      }
      let j = i + 1;
      while (j < value.length && /[A-Za-z0-9_$]/.test(value[j])) j++;
      const name = value.slice(i, j);
      if (!vars.has(name)) return undefined;
      out += vars.get(name);
      i = j - 1;
      continue;
    }
    out += c;
  }
  return unescapeString(out, str.raw);
}

function readVariable(code, pos, lang) {
  const c = code[pos];
  if (lang === "php" || lang === "perl") {
    if (c !== "$" || !/[A-Za-z_]/.test(code[pos + 1] ?? "")) return undefined;
    let j = pos + 2;
    while (j < code.length && /[A-Za-z0-9_]/.test(code[j])) j++;
    return { name: code.slice(pos, j), end: j };
  }
  if (!/[A-Za-z_]/.test(c ?? "")) return undefined;
  let j = pos + 1;
  while (j < code.length && /[A-Za-z0-9_]/.test(code[j])) j++;
  return { name: code.slice(pos, j), end: j };
}

function parseOperand(code, pos, lang, vars) {
  const i = skipSpace(code, pos);
  if (i >= code.length) return undefined;
  if (looksLikeString(code, i, lang)) {
    const str = parseString(code, i, lang);
    if (!str) return undefined;
    if (str.interpolated) {
      const resolved = resolveStringTemplate(str, lang, vars);
      if (resolved === undefined) return undefined;
      return { value: resolved, end: str.end };
    }
    return { value: unescapeString(str.value, str.raw), end: str.end };
  }
  if (["ruby", "php", "perl", "python", "node"].includes(lang) || isJsLang(lang)) {
    const ref = readVariable(code, i, lang);
    if (ref && vars.has(ref.name)) return { value: vars.get(ref.name), end: ref.end };
  }
  return undefined;
}

function parseConcat(code, pos, lang, vars) {
  const first = parseOperand(code, pos, lang, vars);
  if (!first) return undefined;
  let value = first.value;
  let end = first.end;
  for (let guard = 0; guard < 32; guard++) {
    const k = skipSpace(code, end);
    const op = code[k];
    const concat = lang === "php" || lang === "perl" ? op === "." : op === "+";
    if (!concat || code[k + 1] === op) break;
    const next = parseOperand(code, k + 1, lang, vars);
    if (!next) return undefined;
    value += next.value;
    if (value.length > MAX_VAR_STRING) return undefined;
    end = next.end;
  }
  return { value, end };
}

function pushAssignment(assignments, name, value, pos) {
  if (!assignments.has(name)) {
    if (assignments.size >= MAX_VARS) return;
    assignments.set(name, []);
  }
  const list = assignments.get(name);
  if (list.length >= MAX_VAR_ASSIGNMENTS) {
    list.push({ pos, value: null });
    return;
  }
  list.push({ pos, value });
}

/** Collect literal local string assignments with their source positions, bounded. */
// Compound assignment operators, longest first: `x += " -rf /"` builds the
// value at run time.
const COMPOUND_ASSIGN =
  /^(?:\*\*=|<<=|>>=|>>>=|&&=|\|\|=|\?\?=|\+=|-=|\*=|\/=|%=|&=|\|=|\^=|\.=)/;

function collectStringVars(code, lang) {
  const assignments = new Map();
  const current = new Map();
  if (!["ruby", "php", "perl", "python"].includes(lang) && !isJsLang(lang)) return assignments;
  const kind = langKind(lang);
  const n = code.length;
  let i = 0;
  while (i < n) {
    const commentEnd = skipComment(code, i, n, kind);
    if (commentEnd !== undefined) {
      i = commentEnd;
      continue;
    }
    if (kind === "perl" || kind === "ruby" || kind === "js") {
      const reEnd = tryRegexEnd(code, i, n, kind);
      if (reEnd !== undefined) {
        i = reEnd;
        continue;
      }
    }
    const parsed = parseStringAt(code, i, n, kind, 0);
    if (parsed) {
      i = parsed.end;
      continue;
    }
    const c = code[i];
    const prev = i > 0 ? code[i - 1] : "";
    if (/[A-Za-z0-9_$]/.test(prev)) {
      i++;
      continue;
    }
    let start = i;
    let keyword = "";
    if (/[A-Za-z_]/.test(c)) {
      let k = i;
      while (k < n && /[A-Za-z0-9_]/.test(code[k])) k++;
      const word = code.slice(i, k);
      if (
        (lang === "perl" && (word === "my" || word === "our" || word === "local")) ||
        (isJsLang(lang) && (word === "const" || word === "let" || word === "var"))
      ) {
        if (k < n && /\s/.test(code[k])) {
          start = skipSpace(code, k);
          keyword = word;
        } else {
          i = k;
          continue;
        }
      }
    }
    let varRef;
    if (keyword || /[A-Za-z_$]/.test(code[start] ?? "")) varRef = readVariable(code, start, lang);
    if (!varRef || (start > 0 && /[A-Za-z0-9_$]/.test(code[start - 1]))) {
      i = Math.max(i + 1, start + 1);
      continue;
    }
    const eq = skipSpace(code, varRef.end);
    // A compound assignment (`+=`, `-=`, `.=`, Ruby `<<`) grows the value at
    // run time: the variable becomes dynamic instead of keeping its stale
    // value.
    if (COMPOUND_ASSIGN.test(code.slice(eq)) || (lang === "ruby" && code.startsWith("<<", eq))) {
      current.delete(varRef.name);
      pushAssignment(assignments, varRef.name, null, varRef.end);
      i = eq + 1;
      continue;
    }
    if (code[eq] !== "=" || code[eq + 1] === "=" || code[eq + 1] === ">") {
      i = varRef.end;
      continue;
    }
    const rhs = parseConcat(code, eq + 1, lang, current);
    let ok = false;
    let after = eq + 1;
    if (rhs && rhs.value.length <= MAX_VAR_STRING) {
      const term = skipHorizontal(code, rhs.end);
      const ch = code[term] ?? "";
      if (ch === "" || ch === ";" || ch === "\n" || ch === "\r" || ch === "}" || ch === ")" || ch === "#") {
        ok = true;
        after = rhs.end;
      }
    }
    if (ok) {
      current.set(varRef.name, rhs.value);
      pushAssignment(assignments, varRef.name, rhs.value, rhs.end);
    } else {
      current.delete(varRef.name);
      pushAssignment(assignments, varRef.name, null, varRef.end);
    }
    i = ok ? after : Math.max(eq + 1, varRef.end);
  }
  return assignments;
}

function callVarContexts(assignments, pos, region = "") {
  const base = new Map();
  const multi = [];
  for (const [name, entries] of assignments) {
    if (region !== "" && !region.includes(name)) continue;
    const values = [];
    let dynamic = false;
    let seen = false;
    for (const entry of entries) {
      if (entry.pos > pos) continue;
      seen = true;
      if (entry.value === null) dynamic = true;
      else if (!values.includes(entry.value)) values.push(entry.value);
    }
    if (!seen) continue;
    if (dynamic) values.push(undefined);
    if (values.length === 0) continue;
    if (values.length === 1) {
      if (values[0] !== undefined) base.set(name, values[0]);
      continue;
    }
    multi.push({ name, options: values });
  }
  if (multi.length === 0) return { list: [base], overflow: false };
  const list = [];
  let overflow = false;
  const build = (index, map) => {
    if (overflow) return;
    if (list.length >= MAX_VAR_CONTEXTS) {
      overflow = true;
      return;
    }
    if (index === multi.length) {
      list.push(map);
      return;
    }
    const { name, options } = multi[index];
    for (const option of options) {
      const next = new Map(map);
      if (option === undefined) next.delete(name);
      else next.set(name, option);
      build(index + 1, next);
      if (overflow) return;
    }
  };
  build(0, base);
  return { list, overflow };
}

function argumentComplete(code, end) {
  const i = skipSpace(code, end);
  return i >= code.length || code[i] === ")" || code[i] === ",";
}

function parseList(code, pos, lang = "", vars = null, parseDepth = 0) {
  // `[ "rm", "-rf", f ]`: only plain string literals are a static command.
  let i = pos + 1;
  const words = [];
  let dynamic = false;
  let closed = false;
  while (i < code.length) {
    while (i < code.length && /[\s,]/.test(code[i])) i++;
    if (i >= code.length) break;
    if (code[i] === "]") {
      closed = true;
      i++;
      break;
    }
    if (looksLikeString(code, i, lang)) {
      const str = parseString(code, i, lang);
      if (!str) {
        dynamic = true;
        break;
      }
      if (str.interpolated) {
        const resolved = resolveStringTemplate(str, lang, vars);
        if (resolved === undefined) dynamic = true;
        else words.push(resolved);
      } else {
        words.push(unescapeString(str.value, str.raw));
      }
      i = str.end;
      continue;
    }
    if (vars && (["ruby", "php", "perl", "python"].includes(lang) || isJsLang(lang))) {
      const ref = readVariable(code, i, lang);
      if (ref && vars.has(ref.name)) {
        let k = ref.end;
        while (k < code.length && /\s/.test(code[k])) k++;
        if (k >= code.length || code[k] === "," || code[k] === "]") {
          words.push(vars.get(ref.name));
          i = ref.end;
          continue;
        }
      }
    }
    // Skip one simple expression up to the next top-level comma or `]`.
    dynamic = true;
    let depth = 0;
    for (; i < code.length; i++) {
      const c = code[i];
      if (looksLikeString(code, i, lang)) {
        const str = parseString(code, i, lang);
        if (str) {
          i = str.end - 1;
          continue;
        }
      }
      if (c === "(" || c === "[" || c === "{") depth++;
      else if (c === ")" || c === "}") depth = Math.max(0, depth - 1);
      else if (c === "]") {
        if (depth === 0) {
          closed = true;
          i++;
          break;
        }
        depth = Math.max(0, depth - 1);
      } else if (c === "," && depth === 0) {
        i++;
        break;
      }
    }
    if (closed) break;
  }
  if (!closed) dynamic = true;
  return { words, end: i, dynamic, closed };
}

function findMatching(code, pos, open, close, lang = "") {
  let depth = 0;
  for (let i = pos; i < code.length; i++) {
    if (looksLikeString(code, i, lang)) {
      const str = parseString(code, i, lang);
      if (str) {
        i = str.end - 1;
        continue;
      }
    }
    const c = code[i];
    if (c === open) depth++;
    else if (c === close) {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function parseArgumentAt(code, pos, lang = "", vars = null, parseDepth = 0) {
  const i = skipSpace(code, pos);
  if (i >= code.length) return { kind: "none", end: i };
  if (looksLikeString(code, i, lang)) {
    const str = parseString(code, i, lang);
    if (!str) return { kind: "dynamic", end: i };
    if (str.interpolated) {
      const resolved = resolveStringTemplate(str, lang, vars);
      if (resolved === undefined) return { kind: "dynamic", end: str.end };
      if (!argumentComplete(code, str.end)) return { kind: "dynamic", end: str.end };
      return { kind: "string", value: resolved, end: str.end };
    }
    if (!argumentComplete(code, str.end)) return { kind: "dynamic", end: str.end };
    return { kind: "string", value: unescapeString(str.value, str.raw), end: str.end };
  }
  if (vars && (["ruby", "php", "perl", "python"].includes(lang) || isJsLang(lang))) {
    const ref = readVariable(code, i, lang);
    if (ref && vars.has(ref.name)) {
      if (!argumentComplete(code, ref.end)) return { kind: "dynamic", end: ref.end };
      return { kind: "string", value: vars.get(ref.name), end: ref.end };
    }
  }
  const c = code[i];
  if (c === "[") {
    const list = parseList(code, i, lang, vars, parseDepth);
    if (list.dynamic || !list.closed || !argumentComplete(code, list.end)) {
      return { kind: "dynamic", end: list.end };
    }
    return { kind: "list", value: list.words, end: list.end };
  }
  if (c === "{") {
    if (parseDepth > MAX_PARSE_DEPTH) return { kind: "dynamic", end: i };
    const obj = parseObject(code, i, lang, vars, parseDepth);
    if (!obj.closed || !argumentComplete(code, obj.end)) return { kind: "dynamic", end: obj.end };
    return obj;
  }
  return { kind: "dynamic", end: i };
}
function parseObject(code, pos, lang = "", vars = null, parseDepth = 0) {
  const end = findMatching(code, pos, "{", "}", lang);
  const closed = end >= 0;
  const limit = closed ? end : code.length;
  const props = new Map();
  const properties = [];
  let start = pos + 1;
  let depth = 0;
  for (let i = start; i <= limit; i++) {
    if (i < limit && looksLikeString(code, i, lang)) {
      const str = parseString(code, i, lang);
      if (str) {
        i = str.end - 1;
        continue;
      }
    }
    const c = i < limit ? code[i] : ",";
    if (c === "(" || c === "[" || c === "{") {
      depth++;
      continue;
    }
    if (c === ")" || c === "]" || c === "}") {
      depth = Math.max(0, depth - 1);
      continue;
    }
    if (c === "," && depth === 0) {
      properties.push(code.slice(start, i));
      start = i + 1;
    }
  }
  for (const raw of properties) {
    const text = raw.trim();
    if (text === "" || text.startsWith("...")) continue;
    let key;
    let rest;
    if (looksLikeString(text, 0, lang)) {
      const str = parseString(text, 0, lang);
      if (!str) continue;
      key = unescapeString(str.value, str.raw);
      rest = text.slice(str.end);
    } else {
      const m = /^[A-Za-z_$][\w$]*/.exec(text);
      if (!m) continue;
      key = m[0];
      rest = text.slice(m[0].length);
    }
    rest = rest.trim();
    if (!rest.startsWith(":")) continue;
    const valueText = rest.slice(1).trim();
    if (valueText === "") continue;
    props.set(key, parseArgumentAt(valueText, 0, lang, vars, parseDepth + 1));
  }
  return { kind: "object", props, end: closed ? end + 1 : code.length, closed };
}

function parseSecondArgument(code, firstEnd, lang = "", vars = null, parseDepth = 0) {
  const i = skipSpace(code, firstEnd);
  if (i >= code.length || code[i] === ")") return { present: false };
  if (code[i] !== ",") return { present: true, arg: { kind: "dynamic", end: i } };
  const j = skipSpace(code, i + 1);
  if (j >= code.length || code[j] === ")") return { present: false };
  return { present: true, arg: parseArgumentAt(code, j, lang, vars, parseDepth) };
}

function detectApi(callText) {
  return {
    denoRun: /Deno\s*\.\s*run\s*\($/.test(callText),
    denoCommand: /Deno\s*\.\s*Command\s*\($/.test(callText),
    bun: /Bun\s*\.\s*(?:spawn|spawnSync)\s*\($/.test(callText),
    spawnArgs: /\b(?:spawn|spawnSync|execFile|execFileSync)\s*\($/.test(callText),
    system2: /\bsystem2\s*\($/.test(callText),
    subprocess: /\bsubprocess\s*\.\s*(?:run|call|check_call|check_output|Popen)\s*\($/.test(callText),
    pythonExecV: /os\s*\.\s*execv(?:pe|p|e)?\s*\($/.test(callText),
    pythonExecL: /os\s*\.\s*execl(?:pe|p|e)?\s*\($/.test(callText),
    pythonSpawnModeV: /os\s*\.\s*spawnv(?:pe|p|e)?\s*\($/.test(callText),
    pythonSpawnModeL: /os\s*\.\s*spawnl(?:pe|p|e)?\s*\($/.test(callText),
    pythonPosixSpawn: /os\s*\.\s*posix_spawnp?\s*\($/.test(callText),
  };
}

function createCollector() {
  return { commands: [], seen: new Set(), dynamic: [], dynamicSeen: new Set(), truncated: false };
}

function addCommand(collector, value) {
  if (blankCommand(value)) return;
  if (collector.seen.has(value)) return;
  if (collector.commands.length >= MAX_COMMANDS) {
    collector.truncated = true;
    return;
  }
  collector.seen.add(value);
  collector.commands.push(value);
}

function addDynamic(collector) {
  const kind = "interpreter-exec";
  const reason = "interpreter code runs a command built at run time";
  const key = `${kind}\u0000${reason}`;
  if (collector.dynamicSeen.has(key)) return;
  if (collector.dynamic.length >= MAX_DYNAMIC) {
    collector.truncated = true;
    return;
  }
  collector.dynamicSeen.add(key);
  collector.dynamic.push({ kind, reason });
}

function collectorResult(collector) {
  const result = { commands: collector.commands, dynamic: collector.dynamic };
  if (collector.truncated) result.truncated = true;
  return result;
}

function skipQuotedRaw(code, pos) {
  let i = pos + 1;
  while (i < code.length) {
    if (code[i] === "\\") {
      i += 2;
      continue;
    }
    if (code[i] === "`") return i + 1;
    i++;
  }
  return code.length;
}

function argumentBoundary(code, pos, lang = "") {
  let depth = 0;
  for (let i = pos; i < code.length; i++) {
    if (looksLikeString(code, i, lang)) {
      const str = parseString(code, i, lang);
      if (str) {
        i = str.end - 1;
        continue;
      }
    }
    if (code[i] === "`") {
      i = skipQuotedRaw(code, i) - 1;
      continue;
    }
    const c = code[i];
    if (c === "(" || c === "[" || c === "{") depth++;
    else if (c === ")" || c === "]" || c === "}") {
      if (depth === 0) return { kind: c === ")" ? "close" : "other", index: i };
      depth--;
    } else if (c === "," && depth === 0) {
      return { kind: "comma", index: i };
    }
  }
  return { kind: "end", index: code.length };
}

function parseCallArguments(code, pos, lang, vars, parseDepth) {
  const args = [];
  let i = skipSpace(code, pos);
  let guard = 0;
  while (i < code.length && code[i] !== ")" && guard++ < 128) {
    const start = i;
    const arg = parseArgumentAt(code, i, lang, vars, parseDepth);
    const boundary = argumentBoundary(code, i, lang);
    args.push({ arg, start, end: boundary.index });
    if (boundary.kind !== "comma") break;
    i = skipSpace(code, boundary.index + 1);
  }
  return args;
}

function callHasShellTrue(code, pos, lang, vars, parseDepth) {
  for (const entry of parseCallArguments(code, pos, lang, vars, parseDepth)) {
    const raw = code.slice(entry.start, entry.end).trim();
    if (/^shell\s*=\s*(?:True|1)\b/.test(raw)) return true;
  }
  return false;
}

function deriveProgramAndList(program, listArg, collector) {
  if (listArg && listArg.kind === "list") {
    if (listArg.value.length > 0) {
      // `execv(path, argv)`: the path is the program that actually runs (argv[0]
      // is only its name); keep both, path first, so `/bin/rm` is not lost.
      const argv = program?.kind === "string" ? [program.value, ...listArg.value] : listArg.value;
      addCommand(collector, joinWords(argv));
      return;
    }
  } else if (listArg && listArg.kind !== "none") {
    addDynamic(collector);
    return;
  }
  if (program?.kind === "string") addCommand(collector, program.value);
  else addDynamic(collector);
}

function deriveProgramAndStrings(program, restArgs, collector) {
  if (restArgs.length > 0) {
    if (restArgs.every((arg) => arg.kind === "string")) {
      const values = restArgs.map((arg) => arg.value);
      if (program?.kind === "string") values.unshift(program.value);
      if (values.some((value) => value.trim() !== "")) {
        addCommand(collector, joinWords(values));
        return;
      }
    } else {
      addDynamic(collector);
      return;
    }
  }
  if (program?.kind === "string") addCommand(collector, program.value);
  else addDynamic(collector);
}

function analyzeCall(code, callText, argStart, collector, lang = "", vars = null, parseDepth = 0) {
  const api = detectApi(callText);
  const first = parseArgumentAt(code, argStart, lang, vars, parseDepth);
  if (first.kind === "none") return;
  if (api.pythonExecV || api.pythonExecL || api.pythonPosixSpawn || api.pythonSpawnModeV || api.pythonSpawnModeL) {
    const args = parseCallArguments(code, argStart, lang, vars, parseDepth).map((entry) => entry.arg);
    if (api.pythonExecV || api.pythonPosixSpawn) {
      deriveProgramAndList(args[0], args[1], collector);
    } else if (api.pythonExecL) {
      deriveProgramAndStrings(args[0], args.slice(1), collector);
    } else if (api.pythonSpawnModeV) {
      deriveProgramAndList(args[1], args[2], collector);
    } else {
      deriveProgramAndStrings(args[1], args.slice(2), collector);
    }
    return;
  }
  if (first.kind === "dynamic") {
    addDynamic(collector);
    return;
  }
  if (api.denoRun) {
    if (first.kind !== "object" || !first.closed) {
      addDynamic(collector);
      return;
    }
    const cmd = first.props.get("cmd");
    if (cmd?.kind === "string" && cmd.value.trim() !== "") addCommand(collector, cmd.value);
    else if (cmd?.kind === "list" && cmd.value.length > 0) addCommand(collector, joinWords(cmd.value));
    else addDynamic(collector);
    return;
  }
  if (api.denoCommand) {
    if (first.kind !== "string") {
      if (first.kind === "list" && first.value.length > 0) addCommand(collector, joinWords(first.value));
      else addDynamic(collector);
      return;
    }
    const second = parseSecondArgument(code, first.end, lang, vars, parseDepth);
    if (!second.present) {
      addCommand(collector, first.value);
      return;
    }
    const arg = second.arg;
    if (arg.kind === "object" && arg.closed) {
      const args = arg.props.get("args");
      if (!args) {
        addCommand(collector, first.value);
      } else if (args.kind === "list") {
        if (args.value.length === 0) addCommand(collector, first.value);
        else addCommand(collector, joinWords([first.value, ...args.value]));
      } else if (args.kind === "string" && args.value.trim() !== "") {
        addCommand(collector, joinWords([first.value, args.value]));
      } else {
        addDynamic(collector);
      }
    } else {
      addDynamic(collector);
    }
    return;
  }
  if (first.kind === "object") {
    addDynamic(collector);
    return;
  }
  if (api.bun) {
    if (first.kind === "list" && first.value.length > 0) addCommand(collector, joinWords(first.value));
    else if (first.kind === "string") addCommand(collector, first.value);
    else addDynamic(collector);
    return;
  }
  if (api.subprocess) {
    if (first.kind === "list") {
      if (first.value.length > 0) {
        const shell = callHasShellTrue(code, argStart, lang, vars, parseDepth);
        addCommand(collector, shell ? first.value.join(" ") : joinWords(first.value));
      }
      return;
    }
    if (first.kind === "string") {
      addCommand(collector, first.value);
      return;
    }
    addDynamic(collector);
    return;
  }
  if (api.spawnArgs || api.system2) {
    if (first.kind === "list") {
      if (first.value.length > 0) addCommand(collector, joinWords(first.value));
      return;
    }
    if (first.kind !== "string") {
      addDynamic(collector);
      return;
    }
    const second = parseSecondArgument(code, first.end, lang, vars, parseDepth);
    if (!second.present) {
      addCommand(collector, first.value);
      return;
    }
    const arg = second.arg;
    if (arg.kind === "object" && arg.closed) {
      if (api.spawnArgs) addCommand(collector, first.value);
      else addDynamic(collector);
      return;
    }
    if (arg.kind === "list") {
      if (arg.value.length === 0) addCommand(collector, first.value);
      else addCommand(collector, joinWords([first.value, ...arg.value]));
      return;
    }
    if (api.system2 && arg.kind === "string") {
      if (arg.value.trim() === "") addCommand(collector, first.value);
      else addCommand(collector, joinWords([first.value, arg.value]));
      return;
    }
    addDynamic(collector);
    return;
  }
  if (first.kind === "string") {
    addCommand(collector, first.value);
    return;
  }
  if (first.kind === "list") {
    if (first.value.length > 0) addCommand(collector, joinWords(first.value));
    return;
  }
  addDynamic(collector);
}

function addExecText(content, lang, vars, collector) {
  if (content.trim() === "") return;
  if (!hasInterpolation(content, lang)) {
    addCommand(collector, unescapeString(content, false));
    return;
  }
  const resolved = resolveStringTemplate(
    { value: content, raw: false, interpolated: true, fstring: false },
    lang,
    vars,
  );
  if (resolved === undefined) addDynamic(collector);
  else addCommand(collector, resolved);
}

function addExecTextAt(content, lang, assignments, pos, collector) {
  if (content.trim() === "") return;
  if (!hasInterpolation(content, lang)) {
    addCommand(collector, unescapeString(content, false));
    return;
  }
  const contexts = callVarContexts(assignments, pos);
  if (contexts.overflow) addDynamic(collector);
  for (const vars of contexts.list) addExecText(content, lang, vars, collector);
}

function readDelimited(code, delimPos) {
  const open = code[delimPos];
  const pairs = { "(": ")", "[": "]", "{": "}", "<": ">" };
  const close = pairs[open] ?? open;
  const paired = Boolean(pairs[open]);
  let depth = 1;
  let content = "";
  let i = delimPos + 1;
  while (i < code.length) {
    const c = code[i];
    if (c === "\\" && i + 1 < code.length) {
      content += c + code[i + 1];
      i += 2;
      continue;
    }
    if (paired && c === open) {
      depth++;
      content += c;
      i++;
      continue;
    }
    if (c === close) {
      depth--;
      if (depth === 0) return { content, end: i + 1, closed: true };
      content += c;
      i++;
      continue;
    }
    content += c;
    i++;
  }
  return { content, end: code.length, closed: false };
}

function collectCommandStrings(code, lang, assignments, collector) {
  if (lang !== "ruby" && lang !== "perl" && lang !== "php") return;
  const kind = langKind(lang);
  const n = code.length;
  let i = 0;
  while (i < n && !collector.truncated) {
    const commentEnd = skipComment(code, i, n, kind);
    if (commentEnd !== undefined) {
      i = commentEnd;
      continue;
    }
    if (kind === "perl" || kind === "ruby") {
      const reEnd = tryRegexEnd(code, i, n, kind);
      if (reEnd !== undefined) {
        i = reEnd;
        continue;
      }
    }
    const c = code[i];
    if (c === "`") {
      let j = i + 1;
      let content = "";
      let closed = false;
      while (j < n) {
        if (code[j] === "\\" && j + 1 < n) {
          content += code[j] + code[j + 1];
          j += 2;
          continue;
        }
        if (code[j] === "`") {
          closed = true;
          j++;
          break;
        }
        content += code[j++];
      }
      if (closed) addExecTextAt(content, lang, assignments, i, collector);
      i = j;
      continue;
    }
    if (
      ((lang === "perl" && c === "q" && code[i + 1] === "x") ||
        (lang === "ruby" && c === "%" && code[i + 1] === "x")) &&
      !/[A-Za-z0-9_$]/.test(code[i - 1] ?? "")
    ) {
      const delimPos = skipSpace(code, i + 2);
      const delim = code[delimPos] ?? "";
      if (delim !== "" && !/[A-Za-z0-9_]/.test(delim)) {
        const quoted = readDelimited(code, delimPos);
        if (quoted.closed) addExecTextAt(quoted.content, lang, assignments, i, collector);
        i = quoted.end;
        continue;
      }
    }
    const parsed = parseStringAt(code, i, n, kind, 0);
    if (parsed) {
      i = parsed.end;
      continue;
    }
    i++;
  }
}

function langKind(lang) {
  if (lang === "python") return "python";
  if (lang === "node" || lang === "nodejs" || lang === "bun" || lang === "deno") return "js";
  if (lang === "ruby") return "ruby";
  if (lang === "perl") return "perl";
  if (lang === "php") return "php";
  if (lang === "lua" || lang === "luajit") return "lua";
  if (lang === "R" || lang === "Rscript") return "r";
  return "other";
}

function skipComment(code, i, limit, kind) {
  const c = code[i];
  if (kind === "python" || kind === "ruby" || kind === "r") {
    if (c !== "#") return undefined;
    let j = i + 1;
    while (j < limit && code[j] !== "\n") j++;
    return j;
  }
  if (kind === "perl") {
    if (c !== "#" || code[i - 1] === "$") return undefined;
    let j = i + 1;
    while (j < limit && code[j] !== "\n") j++;
    return j;
  }
  if (kind === "php") {
    if (c === "#") {
      let j = i + 1;
      while (j < limit && code[j] !== "\n") j++;
      return j;
    }
    if (c === "/" && code[i + 1] === "/") {
      let j = i + 2;
      while (j < limit && code[j] !== "\n") j++;
      return j;
    }
    if (c === "/" && code[i + 1] === "*") {
      const end = code.indexOf("*/", i + 2);
      return end < 0 ? limit : Math.min(limit, end + 2);
    }
    return undefined;
  }
  if (kind === "js") {
    if (c === "/" && code[i + 1] === "/") {
      let j = i + 2;
      while (j < limit && code[j] !== "\n") j++;
      return j;
    }
    if (c === "/" && code[i + 1] === "*") {
      const end = code.indexOf("*/", i + 2);
      return end < 0 ? limit : Math.min(limit, end + 2);
    }
    return undefined;
  }
  if (kind === "lua") {
    if (c === "-" && code[i + 1] === "-") {
      if (code.startsWith("--[[", i)) {
        const end = code.indexOf("]]", i + 4);
        return end < 0 ? limit : Math.min(limit, end + 2);
      }
      let j = i + 2;
      while (j < limit && code[j] !== "\n") j++;
      return j;
    }
    return undefined;
  }
  return undefined;
}

function tryRegexEnd(code, i, limit, kind) {
  if (code[i] !== "/") return undefined;
  if (code[i + 1] === "/" || code[i + 1] === "*") return undefined;
  if (kind !== "perl" && kind !== "ruby" && kind !== "js") return undefined;
  let p = i - 1;
  while (p >= 0 && /\s/.test(code[p])) p--;
  const prev = p >= 0 ? code[p] : "";
  let word = "";
  if (/[A-Za-z_$]/.test(prev)) {
    let q = p;
    while (q >= 0 && /[A-Za-z0-9_$]/.test(code[q])) q--;
    word = code.slice(q + 1, p + 1);
  }
  const REGEX_PREV = new Set(["", "(", "[", "{", ",", ";", ":", "=", "!", "?", "&", "|", "+", "-", "*", "%", "^", "~", "<", ">", "."]);
  const REGEX_WORDS = new Set([
    "return", "typeof", "instanceof", "in", "of", "new", "delete", "void", "throw", "case", "do", "else",
    "yield", "await", "and", "or", "not", "if", "unless", "while", "until", "when", "split", "grep", "map",
    "match", "print", "say",
  ]);
  if ((prev === "+" || prev === "-") && p > 0 && code[p - 1] === prev) return undefined;
  if (kind === "perl") {
    for (const w of ["m", "qr", "s", "tr", "y", "q", "qq", "qw", "qx"]) REGEX_WORDS.add(w);
  }
  const allowed = word !== "" ? REGEX_WORDS.has(word) : REGEX_PREV.has(prev);
  if (!allowed) return undefined;
  let j = i + 1;
  let inClass = false;
  while (j < limit) {
    const ch = code[j];
    if (ch === "\\") {
      j += 2;
      continue;
    }
    if (ch === "\n") return undefined;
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
      while (j < limit && /[A-Za-z]/.test(code[j])) j++;
      return j;
    }
    j++;
  }
  return undefined;
}

function findInterpEnd(code, start, limit, kind, depth) {
  if (depth > MAX_LITERAL_DEPTH) return -1;
  let braces = 1;
  let i = start;
  while (i < limit) {
    const commentEnd = skipComment(code, i, limit, kind);
    if (commentEnd !== undefined) {
      i = commentEnd;
      continue;
    }
    if (kind === "perl" || kind === "ruby" || kind === "js") {
      const reEnd = tryRegexEnd(code, i, limit, kind);
      if (reEnd !== undefined) {
        i = reEnd;
        continue;
      }
    }
    const parsed = parseStringAt(code, i, limit, kind, depth + 1);
    if (parsed) {
      i = parsed.end;
      continue;
    }
    const c = code[i];
    if (c === "{") braces++;
    else if (c === "}") {
      braces--;
      if (braces === 0) return i;
    }
    i++;
  }
  return -1;
}

function parseStringAt(code, i, limit, kind, depth = 0) {
  if (i >= limit) return undefined;
  const c = code[i];
  const literal = (from, to) => [{ type: "literal", from, to }];
  if (kind === "python") {
    let p = i;
    let prefix = "";
    if (c !== "'" && c !== '"') {
      if (!/[rRbBuUfF]/.test(c)) return undefined;
      if (i > 0 && /[A-Za-z0-9_$]/.test(code[i - 1])) return undefined;
      while (p < limit && p - i < 2 && /[rRbBuUfF]/.test(code[p])) {
        prefix += code[p];
        p++;
      }
      if (code[p] !== "'" && code[p] !== '"') return undefined;
    }
    const quote = code[p];
    const triple = code.startsWith(quote.repeat(3), p);
    const delim = triple ? quote.repeat(3) : quote;
    const start = i;
    const contentStart = p + delim.length;
    const isF = /f/i.test(prefix);
    if (!isF) {
      let j = contentStart;
      while (j < limit) {
        if (code[j] === "\\") {
          j += 2;
          continue;
        }
        if (code.startsWith(delim, j)) {
          j += delim.length;
          return { end: j, segments: literal(start, j) };
        }
        if (!triple && code[j] === "\n") return { end: j, segments: literal(start, j) };
        j++;
      }
      return { end: limit, segments: literal(start, limit) };
    }
    const segments = [];
    let segStart = start;
    let j = contentStart;
    while (j < limit) {
      const ch = code[j];
      if (ch === "\\") {
        j += 2;
        continue;
      }
      if (code.startsWith(delim, j)) {
        j += delim.length;
        if (j > segStart) segments.push({ type: "literal", from: segStart, to: j });
        return { end: j, segments };
      }
      if (!triple && ch === "\n") {
        if (j > segStart) segments.push({ type: "literal", from: segStart, to: j });
        return { end: j, segments };
      }
      if (ch === "{" && code[j + 1] === "{") {
        j += 2;
        continue;
      }
      if (ch === "}" && code[j + 1] === "}") {
        j += 2;
        continue;
      }
      if (ch === "{") {
        const close = findInterpEnd(code, j + 1, limit, "python", depth + 1);
        if (close < 0) {
          if (limit > segStart) segments.push({ type: "literal", from: segStart, to: limit });
          return { end: limit, segments };
        }
        if (j > segStart) segments.push({ type: "literal", from: segStart, to: j });
        segments.push({ type: "code", from: j + 1, to: close });
        segStart = close + 1;
        j = close + 1;
        continue;
      }
      j++;
    }
    if (limit > segStart) segments.push({ type: "literal", from: segStart, to: limit });
    return { end: limit, segments };
  }
  if (kind === "js") {
    if (c === "'" || c === '"') {
      let j = i + 1;
      while (j < limit) {
        if (code[j] === "\\") {
          j += 2;
          continue;
        }
        if (code[j] === c) {
          j++;
          return { end: j, segments: literal(i, j) };
        }
        if (code[j] === "\n") return { end: j, segments: literal(i, j) };
        j++;
      }
      return { end: limit, segments: literal(i, limit) };
    }
    if (c === "`") {
      const segments = [];
      let segStart = i;
      let j = i + 1;
      while (j < limit) {
        const ch = code[j];
        if (ch === "\\") {
          j += 2;
          continue;
        }
        if (ch === "`") {
          j++;
          if (j > segStart) segments.push({ type: "literal", from: segStart, to: j });
          return { end: j, segments };
        }
        if (ch === "$" && code[j + 1] === "{") {
          const close = findInterpEnd(code, j + 2, limit, "js", depth + 1);
          if (close < 0) {
            if (limit > segStart) segments.push({ type: "literal", from: segStart, to: limit });
            return { end: limit, segments };
          }
          if (j > segStart) segments.push({ type: "literal", from: segStart, to: j });
          segments.push({ type: "code", from: j + 2, to: close });
          segStart = close + 1;
          j = close + 1;
          continue;
        }
        j++;
      }
      if (limit > segStart) segments.push({ type: "literal", from: segStart, to: limit });
      return { end: limit, segments };
    }
    return undefined;
  }
  if (kind === "ruby") {
    if (c === "'") {
      let j = i + 1;
      while (j < limit) {
        if (code[j] === "\\") {
          j += 2;
          continue;
        }
        if (code[j] === "'") {
          j++;
          return { end: j, segments: literal(i, j) };
        }
        j++;
      }
      return { end: limit, segments: literal(i, limit) };
    }
    if (c === '"' || c === "`") {
      const segments = [];
      let segStart = i;
      let j = i + 1;
      while (j < limit) {
        const ch = code[j];
        if (ch === "\\") {
          j += 2;
          continue;
        }
        if (ch === c) {
          j++;
          if (j > segStart) segments.push({ type: "literal", from: segStart, to: j });
          return { end: j, segments };
        }
        if (c === '"' && ch === "#" && code[j + 1] === "{") {
          const close = findInterpEnd(code, j + 2, limit, "ruby", depth + 1);
          if (close < 0) {
            if (limit > segStart) segments.push({ type: "literal", from: segStart, to: limit });
            return { end: limit, segments };
          }
          if (j > segStart) segments.push({ type: "literal", from: segStart, to: j });
          segments.push({ type: "code", from: j + 2, to: close });
          segStart = close + 1;
          j = close + 1;
          continue;
        }
        j++;
      }
      if (limit > segStart) segments.push({ type: "literal", from: segStart, to: limit });
      return { end: limit, segments };
    }
    return undefined;
  }
  if (kind === "perl") {
    if (c === "'" || c === '"' || c === "`") {
      let j = i + 1;
      while (j < limit) {
        if (code[j] === "\\") {
          j += 2;
          continue;
        }
        if (code[j] === c) {
          j++;
          return { end: j, segments: literal(i, j) };
        }
        j++;
      }
      return { end: limit, segments: literal(i, limit) };
    }
    return undefined;
  }
  if (kind === "php") {
    if (c === "'") {
      let j = i + 1;
      while (j < limit) {
        if (code[j] === "\\") {
          j += 2;
          continue;
        }
        if (code[j] === "'") {
          j++;
          return { end: j, segments: literal(i, j) };
        }
        j++;
      }
      return { end: limit, segments: literal(i, limit) };
    }
    if (c === '"' || c === "`") {
      const segments = [];
      let segStart = i;
      let j = i + 1;
      while (j < limit) {
        const ch = code[j];
        if (ch === "\\") {
          j += 2;
          continue;
        }
        if (ch === c) {
          j++;
          if (j > segStart) segments.push({ type: "literal", from: segStart, to: j });
          return { end: j, segments };
        }
        if (c === '"' && ch === "{" && code[j + 1] === "$") {
          const close = findInterpEnd(code, j + 1, limit, "php", depth + 1);
          if (close < 0) {
            if (limit > segStart) segments.push({ type: "literal", from: segStart, to: limit });
            return { end: limit, segments };
          }
          if (j > segStart) segments.push({ type: "literal", from: segStart, to: j });
          segments.push({ type: "code", from: j + 1, to: close });
          segStart = close + 1;
          j = close + 1;
          continue;
        }
        if (c === '"' && ch === "$" && code[j + 1] === "{") {
          const close = findInterpEnd(code, j + 2, limit, "php", depth + 1);
          if (close < 0) {
            if (limit > segStart) segments.push({ type: "literal", from: segStart, to: limit });
            return { end: limit, segments };
          }
          if (j > segStart) segments.push({ type: "literal", from: segStart, to: j });
          segments.push({ type: "code", from: j + 2, to: close });
          segStart = close + 1;
          j = close + 1;
          continue;
        }
        j++;
      }
      if (limit > segStart) segments.push({ type: "literal", from: segStart, to: limit });
      return { end: limit, segments };
    }
    return undefined;
  }
  if (kind === "lua" || kind === "r" || kind === "other") {
    if (c === "'" || c === '"' || (c === "`" && kind !== "lua")) {
      let j = i + 1;
      while (j < limit) {
        if (code[j] === "\\") {
          j += 2;
          continue;
        }
        if (code[j] === c) {
          j++;
          return { end: j, segments: literal(i, j) };
        }
        j++;
      }
      return { end: limit, segments: literal(i, limit) };
    }
    return undefined;
  }
  return undefined;
}

function scanLiteralRegion(code, start, end, kind, ranges, depth) {
  let i = start;
  while (i < end) {
    const commentEnd = skipComment(code, i, end, kind);
    if (commentEnd !== undefined) {
      if (commentEnd > i) ranges.push([i, commentEnd]);
      i = commentEnd;
      continue;
    }
    if (kind === "perl" || kind === "ruby" || kind === "js") {
      const reEnd = tryRegexEnd(code, i, end, kind);
      if (reEnd !== undefined) {
        if (reEnd > i) ranges.push([i, reEnd]);
        i = reEnd;
        continue;
      }
    }
    const parsed = parseStringAt(code, i, end, kind, depth);
    if (parsed) {
      for (const segment of parsed.segments) {
        if (segment.type === "literal") {
          if (segment.to > segment.from) ranges.push([segment.from, segment.to]);
        } else if (segment.type === "code" && depth < MAX_LITERAL_DEPTH) {
          scanLiteralRegion(code, segment.from, segment.to, kind, ranges, depth + 1);
        }
      }
      i = parsed.end;
      continue;
    }
    i++;
  }
}

// Ranges of comments, regex and non-code string text in interpreter code. An
// API name printed or documented (`print('os.system("rm -rf /")')`, a comment)
// runs nothing; only code outside them is a call. Interpolation regions
// (f-strings, template literals, Ruby `#{}`, PHP `{$}`) stay code.
function literalRanges(code, lang) {
  const ranges = [];
  scanLiteralRegion(code, 0, code.length, langKind(lang), ranges, 0);
  return ranges;
}
const inRange = (ranges, index) => ranges.some(([from, to]) => index >= from && index < to);

function sanitizeCode(code, ranges) {
  const chars = code.split("");
  for (const [from, to] of ranges) {
    for (let i = from; i < to && i < chars.length; i++) {
      if (chars[i] !== "\n") chars[i] = " ";
    }
  }
  return chars.join("");
}

const DECLARATION_BEFORE = /(?:^|[^\w$])(?:function[ \t]*\*?|func|def|fn|sub|proc)[ \t]+$/;
const declarationBefore = (code, index) => DECLARATION_BEFORE.test(code.slice(Math.max(0, index - 64), index));
const DECLARED_NAME = /(?:function[ \t]*\*?|func|def|fn|sub|proc)[ \t]+([A-Za-z_]\w*)[ \t]*\(/g;
// Names the code defines itself (`function system(x)`): a call to such a local
// function is no PHP/OS helper.
function declaredFunctions(sanitized) {
  const out = new Set();
  for (const match of sanitized.matchAll(DECLARED_NAME)) out.add(match[1]);
  return out;
}

function callRegion(code, match, lang) {
  const open = match.index + match[0].length - 1;
  const close = findMatching(code, open, "(", ")", lang);
  return code.slice(match.index, close < 0 ? code.length : close + 1);
}

// An eval-family call, bare or through a global host object: `globalThis.eval(…)`,
// `builtins.eval(…)` and `window.eval(…)` reach the same evaluator. A call on
// any other receiver (`re.compile(…)`) stays out.
const EVAL_CALL_RE =
  /(?<![.\w$>])(?:eval|exec|compile|execfile|Function)\s*\(|(?<![.\w$>])(?:globalThis|builtins|window)\s*\.\s*(?:eval|exec|compile|execfile|Function)\s*\(/g;

function analyzeEvalStrings(code, collector, lang, assignments, literals, sanitized, defined, depth) {
  const re = new RegExp(EVAL_CALL_RE.source, "g");
  for (const match of code.matchAll(re)) {
    if (collector.truncated) break;
    if (inRange(literals, match.index)) continue;
    if (declarationBefore(sanitized, match.index)) continue;
    const callName = /([A-Za-z_]\w*)\s*\($/.exec(match[0])?.[1] ?? "";
    if (callName !== "" && defined.has(callName)) continue;
    const argStart = match.index + match[0].length;
    const contexts = callVarContexts(assignments, match.index, callRegion(code, match, lang));
    if (contexts.overflow) addDynamic(collector);
    for (const vars of contexts.list) {
      if (collector.truncated) break;
      if (callName === "Function") {
        const args = parseCallArguments(code, argStart, lang, vars, 0);
        for (const entry of args) {
          if (entry.arg.kind === "string" && entry.arg.value.trim() !== "") {
            analyzeCode(entry.arg.value, collector, lang, depth + 1);
          } else if (entry.arg.kind !== "string" && entry.arg.kind !== "none") {
            addDynamic(collector);
          }
        }
        continue;
      }
      const arg = parseArgumentAt(code, argStart, lang, vars, 0);
      if (arg.kind === "string") {
        if (arg.value.trim() !== "") analyzeCode(arg.value, collector, lang, depth + 1);
      } else if (arg.kind !== "none") {
        addDynamic(collector);
      }
    }
  }
}

function analyzeCode(code, collector, lang = "", depth = 0) {
  if (typeof code !== "string") return;
  // Code past the size cap or the eval nesting depth is not parsed; fail closed
  // (truncated + dynamic) instead of returning silently.
  if (code.length > MAX_CODE || depth > MAX_EVAL_DEPTH) {
    collector.truncated = true;
    addDynamic(collector);
    return;
  }
  const assignments = collectStringVars(code, lang);
  const callRe = new RegExp(EXEC_CALL_RE.source, "g");
  const literals = literalRanges(code, lang);
  const sanitized = sanitizeCode(code, literals);
  const defined = declaredFunctions(sanitized);
  for (const match of code.matchAll(callRe)) {
    if (collector.truncated) break;
    if (inRange(literals, match.index)) continue;
    if (declarationBefore(sanitized, match.index)) continue;
    const bare = /^([A-Za-z_]\w*)\s*\($/.exec(match[0]);
    if (bare && defined.has(bare[1])) continue;
    const argStart = match.index + match[0].length;
    const contexts = callVarContexts(assignments, match.index, callRegion(code, match, lang));
    if (contexts.overflow) addDynamic(collector);
    for (const vars of contexts.list) {
      if (collector.truncated) break;
      analyzeCall(code, match[0], argStart, collector, lang, vars, 0);
    }
  }
  if (!collector.truncated) {
    analyzeEvalStrings(code, collector, lang, assignments, literals, sanitized, defined, depth);
  }
  if (!collector.truncated) collectCommandStrings(code, lang, assignments, collector);
}

/**
 * Analyze interpreter code on its own (the inline program of `python -c`,
 * a heredoc or code echoed into an interpreter): the commands it runs and
 * the execution calls whose command is built at run time.
 * @param {string} code
 * @param {string} [lang]
 * @returns {{ commands: string[], dynamic: { kind: string, reason: string }[] }}
 */
export function analyzeInterpreterCode(code, lang = "") {
  // `python3.12` analyzes as python (the language, not the binary name).
  const language = /^python[0-9.]*$/.test(lang) ? "python" : lang;
  const collector = createCollector();
  analyzeCode(code, collector, language);
  return collectorResult(collector);
}

// End of arithmetic (`$((...))` / `((...))`) in raw shell text: the shared
// `arithmeticEnd` lives in lex.mjs.

// Raw shell text split at unquoted operators, skipping comments and here-doc
// bodies, so echoed input to an interpreter can be matched with its `|`. Also
// records here-doc bodies with the simple command that owns them.
function shellScan(command) {
  const out = [];
  const heredocs = [];
  const n = command.length;
  let buf = "";
  let sepBefore = "";
  let quote = "";
  let wordStart = true;
  const pending = [];
  const flush = (sep) => {
    if (buf.trim() !== "") out.push({ text: buf, sepBefore });
    buf = "";
    sepBefore = sep;
    wordStart = true;
  };
  let i = 0;
  while (i < n) {
    const c = command[i];
    if (quote) {
      buf += c;
      if (quote === "'") {
        if (c === "'") quote = "";
      } else if (c === "\\" && i + 1 < n) {
        buf += command[++i];
      } else if (c === '"') {
        quote = "";
      }
      i++;
      continue;
    }
    if (c === "'" || c === '"') {
      quote = c;
      buf += c;
      wordStart = false;
      i++;
      continue;
    }
    if (c === "$" && command[i + 1] === "(" && command[i + 2] === "(") {
      const end = arithmeticEnd(command, i + 1);
      buf += command.slice(i, end);
      wordStart = false;
      i = end;
      continue;
    }
    if (c === "(" && command[i + 1] === "(" && wordStart) {
      const end = arithmeticEnd(command, i);
      buf += command.slice(i, end);
      wordStart = false;
      i = end;
      continue;
    }
    if (c === "\\" && i + 1 < n) {
      buf += c + command[i + 1];
      i += 2;
      wordStart = false;
      continue;
    }
    if (c === "#" && wordStart) {
      while (i < n && command[i] !== "\n") i++;
      continue;
    }
    if (c === "<" && command[i + 1] === "<" && command[i + 2] === "<") {
      // Here-string (`<<<`): the operand is a word, not a here-document.
      buf += "<<<";
      wordStart = false;
      i += 3;
      continue;
    }
    if (c === "<" && command[i + 1] === "<" && command[i + 2] !== "<") {
      let j = i + 2;
      const strip = command[j] === "-";
      if (strip) j++;
      while (j < n && (command[j] === " " || command[j] === "\t")) j++;
      let word = "";
      let dq = "";
      const dstart = i;
      while (j < n) {
        const ch = command[j];
        if (dq) {
          if (ch === dq) {
            dq = "";
            j++;
            continue;
          }
          if (dq === '"' && ch === "\\" && j + 1 < n) {
            word += command[++j];
            j++;
            continue;
          }
          word += ch;
          j++;
          continue;
        }
        if (ch === "'" || ch === '"') {
          dq = ch;
          j++;
          continue;
        }
        if (ch === "\\" && j + 1 < n) {
          word += command[++j];
          j++;
          continue;
        }
        if (/\s/.test(ch) || /[;&|<>()]/.test(ch)) break;
        word += ch;
        j++;
      }
      buf += command.slice(dstart, j);
      if (word !== "") pending.push({ strip, word, owner: out.length });
      wordStart = false;
      i = j;
      continue;
    }
    if (c === "\n") {
      flush("\n");
      i++;
      if (pending.length > 0) {
        const snapshot = out.slice();
        let pos = i;
        for (const heredoc of pending.splice(0)) {
          const bodyStart = pos;
          let bodyEnd = pos;
          let found = false;
          while (pos <= n) {
            const nl = command.indexOf("\n", pos);
            const end = nl < 0 ? n : nl;
            const line = command.slice(pos, end);
            if ((heredoc.strip ? line.replace(/^\t+/, "") : line) === heredoc.word) {
              bodyEnd = pos > bodyStart ? pos - 1 : bodyStart;
              found = true;
              pos = nl < 0 ? n : nl + 1;
              break;
            }
            if (nl < 0) {
              bodyEnd = n;
              pos = n;
              break;
            }
            pos = nl + 1;
          }
          if (found) {
            heredocs.push({ body: command.slice(bodyStart, bodyEnd), owner: heredoc.owner, segments: snapshot });
          }
        }
        i = pos;
      }
      continue;
    }
    if (c === "|" || c === "&" || c === ";" || c === "(" || c === ")") {
      let sep = c;
      let skip = 1;
      if (c === "|") {
        if (command[i + 1] === "|") {
          sep = "||";
          skip = 2;
        } else if (command[i + 1] === "&") {
          sep = "pipe";
          skip = 2;
        } else {
          sep = "pipe";
        }
      } else if (c === "&") {
        if (command[i + 1] === "&") {
          sep = "&&";
          skip = 2;
        } else {
          sep = "&";
        }
      } else if (c === ";") {
        while (i + skip < n && command[i + skip] === ";") skip++;
        sep = ";";
      }
      flush(sep);
      i += skip;
      continue;
    }
    if (/\s/.test(c)) {
      buf += c;
      wordStart = true;
      i++;
      continue;
    }
    buf += c;
    wordStart = false;
    i++;
  }
  flush("");
  return { segments: out, heredocs };
}

function rawShellWords(text) {
  const words = [];
  const n = text.length;
  let i = 0;
  while (i < n) {
    while (i < n && /\s/.test(text[i])) i++;
    if (i >= n) break;
    if (text[i] === "#") break;
    let value = "";
    let literal = true;
    let started = false;
    while (i < n && !/\s/.test(text[i])) {
      const c = text[i];
      if (c === "'") {
        started = true;
        const end = text.indexOf("'", i + 1);
        if (end < 0) {
          literal = false;
          value += text.slice(i + 1);
          i = n;
        } else {
          value += text.slice(i + 1, end);
          i = end + 1;
        }
        continue;
      }
      if (c === '"') {
        started = true;
        i++;
        let closed = false;
        while (i < n) {
          const d = text[i];
          if (d === '"') {
            i++;
            closed = true;
            break;
          }
          if (d === "\\" && i + 1 < n) {
            const next = text[i + 1];
            if (next === "\n") {
              i += 2;
              continue;
            }
            if ('"\\$`'.includes(next)) {
              value += next;
              i += 2;
              continue;
            }
            value += `\\${next}`;
            i += 2;
            continue;
          }
          if (d === "$" || d === "`") literal = false;
          value += d;
          i++;
        }
        if (!closed) literal = false;
        continue;
      }
      if (c === "\\" && i + 1 < n) {
        const next = text[i + 1];
        if (next === "\n") {
          i += 2;
          continue;
        }
        value += next;
        started = true;
        i += 2;
        continue;
      }
      if (c === "$" || c === "`") literal = false;
      if (c === "*" || c === "?" || c === "[") literal = false;
      value += c;
      started = true;
      i++;
    }
    if (started) words.push({ value, literal });
  }
  return words;
}

function decodePrintfEscapes(text) {
  return text.replace(
    /\\(?:x([0-9a-fA-F]{1,2})|u([0-9a-fA-F]{1,4})|U([0-9a-fA-F]{1,8})|0([0-7]{1,3})|([0-7]{1,3})|(.))/g,
    (_, hex, uni, wide, zeroOct, oct, ch) => {
      if (hex !== undefined) return String.fromCharCode(parseInt(hex, 16));
      if (uni !== undefined) return String.fromCharCode(parseInt(uni, 16));
      if (wide !== undefined) {
        const cp = parseInt(wide, 16);
        return cp <= 0x10ffff ? String.fromCodePoint(cp) : "";
      }
      const octal = zeroOct ?? oct;
      if (octal !== undefined) return String.fromCharCode(parseInt(octal, 8) & 0xff);
      switch (ch) {
        case "n":
          return "\n";
        case "t":
          return "\t";
        case "r":
          return "\r";
        case "a":
          return "\x07";
        case "b":
          return "\b";
        case "f":
          return "\f";
        case "v":
          return "\v";
        case "e":
        case "E":
          return "\x1b";
        case "\\":
          return "\\";
        case '"':
          return '"';
        case "'":
          return "'";
        default:
          return ch;
      }
    },
  );
}

function applyPrintf(format, args) {
  let out = "";
  let argIndex = 0;
  let conversions = 0;
  for (let pass = 0; pass < 1 + args.length; pass++) {
    let consumed = 0;
    let i = 0;
    let literal = "";
    while (i < format.length) {
      const c = format[i];
      if (c !== "%") {
        literal += c;
        i++;
        continue;
      }
      if (format[i + 1] === "%") {
        literal += "%";
        i += 2;
        continue;
      }
      const m = /^%[-+ #0']*[0-9*]*(?:\.[0-9*]+)?(?:hh|h|ll|l|L|j|t|z)?([diouxXeEfgGcsbq])/.exec(format.slice(i));
      if (!m) return undefined;
      conversions++;
      const spec = m[1];
      if (spec !== "s" && spec !== "b" && spec !== "c" && spec !== "q") return undefined;
      out += decodePrintfEscapes(literal);
      literal = "";
      const arg = argIndex < args.length ? args[argIndex++] : "";
      consumed++;
      if (spec === "s" || spec === "q") out += arg;
      else if (spec === "b") out += decodePrintfEscapes(arg);
      else out += arg.slice(0, 1);
      i += m[0].length;
    }
    out += decodePrintfEscapes(literal);
    if (conversions === 0 || consumed === 0 || argIndex >= args.length) break;
  }
  return out;
}

function echoedCode(segment) {
  const words = rawShellWords(segment);
  if (words.length === 0) return { present: false };
  const values = words.map((w) => w.value);
  const ci = commandIndex(values);
  if (ci < 0) return { present: false };
  const name = baseName(values[ci]);
  if (name !== "echo" && name !== "printf") return { present: false };
  const args = words.slice(ci + 1);
  if (name === "echo") {
    let idx = 0;
    while (idx < args.length && /^-[neE]+$/.test(args[idx].value)) {
      if (!args[idx].literal) return { present: true, dynamic: true };
      idx++;
    }
    const rest = args.slice(idx);
    if (rest.some((w) => !w.literal)) return { present: true, dynamic: true };
    return { present: true, code: rest.map((w) => w.value).join(" ") };
  }
  let idx = 0;
  while (idx < args.length && args[idx].value.startsWith("-") && args[idx].value !== "-") {
    const opt = args[idx].value;
    if (opt === "--") {
      idx++;
      break;
    }
    if (opt === "-v" || opt.startsWith("-v")) return { present: true, ignore: true };
    if (!args[idx].literal) return { present: true, dynamic: true };
    idx++;
  }
  const format = args[idx];
  if (!format) return { present: true, code: "" };
  if (!format.literal) return { present: true, dynamic: true };
  const rest = args.slice(idx + 1);
  if (rest.some((w) => !w.literal)) return { present: true, dynamic: true };
  const result = applyPrintf(format.value, rest.map((w) => w.value));
  if (result === undefined) return { present: true, dynamic: true };
  return { present: true, code: result };
}

function readsStdin(interpreter, rest) {
  if (interpreter === "python" && rest.some((tok) => tok === "-m" || (tok.startsWith("-m") && tok.length > 2))) {
    // `python -m module` runs the module, not stdin code.
    return false;
  }
  if (interpreter === "deno" && rest[0] === "run") {
    let hasDash = false;
    for (let i = 1; i < rest.length; i++) {
      const tok = rest[i];
      if (tok === "-") {
        hasDash = true;
        continue;
      }
      if (tok.startsWith("-")) continue;
      return false;
    }
    return hasDash;
  }
  let hasDash = false;
  for (let i = 0; i < rest.length; i++) {
    const tok = rest[i];
    if (tok === "--") {
      for (i++; i < rest.length; i++) {
        if (rest[i] === "-") {
          hasDash = true;
          continue;
        }
        return false;
      }
      break;
    }
    if (tok === "-") {
      hasDash = true;
      continue;
    }
    if (tok.startsWith("-")) continue;
    return false;
  }
  return hasDash || rest.length === 0 || rest.every((tok) => tok.startsWith("-"));
}

function stdinInterpreter(tokens) {
  const start = commandStart(tokens);
  if (start < 0) return undefined;
  const rawName = baseName(tokens[start]).replace(/^.*\//, "");
  if (!INTERPRETER_NAME.test(rawName)) return undefined;
  const interpreter = /^python[0-9.]*$/.test(rawName) ? "python" : rawName;
  const rest = tokens.slice(start + 1);
  if (inlineCode(interpreter, rest) !== undefined) return undefined;
  if (!readsStdin(interpreter, rest)) return undefined;
  return interpreter;
}

function hereString(segmentText) {
  const n = segmentText.length;
  let quote = "";
  for (let i = 0; i < n; i++) {
    const c = segmentText[i];
    if (quote) {
      if (quote === "'") {
        if (c === "'") quote = "";
      } else if (c === "\\" && i + 1 < n) {
        i++;
      } else if (c === '"') {
        quote = "";
      }
      continue;
    }
    if (c === "'" || c === '"') {
      quote = c;
      continue;
    }
    if (c === "\\" && i + 1 < n) {
      i++;
      continue;
    }
    if (c === "<" && segmentText[i + 1] === "<" && segmentText[i + 2] === "<") {
      const words = rawShellWords(segmentText.slice(i + 3));
      if (words.length === 0) return { present: true, missing: true };
      return { present: true, value: words[0].value, literal: words[0].literal };
    }
  }
  return { present: false };
}

function segmentInterpreter(segmentText) {
  const tokens = lexCommand(segmentText)[0] ?? [];
  return stdinInterpreter(tokens);
}

function passesStdin(segmentText) {
  const tokens = lexCommand(segmentText)[0] ?? [];
  const start = commandStart(tokens);
  if (start < 0) return false;
  const name = baseName(tokens[start]);
  if (name === "tee") return true;
  if (name !== "cat") return false;
  const rest = tokens.slice(start + 1);
  return rest.every((token) => token === "-" || token.startsWith("-"));
}

function segmentProducer(segmentText) {
  const here = hereString(segmentText);
  if (here.present) {
    if (here.missing) return { present: true, ignore: true };
    return { present: true, dynamic: !here.literal, code: here.literal ? here.value : undefined };
  }
  return echoedCode(segmentText);
}

function envSplitPayload(tokens) {
  let k = 0;
  while (k < tokens.length && (SHELL_KEYWORDS.has(tokens[k]) || /^[A-Za-z_]\w*=/.test(tokens[k]))) k++;
  if (k >= tokens.length) return undefined;
  if (baseName(tokens[k]) !== "env") return undefined;
  for (let j = k + 1; j < tokens.length; j++) {
    const token = tokens[j];
    if (token === "--") return undefined;
    if (token === "-S" || token === "--split-string") {
      const payload = tokens[j + 1];
      if (payload === undefined) return undefined;
      const rest = tokens.slice(j + 2);
      return rest.length > 0 ? `${payload} ${joinWords(rest)}` : payload;
    }
    if (token.startsWith("--split-string=")) {
      const payload = token.slice("--split-string=".length);
      const rest = tokens.slice(j + 1);
      return rest.length > 0 ? `${payload} ${joinWords(rest)}` : payload;
    }
    if (/^-S./.test(token)) {
      const payload = token.slice(2);
      const rest = tokens.slice(j + 1);
      return rest.length > 0 ? `${payload} ${joinWords(rest)}` : payload;
    }
    if (token.startsWith("--")) {
      if (token === "--unset" || token === "--chdir") j++;
      continue;
    }
    if (token.startsWith("-")) {
      if (token === "-u" || token === "-C" || /^-[A-Za-z]*[uC]$/.test(token)) j++;
      continue;
    }
    return undefined;
  }
  return undefined;
}

function extractInterpretersInto(command, collector, depth) {
  const codes = [];
  for (const tokens of lexCommand(command)) {
    const split = envSplitPayload(tokens);
    if (split !== undefined) {
      if (depth >= MAX_ENV_DEPTH) collector.truncated = true;
      else extractInterpretersInto(split, collector, depth + 1);
    }
    const start = commandStart(tokens);
    if (start < 0) continue;
    const name = baseName(tokens[start]).replace(/^.*\//, "");
    if (!INTERPRETER_NAME.test(name)) continue;
    const interpreter = /^python[0-9.]*$/.test(name) ? "python" : name;
    const code = inlineCode(interpreter, tokens.slice(start + 1));
    if (code !== undefined) codes.push({ code, lang: interpreter });
  }
  const { segments, heredocs } = shellScan(command);
  for (const heredoc of heredocs) {
    const owner = heredoc.segments[heredoc.owner];
    if (!owner) continue;
    let interpreter = segmentInterpreter(owner.text);
    if (!interpreter) {
      for (let k = heredoc.owner + 1; k < heredoc.segments.length; k++) {
        if (heredoc.segments[k].sepBefore !== "pipe") break;
        const found = segmentInterpreter(heredoc.segments[k].text);
        if (found) {
          interpreter = found;
          break;
        }
      }
    }
    if (interpreter) codes.push({ code: heredoc.body, lang: interpreter });
  }
  let carry = null;
  for (let index = 0; index < segments.length; index++) {
    const segment = segments[index];
    if (index === 0 || segment.sepBefore !== "pipe") carry = null;
    const own = segmentProducer(segment.text);
    let input = null;
    if (own.present) {
      if (!own.ignore) input = own.dynamic ? { dynamic: true } : { code: own.code };
    } else if (carry) {
      input = carry;
    }
    const interpreter = segmentInterpreter(segment.text);
    if (interpreter) {
      if (input) {
        if (input.dynamic) addDynamic(collector);
        else if (input.code !== undefined) codes.push({ code: input.code, lang: interpreter });
      }
      carry = null;
    } else if (passesStdin(segment.text)) {
      carry = input;
    } else if (own.present && !own.ignore) {
      carry = input;
    } else {
      carry = null;
    }
  }
  for (const entry of codes) {
    analyzeCode(entry.code, collector, entry.lang);
    if (collector.truncated) break;
  }
}

/**
 * @param {string} command
 * @returns {{ commands: string[], dynamic: { kind: string, reason: string }[] }}
 */
export function extractInterpreters(command) {
  const collector = createCollector();
  extractInterpretersInto(command, collector, 0);
  return collectorResult(collector);
}
