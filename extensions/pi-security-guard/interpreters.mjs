// pi-security-guard — interpreter inline-code analyzer.
//
// Finds shell commands an interpreter's inline program hands to an execution
// API (`os.system("rm -rf /")`, `subprocess.run(["rm", "-rf"])`,
// `child_process.execSync("...")`, heredoc programs), so the shell backstops
// and the destructive catalog judge the command as if it were typed. A string
// only printed or compared is not extracted as a command. Calls whose command is an expression
// are reported as dynamic (strict's fail-closed layer uses that).
//
// Pure, no I/O.

import { joinWords, lexCommand } from "./lex.mjs";
import { baseName } from "./words.mjs";

const MAX_COMMANDS = 32;
const MAX_DYNAMIC = 8;
const MAX_CODE = 64 * 1024;

const INTERPRETERS = /^(?:python[0-9.]*|node|nodejs|bun|deno|ruby|perl|php|lua|luajit|Rscript|R)$/;
const WRAPPERS = new Set(["env", "command", "exec", "nohup", "time", "timeout", "nice", "stdbuf", "setsid"]);

const HEREDOC_CODE =
  /\b(?:python[0-9.]*|node|nodejs|bun|deno|ruby|perl|php|lua|luajit)\b[^\n]*<<-?\s*(['"]?)([A-Za-z_][\w.-]*)\1\s*\n([\s\S]*?)\n\2(?:\n|$)/g;

const EXEC_CALL_RE =
  /(?:\b(?:os\s*\.\s*(?:system|popen))|\bsubprocess\s*\.\s*(?:run|call|check_call|check_output|Popen)|\b(?:child_process|cp|nodeChildProcess)\s*\.\s*(?:exec|execSync|execFile|execFileSync|spawn|spawnSync)|(?:require\s*\(\s*['"](?:node:)?child_process['"]\s*\)|process\s*\.\s*getBuiltinModule\s*\(\s*['"](?:node:)?child_process['"]\s*\))\s*\.\s*(?:exec|execSync|execFile|execFileSync|spawn|spawnSync)|(?<![.\w$])(?:exec|spawn|execSync|execFileSync|spawnSync)\s*\()\s*\(/g;

function commandStart(tokens) {
  let i = 0;
  while (i < tokens.length) {
    const word = tokens[i];
    if (/^[A-Za-z_]\w*=/.test(word)) {
      i++;
      continue;
    }
    const name = baseName(word);
    if (!WRAPPERS.has(name)) return i;
    i++;
    while (i < tokens.length && (tokens[i].startsWith("-") || tokens[i].includes("=") || /^[\d.]+[smhd]?$/.test(tokens[i]))) {
      i++;
    }
  }
  return -1;
}

function inlineCode(interpreter, rest) {
  for (let i = 0; i < rest.length; i++) {
    const token = rest[i];
    if (token === "--") return undefined;
    if (interpreter === "python" || /^python[0-9.]+$/.test(interpreter)) {
      if (token === "-c") return rest[i + 1];
      if (token.startsWith("-c") && token.length > 2) return token.slice(2);
    } else if (interpreter === "node" || interpreter === "nodejs") {
      if (token === "-e" || token === "-p" || token === "--eval" || token === "--print") return rest[i + 1];
      if (token.startsWith("--eval=")) return token.slice("--eval=".length);
      if (token.startsWith("--print=")) return token.slice("--print=".length);
      if ((token.startsWith("-e") || token.startsWith("-p")) && token.length > 2) return token.slice(2);
    } else if (interpreter === "bun") {
      if (token === "-e" || token === "--eval") return rest[i + 1];
      if (token.startsWith("--eval=")) return token.slice("--eval=".length);
      if (token.startsWith("-e") && token.length > 2) return token.slice(2);
    } else if (interpreter === "deno") {
      if (token === "eval") return rest[i + 1];
    } else if (interpreter === "ruby" || interpreter === "perl" || interpreter === "lua" || interpreter === "luajit" || interpreter === "Rscript" || interpreter === "R") {
      if (/^-[A-Za-z]*e$/.test(token)) return rest[i + 1];
      if (token.startsWith("-e") && token.length > 2) return token.slice(2);
    } else if (interpreter === "php") {
      if (token === "-r") return rest[i + 1];
      if (token.startsWith("-r") && token.length > 2) return token.slice(2);
    }
  }
  return undefined;
}

function unescapeString(text, raw = false) {
  if (raw) return text;
  return text.replace(/\\(.)/g, (_, c) => (c === "n" ? "\n" : c === "t" ? "\t" : c === "r" ? "\r" : c));
}

/** Parse one string literal at `pos` (returns value, end, raw, f-string flag). */
function parseString(code, pos) {
  let i = pos;
  let prefix = "";
  while (i < code.length && /[rbuRBUfF]/.test(code[i]) && i - pos < 2) {
    prefix += code[i];
    i++;
  }
  const quote = code[i];
  if (quote !== "'" && quote !== '"' && quote !== "`") return undefined;
  if (quote === "`") return undefined; // template literals may interpolate; treat as expression
  let value = "";
  for (let j = i + 1; j < code.length; j++) {
    const c = code[j];
    if (c === "\\") {
      if (j + 1 < code.length) {
        const next = code[++j];
        value += `\\${next}`;
      }
      continue;
    }
    if (c === quote) return { value, end: j + 1, raw: /r/i.test(prefix), interpolated: /f/i.test(prefix) };
    value += c;
  }
  return undefined;
}

function parseList(code, pos) {
  // `[ "rm", "-rf", f ]`: only plain string literals are a static command.
  let i = pos + 1;
  const words = [];
  let dynamic = false;
  while (i < code.length) {
    while (i < code.length && /[\s,]/.test(code[i])) i++;
    if (code[i] === "]") return { words, end: i + 1, dynamic };
    if (code[i] === "'" || code[i] === '"') {
      const str = parseString(code, i);
      if (!str) return { words, end: i, dynamic: true };
      if (str.interpolated) dynamic = true;
      words.push(unescapeString(str.value, str.raw));
      i = str.end;
      continue;
    }
    // Skip one simple expression up to the next top-level comma or `]`.
    dynamic = true;
    let depth = 0;
    for (; i < code.length; i++) {
      const c = code[i];
      if (c === "'" || c === '"') {
        const str = parseString(code, i);
        if (str) {
          i = str.end - 1;
          continue;
        }
      }
      if (c === "(" || c === "[" || c === "{") depth++;
      else if (c === ")" || c === "}" || c === "]") {
        if (c === "]" && depth === 0) return { words, end: i + 1, dynamic };
        depth = Math.max(0, depth - 1);
      } else if (c === "," && depth === 0) {
        i++;
        break;
      }
    }
  }
  return { words, end: i, dynamic };
}

function parseFirstArg(code, pos) {
  let i = pos;
  while (i < code.length && /\s/.test(code[i])) i++;
  if (i >= code.length) return { kind: "none", end: i };
  const c = code[i];
  if (c === "'" || c === '"' || (/[rbuRBUfF]/.test(c) && /['"]/.test(code[i + 1] ?? ""))) {
    const str = parseString(code, i);
    if (!str) return { kind: "dynamic", end: i };
    if (str.interpolated) return { kind: "dynamic", end: str.end };
    return { kind: "string", value: unescapeString(str.value, str.raw), end: str.end };
  }
  if (c === "[") {
    const list = parseList(code, i);
    if (list.dynamic || list.words.length === 0) return { kind: "dynamic", end: list.end };
    return { kind: "list", value: list.words, end: list.end };
  }
  // Skip an expression (identifier, call, f-string …) to the matching `)`.
  return { kind: "dynamic", end: i };
}

function analyzeCode(code, commands, dynamic) {
  if (typeof code !== "string" || code.length > MAX_CODE) return;
  const callRe = new RegExp(EXEC_CALL_RE.source, "g");
  for (const match of code.matchAll(callRe)) {
    if (commands.length >= MAX_COMMANDS || dynamic.length >= MAX_DYNAMIC) break;
    const arg = parseFirstArg(code, match.index + match[0].length);
    if (arg.kind === "string" && arg.value.trim() !== "") {
      commands.push(arg.value);
    } else if (arg.kind === "list") {
      commands.push(joinWords(arg.value));
    } else if (arg.kind === "dynamic" && dynamic.length < MAX_DYNAMIC) {
      dynamic.push({ kind: "interpreter-exec", reason: "interpreter code runs a command built at run time" });
    }
  }
}

/**
 * @param {string} command
 * @returns {{ commands: string[], dynamic: { kind: string, reason: string }[] }}
 */
export function extractInterpreters(command) {
  const commands = [];
  const dynamic = [];
  const codes = [];
  for (const tokens of lexCommand(command)) {
    const start = commandStart(tokens);
    if (start < 0) continue;
    const name = baseName(tokens[start]).replace(/^.*\//, "");
    if (!INTERPRETERS.test(name)) continue;
    const interpreter = /^python[0-9.]*$/.test(name) ? "python" : name;
    const code = inlineCode(interpreter, tokens.slice(start + 1));
    if (code !== undefined) codes.push(code);
  }
  for (const match of command.matchAll(HEREDOC_CODE)) {
    codes.push(match[3]);
  }
  for (const code of codes) {
    analyzeCode(code, commands, dynamic);
    if (commands.length >= MAX_COMMANDS) break;
  }
  return { commands: [...new Set(commands.slice(0, MAX_COMMANDS))], dynamic: dynamic.slice(0, MAX_DYNAMIC) };
}
