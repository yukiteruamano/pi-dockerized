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

import { joinWords, lexCommand } from "./lex.mjs";
import { baseName, commandIndex } from "./words.mjs";

const MAX_COMMANDS = 32;
const MAX_DYNAMIC = 8;
const MAX_CODE = 64 * 1024;

const INTERPRETERS = /^(?:python[0-9.]*|node|nodejs|bun|deno|ruby|perl|php|lua|luajit|Rscript|R)$/;
const WRAPPERS = new Set(["env", "command", "exec", "nohup", "time", "timeout", "nice", "stdbuf", "setsid"]);

const NODE_CHILD = "(?:exec|execSync|execFile|execFileSync|spawn|spawnSync)";
const PHP_FUNCS = "(?:shell_exec|passthru|proc_open|popen|system|system2)";

// Calls that hand a command to the OS. The API name is followed by the `(`;
// the argument parser starts right after it.
const EXEC_CALL_RE = new RegExp(
  "(?:" +
    "\\bos\\s*\\.\\s*(?:system|popen|execute)\\b" +
    "|\\bsubprocess\\s*\\.\\s*(?:run|call|check_call|check_output|Popen)\\b" +
    "|\\bio\\s*\\.\\s*popen\\b" +
    `|\\b(?:child_process|cp|nodeChildProcess)\\s*\\.\\s*${NODE_CHILD}\\b` +
    `|(?:require\\s*\\(\\s*['"](?:node:)?child_process['"]\\s*\\)|process\\s*\\.\\s*getBuiltinModule\\s*\\(\\s*['"](?:node:)?child_process['"]\\s*\\))\\s*\\.\\s*${NODE_CHILD}\\b` +
    "|\\bDeno\\s*\\.\\s*(?:run|Command)\\b" +
    "|\\bBun\\s*\\.\\s*(?:spawn|spawnSync)\\b" +
    `|(?<![.\\w$>])${PHP_FUNCS}\\b` +
    "|(?<![.\\w$>])(?:exec|spawn|execSync|execFileSync|spawnSync|execFile)\\b" +
    ")\\s*\\(",
  "g",
);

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
  const isPython = interpreter === "python" || /^python[0-9.]+$/.test(interpreter);
  const isRubyPerl = interpreter === "ruby" || interpreter === "perl";
  for (let i = 0; i < rest.length; i++) {
    const token = rest[i];
    if (token === "--") return undefined;
    if (isPython) {
      if (token === "-c") return rest[i + 1];
      const m = /^-[bBdEiIOqsSuvVx]*c([\s\S]*)$/.exec(token);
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
      if (token === "eval") return rest[i + 1];
      continue;
    }
    if (isRubyPerl) {
      const m = /^-[0-7lnapw]*([eE])([\s\S]*)$/.exec(token);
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

function looksLikeString(code, pos) {
  const c = code[pos];
  if (c === "'" || c === '"') return true;
  if (!c || !/[rbuRBUfF]/.test(c)) return false;
  let j = pos + 1;
  while (j < code.length && j - pos < 2 && /[rbuRBUfF]/.test(code[j])) j++;
  return code[j] === "'" || code[j] === '"';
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

function skipSpace(code, pos) {
  let i = pos;
  while (i < code.length && /\s/.test(code[i])) i++;
  return i;
}

function argumentComplete(code, end) {
  const i = skipSpace(code, end);
  return i >= code.length || code[i] === ")" || code[i] === ",";
}

function parseList(code, pos) {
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
    if (looksLikeString(code, i)) {
      const str = parseString(code, i);
      if (!str) {
        dynamic = true;
        break;
      }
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
      if (looksLikeString(code, i)) {
        const str = parseString(code, i);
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

function findMatching(code, pos, open, close) {
  let depth = 0;
  for (let i = pos; i < code.length; i++) {
    if (looksLikeString(code, i)) {
      const str = parseString(code, i);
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

function parseArgumentAt(code, pos) {
  const i = skipSpace(code, pos);
  if (i >= code.length) return { kind: "none", end: i };
  if (looksLikeString(code, i)) {
    const str = parseString(code, i);
    if (!str || str.interpolated) return { kind: "dynamic", end: str ? str.end : i };
    if (!argumentComplete(code, str.end)) return { kind: "dynamic", end: str.end };
    return { kind: "string", value: unescapeString(str.value, str.raw), end: str.end };
  }
  const c = code[i];
  if (c === "[") {
    const list = parseList(code, i);
    if (list.dynamic || !list.closed || !argumentComplete(code, list.end)) {
      return { kind: "dynamic", end: list.end };
    }
    return { kind: "list", value: list.words, end: list.end };
  }
  if (c === "{") {
    const obj = parseObject(code, i);
    if (!obj.closed || !argumentComplete(code, obj.end)) return { kind: "dynamic", end: obj.end };
    return obj;
  }
  return { kind: "dynamic", end: i };
}
function parseObject(code, pos) {
  const end = findMatching(code, pos, "{", "}");
  const closed = end >= 0;
  const limit = closed ? end : code.length;
  const props = new Map();
  const properties = [];
  let start = pos + 1;
  let depth = 0;
  for (let i = start; i <= limit; i++) {
    if (i < limit && looksLikeString(code, i)) {
      const str = parseString(code, i);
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
    if (looksLikeString(text, 0)) {
      const str = parseString(text, 0);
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
    props.set(key, parseArgumentAt(valueText, 0));
  }
  return { kind: "object", props, end: closed ? end + 1 : code.length, closed };
}

function parseSecondArgument(code, firstEnd) {
  const i = skipSpace(code, firstEnd);
  if (i >= code.length || code[i] === ")") return { present: false };
  if (code[i] !== ",") return { present: true, arg: { kind: "dynamic", end: i } };
  const j = skipSpace(code, i + 1);
  if (j >= code.length || code[j] === ")") return { present: false };
  return { present: true, arg: parseArgumentAt(code, j) };
}

function detectApi(callText) {
  return {
    denoRun: /Deno\s*\.\s*run\s*\($/.test(callText),
    denoCommand: /Deno\s*\.\s*Command\s*\($/.test(callText),
    bun: /Bun\s*\.\s*(?:spawn|spawnSync)\s*\($/.test(callText),
    spawnArgs: /\b(?:spawn|spawnSync|execFile|execFileSync)\s*\($/.test(callText),
    system2: /\bsystem2\s*\($/.test(callText),
  };
}

function pushDynamic(dynamic) {
  if (dynamic.length >= MAX_DYNAMIC) return;
  dynamic.push({ kind: "interpreter-exec", reason: "interpreter code runs a command built at run time" });
}

function analyzeCall(code, callText, argStart, commands, dynamic) {
  if (commands.length >= MAX_COMMANDS || dynamic.length >= MAX_DYNAMIC) return;
  const api = detectApi(callText);
  const first = parseArgumentAt(code, argStart);
  if (first.kind === "none") return;
  if (first.kind === "dynamic") {
    pushDynamic(dynamic);
    return;
  }
  if (api.denoRun) {
    if (first.kind !== "object" || !first.closed) {
      pushDynamic(dynamic);
      return;
    }
    const cmd = first.props.get("cmd");
    if (cmd?.kind === "string" && cmd.value.trim() !== "") commands.push(cmd.value);
    else if (cmd?.kind === "list" && cmd.value.length > 0) commands.push(joinWords(cmd.value));
    else pushDynamic(dynamic);
    return;
  }
  if (api.denoCommand) {
    if (first.kind !== "string") {
      if (first.kind === "list" && first.value.length > 0) commands.push(joinWords(first.value));
      else pushDynamic(dynamic);
      return;
    }
    const second = parseSecondArgument(code, first.end);
    if (!second.present) {
      if (first.value.trim() !== "") commands.push(first.value);
      return;
    }
    const arg = second.arg;
    if (arg.kind === "object" && arg.closed) {
      const args = arg.props.get("args");
      if (!args) {
        if (first.value.trim() !== "") commands.push(first.value);
      } else if (args.kind === "list") {
        if (args.value.length === 0) {
          if (first.value.trim() !== "") commands.push(first.value);
        } else {
          commands.push(joinWords([first.value, ...args.value]));
        }
      } else if (args.kind === "string" && args.value.trim() !== "") {
        commands.push(joinWords([first.value, args.value]));
      } else {
        pushDynamic(dynamic);
      }
    } else {
      pushDynamic(dynamic);
    }
    return;
  }
  if (first.kind === "object") {
    pushDynamic(dynamic);
    return;
  }
  if (api.bun) {
    if (first.kind === "list" && first.value.length > 0) commands.push(joinWords(first.value));
    else if (first.kind === "string" && first.value.trim() !== "") commands.push(first.value);
    else pushDynamic(dynamic);
    return;
  }
  if (api.spawnArgs || api.system2) {
    if (first.kind === "list") {
      if (first.value.length > 0) commands.push(joinWords(first.value));
      return;
    }
    if (first.kind !== "string") {
      pushDynamic(dynamic);
      return;
    }
    const second = parseSecondArgument(code, first.end);
    if (!second.present) {
      if (first.value.trim() !== "") commands.push(first.value);
      return;
    }
    const arg = second.arg;
    if (arg.kind === "object" && arg.closed) {
      if (api.spawnArgs) {
        if (first.value.trim() !== "") commands.push(first.value);
      } else {
        pushDynamic(dynamic);
      }
      return;
    }
    if (arg.kind === "list") {
      if (arg.value.length === 0) {
        if (first.value.trim() !== "") commands.push(first.value);
      } else {
        commands.push(joinWords([first.value, ...arg.value]));
      }
      return;
    }
    if (api.system2 && arg.kind === "string") {
      if (arg.value.trim() === "") {
        if (first.value.trim() !== "") commands.push(first.value);
      } else {
        commands.push(joinWords([first.value, arg.value]));
      }
      return;
    }
    pushDynamic(dynamic);
    return;
  }
  if (first.kind === "string") {
    if (first.value.trim() !== "") commands.push(first.value);
    return;
  }
  if (first.kind === "list") {
    if (first.value.length > 0) commands.push(joinWords(first.value));
    return;
  }
  pushDynamic(dynamic);
}

function analyzeCode(code, commands, dynamic) {
  if (typeof code !== "string" || code.length > MAX_CODE) return;
  const callRe = new RegExp(EXEC_CALL_RE.source, "g");
  for (const match of code.matchAll(callRe)) {
    if (commands.length >= MAX_COMMANDS || dynamic.length >= MAX_DYNAMIC) break;
    analyzeCall(code, match[0], match.index + match[0].length, commands, dynamic);
  }
}

/**
 * Analyze interpreter code on its own (the inline program of `python -c`,
 * a heredoc or code echoed into an interpreter): the commands it runs and
 * the execution calls whose command is built at run time.
 * @param {string} code
 * @returns {{ commands: string[], dynamic: { kind: string, reason: string }[] }}
 */
export function analyzeInterpreterCode(code) {
  const commands = [];
  const dynamic = [];
  analyzeCode(code, commands, dynamic);
  return {
    commands: [...new Set(commands.slice(0, MAX_COMMANDS))],
    dynamic: dynamic.slice(0, MAX_DYNAMIC),
  };
}

function heredocCodes(command) {
  const codes = [];
  const headRe =
    /\b(?:python[0-9.]*|node|nodejs|bun|deno|ruby|perl|php|lua|luajit)\b[^\n]*<<(-?)[ \t]*(['"]?)([A-Za-z_][\w.-]*)\2[ \t]*\n/g;
  for (const match of command.matchAll(headRe)) {
    const strip = match[1] === "-";
    const delimiter = match[3];
    const bodyStart = match.index + match[0].length;
    let pos = bodyStart;
    let found = false;
    while (pos <= command.length) {
      const nl = command.indexOf("\n", pos);
      const end = nl < 0 ? command.length : nl;
      const line = command.slice(pos, end);
      const cmp = strip ? line.replace(/^\t+/, "") : line;
      if (cmp === delimiter) {
        const bodyEnd = pos > bodyStart ? pos - 1 : bodyStart;
        codes.push(command.slice(bodyStart, bodyEnd));
        found = true;
        break;
      }
      if (nl < 0) break;
      pos = nl + 1;
    }
    if (!found) break;
  }
  return codes;
}

// Raw shell text split at unquoted operators, skipping comments and here-doc
// bodies, so echoed input to an interpreter can be matched with its `|`.
function rawShellSegments(command) {
  const out = [];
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
      if (word !== "") pending.push({ strip, word });
      wordStart = false;
      i = j;
      continue;
    }
    if (c === "\n") {
      flush("\n");
      i++;
      if (pending.length > 0) {
        let pos = i;
        for (const heredoc of pending.splice(0)) {
          while (pos <= n) {
            const nl = command.indexOf("\n", pos);
            const end = nl < 0 ? n : nl;
            const line = command.slice(pos, end);
            pos = nl < 0 ? n : nl + 1;
            if ((heredoc.strip ? line.replace(/^\t+/, "") : line) === heredoc.word) break;
            if (nl < 0) break;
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
  return out;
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
  if (!INTERPRETERS.test(rawName)) return undefined;
  const interpreter = /^python[0-9.]*$/.test(rawName) ? "python" : rawName;
  const rest = tokens.slice(start + 1);
  if (inlineCode(interpreter, rest) !== undefined) return undefined;
  if (!readsStdin(interpreter, rest)) return undefined;
  return interpreter;
}

function pipedCodes(command) {
  const out = [];
  const segments = rawShellSegments(command);
  for (let i = 1; i < segments.length; i++) {
    if (segments[i].sepBefore !== "pipe") continue;
    const left = echoedCode(segments[i - 1].text);
    if (!left.present || left.ignore) continue;
    const rightTokens = lexCommand(segments[i].text)[0] ?? [];
    if (!stdinInterpreter(rightTokens)) continue;
    if (left.dynamic) {
      out.push({ dynamic: true });
      continue;
    }
    if (left.code !== undefined) out.push({ code: left.code });
  }
  return out;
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
  for (const code of heredocCodes(command)) codes.push(code);
  for (const entry of pipedCodes(command)) {
    if (entry.dynamic) pushDynamic(dynamic);
    else if (entry.code !== undefined) codes.push(entry.code);
  }
  for (const code of codes) {
    analyzeCode(code, commands, dynamic);
    if (commands.length >= MAX_COMMANDS) break;
  }
  return {
    commands: [...new Set(commands.slice(0, MAX_COMMANDS))],
    dynamic: dynamic.slice(0, MAX_DYNAMIC),
  };
}
