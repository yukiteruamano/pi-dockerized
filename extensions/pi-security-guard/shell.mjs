// pi-dockerized security guard — shell text normalization.
//
// The deny-lists are regexes over the raw command text, so quoting tricks
// (`cat .e''nv`, `c"a"t`, `ca\t`, `$'\x2eenv'`, `cat {.env,}`) would hide a
// token from them. `shellVariants` returns the command plus the forms a shell
// would actually execute, and every pattern is tested against each one.
// `globForm` keeps the shell's notion of which glob characters are live, for
// the glob-aimed-at-a-secret check.
//
// Nested shells (`bash -c "…"`, `eval "…"`) are peeled by repeated passes and
// by `nestedCommands`, which hands their payload back for a full evaluation.
//
// `literalForm` is the command as the shell splits it into commands, for the
// rules about running a program: quoted phrases are arguments, never commands.
//
// Out of scope (documented residual, docs/blueprint/RISKS.md): values only
// known at run time (`read -r b < part.txt`, a file's content, the output of
// a non-empty command substitution) and a renamed shell binary running a
// quoted phrase. Plain assignments are resolved (assignedForm), text echoed
// into a shell is a command again (nestedCommands), and a decoded payload
// run as code is a question (questions.mjs). The sandbox is the boundary for
// the rest.

import { arithmeticEnd, decodeAnsiCBody, lexCommand } from "./lex.mjs";
import {
  INTERPRETER_NAME,
  MULTICALL,
  SHELL_NAME,
  SHELL_NAMES,
  WRAPPERS,
  baseName,
  commandIndex,
  segments,
  words,
  writtenTargets,
} from "./words.mjs";

/** Normalize `${IFS}`/`$IFS` and tab/newline ANSI-C escapes back to spaces. */
export function normalizeShell(cmd) {
  return cmd
    .replace(/\$\{IFS[^}]*\}/gi, " ")
    .replace(/\$IFS(?![A-Za-z0-9_])/g, " ")
    .replace(/\$'\\t'/g, " ")
    .replace(/\$'\\n'/g, " ");
}

// Blank lines between two newlines: a shell reads them as one separator.
const BLANK_LINES = /\n(?:[ \t\f\v\r]*\n)+/g;

/**
 * Collapse runs of blanks and of blank lines: the quadratic matchers scale
 * with them (a few hundred newlines, `\n\s*\s*` in the command-start
 * patterns, took seconds).
 */
export function compactBlanks(cmd) {
  return cmd.replace(/[ \t\f\v]{2,}/g, " ").replace(BLANK_LINES, "\n");
}

const ANSI_C_RE = /\$'((?:[^'\\]|\\.)*)'/gs;

/** Replace every `$'...'` string with its decoded literal (bash stops at NUL). */
export function decodeAnsiC(cmd) {
  return cmd.replace(ANSI_C_RE, (_, body) => decodeAnsiCBody(body).split("\0")[0]);
}

/**
 * Drop expansions that are empty in an agent's shell, so they cannot split a
 * token: `$()`, empty backticks, `$@`/`$*` and `$1`…`$9`/`${N}` (Pi runs
 * `bash -c` with no positional parameters), and `$""` (a locale string).
 * `.e$()nv` and `.e$1nv` run as `.env`. `$0` is the shell's name, not empty.
 */
export function stripEmptyExpansions(cmd) {
  return cmd
    // An unset positional parameter takes its default (`.e${1:-n}v` is `.env`)
    // and drops its alternative (`${1:+x}`, `${1+x}`).
    .replace(/\$\{[1-9][0-9]*:?-([^}]*)\}/g, "$1")
    .replace(/\$\{[1-9][0-9]*:?\+[^}]*\}/g, "")
    // Any other operator on a positional parameter (`${1:0:0}`, `${1:=x}`,
    // `${1%%x}`) is empty for the unset parameter: strip it whole.
    .replace(/\$\{[1-9][0-9]*[^}]*\}/g, "")
    .replace(/\$\(\s*\)|`\s*`/g, "")
    .replace(/\$\{?[@*]\}?/g, "")
    .replace(/\$[1-9]/g, "")
    .replace(/\$(?="")/g, "");
}

// A plain assignment at the start of a command (`f=.en;`, `g='gpg'`, also
// through `export`/`declare`/`local`/`typeset`/`readonly`): its value has no
// expansion, quote or operator of its own.
const PLAIN_VALUE_RE = `('[^'\\n]*'|"[^"$\`\\\\\\n]*"|[^\\s;&|'"\`$()<>\\\\]*)`;
const PLAIN_ITEM = `(?:'[^'\\n]*'|"[^"$\`\\\\\\n]*"|[^\\s;&|'"\`$()<>\\\\]+)`;
const ASSIGN_AT = `(?:^|[;&|\\n({]\\s*)`;
// `NAME=v`, `NAME+=v` (appended), `NAME=(a b)` (an array), `declare -n
// NAME=OTHER` (a reference).
const ASSIGNMENT_RE = new RegExp(
  `${ASSIGN_AT}(?:(?:export|declare|local|typeset|readonly)((?:\\s+-[a-zA-Z]+)*)\\s+)?([A-Za-z_]\\w{0,63})(\\+?)=` +
    `(?:\\(\\s*((?:${PLAIN_ITEM}\\s*){0,16})\\)|${PLAIN_VALUE_RE})(?=[\\s;&|)]|$)`,
  "g",
);
// Other ways a name gets a plain value: `for f in .en; do`, `printf -v f %s
// .env` (or with no format: the text is the format), `read -r f <<< .env`,
// `read f <<'E'` (the first line of the body); and `set -- .en` sets `$1`.
const OTHER_ASSIGNMENT_RES = [
  new RegExp(`${ASSIGN_AT}for\\s+([A-Za-z_]\\w{0,63})\\s+in\\s+${PLAIN_VALUE_RE}\\s*[;\\n]`, "g"),
  new RegExp(
    `${ASSIGN_AT}printf\\s+(?:--\\s+)?-v\\s*([A-Za-z_]\\w{0,63})\\s+(?:(?:'%s'|"%s"|%s)\\s+)?${PLAIN_VALUE_RE}(?=[\\s;&|)]|$)`,
    "g",
  ),
  new RegExp(`${ASSIGN_AT}read(?:\\s+-[a-zA-Z]+)*\\s+([A-Za-z_]\\w{0,63})\\s*<<<\\s*${PLAIN_VALUE_RE}(?=[\\s;&|)]|$)`, "g"),
  new RegExp(
    `${ASSIGN_AT}read(?:\\s+-[a-zA-Z]+)*\\s+([A-Za-z_]\\w{0,63})\\s*<<-?\\s*['"]?\\w+['"]?[^\\n]*\\n[ \\t]*([^\\n]*)`,
    "g",
  ),
  new RegExp(`${ASSIGN_AT}set\\s+--\\s+()${PLAIN_VALUE_RE}(?=[\\s;&|)]|$)`, "g"),
];
const MAX_ASSIGNMENTS = 16;
const MAX_VALUE = 256;
const unquoteValue = (raw) => (/^['"]/.test(raw) ? raw.slice(1, -1) : raw);

// One `[…]` glob character class as a regex class source. A valid `a-z`
// range keeps its glob meaning; every regex metacharacter (backslash,
// brackets, a misplaced `^` or `-`) is escaped so a glob like `[z-a]` cannot
// make the `RegExp` constructor throw.
function globClassSource(body) {
  const negate = body.startsWith("!");
  const chars = [...(negate ? body.slice(1) : body)];
  let out = negate ? "^" : "";
  for (let i = 0; i < chars.length; i++) {
    const c = chars[i];
    const prev = chars[i - 1] ?? "";
    const next = chars[i + 1] ?? "";
    if (
      c === "-" &&
      /^[A-Za-z0-9]$/.test(prev) &&
      /^[A-Za-z0-9]$/.test(next) &&
      prev.charCodeAt(0) <= next.charCodeAt(0)
    ) {
      out += "-";
    } else if (/[\\\]\[\^-]/.test(c)) {
      out += `\\${c}`;
    } else {
      out += c;
    }
  }
  return out;
}

// A shell glob as a regex source (`*`, `?`, `[…]`), for the `%`, `#` and `/`
// operators of a parameter expansion.
function globSource(pattern) {
  let out = "";
  const text = unquoteValue(pattern);
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === "*") out += "[\\s\\S]*";
    else if (c === "?") out += "[\\s\\S]";
    else if (c === "[") {
      const end = text.indexOf("]", i + 2);
      if (end < 0) out += "\\[";
      else {
        out += `[${globClassSource(text.slice(i + 1, end))}]`;
        i = end;
      }
    } else if (c === "\\" && i + 1 < text.length) out += text[++i].replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");
    else out += c.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");
  }
  return out;
}

// What `${NAME<op>}` gives for a known value, or undefined when this does
// not model the operator. Only the shell's own string operators.
export function expandOperator(value, op) {
  if (op === "" || /^@[QEPAaUuLK]$/.test(op)) return value;
  let m;
  if ((m = /^(%%?|##?)(.*)$/s.exec(op))) {
    const glob = new RegExp(`^(?:${globSource(m[2])})$`);
    const longest = m[1].length === 2;
    const n = value.length;
    if (m[1][0] === "%") {
      for (let k = 0; k <= n; k++) {
        const i = longest ? k : n - k;
        if (glob.test(value.slice(i))) return value.slice(0, i);
      }
    } else {
      for (let k = 0; k <= n; k++) {
        const i = longest ? n - k : k;
        if (glob.test(value.slice(0, i))) return value.slice(i);
      }
    }
    return value;
  }
  if ((m = /^\/([/#%]?)((?:\\.|[^/])*)(?:\/(.*))?$/s.exec(op))) {
    const [, mode, pattern, replacement = ""] = m;
    const glob = globSource(pattern);
    if (glob === "") return value;
    const anchor = mode === "#" ? "^" : "";
    const tail = mode === "%" ? "$" : "";
    const re = new RegExp(`${anchor}(?:${glob})${tail}`, mode === "/" ? "g" : "");
    return value.replace(re, () => unquoteValue(replacement));
  }
  if ((m = /^(\^\^?|,,?)/.exec(op))) {
    const upper = m[1][0] === "^";
    const all = m[1].length === 2;
    const change = (s) => (upper ? s.toUpperCase() : s.toLowerCase());
    return all ? change(value) : change(value.slice(0, 1)) + value.slice(1);
  }
  if ((m = /^~~?$/.exec(op))) return value;
  if ((m = /^:\s*(-?\d+)(?::\s*(-?\d+))?$/.exec(op))) {
    let from = Number(m[1]);
    if (from < 0) from = Math.max(0, value.length + from);
    if (m[2] === undefined) return value.slice(from);
    const len = Number(m[2]);
    return len < 0 ? value.slice(from, value.length + len) : value.slice(from, from + len);
  }
  if ((m = /^:?[-=?](.*)$/s.exec(op))) return value;
  if ((m = /^:?\+(.*)$/s.exec(op))) return unquoteValue(m[1]);
  return undefined;
}

/**
 * The command with its plain variables replaced by what they were assigned
 * earlier in it (`f=.en; cat "${f}v"` reads `.env`, `c=crontab; $c -` runs
 * crontab, `f=.e; f+=nv`, `${X%a}`, `${X/x/n}`, `${!X}`, `${X[@]}`, a
 * `declare -n` reference), or undefined when there is nothing to replace.
 */
export function assignedForm(cmd) {
  if (!cmd.includes("$")) return undefined;
  const found = [];
  for (const match of cmd.matchAll(ASSIGNMENT_RE)) {
    const [, flags = "", name, plus, items, raw] = match;
    const list = items !== undefined ? (items.match(new RegExp(PLAIN_ITEM, "g")) ?? []).map(unquoteValue) : undefined;
    found.push({ at: match.index, name, append: plus === "+", ref: /n/.test(flags), value: list ? list[0] ?? "" : unquoteValue(raw), all: list });
    if (found.length > MAX_ASSIGNMENTS) break;
  }
  for (const re of OTHER_ASSIGNMENT_RES) {
    for (const match of cmd.matchAll(re)) {
      // `set --` assigns the first positional parameter.
      found.push({ at: match.index, name: match[1] || "1", value: unquoteValue(match[2]) });
      if (found.length > MAX_ASSIGNMENTS * 2) break;
    }
  }
  if (found.length === 0) return undefined;
  const values = new Map();
  const arrays = new Map();
  const refs = new Map();
  for (const { name, append, ref, value, all } of found.sort((a, b) => a.at - b.at).slice(0, MAX_ASSIGNMENTS)) {
    if (ref) {
      refs.set(name, value);
      continue;
    }
    const next = append ? (values.get(name) ?? "") + value : value;
    values.set(name, next.slice(0, MAX_VALUE));
    if (all) arrays.set(name, all.join(" ").slice(0, MAX_VALUE));
  }
  const valueOf = (name) => values.get(refs.get(name) ?? name);
  const known = new Set([...values.keys(), ...refs.keys()]);
  if (known.size === 0) return undefined;
  const names = [...known].join("|");
  const use = new RegExp(`\\$\\{(!?)(${names})(\\[[@*0]\\])?([^}]{0,128})\\}|\\$(${names})(?![\\w])`, "g");
  const out = cmd.replace(use, (whole, bang, braced, index, op, bare) => {
    if (bare !== undefined) return valueOf(bare) ?? whole;
    let value = index && /[@*]/.test(index) ? (arrays.get(braced) ?? valueOf(braced)) : valueOf(braced);
    if (value === undefined) return whole;
    // `${!X}` is the variable X names.
    if (bang) {
      if (op !== "") return whole;
      value = valueOf(value);
      if (value === undefined) return whole;
    }
    return expandOperator(value, op) ?? whole;
  });
  return out === cmd ? undefined : out;
}

// After `cd DIR`, the names a command writes are DIR's: `cd ~/.config/autostart
// && echo x > a.desktop` writes ~/.config/autostart/a.desktop.
// Also in a subshell or a group (`(cd X && …)`, `{ cd X; …; }`), with `-P`/`-L`,
// and to a quoted directory (`cd "$HOME/.config/autostart"`).
const CD_PART =
  /^\s*[({]?\s*(?:cd|pushd)(?:\s+-[LPe@]+)*\s+(?:--\s+)?(?:"([^"`\n]+)"|'([^'\n]+)'|([^\s;&|()<>'"`]+))\s*$/;
const CD_SEPARATOR = /(&&|\|\||;|\n|(?<!>)\|)/;
const REDIRECT_NAME = /(\d*>>?\|?|&>>?)(\s*)(?![/~$&-])([\w.][^\s;&|()<>'"`]*)/g;
const WRITER_PART =
  /^(\s*)((?:[\w.-]*\/)*(?:cp|mv|install|ln|tee|touch|rsync|truncate|chmod|unzip|tar|sed|perl|curl|wget|sponge|patch|dd))(\s[\s\S]*)$/;
const OPERAND_NAME = /(\s|\b(?:of|--output(?:-document)?)=)(?![/~$-])([\w.][^\s;&|()<>'"`]*)/g;

// Commands whose relative operands walk a directory: after a `cd`, their
// operands are that directory's (`cd ~ && grep -r x .` walks `~/.`).
const SWEEP_COMMANDS = new Set([
  "grep", "egrep", "fgrep", "zgrep", "rg", "ag", "ack", "7z", "7za", "7zr",
  "cp", "rsync", "scp", "zip", "tar", "bsdtar", "find", "fd", "fdfind", "tree", "ls",
]);
// Sweeping readers that walk the working directory when no path operand is
// given (`grep -r x`, `rg x`, `fd`, `tree`, `find`, `ls -R`).
const GREP_SWEEP = new Set(["grep", "egrep", "fgrep", "zgrep", "rg", "ag", "ack"]);
const DEFAULT_CWD_SWEEP = new Set([...GREP_SWEEP, "fd", "fdfind", "tree", "ls", "find"]);
// Options that consume the next word (their value is no path operand).
const SWEEP_VALUE_OPT = {
  grep: /^(?:-[A-Za-z]*[efABCmgtTdDjM]|--(?:regexp|file|include|exclude|exclude-dir|exclude-from|glob|iglob|type|type-not|max-count|max-depth|context|after-context|before-context|colou?r|sort|threads|encoding|label|binary-files|directories|devices))$/,
  fd: /^(?:-[etdESXLj]|--(?:extension|exclude|type|max-depth|size|changed-within|changed-before|owner|threads|max-results|color|base-directory|search-path|ignore-file|path-separator|strip-cwd-prefix))$/,
  tree: /^(?:-[LIPo]|--(?:filelimit|charset|sort|timefmt))$/,
  ls: /^(?:-[wIT]|--(?:width|tabsize|ignore|format|sort|time-style|block-size))$/,
};
const REDIRECT_LIKE = /^\d*(?:>>?|<<?)|^[<>]/;
const sweepTakesValue = (re, word) => (re ? re.test(word) : false);

// Whitespace-separated tokens, quoted spans kept whole.
function shellTokens(text) {
  const out = [];
  let i = 0;
  while (i < text.length) {
    while (i < text.length && /\s/.test(text[i])) i++;
    if (i >= text.length) break;
    const start = i;
    let quote = "";
    while (i < text.length) {
      const c = text[i];
      if (quote) {
        if (c === quote) quote = "";
        i++;
        continue;
      }
      if (c === "'" || c === '"') {
        quote = c;
        i++;
        continue;
      }
      if (c === "\\" && i + 1 < text.length) {
        i += 2;
        continue;
      }
      if (/\s/.test(c)) break;
      i++;
    }
    out.push({ start, end: i, text: text.slice(start, i) });
  }
  return out;
}

// Rewrite the relative operands of a sweeping command after a `cd` to the
// directory's (`grep -r x .` -> `grep -r x DIR/.`), so the ancestor-sweep
// rules see where it actually walks. Options, absolute/home/variable names
// and redirection targets are left alone; tar's old-style flags stay flags.
function rewriteSweepOperands(part, dir) {
  const list = words(part);
  const ci = commandIndex(list);
  if (ci < 0) return part;
  const name = baseName(list[ci]);
  if (!SWEEP_COMMANDS.has(name)) return part;
  const tokens = shellTokens(part);
  let cmdAt = -1;
  for (let t = 0; t < tokens.length; t++) {
    const raw = tokens[t].text.replace(/^['"]|['"]$/g, "");
    if (baseName(raw) === name) {
      cmdAt = t;
      break;
    }
  }
  if (cmdAt < 0) return part;
  const prefix = dir.replace(/\/+$/, "") + "/";
  const defaultPath = `${dir.replace(/\/+$/, "")}/.`;
  const tar = name === "tar" || name === "bsdtar";
  const grepFamily = GREP_SWEEP.has(name);
  const patternOrdinal = grepFamily || name === "fd" || name === "fdfind" ? 0 : -1;
  const valueOpt = grepFamily ? SWEEP_VALUE_OPT.grep : SWEEP_VALUE_OPT[name];
  // find's roots come before its first expression (`find . -name x`).
  let findRootEnd = tokens.length;
  if (name === "find") {
    findRootEnd = cmdAt + 1;
    while (findRootEnd < tokens.length) {
      const inner = tokens[findRootEnd].text.replace(/^['"]|['"]$/g, "");
      if (/^[-!(,]/.test(inner)) break;
      findRootEnd++;
    }
  }
  const tokenInner = (tok) => {
    const raw = tok.text;
    const quote = raw[0] === "'" || raw[0] === '"' ? raw[0] : "";
    return { inner: quote && raw.endsWith(quote) ? raw.slice(1, -1) : raw, quote };
  };
  let out = "";
  let last = 0;
  let prev = "";
  let operandOrdinal = -1;
  let hasPath = false;
  let skipValue = false;
  for (let t = 0; t < tokens.length; t++) {
    const tok = tokens[t];
    const raw = tok.text;
    if (t <= cmdAt) {
      prev = raw;
      continue;
    }
    const redirected = REDIRECT_LIKE.test(raw) || REDIRECT_LIKE.test(prev);
    prev = raw;
    if (redirected) {
      skipValue = false;
      continue;
    }
    if (skipValue) {
      skipValue = false;
      continue;
    }
    const { inner, quote } = tokenInner(tok);
    if (inner === "") continue;
    const oldStyleTar = tar && t === cmdAt + 1 && /^[a-zA-Z]+$/.test(inner);
    if (oldStyleTar) continue;
    if (inner.startsWith("-")) {
      if (sweepTakesValue(valueOpt, inner)) skipValue = true;
      continue;
    }
    // A path operand (absolute, home, variable or relative).
    if (name === "find" && t >= findRootEnd) continue;
    operandOrdinal++;
    if (patternOrdinal >= 0 && operandOrdinal === patternOrdinal) continue;
    hasPath = true;
    if (/^[/~$`]/.test(inner) || inner.startsWith(prefix)) continue;
    const replacement = quote ? `${quote}${dir}/${inner}${quote}` : `${dir}/${inner}`;
    out += part.slice(last, tok.start) + replacement;
    last = tok.end;
  }
  let result = last === 0 ? part : out + part.slice(last);
  if (DEFAULT_CWD_SWEEP.has(name) && !hasPath) {
    if (name === "find") {
      // find's roots must come before its expression (`find ~/. -name x`).
      const at = tokens[cmdAt].end;
      result = `${part.slice(0, at)} ${defaultPath}${part.slice(at)}`;
    } else {
      result = `${result}${/\s$/.test(result) ? "" : " "}${defaultPath}`;
    }
  }
  return result;
}

/**
 * The command with the relative names written after a `cd`/`pushd` made
 * relative to that directory, or undefined when there is none. A variant for
 * the write rules: the names it reads are judged as written as well, and the
 * relative operands of sweeping readers and archivers move with it.
 */
export function cdResolvedForm(cmd) {
  const parts = cdParts(cmd);
  if (!parts) return undefined;
  let changed = false;
  const out = parts.map(({ text: part, dir }) => {
    if (dir === undefined) return part;
    let next = part.replace(REDIRECT_NAME, (_, op, space, name) => `${op}${space}${dir}/${name}`);
    const writer = WRITER_PART.exec(next);
    if (writer) {
      const wname = baseName(writer[2]);
      const tar = wname === "tar" || wname === "bsdtar";
      const first = writer[3].length - writer[3].trimStart().length;
      next =
        writer[1] +
        writer[2] +
        writer[3].replace(OPERAND_NAME, (whole, space, name, offset) => {
          if (tar && offset + space.length === first && /^[a-zA-Z]+$/.test(name)) return whole;
          return `${space}${dir}/${name}`;
        });
    }
    next = rewriteSweepOperands(next, dir);
    changed ||= next !== part;
    return next;
  });
  return changed ? out.join("") : undefined;
}

/**
 * The command split at its operators, each part with the directory a
 * `cd`/`pushd` before it moved to (`dir`, as written), or undefined when the
 * command has no `cd`. Joined, the parts' text is the command.
 * @returns {{ text: string, dir: string | undefined }[] | undefined}
 */
export function cdParts(cmd) {
  if (!/(?:^|[\s;&|({])(?:cd|pushd)\s/.test(cmd)) return undefined;
  let dir;
  return cmd.split(CD_SEPARATOR).map((part) => {
    if (CD_SEPARATOR.test(part) && part.length <= 2) return { text: part, dir: undefined };
    const cd = CD_PART.exec(part);
    if (cd) {
      const to = cd[1] ?? cd[2] ?? cd[3];
      dir = to === "-" ? undefined : /^[/~$]/.test(to) || dir === undefined ? to : `${dir}/${to}`;
      return { text: part, dir: undefined };
    }
    return { text: part, dir };
  });
}

/**
 * Every path a command writes (writtenTargets, words.mjs), per segment and,
 * after a `cd`/`pushd`, resolved against that directory: `cd docs && sort -o
 * a.txt b` writes `docs/a.txt`, `cd out && tar xf x.tar` writes `out/.`
 * (names the archive chooses). Give it literalForm: a quoted phrase is no
 * name.
 * @returns {string[]}
 */
export function commandWrites(command) {
  const out = [];
  const collect = (text, dir) => {
    for (const segment of segments(text)) {
      const list = words(segment.text);
      let ci = commandIndex(list);
      // Multi-call binaries: `busybox cp` is cp.
      if (ci >= 0 && MULTICALL.has(baseName(list[ci])) && list[ci + 1] !== undefined) ci++;
      for (const target of writtenTargets(list, ci)) out.push(resolveIn(target, dir));
    }
  };
  collect(command, undefined);
  for (const part of cdParts(command) ?? []) {
    if (part.dir !== undefined) collect(part.text, part.dir);
  }
  return out;
}

/** A written path as seen from where the command started (`dir`: after a `cd`). */
export function resolveIn(target, dir) {
  if (dir === undefined || /^[/~$]/.test(target)) return target;
  const base = dir.replace(/\/+$/, "");
  return target === "." ? `${base}/.` : `${base}/${target}`;
}

// A parameter expansion in the middle of a word (`.e${X}nv`, `.e$Xnv`): an
// unset name is empty there.
const MID_WORD_EXPANSION = /(?<=[^\s;&|<>()'"`=])\$(?:\{[A-Za-z_]\w{0,63}\}|[A-Za-z_]\w{0,63}(?=[^\w]))(?=[^\s;&|<>()'"`])/g;
// Small bounded sequences (`{m..o}`, `{1..3}`): expanded like a list.
const SEQUENCE_RE = /\{([a-zA-Z])\.\.([a-zA-Z])\}|\{(\d{1,3})\.\.(\d{1,3})\}/g;
const MAX_SEQUENCE = 64;

/**
 * The forms an expansion takes when its names are unset, for the secret-path
 * rules: defaults taken (`${X:-n}`, `${X-n}`, `${X:=n}`), alternatives both
 * dropped and kept (`${#:+n}`: `$#` is set), substrings of length 0 empty
 * (`${PWD:0:0}`), mid-word names empty, `$"…"` as `"…"`, small `{a..c}`
 * sequences listed. Returns the forms that differ from the command.
 */
export function expansionForms(cmd) {
  if (!cmd.includes("$") && !cmd.includes("..")) return [];
  const base = cmd
    .replace(/\$\{(?:[A-Za-z_]\w{0,63}|[#?!$@*-])(?::?[-=])([^}]*)\}/g, "$1")
    .replace(/\$\{(?:[A-Za-z_]\w{0,63}|[#?!$@*-]):\d+:0\}/g, "")
    // An unset positional parameter (`$1`, `${1}`) takes its default and
    // every other operator form (`${1:0:0}`, `${1%%x}`) is empty.
    .replace(/\$\{[1-9][0-9]*:?-([^}]*)\}/g, "$1")
    .replace(/\$\{[1-9][0-9]*[^}]*\}|\$[1-9]/g, "")
    .replace(MID_WORD_EXPANSION, "")
    .replace(/\$"/g, '"')
    .replace(SEQUENCE_RE, (whole, a, b, m, n) => {
      const [from, to] = a ? [a.charCodeAt(0), b.charCodeAt(0)] : [Number(m), Number(n)];
      if (to < from || to - from >= MAX_SEQUENCE) return whole;
      const items = [];
      for (let c = from; c <= to; c++) items.push(a ? String.fromCharCode(c) : String(c));
      return `{${items.join(",")}}`;
    });
  const alternative = /\$\{(?:[A-Za-z_]\w{0,63}|[#?!$@*-]):?\+([^}]*)\}/g;
  const forms = [base.replace(alternative, ""), base.replace(alternative, "$1")].map(expandBraces);
  return [...new Set(forms)].filter((form) => form !== cmd);
}

// Where an unquoted `#` starts a comment: at the start of a word.
const COMMENT_BEFORE = /[\s;&|()]/;
const startsComment = (src, i) => src[i] === "#" && (i === 0 || COMMENT_BEFORE.test(src[i - 1]));

// Stand-in for a glob character the shell treats literally (quoted/escaped).
const GLOB_MASK = "\x01";
const maskGlobs = (s) => s.replace(/[*?[]/g, GLOB_MASK);

// De-obfuscate a here-string word without unquoting its plain data: quotes
// around literal text stay (a quoted `'rm -rf /'` is data to `python3 -m
// json.tool`), while command substitutions and backticks inside it are
// shells of their own and lose their quoting (`$(cat .e''nv)` -> `$(cat .env)`).
function dequoteHereWord(word, { masked = false } = {}) {
  const lit = masked ? maskGlobs : (s) => s;
  let out = "";
  let i = 0;
  const substitution = (from) => {
    const end = substitutionEnd(word, from);
    if (end < 0) return undefined;
    return { body: word.slice(from, end), end };
  };
  while (i < word.length) {
    const c = word[i];
    if (c === "'") {
      const end = word.indexOf("'", i + 1);
      if (end < 0) {
        out += lit(word.slice(i));
        break;
      }
      out += lit(word.slice(i, end + 1));
      i = end + 1;
      continue;
    }
    if (c === '"') {
      out += '"';
      i++;
      while (i < word.length && word[i] !== '"') {
        const d = word[i];
        if (d === "\\" && i + 1 < word.length) {
          const next = word[i + 1];
          if (next === '"' || next === "\\" || next === "$" || next === "`") {
            out += next;
            i += 2;
            continue;
          }
          out += d;
          i++;
          continue;
        }
        if (d === "$" && word[i + 1] === "(") {
          const sub = substitution(i + 2);
          if (sub === undefined) {
            out += lit(word.slice(i));
            i = word.length;
            break;
          }
          out += "$(" + dequote(sub.body, { masked }) + ")";
          i = sub.end + 1;
          continue;
        }
        if (d === "`") {
          let j = i + 1;
          while (j < word.length && word[j] !== "`") {
            if (word[j] === "\\" && j + 1 < word.length) j++;
            j++;
          }
          if (j >= word.length) {
            out += lit(word.slice(i));
            i = word.length;
            break;
          }
          out += "`" + dequote(word.slice(i + 1, j), { masked }) + "`";
          i = j + 1;
          continue;
        }
        out += lit(d);
        i++;
      }
      if (i < word.length && word[i] === '"') {
        out += '"';
        i++;
      }
      continue;
    }
    if (c === "\\" && i + 1 < word.length) {
      out += lit(word[i + 1]);
      i += 2;
      continue;
    }
    if (c === "$" && word[i + 1] === "(") {
      const sub = substitution(i + 2);
      if (sub === undefined) {
        out += lit(word.slice(i));
        break;
      }
      out += "$(" + dequote(sub.body, { masked }) + ")";
      i = sub.end + 1;
      continue;
    }
    if (c === "`") {
      let j = i + 1;
      while (j < word.length && word[j] !== "`") {
        if (word[j] === "\\" && j + 1 < word.length) j++;
        j++;
      }
      if (j >= word.length) {
        out += lit(word.slice(i));
        break;
      }
      out += "`" + dequote(word.slice(i + 1, j), { masked }) + "`";
      i = j + 1;
      continue;
    }
    out += lit(c);
    i++;
  }
  return out;
}

/**
 * Remove quoting the way a shell does when it builds a word: `''`/`""` pairs
 * vanish, quoted text loses its quotes, and `\x` becomes `x`. Whitespace and
 * operators are left alone, so segment boundaries stay where they were.
 * With `masked`, quoted or escaped glob characters become GLOB_MASK, so only
 * the live ones remain.
 */
export function dequote(cmd, { masked = false } = {}) {
  const lit = masked ? maskGlobs : (s) => s;
  let out = "";
  let quote = "";
  // Open parentheses, marked when they are arithmetic (`$((…)`, `((…)`):
  // `<<` there is a shift, not a here-document.
  const parens = [];
  const heredocs = [];
  for (let i = 0; i < cmd.length; i++) {
    const c = cmd[i];
    if (quote === "'") {
      if (c === "'") quote = "";
      else out += lit(c);
    } else if (quote === '"') {
      if (c === '"') quote = "";
      else if (c === "\\" && i + 1 < cmd.length) {
        const next = cmd[i + 1];
        if (next === "\n") i++; // line continuation
        else if ('"\\$`'.includes(next)) out += cmd[++i];
        else out += lit(c);
      } else out += lit(c);
    } else if (startsComment(cmd, i)) {
      // A comment runs nothing, but its quotes must not pair with the next
      // lines' (`true # it's` would swallow them): copied as it is.
      const end = cmd.indexOf("\n", i);
      const stop = end < 0 ? cmd.length : end;
      out += lit(cmd.slice(i, stop)); // its globs expand nothing
      i = stop - 1;
    } else if (c === "'" || c === '"') {
      quote = c;
    } else if (c === "\\" && i + 1 < cmd.length) {
      const next = cmd[++i];
      if (next !== "\n") out += lit(next); // backslash-newline is a line continuation
    } else if (c === "(") {
      const arith =
        (parens.length > 0 && parens[parens.length - 1]) ||
        (cmd[i + 1] === "(" && (cmd[i - 1] === "$" || i === 0 || /[\s;&|(]/.test(cmd[i - 1] ?? "")));
      parens.push(arith);
      out += c;
    } else if (c === ")" && parens.length > 0) {
      parens.pop();
      out += c;
    } else if (c === "<" && cmd[i + 1] === "<" && cmd[i + 2] === "<") {
      // A here-string word is data: keep the quoting of its literal text so
      // it is not read as a command line (`python3 -m json.tool <<< 'rm -rf
      // /'`), but de-obfuscate the substitutions inside it.
      const end = hereStringEnd(cmd, i + 3);
      const wordStart = i + 3 + /^[ \t]*/.exec(cmd.slice(i + 3, end))[0].length;
      out += lit(cmd.slice(i, wordStart)) + dequoteHereWord(cmd.slice(wordStart, end), { masked });
      i = end - 1;
    } else if (c === "<" && cmd[i + 1] === "<") {
      const hit = parens.some(Boolean) ? undefined : heredocAt(cmd, i);
      if (hit && cmd[hit.end] !== ")") {
        out += cmd.slice(i, hit.end);
        heredocs.push({ strip: hit.strip, word: hit.word });
        i = hit.end - 1;
      } else out += c;
    } else if (c === "\n" && heredocs.length > 0) {
      // A here-document body is data too: copied verbatim (no quote removal;
      // bash keeps the quotes in the body).
      out += c;
      for (const { strip, word } of heredocs.splice(0)) {
        while (i + 1 < cmd.length) {
          const end = cmd.indexOf("\n", i + 1);
          const line = cmd.slice(i + 1, end < 0 ? cmd.length : end);
          i = end < 0 ? cmd.length : end;
          out += lit(line);
          if (end >= 0) out += "\n";
          if ((strip ? line.replace(/^\t+/, "") : line) === word) break;
        }
      }
    } else {
      out += c;
    }
  }
  return out;
}

// A brace list belongs to one word: operators and whitespace end the word, so
// `true;{cat,.env}` expands the `{cat,.env}` word alone.
const BRACE_WORD = /[^\s;&|()`<>]+/g;
const MAX_BRACE_ALTERNATIVES = 1024;

// A sequence range inside braces (`{1..5}`, `{a..c}`, `{1..9..2}`).
function rangeBraceItems(inner) {
  const match = /^(-?\d+|[a-zA-Z])\.\.(-?\d+|[a-zA-Z])(?:\.\.(-?\d+))?$/.exec(inner);
  if (!match) return undefined;
  const stepRaw = match[3] === undefined ? 1 : Number(match[3]);
  if (!Number.isInteger(stepRaw) || stepRaw === 0) return undefined;
  const step = Math.abs(stepRaw);
  const numeric = /^-?\d+$/.test(match[1]) && /^-?\d+$/.test(match[2]);
  if (!numeric && !(/^[a-zA-Z]$/.test(match[1]) && /^[a-zA-Z]$/.test(match[2]))) return undefined;
  const from = numeric ? Number(match[1]) : match[1].charCodeAt(0);
  const to = numeric ? Number(match[2]) : match[2].charCodeAt(0);
  const dir = from <= to ? 1 : -1;
  const count = Math.floor(Math.abs(to - from) / step) + 1;
  if (count > MAX_BRACE_ALTERNATIVES) return { overflow: true };
  const items = [];
  if (numeric) {
    const width =
      /0\d/.test(match[1].replace(/^-/, "")) || /0\d/.test(match[2].replace(/^-/, ""))
        ? Math.max(match[1].replace(/^-/, "").length, match[2].replace(/^-/, "").length)
        : 0;
    for (let k = 0; k < count; k++) {
      const value = from + k * dir * step;
      const sign = value < 0 ? "-" : "";
      const digits = String(Math.abs(value));
      items.push(sign + (width > digits.length ? digits.padStart(width, "0") : digits));
    }
  } else {
    for (let k = 0; k < count; k++) items.push(String.fromCharCode(from + k * dir * step));
  }
  return { items };
}

function braceItems(inner) {
  const items = [];
  let depth = 0;
  let from = 0;
  for (let i = 0; i < inner.length; i++) {
    if (inner[i] === "\\" && i + 1 < inner.length) {
      i++;
      continue;
    }
    if (inner[i] === "{") depth++;
    else if (inner[i] === "}") depth--;
    else if (inner[i] === "," && depth === 0) {
      items.push(inner.slice(from, i));
      from = i + 1;
    }
  }
  items.push(inner.slice(from));
  return items;
}

// The first `{...}` group of `word` that is a brace list or sequence (a
// parameter expansion `${…}` is not brace expansion).
function braceGroup(word) {
  for (let i = 0; i < word.length; i++) {
    if (word[i] !== "{") continue;
    if (i > 0 && word[i - 1] === "$") continue;
    let depth = 1;
    let j = i + 1;
    for (; j < word.length; j++) {
      if (word[j] === "\\" && j + 1 < word.length) {
        j++;
        continue;
      }
      if (word[j] === "{") depth++;
      else if (word[j] === "}" && --depth === 0) break;
    }
    if (depth !== 0) continue;
    const innerText = word.slice(i + 1, j);
    let inner = 0;
    let hasComma = false;
    for (let k = 0; k < innerText.length; k++) {
      if (innerText[k] === "\\" && k + 1 < innerText.length) {
        k++;
        continue;
      }
      if (innerText[k] === "{") inner++;
      else if (innerText[k] === "}") inner--;
      else if (innerText[k] === "," && inner === 0) {
        hasComma = true;
        break;
      }
    }
    if (hasComma) return { start: i, end: j, items: braceItems(innerText) };
    const range = rangeBraceItems(innerText);
    if (range) return { start: i, end: j, items: range.items, overflow: range.overflow === true };
  }
  return null;
}

// Every alternative of one word (nested and adjacent lists and ranges), or
// `{ alts: undefined, overflow: true }` when they exceed the bounds.
function expandBraceWord(word, limit) {
  let current = [word];
  let total = word.length;
  for (;;) {
    let changed = false;
    const next = [];
    for (const item of current) {
      const group = braceGroup(item);
      if (!group) {
        next.push(item);
        continue;
      }
      changed = true;
      if (group.overflow) return { alts: undefined, overflow: true };
      const pre = item.slice(0, group.start);
      const post = item.slice(group.end + 1);
      for (const alt of group.items) {
        const expanded = pre + alt + post;
        total += expanded.length;
        if (next.length >= MAX_BRACE_ALTERNATIVES || total > limit) return { alts: undefined, overflow: true };
        next.push(expanded);
      }
    }
    if (!changed) return { alts: current, overflow: false };
    current = next;
  }
}

// Per-command overflow record; `braceOverflowed(cmd)` also recomputes for a
// command not seen yet so callers can fail closed without relying on order.
const BRACE_OVERFLOW_CACHE = new Map();
const BRACE_CACHE_MAX = 512;

function computeBraceExpansion(cmd) {
  const wordLimit = Math.max(cmd.length * 4 + 1024, 131072);
  let budget = 262144;
  let overflow = false;
  let out = "";
  let last = 0;
  for (const match of cmd.matchAll(BRACE_WORD)) {
    const word = match[0];
    out += cmd.slice(last, match.index);
    last = match.index + word.length;
    if (!word.includes("{")) {
      out += word;
      continue;
    }
    const result = expandBraceWord(word, Math.min(wordLimit, Math.max(0, budget)));
    if (result.overflow) {
      overflow = true;
      out += word;
      continue;
    }
    const text = result.alts.join(" ");
    budget -= text.length;
    out += text;
  }
  return { out: out + cmd.slice(last), overflow };
}

/**
 * True when a brace expansion in `cmd` hit the bounds (too many alternatives
 * or too much text): a caller must fail closed rather than let an unexpanded
 * brace word stand as an allowed form.
 */
export function braceOverflowed(cmd) {
  if (typeof cmd !== "string" || !cmd.includes("{")) return false;
  if (BRACE_OVERFLOW_CACHE.has(cmd)) return BRACE_OVERFLOW_CACHE.get(cmd);
  const overflow = computeBraceExpansion(cmd).overflow;
  BRACE_OVERFLOW_CACHE.set(cmd, overflow);
  if (BRACE_OVERFLOW_CACHE.size > BRACE_CACHE_MAX) BRACE_OVERFLOW_CACHE.clear();
  return overflow;
}

/**
 * Expand simple brace lists the way the shell does (`{.env,}` -> `.env`,
 * `a{b,c}d` -> `abd acd`, `{1..3}` -> `1 2 3`). Every brace list of every
 * word expands (nested and adjacent lists included); growth is bounded so a
 * crafted command cannot blow up the evaluation. On overflow the command is
 * returned unchanged and `braceOverflowed(cmd)` is true.
 */
export function expandBraces(cmd) {
  if (typeof cmd !== "string" || !cmd.includes("{")) return cmd;
  const { out, overflow } = computeBraceExpansion(cmd);
  BRACE_OVERFLOW_CACHE.set(cmd, overflow);
  if (BRACE_OVERFLOW_CACHE.size > BRACE_CACHE_MAX) BRACE_OVERFLOW_CACHE.clear();
  return overflow ? cmd : out;
}

// De-obfuscation passes: each one peels a quoting layer, so a payload nested
// in `bash -c "…"` or `eval "…"` (quoted twice) is exposed by the second.
const MAX_DEQUOTE_PASSES = 4;

/** The command and the de-obfuscated forms to test it in (deduplicated). */
export function shellVariants(cmd) {
  const forms = [cmd];
  let current = cmd;
  for (let pass = 0; pass < MAX_DEQUOTE_PASSES; pass++) {
    const normalized = stripEmptyExpansions(normalizeShell(current));
    const decoded = stripEmptyExpansions(dequote(decodeAnsiC(normalized)));
    forms.push(normalized, decoded, expandBraces(decoded));
    if (decoded === current) break;
    current = decoded;
  }
  return [...new Set(forms)];
}

// `bash -c '…'`, `sh -xc "…"`, `eval "…"`: the payload is a command line of
// its own, with its own quoting and live globs. `nestedCommands` reads the
// quote-aware tokens of each simple command (`lexCommand`) so shell options
// and wrappers around the command are handled without matching quoted text.

// A whole command of the form `cat > file <<'EOF' … EOF` (or `tee file`),
// optionally after `mkdir -p dir &&`: the body is text that cat copies into
// the file, the way the write tool would. Only when the delimiter is quoted
// (nothing in the body is expanded), the first line holds nothing but plain
// words and redirections, and nothing follows the closing delimiter: the
// file is then not run by the same command.
// `git commit -F - <<'EOF'` and `gh pr create --body-file - <<'EOF'` take the
// body as the message: text on their input, no file and no code (the first
// line, quoted words included, is still judged).
const WORD_CHARS = "[\\w./~+@%,:=${}-]";
const HEREDOC_WORD = `(?:'[^'\\n]*'|"[^"$\`\\\\\\n]*"|${WORD_CHARS}+)`;
const DATA_HEREDOC_RE = new RegExp(
  `^[ \\t]*(?:(?:mkdir|cd)(?:[ \\t]+${WORD_CHARS}+)+[ \\t]*&&[ \\t]*)?` +
    `(?:cat|tee|(git)(?:[ \\t]+-C[ \\t]+${WORD_CHARS}+)?[ \\t]+(?:commit|tag)|(gh)[ \\t]+(?:pr|issue|release))` +
    `(?:[ \\t]+(?:>>?[ \\t]*)?${HEREDOC_WORD})*[ \\t]*` +
    `<<(-?)[ \\t]*(?:'([\\w.+-]+)'|"([\\w.+-]+)"|\\\\([\\w.+-]+)|([\\w.+-]+))(?:[ \\t]+>>?[ \\t]*${WORD_CHARS}+)*[ \\t]*$`,
);
// What the first line names (the files written), as base names.
const HEREDOC_NAMES = new RegExp(`${WORD_CHARS}+`, "g");

/**
 * The command with the body of such a here-document emptied (the first line
 * and the delimiter stay), or the command itself.
 */
export function dataHereDoc(cmd) {
  if (typeof cmd !== "string" || !cmd.includes("<<")) return cmd;
  const text = cmd.replace(/^\n+/, "");
  // A first line this long is no `cat > file <<'EOF'`: it is left whole, for
  // the length cap, and never reaches the pattern below.
  const head = text.indexOf("\n");
  if (head < 0 || head > 4096) return cmd;
  const lines = text.split("\n");
  const match = DATA_HEREDOC_RE.exec(lines[0]);
  if (!match) return cmd;
  const word = match[4] ?? match[5] ?? match[6] ?? match[7];
  // bash ends the body at the first line that is exactly the delimiter
  // (leading tabs dropped for `<<-`).
  const end = lines.findIndex((line, i) => i > 0 && (match[3] ? line.replace(/^\t+/, "") : line) === word);
  if (end < 0) return cmd;
  // An unquoted delimiter expands the body: only a body with nothing to
  // expand (no `$`, backquote or backslash) is text.
  if (match[7] !== undefined && lines.slice(1, end).some((line) => /[$`\\]/.test(line))) return cmd;
  // What follows is judged as it is, unless it names a file the first line
  // writes (`… EOF` then `bash x.sh` runs the text). git and gh write none
  // but their redirection targets.
  const rest = lines.slice(end + 1).join("\n");
  if (rest.trim() === "") return `${lines[0]}\n${lines[end]}`;
  const written = match[1] || match[2] ? (lines[0].match(/>>?[ \t]*[^\s<>]+/g) ?? []).join(" ") : lines[0];
  const names = (written.match(HEREDOC_NAMES) ?? [])
    .filter((name) => name !== word && !/^(?:cat|tee|mkdir|cd|-.*)$/.test(name))
    .map((name) => name.split("/").filter(Boolean).pop() ?? name)
    .filter((name) => name.length > 0);
  // Quotes removed (`bash r''un`), plain variables resolved (`y=x; bash
  // ${y}.sh`), brace lists expanded (`bash x.{sh,}`), and any remaining
  // expansion or glob word (`bash ./x?sh`) may name the file: fail closed.
  // A plain `echo <name>` only prints the name (it does not run the file),
  // so it does not force the body to be judged.
  const plain = dequote(rest);
  const resolved = assignedForm(rest);
  const braced = expandBraces(rest);
  const texts = [rest, plain, braced, dequote(braced)];
  if (resolved !== undefined) texts.push(resolved, dequote(resolved));
  const benignMention = (name) => {
    const line = rest.trim();
    if (!/^(?:echo|printf)(?:\s|$)/.test(line)) return false;
    if (/[\n|&;<>`$()]/.test(line)) return false;
    return line.split(/\s+/).slice(1).some((token) => token.replace(/^['"]|['"]$/g, "").includes(name));
  };
  if (names.some((name) => texts.some((text) => text.includes(name)) && !benignMention(name))) return cmd;
  if (names.length > 0 && /[$`*?[{]/.test(plain)) return cmd;
  return `${lines[0]}\n${lines[end]}\n${rest}`;
}

// Bounds on the nested forms one call judges: `x eval x eval x …` nests every
// suffix in every other, so each distinct form is judged once (at its
// shallowest depth), and past these bounds the call is not judged further.
// policy.mjs refuses it then (fail closed, `backstop/too-long`) before the
// questions and the destructive actions, which only stop descending.
export const MAX_NESTED_SCANS = 256;
export const MAX_NESTED_TEXT = 256 * 1024;
export const newNest = () => ({ scans: 0, text: 0, seen: new Map() });

/** The forms not yet judged at `depth` or shallower; undefined past the bounds. */
export function freshForms(forms, depth, nest) {
  if (forms.truncated) return undefined;
  const out = [];
  for (const form of forms) {
    if ((nest.seen.get(form) ?? Infinity) <= depth) continue;
    nest.seen.set(form, depth);
    nest.scans++;
    nest.text += form.length;
    if (nest.scans > MAX_NESTED_SCANS || nest.text > MAX_NESTED_TEXT) return undefined;
    out.push(form);
  }
  return out;
}

// Long shell options that take a separate value (skipped before the payload).
const SHELL_LONG_VALUE = new Set(["rcfile", "init-file", "startup-file", "emulate"]);
const FISH_LONG_VALUE = new Set(["init-command", "profile", "debug-output", "features", "config"]);
const PWSH_LONG_VALUE = new Set([
  "executionpolicy", "windowstyle", "workingdirectory", "configurationname",
  "inputformat", "outputformat", "version", "custompipename", "settingsfile", "file", "encodedcommand",
]);

// The `-c` payload of a shell command starting at `tokens[start]`.
function shellPayload(tokens, start, name) {
  const shell = name.toLowerCase();
  if (shell === "pwsh" || shell === "powershell") {
    for (let j = start + 1; j < tokens.length; j++) {
      const word = tokens[j];
      if (word === "--") continue;
      if (!word.startsWith("-") || word === "-") return undefined;
      const lower = word.slice(1).toLowerCase();
      const eq = lower.indexOf("=");
      const opt = eq >= 0 ? lower.slice(0, eq) : lower;
      if (opt === "command" || opt === "c") {
        if (eq >= 0) return { payload: word.slice(word.indexOf("=") + 1), index: j };
        if (j + 1 >= tokens.length) return undefined;
        // PowerShell -Command takes the rest of the line as the command.
        return { payload: tokens.slice(j + 1).join(" "), index: tokens.length - 1 };
      }
      if (eq < 0 && PWSH_LONG_VALUE.has(opt)) j++;
    }
    return undefined;
  }
  const valueShort = shell === "fish" ? "C" : "oO";
  const longValue = shell === "fish" ? FISH_LONG_VALUE : SHELL_LONG_VALUE;
  let hasC = false;
  let endOpts = false;
  for (let j = start + 1; j < tokens.length; j++) {
    const word = tokens[j];
    if (endOpts) return hasC ? { payload: word, index: j } : undefined;
    if (word === "--") {
      endOpts = true;
      continue;
    }
    if (word.startsWith("--")) {
      const eq = word.indexOf("=");
      const opt = (eq >= 0 ? word.slice(2, eq) : word.slice(2)).toLowerCase();
      if (shell === "fish" && opt === "command") {
        if (eq >= 0) return { payload: word.slice(eq + 1), index: j };
        if (j + 1 < tokens.length) return { payload: tokens[j + 1], index: j + 1 };
        return undefined;
      }
      if (eq < 0 && longValue.has(opt) && j + 1 < tokens.length) j++;
      continue;
    }
    if (word.length > 1 && (word[0] === "-" || word[0] === "+")) {
      const cluster = word.slice(1);
      for (let k = 0; k < cluster.length; k++) {
        const ch = cluster[k];
        if (word[0] === "-" && ch === "c") hasC = true;
        if (valueShort.includes(ch)) {
          if (k === cluster.length - 1 && j + 1 < tokens.length) j++;
          break;
        }
      }
      continue;
    }
    // First operand: the command string with -c, else a script name.
    return hasC ? { payload: word, index: j } : undefined;
  }
  return undefined;
}

// `eval ARG…` joins its arguments into one command line.
function evalPayload(tokens, start) {
  let from = start + 1;
  if (tokens[from] === "--") from++;
  if (from >= tokens.length) return undefined;
  return { payload: tokens.slice(from).join(" "), index: tokens.length - 1 };
}

// `trap [-lp] ACTION SIGNAL…`: the action is the first non-option argument.
const TRAP_OPTION = /^-[pl]+$/;
const SIGNAL_TOKEN = /^(?:[A-Za-z][A-Za-z0-9_]*|\d+)$/;
function trapPayload(tokens, start) {
  let j = start + 1;
  while (j < tokens.length && (tokens[j] === "--" || tokens[j] === "-" || TRAP_OPTION.test(tokens[j]))) j++;
  if (j + 1 >= tokens.length) return undefined;
  if (!SIGNAL_TOKEN.test(tokens[j + 1])) return undefined;
  return { payload: tokens[j], index: j };
}

// `env [-i] [-u NAME] … -S '…'` / `--split-string[=]…`: the split string is a
// command line `env` runs.
function envSplitString(tokens, start) {
  for (let j = start + 1; j < tokens.length; j++) {
    const word = tokens[j];
    if (word === "--") return undefined;
    if (word === "-") continue;
    if (word.startsWith("--")) {
      const eq = word.indexOf("=");
      const opt = (eq >= 0 ? word.slice(2, eq) : word.slice(2)).toLowerCase();
      if (opt === "split-string") {
        if (eq >= 0) return { payload: word.slice(eq + 1), index: j };
        if (j + 1 < tokens.length) return { payload: tokens[j + 1], index: j + 1 };
        return undefined;
      }
      if (["unset", "chdir", "block-signal", "default-signal", "ignore-signal"].includes(opt) && eq < 0) j++;
      continue;
    }
    if (word.length > 1 && word.startsWith("-")) {
      const cluster = word.slice(1);
      for (let k = 0; k < cluster.length; k++) {
        const ch = cluster[k];
        if (ch === "S") {
          const rest = cluster.slice(k + 1);
          if (rest !== "") return { payload: rest, index: j };
          if (j + 1 < tokens.length) return { payload: tokens[j + 1], index: j + 1 };
          return undefined;
        }
        if ((ch === "u" || ch === "C") && k === cluster.length - 1) j++;
        if (ch === "u" || ch === "C") break;
      }
      continue;
    }
    if (/^[A-Za-z_]\w*=/.test(word)) continue;
    return undefined;
  }
  return undefined;
}

// Closing index of a balanced `$(...)` (`start` is just past the `(`), or -1.
function substitutionEnd(src, start) {
  let depth = 1;
  for (let i = start; i < src.length; i++) {
    const c = src[i];
    if (c === "\\" && i + 1 < src.length) {
      i++;
      continue;
    }
    if (c === "'") {
      const end = src.indexOf("'", i + 1);
      if (end < 0) return -1;
      i = end;
      continue;
    }
    if (c === '"') {
      for (i++; i < src.length; i++) {
        if (src[i] === "\\" && i + 1 < src.length) i++;
        else if (src[i] === '"') break;
      }
      if (i >= src.length) return -1;
      continue;
    }
    if (c === "`") {
      let j = i + 1;
      while (j < src.length && src[j] !== "`") {
        if (src[j] === "\\" && j + 1 < src.length) j++;
        j++;
      }
      if (j >= src.length) return -1;
      i = j;
      continue;
    }
    if (c === "(") depth++;
    else if (c === ")") {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

// Command-substitution bodies `lexCommand` hides inside a double-quoted token
// (or backticks, which it treats as ordinary characters): `"$(sh -c …)"`,
// `` `eval …` ``. Single quotes and ANSI-C strings never substitute.
function liveSubstitutions(cmd) {
  const out = [];
  const closing = (quote, from) => {
    for (let j = from; j < cmd.length; j++) {
      if (cmd[j] === quote) return j;
      if (quote === "`" && cmd[j] === "\\" && j + 1 < cmd.length) j++;
    }
    return -1;
  };
  let inDouble = false;
  for (let i = 0; i < cmd.length; i++) {
    const c = cmd[i];
    if (inDouble) {
      if (c === '"') {
        inDouble = false;
      } else if (c === "\\" && i + 1 < cmd.length) {
        i++;
      } else if (c === "`") {
        const end = closing("`", i + 1);
        if (end < 0) return out;
        out.push(cmd.slice(i + 1, end));
        i = end;
      } else if (c === "$" && cmd[i + 1] === "(") {
        const end = substitutionEnd(cmd, i + 2);
        if (end < 0) return out;
        out.push(cmd.slice(i + 2, end));
        i = end;
      }
      continue;
    }
    if (c === "\\" && i + 1 < cmd.length) {
      i++;
      continue;
    }
    if (startsComment(cmd, i)) {
      const end = cmd.indexOf("\n", i);
      i = (end < 0 ? cmd.length : end) - 1;
      continue;
    }
    if (c === "'" || c === "`") {
      const end = closing(c, i + 1);
      if (end < 0) return out;
      if (c === "`") out.push(cmd.slice(i + 1, end));
      i = end;
      continue;
    }
    if (c === "$" && cmd[i + 1] === "'") {
      let j = i + 2;
      while (j < cmd.length) {
        if (cmd[j] === "\\" && j + 1 < cmd.length) j += 2;
        else if (cmd[j] === "'") break;
        else j++;
      }
      i = j;
      continue;
    }
    if (c === '"') inDouble = true;
  }
  return out;
}

// End of an arithmetic expression starting at its first `(`: the shared one
// lives in lex.mjs (`arithmeticEnd`, imported above).

// Split a command line into simple segments (with the operator before each)
// and record its here-doc bodies and here-strings with their owner segment.
function scanShellHeredocs(command) {
  const segments = [];
  const heredocs = [];
  const hereStrings = [];
  const n = command.length;
  let buf = "";
  let sepBefore = "";
  let quote = "";
  let wordStart = true;
  const pending = [];
  const flush = (sep) => {
    if (buf.trim() !== "") segments.push({ text: buf, sepBefore });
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
      if (command[i + 1] === "\n") {
        // Line continuation: the newline joins the line (`|\<newline>sh`).
        i += 2;
        continue;
      }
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
      const end = hereStringEnd(command, i + 3);
      buf += command.slice(i, end);
      const raw = command.slice(i + 3, end).trim();
      if (raw !== "") hereStrings.push({ owner: segments.length, raw });
      wordStart = false;
      i = end;
      continue;
    }
    if (c === "<" && command[i + 1] === "<" && command[i + 2] !== "<") {
      const hit = heredocAt(command, i);
      if (hit) {
        buf += command.slice(i, hit.end);
        pending.push({ strip: hit.strip, word: hit.word, owner: segments.length, quoted: hit.quoted });
        wordStart = false;
        i = hit.end;
        continue;
      }
    }
    if (c === "\n") {
      // A newline right after `|` continues the pipeline (`a |\nsh`).
      const afterPipe = sepBefore === "pipe" && buf.trim() === "";
      flush(afterPipe ? "pipe" : "\n");
      i++;
      if (pending.length > 0 && !afterPipe) {
        let pos = i;
        for (const h of pending.splice(0)) {
          const bodyStart = pos;
          let bodyEnd = pos;
          let found = false;
          while (pos <= n) {
            const nl = command.indexOf("\n", pos);
            const end = nl < 0 ? n : nl;
            const line = command.slice(pos, end);
            if ((h.strip ? line.replace(/^\t+/, "") : line) === h.word) {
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
          if (found) heredocs.push({ body: command.slice(bodyStart, bodyEnd), owner: h.owner, quoted: h.quoted });
        }
        i = pos;
      }
      continue;
    }
    if ((c === "{" || c === "}") && wordStart && (i + 1 >= n || /[\s;&|)]/.test(command[i + 1]))) {
      // A group word (only a reserved word as its own token).
      flush(c);
      i++;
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
        } else sep = "pipe";
      } else if (c === "&") {
        if (command[i + 1] === "&") {
          sep = "&&";
          skip = 2;
        }
      } else if (c === ";") {
        while (i + skip < n && command[i + skip] === ";") skip++;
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
  return { segments, heredocs, hereStrings };
}

// Index of the command word of a token list past assignments and wrappers
// (skipping their option values), or -1. The wrapper names, option tables and
// peel are words.mjs (`commandIndex`); only a wrapper spelled with a path
// (`/usr/bin/env bash`) is basenamed before the peel.
function wrappedCommandIndex(tokens) {
  return commandIndex(tokens.map((t) => (WRAPPERS.has(baseName(t)) ? baseName(t) : t)));
}

// The command word of a token list past assignments and wrappers, or "".
function commandWordOf(tokens) {
  const i = wrappedCommandIndex(tokens);
  return i < 0 ? "" : tokens[i];
}

// True when the command runs its standard input as shell commands (`bash`,
// `sh -s`, `. /dev/stdin`, `ssh host` with no remote command), not with
// `-c` (which runs its string and treats stdin as data).
function isStdinShellTokens(tokens) {
  const ci = wrappedCommandIndex(tokens);
  if (ci < 0) return undefined;
  const t = tokens[ci];
  const name = baseName(t);
  if (SHELL_NAME.test(name)) {
    const pwsh = /^(?:pwsh|powershell)$/i.test(name);
    for (let j = ci + 1; j < tokens.length; j++) {
      const w = tokens[j];
      if (w === "--") break;
      if (w.startsWith("--")) {
        if (w.toLowerCase() === "--command") return undefined;
        continue;
      }
      if (w.startsWith("-") && w.length > 1) {
        const cluster = pwsh ? w.slice(1).toLowerCase() : w.slice(1);
        if (cluster.includes("c")) return undefined;
      }
    }
    return name;
  }
  if (name === "." || name === "source") {
    return tokens.slice(ci + 1).some((w) => w === "/dev/stdin" || w === "-") ? name : undefined;
  }
  if (name === "ssh") {
    const withArg = new Set([
      "-B", "-b", "-c", "-D", "-E", "-e", "-F", "-I", "-i", "-J", "-L", "-l", "-m",
      "-O", "-o", "-p", "-Q", "-R", "-S", "-W", "-w",
    ]);
    let j = ci + 1;
    while (j < tokens.length && tokens[j].startsWith("-")) {
      if (withArg.has(tokens[j])) j++;
      j++;
    }
    j++; // the host
    return j >= tokens.length ? "ssh" : undefined;
  }
  return undefined;
}

// The base names of the files a here-document's owner writes (`cat > x.sh`,
// `tee x.sh`).
function heredocWrittenNames(text) {
  const names = [];
  for (const match of text.matchAll(/>>?[ \t]*([^\s<>|;&]+)/g)) {
    names.push(match[1].replace(/^['"]|['"]$/g, ""));
  }
  // Every command of the text, not only the first: `tee` may follow another
  // command a segment holds.
  for (const tokens of lexCommand(text)) {
    const word = commandWordOf(tokens);
    if (!word || baseName(word) !== "tee") continue;
    for (let i = 1; i < tokens.length; i++) {
      const t = tokens[i];
      if (!t.startsWith("-") && !/^[<>]/.test(t)) names.push(t);
    }
  }
  return [...new Set(names.map((n) => baseName(n)).filter((n) => n && n !== "-" && !/[$`*?[]/.test(n)))];
}

// Command substitutions and backticks in an unquoted here-document body:
// the shell expands them even though the rest of the body is data. Quotes
// in the body are literal characters, not shell quoting.
function bodySubstitutions(text) {
  const out = [];
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === "\\" && i + 1 < text.length) {
      const next = text[i + 1];
      if (next === "$" || next === "`" || next === "\\" || next === "\n") i++;
      continue;
    }
    if (c === "$" && text[i + 1] === "(") {
      if (text[i + 2] === "(") {
        const end = arithmeticEnd(text, i + 1);
        out.push(...bodySubstitutions(text.slice(i + 2, Math.max(i + 2, end - 1))));
        i = end - 1;
        continue;
      }
      const end = substitutionEnd(text, i + 2);
      if (end < 0) break;
      out.push(text.slice(i + 2, end));
      i = end;
      continue;
    }
    if (c === "`") {
      let j = i + 1;
      while (j < text.length && text[j] !== "`") {
        if (text[j] === "\\" && j + 1 < text.length) j++;
        j++;
      }
      if (j >= text.length) break;
      out.push(text.slice(i + 1, j));
      i = j;
    }
  }
  return out;
}

// Here-doc bodies and here-strings a shell consumes: the shell's stdin
// (`bash <<EOF`, `. /dev/stdin <<EOF`, `bash <<< '…'`) or piped into one
// (`cat <<EOF | sh`), and a script written by cat/tee that a later command
// runs (`cat > x.sh <<EOF … EOF; bash x.sh`).
function shellStdinPayloads(scan) {
  const out = [];
  const consumedByShell = (owner) => {
    const seg = scan.segments[owner];
    if (!seg) return false;
    const tokens = lexCommand(seg.text)[0] ?? [];
    if (isStdinShellTokens(tokens)) return true;
    for (let k = owner + 1; k < scan.segments.length; k++) {
      if (scan.segments[k].sepBefore !== "pipe") break;
      const next = lexCommand(scan.segments[k].text)[0] ?? [];
      if (isStdinShellTokens(next)) return true;
    }
    return false;
  };
  for (const h of scan.heredocs) {
    if (consumedByShell(h.owner)) {
      out.push(h.body);
      continue;
    }
    const ownerSeg = scan.segments[h.owner];
    if (!ownerSeg) continue;
    const names = heredocWrittenNames(ownerSeg.text);
    if (names.length === 0) continue;
    for (let k = h.owner + 1; k < scan.segments.length; k++) {
      const segText = scan.segments[k].text;
      const plain = dequote(segText);
      if (!names.some((name) => segText.includes(name) || plain.includes(name))) continue;
      const tokens = lexCommand(segText)[0] ?? [];
      const word = commandWordOf(tokens);
      if (!word) continue;
      if (SHELL_NAME.test(baseName(word)) || names.some((name) => baseName(word) === name || word.endsWith(`/${name}`))) {
        out.push(h.body);
        break;
      }
    }
  }
  for (const h of scan.hereStrings) {
    const seg = scan.segments[h.owner];
    if (!seg) continue;
    const tokens = lexCommand(seg.text)[0] ?? [];
    // The shell removes the word's quotes before feeding it as stdin.
    if (isStdinShellTokens(tokens)) out.push(dequote(h.raw));
  }
  return out;
}

// A substitution body that runs a shell or an interpreter: its inline code
// is code the outer literal form hides (`$(sh -c '…')`, `$(python3 -c '…')`,
// `$(eval …)`), so the body is queued as a command of its own. A body like
// `$(gh auth token)` keeps its context (its output is an argument).
function runsShellOrInterpreter(body) {
  for (const tokens of lexCommand(body)) {
    for (const token of tokens) {
      const name = baseName(token);
      if (SHELL_NAME.test(name) || INTERPRETER_NAME.test(name)) return true;
    }
  }
  return /(?:^|[\s;&|(`{])(?:eval|trap|env|source)(?=[\s;&|)]|$)/.test(body);
}

/**
 * Commands a shell would parse again: `sh -c '…'` (past shell options and
 * wrappers), `eval …`, a `trap` action, `env -S '…'` and text echoed into a
 * shell, with one quoting layer removed.
 */
export function nestedCommands(cmd) {
  const out = [];
  const add = (payload) => {
    // More payloads than a call may judge: flagged (freshForms refuses).
    if (out.length > MAX_NESTED_SCANS) {
      out.truncated = true;
      return false;
    }
    out.push(String(payload).trim());
    return true;
  };
  const texts = [cmd];
  for (let ti = 0; ti < texts.length; ti++) {
    const text = texts[ti];
    for (const tokens of lexCommand(text)) {
      for (let k = 0; k < tokens.length; k++) {
        const word = tokens[k];
        const name = baseName(word);
        if (SHELL_NAME.test(name)) {
          const hit = shellPayload(tokens, k, name);
          if (hit) {
            if (!add(hit.payload)) return out;
            k = hit.index;
          }
          continue;
        }
        if (word === "eval") {
          const hit = evalPayload(tokens, k);
          if (hit) {
            if (!add(hit.payload)) return out;
            k = hit.index;
          }
          continue;
        }
        if (word === "trap") {
          const hit = trapPayload(tokens, k);
          if (hit) {
            if (!add(hit.payload)) return out;
            k = hit.index;
          }
          continue;
        }
        if (name === "env") {
          const hit = envSplitString(tokens, k);
          if (hit) {
            if (!add(hit.payload)) return out;
            k = hit.index;
          }
        }
      }
    }
    for (const body of liveSubstitutions(text)) {
      const command = body.trim();
      if (command === "" || !runsShellOrInterpreter(command)) continue;
      if (!add(command)) return out;
      if (texts.length >= MAX_NESTED_SCANS) {
        out.truncated = true;
        return out;
      }
      texts.push(command);
    }
  }
  // Text echoed into a shell is a command line too (`echo 'crontab -' | sh`),
  // counted against the same payload cap as every other extracted form.
  for (const match of cmd.matchAll(PIPED_TEXT_RE)) {
    if (!add(match[1] ?? match[2] ?? "")) return out;
  }
  // A here-document or here-string a shell consumes is code as well
  // (`bash <<'EOF'`, `cat <<EOF | sh`, `bash <<< '…'`), and an unquoted
  // here-document body expands its command substitutions.
  if (cmd.includes("<<")) {
    const scan = scanShellHeredocs(cmd);
    for (const payload of shellStdinPayloads(scan)) {
      if (payload === "") continue;
      if (!add(payload)) return out;
    }
    for (const h of scan.heredocs) {
      if (h.quoted) continue;
      for (const sub of bodySubstitutions(h.body)) {
        if (sub.trim() === "") continue;
        if (!add(sub)) return out;
      }
    }
  }
  return out;
}

// `echo '…' | sh`: the echoed text is a command line the shell reads. Every
// shell name in the shared vocabulary counts, not a shell subset.
const SHELL_NAME_ALT = [...SHELL_NAMES].sort((a, b) => b.length - a.length).join("|");
const PIPED_TEXT_PREFIX =
  String.raw`(?:^|[\s;&|(])(?:echo|printf)\s+(?:-[neE]+\s+)?(?:(?:'%s(?:\\n)?'|"%s(?:\\n)?"|%s)\s+)?(?:'([^'\n]*)'|"([^"$` +
  "`" +
  String.raw`\\\n]*)")\s*\|\s*(?:[\w.-]*\/)*`;
const PIPED_TEXT_RE = new RegExp(`${PIPED_TEXT_PREFIX}(?:${SHELL_NAME_ALT})(?=[\\s;&|)]|$)`, "g");

/**
 * The de-obfuscated command with only live glob characters left (quoted,
 * escaped and `$'...'` ones are masked), braces expanded.
 */
export function globForm(cmd) {
  const ansi = stripEmptyExpansions(normalizeShell(cmd)).replace(ANSI_C_RE, (_, body) =>
    maskGlobs(decodeAnsiCBody(body).split("\0")[0]),
  );
  return expandBraces(dequote(ansi, { masked: true }));
}

// Stand-in for text the shell reads literally (quoted, escaped, here-doc).
const OP_MASK = "\x02";
const maskOps = (s) => s.replace(/[;|&()`{}<>\n]/g, OP_MASK);
// A quoted span that holds a blank or an operator is one argument, never a
// command name: it is dropped from the literal form.
const PHRASE = /[\s\x02]/;
const ANSI_C_AT = new RegExp(ANSI_C_RE.source, "sy");
const WORD_BREAK = /[\s;&|<>()]/;

/**
 * The here-doc operator at `src[i]` (`<<`, not `<<<`): `{ strip, word,
 * quoted, end }` (`end` just past the word). `quoted` is true when any part
 * of the delimiter is quoted or escaped (`<<'EOF'`, `<<"E"OF`, `<<\EOF`):
 * bash then reads the body literally and ends it at the whole word, quotes
 * removed. An unquoted delimiter leaves the body subject to expansions.
 */
function heredocAt(src, i) {
  let j = i + 2;
  const strip = src[j] === "-";
  if (strip) j++;
  while (src[j] === " " || src[j] === "\t") j++;
  const start = j;
  let quoted = false;
  let word = "";
  // Build the delimiter the way bash does: quotes are removed while the
  // word is read, so a quote produced by `$'...'` or an escape is a literal
  // part of the name (`<<$'\047EOF'` ends at `'EOF`), never re-read.
  while (j < src.length && !WORD_BREAK.test(src[j])) {
    const c = src[j];
    if (c === "$" && src[j + 1] === "'") {
      quoted = true;
      let k = j + 2;
      while (k < src.length) {
        if (src[k] === "\\" && k + 1 < src.length) k += 2;
        else if (src[k] === "'") break;
        else k++;
      }
      if (k >= src.length) return undefined; // unterminated: bash would not run it
      word += decodeAnsiCBody(src.slice(j + 2, k)).split("\0")[0];
      j = k + 1;
    } else if (c === "'") {
      quoted = true;
      const k = src.indexOf("'", j + 1);
      if (k < 0) return undefined;
      word += src.slice(j + 1, k);
      j = k + 1;
    } else if (c === '"') {
      quoted = true;
      let k = j + 1;
      while (k < src.length && src[k] !== '"') {
        if (src[k] === "\\" && k + 1 < src.length) {
          const next = src[k + 1];
          if (next === "\n") {
            k += 2;
            continue;
          }
          if ('"\\$`'.includes(next)) {
            word += next;
            k += 2;
            continue;
          }
          word += src[k++];
          continue;
        }
        word += src[k++];
      }
      if (k >= src.length) return undefined;
      j = k + 1;
    } else if (c === "\\") {
      quoted = true;
      if (j + 1 >= src.length) return undefined;
      if (src[j + 1] !== "\n") word += src[j + 1];
      j += 2;
    } else {
      word += c;
      j++;
    }
  }
  if (j === start) return undefined;
  return { strip, word, quoted, end: Math.min(j, src.length) };
}

// End index of a here-string word starting just after `<<<`: quotes and
// `$(…)` stay whole, and a whitespace/operator ends it.
function hereStringEnd(src, from) {
  let i = from;
  while (i < src.length && (src[i] === " " || src[i] === "\t")) i++;
  let depth = 0;
  let quote = "";
  for (; i < src.length; i++) {
    const c = src[i];
    if (quote) {
      if (c === quote) quote = "";
      else if ((quote === '"' || quote === "`") && c === "\\" && i + 1 < src.length) i++;
      continue;
    }
    if (c === "'" || c === '"' || c === "`") {
      quote = c;
      continue;
    }
    if (c === "\\" && i + 1 < src.length) {
      i++;
      continue;
    }
    if (c === "$" && src[i + 1] === "(") {
      depth++;
      i++;
      continue;
    }
    if (c === "(" || c === "{") {
      depth++;
      continue;
    }
    if (c === ")" || c === "}") {
      if (depth > 0) depth--;
      continue;
    }
    if (depth === 0 && (/\s/.test(c) || /[;&|<>]/.test(c))) break;
  }
  return i;
}

/**
 * The command as the shell splits it into commands and words, for rules about
 * running a program (`su`, `env`, `journalctl`, ...). Quoting is removed like
 * `dequote`, so `e'n'v` and `$'\x65nv'` are still `env`; but a quoted span
 * (single, double, `$'…'`) holding a blank or an operator is replaced by one
 * OP_MASK, as are escaped operators and the body of a quoted-delimiter
 * here-doc (`<<'EOF'`): `grep -E '(su|doas)'`, `git commit -m "a; su b"` and
 * `cat > notes.md <<'EOF'` start no `su`. A double-quoted span with a live
 * `$(…)` or backticks is kept. Only sound when nothing in the command parses
 * that text again as code: callers fall back to every shellVariants form when
 * REPARSER (backstops.mjs) matches (`sh -c '…'`, `eval`, `ssh host '…'`).
 */
// Encode/decode contract of argumentForm: inside a dead quoted span,
// whitespace, quotes and shell syntax become private-use characters that
// words() turns back into themselves after splitting the token.
const ARG_SPECIAL = /[\s'"`;&|(){}<>\\]/;
const encodeArgChar = (c) => {
  const code = c.charCodeAt(0);
  return code < 0x80 && ARG_SPECIAL.test(c) ? String.fromCharCode(0xe100 + code) : c;
};
const encodeArgText = (text) => {
  let out = "";
  for (const c of text) out += encodeArgChar(c);
  return out;
};

// Shared scan of literalForm (dead quoted phrases are masked) and argumentForm
// (dead quoted spans stay one token, encoded for words() to decode).
function shellForm(cmd, argument) {
  const src = stripEmptyExpansions(normalizeShell(cmd));
  // Frames hold the text of open contexts; a child appends its result to its
  // parent on close. Contexts: "u" unquoted, "s" single, "d" double, "p"
  // `$(`/`(` group, "t" backticks.
  const stack = [{ ctx: "u", buf: "" }];
  const heredocs = [];
  const emit = (text) => {
    const frame = stack[stack.length - 1];
    if (frame.ctx === "d") {
      if (frame.live) frame.liveBuf += text;
      else {
        frame.dead += text;
        frame.liveBuf += text;
      }
    } else frame.buf += text;
  };
  const dWrite = (frame, c) => {
    const masked = maskOps(c);
    frame.liveBuf += masked;
    if (!frame.live) frame.dead += argument ? encodeArgChar(c) : masked;
  };
  for (let i = 0; i < src.length; i++) {
    const frame = stack[stack.length - 1];
    const ctx = frame.ctx;
    const c = src[i];
    if (ctx === "s") {
      if (c === "'") {
        stack.pop();
        let content = frame.buf;
        if (!argument && PHRASE.test(content)) content = OP_MASK;
        emit(content);
      } else if (argument) frame.buf += encodeArgChar(c);
      else frame.buf += maskOps(c);
      continue;
    }
    if (ctx === "d") {
      if (c === '"') {
        stack.pop();
        let content = frame.live ? frame.liveBuf : frame.dead;
        if (!argument && !frame.live && PHRASE.test(content)) content = OP_MASK;
        emit(content);
      } else if (c === "\\" && i + 1 < src.length) {
        const next = src[++i];
        // A backslash-newline inside double quotes is a line continuation:
        // bash removes both (`cat ".en\\\nv"` reads `.env`).
        if (next !== "\n") dWrite(frame, next);
      } else if ((c === "$" && src[i + 1] === "(") || c === "`") {
        frame.live = true;
        frame.dead = "";
        frame.liveBuf += c === "`" ? c : "$(";
        if (c === "$") i++;
        stack.push({ ctx: c === "`" ? "t" : "p", buf: "" });
      } else dWrite(frame, c);
      continue;
    }
    if (c === "\\" && i + 1 < src.length) {
      const next = src[++i];
      if (next !== "\n") emit(argument ? encodeArgChar(next) : maskOps(next));
      continue;
    }
    if (startsComment(src, i)) {
      // A comment runs nothing; dropped up to its newline, so a quote or a
      // `<<'X'` in it cannot mask the lines bash runs next.
      const end = src.indexOf("\n", i);
      i = (end < 0 ? src.length : end) - 1;
      continue;
    }
    if (c === "'" || c === '"') {
      if (c === "'") stack.push({ ctx: "s", buf: "" });
      else stack.push({ ctx: "d", live: false, dead: "", liveBuf: "" });
      continue;
    }
    if (c === "$" && src[i + 1] === "'") {
      ANSI_C_AT.lastIndex = i;
      const hit = ANSI_C_AT.exec(src);
      if (hit) {
        const decoded = decodeAnsiCBody(hit[1]).split("\0")[0];
        if (argument) emit(encodeArgText(decoded));
        else {
          const text = maskOps(decoded);
          emit(PHRASE.test(text) ? OP_MASK : text);
        }
        i += hit[0].length - 1;
        continue;
      }
    }
    if (c === "`") {
      if (ctx === "t") {
        const closed = stack.pop();
        emit(closed.buf);
        emit("`");
      } else {
        emit("`");
        stack.push({ ctx: "t", buf: "" });
      }
      continue;
    }
    if (c === "(") {
      // `$((…))` and `((…))` are arithmetic: `<<` there is a shift, not a
      // here-document.
      const arith =
        frame.arith === true ||
        (src[i + 1] === "(" && (src[i - 1] === "$" || i === 0 || /[\s;&|(]/.test(src[i - 1] ?? "")));
      emit("(");
      stack.push({ ctx: "p", buf: "", arith });
      continue;
    }
    if (c === ")" && ctx === "p") {
      const closed = stack.pop();
      emit(closed.buf);
      emit(")");
      continue;
    }
    if (c === "<" && src[i + 1] === "<" && src[i + 2] === "<" && !stack.some((f) => f.arith)) {
      // A here-string: the operator is data input; its word is read like any
      // word of the command. Quoted data stays a dead phrase (masked), while
      // a live substitution inside it keeps its body for the rules to judge.
      emit("<<<");
      i += 2;
      continue;
    }
    if (c === "<" && src[i + 1] === "<" && src[i + 2] !== "<" && !stack.some((f) => f.arith)) {
      const hit = heredocAt(src, i);
      if (hit) {
        heredocs.push({ strip: hit.strip, word: hit.word, quoted: hit.quoted });
        emit(`<<${hit.strip ? "-" : ""}${OP_MASK}`);
        i = hit.end - 1;
        continue;
      }
    }
    emit(c);
    // A live newline starts the pending here-doc bodies. A quoted delimiter
    // is text (masked); an unquoted one keeps its text with quotes neutral
    // (they are literal in the body, never shell frames), so `true <<A\n'\nA\n
    // cat .env` still reads the command after the delimiter.
    if (c === "\n" && heredocs.length > 0) {
      for (const { strip, word, quoted } of heredocs.splice(0)) {
        while (i + 1 < src.length) {
          const end = src.indexOf("\n", i + 1);
          const line = src.slice(i + 1, end < 0 ? src.length : end);
          i = end < 0 ? src.length : end;
          if ((strip ? line.replace(/^\t+/, "") : line) === word) {
            emit(quoted ? OP_MASK + "\n" : "\n");
            break;
          }
          if (quoted) emit(OP_MASK);
          else emit(line + "\n");
        }
      }
    }
  }
  // An unterminated quote: the shell would not run it; keep what was read.
  while (stack.length > 1) {
    const frame = stack.pop();
    const content =
      frame.ctx === "d" ? (frame.live ? frame.liveBuf : frame.dead) : frame.buf;
    emit(content);
  }
  // Dropped comments leave blank lines: collapsed like compactBlanks does.
  return expandBraces(stack[0].buf.replace(BLANK_LINES, "\n"));
}

/**
 * Like literalForm, but dead quoted spans keep their content (outer quotes
 * removed, whitespace/operators/quotes encoded as private-use characters) as
 * one token, so words()/segments() read the real arguments instead of a
 * masked phrase.
 */
export function argumentForm(cmd) {
  return shellForm(cmd, true);
}

export function literalForm(cmd) {
  return shellForm(cmd, false);
}
