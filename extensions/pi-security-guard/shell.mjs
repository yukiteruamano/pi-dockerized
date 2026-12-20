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

import { lexCommand } from "./lex.mjs";
import { baseName, commandIndex, segments, words, writtenTargets } from "./words.mjs";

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

const SIMPLE_ESCAPES = {
  n: "\n",
  t: "\t",
  r: "\r",
  a: "\x07",
  b: "\b",
  f: "\f",
  v: "\v",
  e: "\x1b",
  E: "\x1b",
  "\\": "\\",
  "'": "'",
  '"': '"',
};

// Decode the body of one `$'...'` string (bash ANSI-C quoting).
function decodeAnsiCBody(body) {
  return body.replace(
    /\\(?:x([0-9a-fA-F]{1,2})|u([0-9a-fA-F]{1,4})|U([0-9a-fA-F]{1,8})|c(.)|([0-7]{1,3})|(.))/gs,
    (_, hex, uni, wide, ctl, oct, ch) => {
      if (hex !== undefined) return String.fromCharCode(parseInt(hex, 16));
      if (uni !== undefined) return String.fromCharCode(parseInt(uni, 16));
      if (wide !== undefined) {
        const cp = parseInt(wide, 16);
        return cp <= 0x10ffff ? String.fromCodePoint(cp) : "";
      }
      // `\cx`: the control character (`\c@` NUL ... `\c_` 0x1f), as bash.
      if (ctl !== undefined) return String.fromCharCode(ctl.charCodeAt(0) & 0x1f);
      if (oct !== undefined) return String.fromCharCode(parseInt(oct, 8) & 0xff);
      return SIMPLE_ESCAPES[ch] ?? "\\" + ch;
    },
  );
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
    // and drops its alternative.
    .replace(/\$\{[1-9][0-9]*:?-([^}]*)\}/g, "$1")
    .replace(/\$\{[1-9][0-9]*:?\+[^}]*\}/g, "")
    .replace(/\$\(\s*\)|`\s*`/g, "")
    .replace(/\$\{?[@*]\}?/g, "")
    .replace(/\$\{[1-9][0-9]*\}|\$[1-9]/g, "")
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
        out += `[${text.slice(i + 1, end).replace(/^!/, "^").replace(/\\/g, "\\\\")}]`;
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
const CD_PART = /^\s*[({]?\s*(?:cd|pushd)(?:\s+-[LPe@]+)*\s+(?:"([^"`\n]+)"|'([^'\n]+)'|([^\s;&|()<>'"`]+))\s*$/;
const CD_SEPARATOR = /(&&|\|\||;|\n|(?<!>)\|)/;
const REDIRECT_NAME = /(\d*>>?\|?|&>>?)(\s*)(?![/~$&-])([\w.][^\s;&|()<>'"`]*)/g;
const WRITER_PART =
  /^(\s*)((?:[\w.-]*\/)*(?:cp|mv|install|ln|tee|touch|rsync|truncate|chmod|unzip|tar|sed|perl|curl|wget|sponge|patch|dd))(\s[\s\S]*)$/;
const OPERAND_NAME = /(\s|\b(?:of|--output(?:-document)?)=)(?![/~$-])([\w.][^\s;&|()<>'"`]*)/g;

/**
 * The command with the relative names written after a `cd`/`pushd` made
 * relative to that directory, or undefined when there is none. A variant for
 * the write rules: the names it reads are judged as written as well.
 */
export function cdResolvedForm(cmd) {
  const parts = cdParts(cmd);
  if (!parts) return undefined;
  let changed = false;
  const out = parts.map(({ text: part, dir }) => {
    if (dir === undefined) return part;
    let next = part.replace(REDIRECT_NAME, (_, op, space, name) => `${op}${space}${dir}/${name}`);
    const writer = WRITER_PART.exec(next);
    if (writer) next = writer[1] + writer[2] + writer[3].replace(OPERAND_NAME, (_, space, name) => `${space}${dir}/${name}`);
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
      if (ci >= 0 && /^(?:busybox|toybox)$/.test(baseName(list[ci])) && list[ci + 1] !== undefined) ci++;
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
  for (let i = 0; i < cmd.length; i++) {
    const c = cmd[i];
    if (quote === "'") {
      if (c === "'") quote = "";
      else out += lit(c);
    } else if (quote === '"') {
      if (c === '"') quote = "";
      else if (c === "\\" && i + 1 < cmd.length && '"\\$`'.includes(cmd[i + 1])) {
        out += cmd[++i];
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
    } else {
      out += c;
    }
  }
  return out;
}

// The lookbehind starts the prefix at a word start only (else quadratic).
const BRACE_RE = /(?<![^\s{}])([^\s{}]*)\{([^{}\s]*,[^{}\s]*)\}([^\s{}]*)/;
const MAX_BRACE_PASSES = 8;

/**
 * Expand simple brace lists the way the shell does (`{.env,}` -> `.env`,
 * `a{b,c}d` -> `abd acd`). Nested braces expand across passes; growth is
 * bounded so a crafted command cannot blow up the evaluation.
 */
export function expandBraces(cmd) {
  let out = cmd;
  const limit = cmd.length * 4 + 1024;
  for (let pass = 0; pass < MAX_BRACE_PASSES; pass++) {
    const next = out.replace(BRACE_RE, (_, pre, list, post) =>
      list
        .split(",")
        .map((alt) => pre + alt + post)
        .join(" "),
    );
    if (next === out || next.length > limit) break;
    out = next;
  }
  return out;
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
    .filter((name) => !/^(?:cat|tee|mkdir|cd|-.*)$/.test(name))
    .map((name) => name.split("/").filter(Boolean).pop() ?? name)
    .filter((name) => name.length > 0);
  // Quotes removed (`bash r''un`), and any glob word (`bash ./x?sh`) may name
  // it: fail closed.
  const plain = dequote(rest);
  if (names.some((name) => rest.includes(name) || plain.includes(name))) return cmd;
  if (names.length > 0 && /[*?[]/.test(plain)) return cmd;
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

// Shell names `nestedCommands` recognises as running `-c` payloads.
const SHELL_NAME = /^(?:sh|bash|dash|zsh|ksh|ksh93|mksh|ash|fish|tcsh|csh|pwsh|powershell)$/;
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

// Quick filter before queueing a substitution body: every nested form
// `nestedCommands` extracts has a command word matching one of these names.
const CANDIDATE_BODY =
  /(?:^|[\s;&|(`{])(?:[^\s;&|(`{]*\/)?(?:sh|bash|dash|zsh|ksh|ksh93|mksh|ash|fish|tcsh|csh|pwsh|powershell)(?=[\s;&|)]|$)|(?:^|[\s;&|(`{])(?:eval|trap|env)(?=[\s;&|)]|$)/;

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
      if (body === "" || !CANDIDATE_BODY.test(body)) continue;
      if (texts.length >= MAX_NESTED_SCANS) {
        out.truncated = true;
        return out;
      }
      texts.push(body);
    }
  }
  // Text echoed into a shell is a command line too (`echo 'crontab -' | sh`).
  for (const match of cmd.matchAll(PIPED_TEXT_RE)) {
    out.push((match[1] ?? match[2] ?? "").trim());
  }
  return out;
}

const PIPED_TEXT_RE =
  /(?:^|[\s;&|(])(?:echo|printf)\s+(?:-[neE]+\s+)?(?:(?:'%s(?:\\n)?'|"%s(?:\\n)?"|%s)\s+)?(?:'([^'\n]*)'|"([^"$`\\\n]*)")\s*\|\s*(?:[\w.-]*\/)*(?:ba|da|z|k|mk)?sh(?=[\s;&|)]|$)/g;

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
 * The here-doc operator at `src[i]` (`<<`, not `<<<`) when its delimiter is
 * quoted in any part (`<<'EOF'`, `<<"E"OF`, `<<\EOF`, `<<'EOF'X`): bash
 * reads the body literally and ends it at the whole word, quotes removed.
 * Returns `{ strip, word, end }` (`end` just past the word), or undefined
 * for an unquoted delimiter, whose body stays live.
 */
function quotedHeredoc(src, i) {
  let j = i + 2;
  const strip = src[j] === "-";
  if (strip) j++;
  while (src[j] === " " || src[j] === "\t") j++;
  const start = j;
  let quoted = false;
  while (j < src.length && !WORD_BREAK.test(src[j])) {
    const c = src[j];
    if (c === "'" || c === '"' || (c === "$" && src[j + 1] === "'")) {
      quoted = true;
      const q = c === "$" ? "'" : c;
      let k = c === "$" ? j + 2 : j + 1;
      for (; k < src.length && src[k] !== q; k++) {
        if (src[k] === "\\" && (q === '"' || c === "$")) k++;
      }
      if (k >= src.length) return undefined; // unterminated: bash would not run it
      j = k + 1;
    } else if (c === "\\") {
      quoted = true;
      j += 2;
    } else {
      j++;
    }
  }
  if (!quoted || j === start) return undefined;
  return { strip, word: dequote(decodeAnsiC(src.slice(start, j))), end: Math.min(j, src.length) };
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
        dWrite(frame, src[++i]);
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
      emit("(");
      stack.push({ ctx: "p", buf: "" });
      continue;
    }
    if (c === ")" && ctx === "p") {
      const closed = stack.pop();
      emit(closed.buf);
      emit(")");
      continue;
    }
    if (c === "<" && src[i + 1] === "<" && src[i + 2] !== "<") {
      const hit = quotedHeredoc(src, i);
      if (hit) {
        heredocs.push({ strip: hit.strip, word: hit.word });
        emit(`<<${hit.strip ? "-" : ""}${OP_MASK}`);
        i = hit.end - 1;
        continue;
      }
    }
    emit(c);
    // A live newline starts the pending quoted here-doc bodies.
    if (c === "\n" && heredocs.length > 0) {
      for (const { strip, word } of heredocs.splice(0)) {
        while (i + 1 < src.length) {
          const end = src.indexOf("\n", i + 1);
          const line = src.slice(i + 1, end < 0 ? src.length : end);
          i = end < 0 ? src.length : end;
          if ((strip ? line.replace(/^\t+/, "") : line) === word) {
            emit(OP_MASK + "\n");
            break;
          }
          emit(OP_MASK);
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
