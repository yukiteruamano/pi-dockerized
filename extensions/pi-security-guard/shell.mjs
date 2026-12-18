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
// Out of scope (documented residual): values assembled at run time
// (`a=.e; b=nv; cat $a$b`), non-empty command substitution, `base64 | sh`,
// a quoted word piped or passed to a shell (`echo 'env' | sh`) and a renamed
// shell binary running a quoted phrase.
// A regex cannot resolve those; the container boundary has to.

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

// A plain assignment at the start of a command (`f=.en;`, `g='gpg'`): its
// value has no expansion, quote or operator of its own.
const ASSIGNMENT_RE =
  /(?:^|[;&|\n(]\s*)([A-Za-z_]\w{0,63})=('[^'\n]*'|"[^"$`\\\n]*"|[^\s;&|'"`$()<>\\]*)(?=[\s;&|)]|$)/g;
const MAX_ASSIGNMENTS = 16;

/**
 * The command with its plain variables replaced by what they were assigned
 * earlier in it (`f=.en; cat "${f}v"` reads `.env`, `c=crontab; $c -` runs
 * crontab), or undefined when there is nothing to replace.
 */
export function assignedForm(cmd) {
  if (!cmd.includes("=") || !cmd.includes("$")) return undefined;
  const values = new Map();
  let out = cmd;
  let count = 0;
  for (const match of cmd.matchAll(ASSIGNMENT_RE)) {
    if (++count > MAX_ASSIGNMENTS) break;
    const raw = match[2];
    values.set(match[1], /^['"]/.test(raw) ? raw.slice(1, -1) : raw);
  }
  if (values.size === 0) return undefined;
  for (const [name, value] of values) {
    const use = new RegExp(`\\$(?:\\{${name}\\}|${name}(?![\\w]))`, "g");
    out = out.replace(use, () => value);
  }
  return out === cmd ? undefined : out;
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
// its own, with its own quoting and live globs.
const NESTED_SHELL_RE =
  /(?:^|[\s;&|(`{])(?:(?:[\w.-]*\/)*(?:(?:ba|da|z|k|mk|tc|c|a|fi)?sh|ksh93)\s+(?:-[a-zA-Z]+\s+)*?-[a-zA-Z]*c[a-zA-Z]*|eval|trap(?:\s+--)?)\s+/g;

// A whole command of the form `cat > file <<'EOF' … EOF` (or `tee file`),
// optionally after `mkdir -p dir &&`: the body is text that cat copies into
// the file, the way the write tool would. Only when the delimiter is quoted
// (nothing in the body is expanded), the first line holds nothing but plain
// words and redirections, and nothing follows the closing delimiter: the
// file is then not run by the same command.
const WORD_CHARS = "[\\w./~+@%,:=${}-]";
const DATA_HEREDOC_RE = new RegExp(
  `^[ \\t]*(?:(?:mkdir|cd)(?:[ \\t]+${WORD_CHARS}+)+[ \\t]*&&[ \\t]*)?(?:cat|tee)(?:[ \\t]+(?:>>?[ \\t]*)?${WORD_CHARS}+)*[ \\t]*` +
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
  const word = match[2] ?? match[3] ?? match[4] ?? match[5];
  // bash ends the body at the first line that is exactly the delimiter
  // (leading tabs dropped for `<<-`).
  const end = lines.findIndex((line, i) => i > 0 && (match[1] ? line.replace(/^\t+/, "") : line) === word);
  if (end < 0) return cmd;
  // An unquoted delimiter expands the body: only a body with nothing to
  // expand (no `$`, backquote or backslash) is text.
  if (match[5] !== undefined && lines.slice(1, end).some((line) => /[$`\\]/.test(line))) return cmd;
  // What follows is judged as it is, unless it names a file the first line
  // writes (`… EOF` then `bash x.sh` runs the text).
  const rest = lines.slice(end + 1).join("\n");
  if (rest.trim() === "") return `${lines[0]}\n${lines[end]}`;
  const names = (lines[0].match(HEREDOC_NAMES) ?? [])
    .filter((name) => !/^(?:cat|tee|mkdir|cd|-.*)$/.test(name))
    .map((name) => name.split("/").filter(Boolean).pop() ?? name)
    .filter((name) => name.length > 0);
  if (names.some((name) => rest.includes(name))) return cmd;
  return `${lines[0]}\n${lines[end]}\n${rest}`;
}

/**
 * Commands a shell would parse again: the arguments after `sh -c` or `eval`,
 * up to the next unquoted operator, with one quoting layer removed.
 */
export function nestedCommands(cmd) {
  const out = [];
  for (const match of cmd.matchAll(NESTED_SHELL_RE)) {
    let i = match.index + match[0].length;
    let quote = "";
    for (; i < cmd.length; i++) {
      const c = cmd[i];
      if (quote) {
        if (c === quote) quote = "";
        else if (c === "\\" && quote === '"') i++;
      } else if (c === "'" || c === '"') quote = c;
      else if (c === "\\") i++;
      else if (";&|\n".includes(c)) break;
    }
    out.push(dequote(cmd.slice(match.index + match[0].length, i)).trim());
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
export function literalForm(cmd) {
  const src = stripEmptyExpansions(normalizeShell(cmd));
  let out = "";
  // "u" unquoted, "s" single, "d" double, "p" `$(`/`(` group, "t" backticks.
  const stack = ["u"];
  // Open quoted spans: where they start in `out`, and whether one runs code.
  const spans = [];
  const heredocs = [];
  const open = (ctx) => {
    stack.push(ctx);
    spans.push({ start: out.length, live: false });
  };
  const close = () => {
    stack.pop();
    const span = spans.pop();
    if (!span.live && PHRASE.test(out.slice(span.start))) out = out.slice(0, span.start) + OP_MASK;
  };
  for (let i = 0; i < src.length; i++) {
    const ctx = stack[stack.length - 1];
    const c = src[i];
    if (ctx === "s") {
      if (c === "'") close();
      else out += maskOps(c);
      continue;
    }
    if (ctx === "d") {
      if (c === '"') close();
      else if (c === "\\" && i + 1 < src.length) out += maskOps(src[++i]);
      else if ((c === "$" && src[i + 1] === "(") || c === "`") {
        spans[spans.length - 1].live = true;
        out += c === "`" ? c : "$(";
        if (c === "$") i++;
        stack.push(c === "`" ? "t" : "p");
      } else out += maskOps(c);
      continue;
    }
    if (c === "\\" && i + 1 < src.length) {
      const next = src[++i];
      if (next !== "\n") out += maskOps(next);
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
      open(c === "'" ? "s" : "d");
      continue;
    }
    if (c === "$" && src[i + 1] === "'") {
      ANSI_C_AT.lastIndex = i;
      const hit = ANSI_C_AT.exec(src);
      if (hit) {
        const text = maskOps(decodeAnsiCBody(hit[1]).split("\0")[0]);
        out += PHRASE.test(text) ? OP_MASK : text;
        i += hit[0].length - 1;
        continue;
      }
    }
    if (c === "`") {
      if (ctx === "t") stack.pop();
      else stack.push("t");
    } else if (c === "(") stack.push("p");
    else if (c === ")" && ctx === "p") stack.pop();
    if (c === "<" && src[i + 1] === "<" && src[i + 2] !== "<") {
      const hit = quotedHeredoc(src, i);
      if (hit) {
        heredocs.push({ strip: hit.strip, word: hit.word });
        out += `<<${hit.strip ? "-" : ""}${OP_MASK}`;
        i = hit.end - 1;
        continue;
      }
    }
    out += c;
    // A live newline starts the pending quoted here-doc bodies.
    if (c === "\n" && heredocs.length > 0) {
      for (const { strip, word } of heredocs.splice(0)) {
        while (i + 1 < src.length) {
          const end = src.indexOf("\n", i + 1);
          const line = src.slice(i + 1, end < 0 ? src.length : end);
          i = end < 0 ? src.length : end;
          if ((strip ? line.replace(/^\t+/, "") : line) === word) {
            out += OP_MASK + "\n";
            break;
          }
          out += OP_MASK;
        }
      }
    }
  }
  // An unterminated quote: the shell would not run it; keep what was read.
  // Dropped comments leave blank lines: collapsed like compactBlanks does.
  return expandBraces(out.replace(BLANK_LINES, "\n"));
}
