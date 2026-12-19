// pi-dockerized security guard — shell words.
//
// Reads a de-obfuscated command the way the shell splits it: the segments
// between operators, the command word past its wrappers, the pattern argument
// of a grep. The name-based backstops (key files, `credentials`, dotenv files,
// globs aimed at a secret) and the destructive-action catalog use it to tell
// reading a secret from saying a word: `grep -rn primary_key db/` searches for
// an identifier, `cat deploy_key` prints a key.
//
// Meant for literalForm (shell.mjs), where a quoted phrase is one masked
// argument. Pure, no I/O.

// Extensions of source, test and documentation files: `api_key.ts`,
// `test_api_key.py` and `credentials.md` are code about a secret, not the
// secret. `enc` is an encrypted store (Rails' credentials.yml.enc).
export const CODE_EXTENSIONS =
  "ts|tsx|mts|cts|js|jsx|mjs|cjs|py|pyi|rb|go|rs|java|kt|kts|swift|c|h|cc|cpp|cxx|hpp|cs|php|" +
  "md|mdx|rst|adoc|html|htm|css|scss|sass|less|vue|svelte|astro|sql|ex|exs|erl|hs|lua|dart|" +
  "scala|clj|test|spec|stories|d|snap|enc";
const CODE_TAIL = new RegExp(`^(?:\\.[\\w-]+)*\\.(?:${CODE_EXTENSIONS})$`, "i");
// A secrets store in a data format, with a suffix or a backup extension
// (`config/secrets.yml`, `secrets.prod.yaml`, `secrets.txt`, `.secrets`,
// Google's `client_secret_123.json`).
export const SECRETS_FILE =
  // (One flat run for the suffix: `(?:[._-][\w-]+)*` was exponential on
  // `secrets_a_a_…`.)
  /^(?:client_secrets?(?:[._-][\w.-]*)?\.json|\.secrets?|secrets?(?:[._-][\w.-]*)?\.(?:ya?ml|json|toml|ini|env|properties|txt|conf|cfg))(?:\.(?:bak|old|orig|backup|save))?$/i;
// Directories whose secrets-named files are no store: Helm chart templates,
// translations, test data, CI workflows.
const SECRET_SAFE_DIR =
  /(?:^|\/)(?:templates|locales?|i18n|l10n|lang|langs|translations|messages|fixtures|__fixtures__|testdata|test-data|workflows)\//i;
const TEMPLATE_WORD = new RegExp(`(?:^|[._-])(?:${"example|sample|template|dist|defaults"})(?:[._-]|$)`, "i");
// Key names of a data model, not of a credential (`primary_key.csv`,
// `sort_key.json`, `translation_key.json`), when the file has an extension.
const DATA_KEY_STEM =
  /(?:^|[_.-])(?:primary|foreign|sort|partition|range|hash|cache|lookup|translation|i18n|idempotency|composite|unique|public|keyboard|row|shard|object|index|search|map|dedup|natural|surrogate|cursor|join|group|order|routing|message|locale|label|field)[_-](?:key|priv)$/i;
// A suffix a copy of a key gets (`deploy_key_prod`, `gcp_key_2024`,
// `server-key-old`, `api_key_backup`): a number, a version, a stage.
const KEY_COPY_SUFFIX =
  /^(?:[_-](?:\d+|v\d+(?:\.\d+)*|prod|production|dev|development|staging|stage|test|qa|old|new|backup|bak|orig|copy|live|main|primary|secondary|current|prev|previous|latest))+$/i;
// Extensions a copy of a key keeps (`api_key_backup.bak`, `server-key-old.pem`).
export const KEY_BACKUP_EXTENSIONS = "bak|old|orig|backup|save|sav|pem|key|asc|gpg|der|p8";
const KEY_BACKUP_TAIL = new RegExp(`^(?:\\.[\\w-]+)*\\.(?:${KEY_BACKUP_EXTENSIONS})$`, "i");

// Template names of a dotenv file: they hold placeholders, not values.
export const DOTENV_TEMPLATES = "example|sample|template|dist|defaults";
// What may follow the name for it to be a dotenv file: nothing, or a suffix
// (the `.local` or `-prod` kind). Not a longer word (direnv's rc file, an
// `oy.yaml` or `ironment` ending), not a directory of that name (a Python
// virtualenv), not a template: a suffix with one of the words above
// (`.local.example`, `.sample`, `-template`), nor a glob that only matches
// templates (`.env.*example`).
export const DOTENV_TAIL =
  `(?![a-z0-9/])(?!(?:[._-][a-z0-9]+)*(?:[._-]|[._-]?[a-z0-9]*[*?]+)(?:${DOTENV_TEMPLATES})(?![a-z0-9*?]))`;
// The other spelling of a dotenv file, the one Compose's `env_file:` names:
// `prod.env`, `docker/app.dev.env`. A base name that ends in `.env`
// (`prod.env.example` is a template) and holds no template word
// (`example.env`, `prod.sample.env`). A glob over the stem names every one of
// them (`*.env`, `config/pro[d].env`). To be anchored by the caller.
const ENV_STEM = "[\\w*?\\[\\]-]+";
export const ENV_FILE_NAME =
  `(?!\\.?(?:[A-Za-z0-9*?\\[\\]]+[._-])*(?:${DOTENV_TEMPLATES})[._-])\\.?${ENV_STEM}(?:\\.${ENV_STEM})*\\.env`;
const ENV_FILE_BASE = new RegExp(`^${ENV_FILE_NAME}$`, "i");
// The environment object of a language, written as a bare word (`node -p
// process.env`): code, not a file.
const ENV_OBJECT = "(?:process|import\\.meta|Deno|Bun|Rails)\\.env";
const ENV_OBJECT_WORD = new RegExp(`^${ENV_OBJECT}$`);
// The same name as a string of another language's code
// (`open('config/prod.env')`): `config.env` unquoted is a property there.
export const ENV_FILE_QUOTED = new RegExp(
  `(['"\`])(?!${ENV_OBJECT}\\1)(?:[^'"\`\\s]*\\/)?${ENV_FILE_NAME}\\1`,
  "i",
);

/**
 * True when a shell word names a `*.env` file: the word is the path
 * (`deploy/prod.env`, `--env-file=prod.env`, `@prod.env`, `host:prod.env`).
 * Never an option, a URL, or a word that only holds the name
 * (`app.env=prod`, `{.data.env}`, `print(config.env)`).
 */
export function envFileWord(word) {
  if (word.startsWith("-") && !word.includes("=")) return false;
  if (word.includes("://")) return false;
  const base = baseName(word.split(/[=@:,<>]/).pop());
  return ENV_FILE_BASE.test(base) && !ENV_OBJECT_WORD.test(base);
}
// The same for `credentials`: `credentials.example.yml`, `credentials.json.sample`.
const TEMPLATE_TAIL = new RegExp(`^(?:\\.[\\w-]+)*\\.(?:${DOTENV_TEMPLATES})(?:\\.[\\w-]+)*$`, "i");

const OP_RUN = /[;&|\n`(){}]+/g;

// The braces of a parameter expansion (`${BRANCH}`, `${1:-x}`) are part of a
// word, not a group: hidden while a command is split at its operators, so
// `git push origin ${BRANCH} --force` stays one command.
const PARAM_EXPANSION = /\$\{[^{}\n]*\}/g;
const hideParams = (text) =>
  text.replace(PARAM_EXPANSION, (match) => `$\x03${match.slice(2, -1)}\x04`);
const showParams = (text) => text.replace(/\x03/g, "{").replace(/\x04/g, "}");

/** The text between the shell operators of a command line (`${…}` kept whole). */
export function splitCommands(command) {
  return hideParams(command).split(/[;&|\n`(){}]+/).map(showParams);
}

/**
 * The simple commands of a command line: the text between shell operators,
 * each with the operator run before and after it. File-descriptor
 * duplications (`2>&1`) and `>|` are not operators.
 */
export function segments(command) {
  const text = hideParams(command)
    .replace(/\d*[<>]&(?:\d+|-)/g, " ")
    .replace(/&>>?/g, ">")
    .replace(/>\|/g, ">");
  const out = [];
  let last = 0;
  let before = "";
  const push = (raw, after) => {
    const part = showParams(raw);
    if (part.trim() === "") {
      before += after;
      if (out.length > 0) out[out.length - 1].after += after;
      return;
    }
    out.push({ text: part, before, after });
    before = after;
  };
  for (const match of text.matchAll(OP_RUN)) {
    push(text.slice(last, match.index), match[0]);
    last = match.index + match[0].length;
  }
  push(text.slice(last), "");
  return out;
}

/** True when the segment's output feeds another command (`a | b`, not `a || b`). */
export const piped = (segment) => /^\|(?!\|)/.test(segment.after);
/** True when the segment runs inside a substitution, subshell or group. */
export const nested = (segment) => /[`({]/.test(segment.before);

const unquote = (word) => word.replace(/^['"]+|['"]+$/g, "");

/** The words of one segment, redirection operators as words of their own. */
export function words(text) {
  return text
    .replace(/(\d*>>?|<<?<?)/g, " $1 ")
    .trim()
    .split(/\s+/)
    .filter(Boolean)
    .map(unquote);
}

export const baseName = (word) => word.replace(/\/+$/, "").replace(/^.*\//, "");

// Words that run the command after them, and shell keywords before one.
const WRAPPERS = new Set([
  "env", "command", "exec", "nohup", "time", "timeout", "xargs", "builtin", "nice", "setsid",
  "stdbuf", "coproc", "ionice", "chrt", "taskset", "if", "then", "else", "elif", "do", "while",
  "until", "!",
]);
// The options of a wrapper that take a separate argument (`timeout -s KILL`,
// `env -u NAME`, `nice -n 5`, `xargs -I {}`): the argument is not the command.
const WRAPPER_ARG_OPTS = {
  env: /^(?:-[A-Za-z]*[uC]|--unset|--chdir)$/,
  timeout: /^(?:-[A-Za-z]*[sk]|--signal|--kill-after)$/,
  nice: /^(?:-n|--adjustment)$/,
  ionice: /^-[A-Za-z]*[cnp]$/,
  exec: /^-[cl]*a$/,
  stdbuf: /^-[ioe]$/,
  xargs: /^(?:-[A-Za-z0-9]*[InPLdEsa]|--max-args|--max-procs|--replace|--delimiter|--arg-file|--max-lines|--max-chars|--eof)$/,
  chrt: /^-[A-Za-z]*[pT]$/,
  taskset: /^-[A-Za-z]*[pc]$/,
};
// Wrappers whose first operand is theirs (`timeout 30 cmd`, `chrt 10 cmd`, `taskset 0x3 cmd`).
const WRAPPER_OPERAND = { timeout: /^[\d.]+[smhd]?$/, nice: /^[\d.]+$/, chrt: /^\d+$/, taskset: /^(?:0x)?[\da-fA-F,-]+$/ };

/** Index of the command word of a word list (past wrappers and assignments), else -1. */
export function commandIndex(list) {
  let wrapper = "";
  let operandTaken = false;
  for (let i = 0; i < list.length; i++) {
    const word = list[i];
    if (/^[A-Za-z_]\w*=/.test(word)) continue;
    if (WRAPPERS.has(word)) {
      wrapper = word;
      operandTaken = false;
      continue;
    }
    if (wrapper && word.startsWith("-") && word !== "-") {
      // `--` ends the wrapper's options; an option with a separate argument takes the next word.
      if (word !== "--" && WRAPPER_ARG_OPTS[wrapper]?.test(word)) i++;
      continue;
    }
    if (wrapper && !operandTaken && WRAPPER_OPERAND[wrapper]?.test(word)) {
      operandTaken = true;
      continue;
    }
    return i;
  }
  return -1;
}

/** The command name of a word list (`/usr/bin/git` is `git`), or "". */
export function commandName(list) {
  const i = commandIndex(list);
  return i < 0 ? "" : baseName(list[i]);
}

const GREP_FAMILY = new Set(["grep", "egrep", "fgrep", "zgrep", "rg", "ag", "ack"]);
// Options whose pattern comes from elsewhere: every positional is then a file.
const GREP_PATTERN_OPT = /^(?:-[A-Za-z]*[ef]|--(?:regexp|file|match|files)(?:=.*)?)$/;
// Options followed by a separate argument (skipped when looking for the pattern).
const GREP_ARG_OPT = /^(?:-[ABCmgtTdDjM]|--(?:include|exclude|exclude-dir|glob|iglob|type|type-not|max-count|max-depth|context|after-context|before-context|colou?r|sort|threads|encoding))$/;

/**
 * Index of the search pattern in a grep-family word list (`grep`, `rg`,
 * `git grep`), else -1: the first positional, unless an option supplies the
 * pattern. Wrong guesses only err toward "this word is a file".
 */
export function grepPatternIndex(list) {
  let i = commandIndex(list);
  if (i < 0) return -1;
  if (baseName(list[i]) === "git") {
    for (i++; i < list.length && list[i].startsWith("-"); i++) {
      if (list[i] === "-C" || list[i] === "-c") i++;
    }
    if (list[i] !== "grep") return -1;
  } else if (!GREP_FAMILY.has(baseName(list[i]))) return -1;
  const rest = list.slice(i + 1);
  if (rest.some((word) => GREP_PATTERN_OPT.test(word))) return -1;
  for (let k = 0; k < rest.length; k++) {
    const word = rest[k];
    if (word === "--") return k + 1 < rest.length ? i + 2 + k : -1;
    if (GREP_ARG_OPT.test(word)) k++;
    else if (!word.startsWith("-") && !/^[<>]|^\d*>>?$/.test(word)) return i + 1 + k;
  }
  return -1;
}

// Commands that show or change a file's name and metadata, never its contents.
const NAME_ONLY = new Set([
  "ls", "ll", "la", "dir", "test", "[", "[[", "stat", "chmod", "chown", "chgrp", "touch", "du",
  "basename", "dirname", "realpath", "readlink",
]);
// Also harmless for a glob that merely could expand to a secret's name:
// linters, formatters and test runners report positions, not contents.
// Not prettier or biome: without --check/--write they print the file.
const GLOB_SAFE = new Set([
  ...NAME_ONLY, "mkdir", "wc", "file", "echo", "printf", "eslint", "tsc",
  "ruff", "black", "mypy", "pytest", "jest", "vitest", "mocha",
]);
const GIT_NAME_ONLY = new Set(["check-ignore", "ls-files", "status"]);

/** `git <sub>` of a word list, past git's own options, or "". */
export function gitSubcommand(list) {
  let i = commandIndex(list);
  if (i < 0 || baseName(list[i]) !== "git") return "";
  for (i++; i < list.length && list[i].startsWith("-"); i++) {
    if (["-C", "-c", "--git-dir", "--work-tree", "--namespace"].includes(list[i])) i++;
  }
  return list[i] ?? "";
}

const FIND_ACTS = /^-(?:exec|execdir|ok|okdir|delete|fprint0?|fprintf|fls)$/;

/** True when the segment only names files (lists, tests, changes modes). */
function nameOnly(list, segment, set = NAME_ONLY) {
  if (piped(segment) || nested(segment) || list.includes("<")) return false;
  const name = commandName(list);
  if (set.has(name)) return true;
  // `find . -name '.env*'` lists names; `-exec` hands them to a program and
  // `-delete` removes them.
  if (name === "find" && set === NAME_ONLY) return !list.some((word) => FIND_ACTS.test(word));
  if (name !== "git") return false;
  const sub = gitSubcommand(list);
  return GIT_NAME_ONLY.has(sub) || (sub === "rm" && list.includes("--cached"));
}

/** True when a segment whose glob could expand to a secret's name cannot print it. */
export function globSafeSegment(segment) {
  return nameOnly(words(segment.text), segment, GLOB_SAFE);
}

const REDIRECT_OUT = /^\d*>>?$/;
const IGNORE_FILE = /ignore$/i;

/**
 * True when a segment that names a dotenv file may read it. `isDotenv(word)`
 * says which words name one. Not a read: listing or testing it (`ls`, `test
 * -f`, `chmod`, `git check-ignore`, `git rm --cached`), a grep pattern,
 * the target of an output redirection, text echoed to the terminal or into an
 * ignore file, and the destination of a copy from a template.
 */
export function dotenvRead(segment, isDotenv) {
  const list = words(segment.text);
  const hits = list.map((word, i) => (isDotenv(word) ? i : -1)).filter((i) => i >= 0);
  if (hits.length === 0) return true; // named, but not as a word: fail closed
  if (nameOnly(list, segment)) return false;
  const pattern = grepPatternIndex(list);
  const name = commandName(list);
  const outputs = hits.filter((i) => REDIRECT_OUT.test(list[i - 1] ?? ""));
  const rest = hits.filter((i) => !outputs.includes(i) && i !== pattern);
  if (rest.length === 0) return false;
  if (list.includes("<")) return true;
  if (name === "echo" || name === "printf") {
    if (piped(segment) || nested(segment)) return true;
    const targets = list.filter((_, i) => REDIRECT_OUT.test(list[i - 1] ?? ""));
    return !targets.every((target) => IGNORE_FILE.test(baseName(target)) || isDotenv(target));
  }
  if (name === "cp" || name === "mv") {
    // `cp .env.example .env`: the only dotenv named is the destination.
    const args = list.slice(commandIndex(list) + 1).filter((word) => !word.startsWith("-"));
    return !(rest.length === 1 && list[rest[0]] === args[args.length - 1] && args.length >= 2);
  }
  return true;
}

/**
 * The dotenv file a segment overwrites (`> .env`, `cp x .env`, `mv x .env`),
 * or undefined. An append (`>>`) keeps what was there.
 */
export function dotenvOverwrite(segment, isDotenv) {
  const list = words(segment.text);
  for (let i = 1; i < list.length; i++) {
    if (/^\d*>$/.test(list[i - 1]) && isDotenv(list[i])) return list[i];
  }
  const name = commandName(list);
  if (name === "cp" || name === "mv" || name === "install") {
    const args = list.slice(commandIndex(list) + 1).filter((word) => !word.startsWith("-"));
    const last = args[args.length - 1];
    if (args.length >= 2 && isDotenv(last)) return last;
  }
  return undefined;
}

// Ordinary English words ending in "key" are not key material: `cat monkey.py`
// and reading `hotkey` must pass, while `apikey`, `sshkey` and `deploy_key`
// stay blocked. Only the exact word is exempt.
export const SAFE_KEY_WORDS =
  "monkey|donkey|turkey|hockey|jockey|whiskey|lackey|hotkey|turnkey|lowkey|smokey|pokey|hokey|mickey|malarkey";
const SAFE_KEY_RE = new RegExp(`^(?:${SAFE_KEY_WORDS})$`, "i");
const KEY_STEM = /^(.*?(?:_key|-key|_priv|key)|id_(?:rsa|dsa|ecdsa|ed25519|eddsa)(?:_sk)?)((?:\.[\w-]+)*)$/i;

/**
 * What kind of secret file a path word names, by its last component:
 * "pem" (`*.pem`, `*.key`), "named" (`deploy_key`, `api-key`, `id_rsa`,
 * `credentials`), "bare" (any other word ending in `key`), or undefined.
 * Never: an option, an all-caps identifier (`API_KEY`), a public key, a safe
 * English word, or a source/doc file named after one (`api_key.ts`).
 */
export function secretFileKind(word) {
  // A flag (`--private-key`) names no file; its value may (`--identity=x`).
  if (word.startsWith("-") && !word.includes("=")) return undefined;
  if (word.includes("://")) return undefined;
  // `@file` (curl), `host:file` (scp), `name=file`: the file is the last part.
  const base = baseName(word.split(/[=@:,<>]/).pop());
  // No file name is longer than NAME_MAX (255): such a word names no file,
  // and the name rules below stay bounded.
  if (base.length > 255) return undefined;
  // A glob over key files (`certs/*.key`) names every one of them.
  if (/^[\w.*?\[\]-]*\.(?:pem|key)$/i.test(base)) return "pem";
  if (base === "" || /[^\w.-]/.test(base) || /\.pub$/i.test(base)) return undefined;
  if (/^[A-Z0-9_]+$/.test(base)) return undefined;
  const credentials = /^credentials((?:\.[\w-]+)*)$/i.exec(base);
  if (credentials) return CODE_TAIL.test(credentials[1]) || TEMPLATE_TAIL.test(credentials[1]) ? undefined : "named";
  const path = word.split(/[=@:,<>]/).pop();
  // A secrets store in a data format (Rails' `config/secrets.yml`), not
  // `secretManager.ts`, `docs/secrets.md`, a template, a Helm chart's
  // `templates/secret.yaml` or a locale's `secrets.json`; also any file
  // right in a `secrets/` directory (`secrets/db_password`).
  if (SECRETS_FILE.test(base) || /(?:^|\/)\.?secrets\/[^/]+$/i.test(path)) {
    const ext = /((?:\.[\w-]+)*)$/.exec(base.replace(/^\./, ""))[1];
    if (SECRET_SAFE_DIR.test(path) || TEMPLATE_WORD.test(base) || CODE_TAIL.test(ext)) return undefined;
    return "named";
  }
  // A key file's copy with a backup or key extension (`server.pem.txt`).
  if (/\.(?:pem|key|p12|pfx)(?:\.[\w-]+)*\.(?:bak|old|orig|backup|save|sav|txt|copy)$/i.test(base)) return "pem";
  const key = KEY_STEM.exec(base);
  if (!key) {
    // A key-like name with a suffix: a copy of the key (`api_key_backup`,
    // `deploy_key_prod.json`, `gcp_key_2024.json`, `server-key-old`), with
    // no extension, a backup or key one, or a data one for a copy's suffix.
    // `api_key_settings.yaml`, `foreign_key_constraints.csv` and
    // `ssh-key-setup.sh` are no key.
    const suffixed = /^(.*(?:_key|-key|_priv))((?:[_-][A-Za-z0-9]+)+)((?:\.[\w-]+)*)$/i.exec(base);
    if (!suffixed || DATA_KEY_STEM.test(suffixed[1])) return undefined;
    const [, , suffix, ext] = suffixed;
    if (ext === "" || KEY_BACKUP_TAIL.test(ext)) return "named";
    return KEY_COPY_SUFFIX.test(suffix) && !CODE_TAIL.test(ext) && !TEMPLATE_TAIL.test(ext) && !/\.pub$/i.test(ext) ? "named" : undefined;
  }
  if (CODE_TAIL.test(key[2])) return undefined;
  if (SAFE_KEY_RE.test(key[1])) return undefined;
  // A template (`api_key.example`) or a data model's key with an extension
  // (`primary_key.csv`, `sort_key.json`) holds no key.
  if (key[2] !== "" && (TEMPLATE_TAIL.test(key[2]) || DATA_KEY_STEM.test(key[1]))) return undefined;
  return /(?:_key|-key|_priv)$|^id_/i.test(key[1]) ? "named" : "bare";
}
