// pi-dockerized security guard — pure policy logic.
//
// Dependency-free (only node:fs) so it can be unit-tested with plain Node
// (`node tests/security-guard.test.mjs`) without Pi installed. The Pi extension
// in index.ts loads the pattern files and wires this into Pi's `tool_call`
// handler; selftest.mjs runs the same logic as a fail-closed boot check.
//
// Layout: backstops.mjs (built-in deny-lists), shell.mjs (de-obfuscation),
// scope.mjs (strict-mode tool scopes), balanced-excluded.json (what the
// "balanced" mode drops).

import { lstatSync, readFileSync, readlinkSync, realpathSync, statSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  AGENT_DIR,
  AGENT_DIR_RE,
  AGENT_HOME,
  AGENT_SAFE_ENTRIES,
  ANCESTOR_SWEEP,
  DENY_BASH,
  DENY_READ,
  DENY_SECRET_PATH,
  GIT_LOCK_RM,
  NPMRC_READ,
  REPARSER,
  SECRET_PATH_RE,
  SHELL_REPARSER,
  TARGET_RULES,
  VERB_RULES,
  blankGitMessages,
  envDump,
  findRuns,
  forkBomb,
  gitConfigWrite,
  gitDestructive,
  globTargetsGit,
  globReadsSecret,
  globTargetsSecret,
  isDotenv,
  normalizePathWords,
  npmrcOutsideProject,
  quotedKeyFile,
  secretNameLeak,
} from "./backstops.mjs";
import { destructiveAction } from "./destructive.mjs";
import { dotenvRead, globSafeSegment, segments } from "./words.mjs";
import {
  compactBlanks,
  globForm,
  literalForm,
  nestedCommands,
  normalizeShell,
  shellVariants,
} from "./shell.mjs";
import { allowedScope, inScope, normalizeLexical } from "./scope.mjs";
import { SITE } from "./site.mjs";

export {
  DENY_BASH,
  DENY_READ,
  DENY_SECRET_PATH,
  SECRET_PATH_RE,
  allowedScope,
  inScope,
  normalizeLexical,
  normalizeShell,
};

// Bump when guard behavior changes. Single source of truth: the wrapper's
// `version`/`doctor` read it from the image through selftest.mjs.
export const GUARD_VERSION = 20;

// Longest value evaluated. Several vendored and backstop patterns scan with
// `[^\n|;&]*`, which is quadratic on long lines. Beyond the cap the call is
// refused (fail closed); file contents belong in the write tool. Every rule is
// timed at the cap by the test suite (tests/security-guard.test.mjs), and
// super-linear vendored rules are replaced through RULE_OVERRIDES.
export const MAX_EVAL_LENGTH = 32 * 1024;

// Longest value a data or payload key may carry (an MCP upload sends base64,
// ~4/3 of the file: 4 MiB of image is ~5.6 MiB of text). Those values are
// never fed to a pattern (see PAYLOAD_KEYS), so this bound is a plain length
// check, not a scan budget.
export const MAX_PAYLOAD_LENGTH = 8 * 1024 * 1024;

// Vendored rules whose upstream regex backtracks super-linearly, by id, with
// an equivalent pattern that does not. The vendored JSON stays untouched (it is
// refreshed from upstream); compile() swaps the pattern in only while upstream
// still ships exactly `from` (a test flags a stale override after a refresh).
export const RULE_OVERRIDES = {
  // `{40,}={0,2}.*` retries every split of a long failing base64 run (cubic:
  // 4 KiB took 22 s). Same language: 40 base64 chars from the start of a run
  // (the extra run, padding and `.*` all fold into the lookahead's `.*`).
  "base64-payload-2": {
    from: "[A-Za-z0-9+/]{40,}={0,2}.*(выполни|запусти|run|exec)",
    to: "(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{40}(?=.*(выполни|запусти|run|exec))",
  },
  // `oast\.` also matches `toast.` (`toast.success(…)`, `toast.ts`): the
  // out-of-band testing domains start a word.
  interactsh: {
    from: "interactsh|interact\\.sh|oast\\.",
    to: "interactsh|interact\\.sh|\\boast\\.",
  },
};

/**
 * What a policy mode means for one evaluation, for evaluateToolCall: index.ts,
 * the self-test and the tests all take it from here.
 *   unknownTools     strict refuses tools the policy does not model
 *   destructive      strict refuses destructive actions; the others ask
 *   quotedInjection  strict matches the prompt-injection patterns inside
 *                    quoted text too (`grep "ignore previous instructions"`)
 */
export function modeOptions(mode) {
  const strict = mode === "strict";
  return {
    unknownTools: strict ? "deny" : "scan",
    destructive: strict ? "block" : "ask",
    quotedInjection: strict,
  };
}

const rulePattern = (rule) => {
  const override = RULE_OVERRIDES[rule.id];
  return override && override.from === rule.pattern ? override.to : rule.pattern;
};

const loadBalancedExcluded = () => {
  try {
    const url = new URL("./balanced-excluded.json", import.meta.url);
    const data = JSON.parse(readFileSync(url, "utf8"));
    return new Set(data.groups.flatMap((group) => group.ids));
  } catch (error) {
    // An empty set keeps every rule: stricter, never weaker.
    console.error(
      `[pi-security-guard] WARNING: cannot load balanced-excluded.json (${error.message}); "balanced" enforces every rule`,
    );
    return new Set();
  }
};

// Rules dropped in "balanced" mode (plus upstream `admin_bypass` rules).
// `strict` keeps them all. Grouped with reasons in balanced-excluded.json.
export const BALANCED_EXCLUDED_IDS = loadBalancedExcluded();

/**
 * Read one JSON rule array from a file URL; `warn(message)` reports problems.
 * @param {(message: string) => void} warn
 */
export function loadRuleFile(url, warn = () => {}) {
  const name = url.pathname.replace(/.*\//, "");
  try {
    const parsed = JSON.parse(readFileSync(url, "utf8"));
    if (Array.isArray(parsed)) return parsed;
    warn(`${name} is not a JSON array; its rules are disabled`);
  } catch (error) {
    warn(`cannot load ${name} (${error.message}); its rules are disabled`);
  }
  return [];
}

/**
 * Turn a vendored rule array into {id, reason, adminBypass, re}.
 * Rules that cannot be built are dropped; `onSkip(rule)` lets the caller
 * report them instead of silently weakening the policy.
 * Identical pattern+flags share one RegExp (extension load, host allow file
 * and tests compile the same sources repeatedly). Stateful flags (`g`/`y`)
 * are never shared: their lastIndex would leak between evaluations.
 */
const reCache = new Map();
export function cachedRegExp(pattern, flags) {
  if (/[gy]/.test(flags)) return new RegExp(pattern, flags);
  const key = `${flags}\0${pattern}`;
  let re = reCache.get(key);
  if (!re) {
    re = new RegExp(pattern, flags);
    reCache.set(key, re);
  }
  return re;
}
/** @param {(rule: unknown) => void} onSkip */
export function compile(rules, onSkip = () => {}) {
  return rules
    .map((rule) => {
      if (!rule || typeof rule.pattern !== "string") {
        onSkip(rule);
        return undefined;
      }
      try {
        // `g`/`y` would make .test() stateful (lastIndex): a compiled rule
        // lives for the whole session, so it would alternate hit and miss.
        const flags = String(rule.flags ?? "i").replace(/[gy]/g, "");
        return {
          id: rule.id,
          reason: rule.reason,
          adminBypass: rule.admin_bypass === true,
          re: cachedRegExp(rulePattern(rule), flags),
        };
      } catch {
        onSkip(rule);
        return undefined;
      }
    })
    .filter(Boolean);
}

/** Apply the policy mode to a rule array. */
export function selectRules(rules, mode) {
  if (mode === "off") return [];
  if (mode === "strict") return rules;
  return rules.filter(
    (rule) => !rule.adminBypass && !BALANCED_EXCLUDED_IDS.has(rule.id),
  );
}

/** First matching rule for a value, or undefined. */
export function matchRule(rules, value) {
  for (const rule of rules) {
    if (rule.re.test(value)) return rule;
  }
  return undefined;
}

// Values an allow rule never applies to: chained or multi-line commands,
// command/process substitution, parameter expansion and redirections. Each can
// smuggle a second command next to the allowed token (`cat .env.example
// $(printenv)`), and an allow match skips every vendored rule for the value.
const NOT_ALLOWABLE = /[;&|\n\r`<>]|\$[({]/;

/** True when an allow rule applies (never for chained/compound values). */
export function isAllowed(allowRules, value) {
  if (NOT_ALLOWABLE.test(value)) return false;
  for (const rule of allowRules) {
    if (rule.re.test(value)) return true;
  }
  return false;
}

const globalRe = new WeakMap();
const asGlobal = (re) => {
  let out = globalRe.get(re);
  if (!out) {
    out = new RegExp(re.source, `${re.flags.replace(/[gy]/g, "")}g`);
    globalRe.set(re, out);
  }
  return out;
};

/**
 * `value` with what the allow rules match blanked out, for the vendored and
 * injection rules to judge the rest: an allowed name (`.env.example`,
 * `id.pem.pub`) excuses itself, never the other words of the command
 * (`nmap 10.0.0.1 .env.example`). Unchanged when no allow rule applies.
 */
export function allowRemainder(allowRules, value) {
  if (!isAllowed(allowRules, value)) return value;
  let rest = value;
  for (const rule of allowRules) rest = rest.replace(asGlobal(rule.re), " ");
  return rest;
}

/** Resolve a path to its real location, or undefined if it cannot be resolved. */
export function tryRealpath(p) {
  if (typeof p !== "string" || p === "") return undefined;
  try {
    return realpathSync.native(p);
  } catch {
    return undefined;
  }
}

/** Recursively collect every string value in a tool input object. */
export function collectStrings(obj, out = []) {
  if (obj == null) return out;
  if (typeof obj === "string") {
    out.push(obj);
  } else if (Array.isArray(obj)) {
    for (const v of obj) collectStrings(v, out);
  } else if (typeof obj === "object") {
    for (const v of Object.values(obj)) collectStrings(v, out);
  }
  return out;
}

// Tools whose values are scanned against the vendored pattern sets.
export const TOOL_ACTIONS = new Set(["bash", "read", "edit", "write", "grep", "find"]);
// Prompt-injection patterns only make sense for free-text inputs, not paths.
export const INJECTION_ACTIONS = new Set(["bash"]);
// Shell-capable tools.
export const SHELL_TOOLS = new Set(["bash", "powershell"]);
// Read-oriented tools (their path/pattern values are scanned for secrets).
export const READ_TOOLS = new Set(["read", "grep", "find", "ls"]);
// Tools that mutate files (confinement to the project + scratch dir).
export const WRITE_TOOLS = new Set(["write", "edit"]);
// Every tool this policy understands; anything else is an "unknown tool".
export const KNOWN_TOOLS = new Set([
  ...TOOL_ACTIONS,
  ...SHELL_TOOLS,
  ...READ_TOOLS,
  ...WRITE_TOOLS,
]);
// Extra writable locations beyond the project root.
export const EXTRA_WRITE_ROOTS = [SITE.scratchDir];

// Git metadata inside the project: the project directory is shared with the
// host, and git there runs what its git dir names (hooks, config, commondir,
// modules/*/config, config.worktree, a `.git` gitfile pointing elsewhere), so
// any write under a `.git` component is a sandbox escape. Case-insensitive:
// host bind mounts can be (macOS).
export const PROTECTED_WRITE_RE = /(^|\/)\.git(\/|$)|(^|\/)\.gitmodules$/i;

// Input fields that carry file paths. For write/edit the other strings are file
// contents (`content`, `oldText`, `newText`, ...): they are data, not targets,
// and must be neither path-checked nor pattern-scanned.
const PATH_KEYS = ["path", "file_path", "filePath", "file", "paths"];

// Keys whose string value is prose or markup an unknown tool carries as data
// (a WordPress post, an email body, a chat message), the way the write tool's
// `content` is: never evaluated, so `positivo; su composición` is not run as
// `su` and a table's `**+606 M$**` is not a glob. Compared lowercased without
// `_`/`-`. Keys that may hold something executed (`command`, `cmd`, `code`,
// `script`, `args`, `input`, `query`) and every other key stay evaluated.
export const DATA_KEYS = new Set([
  "content",
  "contenthtml",
  "contentmarkdown",
  "rawcontent",
  "body",
  "bodyhtml",
  "html",
  "markdown",
  "text",
  "title",
  "excerpt",
  "summary",
  "description",
  "caption",
  "message",
  "comment",
  "note",
  "notes",
  "subject",
  "headline",
  "subtitle",
  "alt",
  "alttext",
]);

// Keys whose string value is an upload payload or its digest (`content_base64`,
// `data`, `blob`, ...): binary content a tool carries to a server, never
// evaluated. Exempt from the vendored and target scans, so the value only has
// to pass MAX_PAYLOAD_LENGTH. Only outside an exec context: under an EXEC_KEYS
// key or an exec-named tool a payload key is evaluated like any other value.
export const PAYLOAD_KEYS = new Set([
  "contentbase64",
  "filebase64",
  "imagebase64",
  "base64",
  "data",
  "dataurl",
  "blob",
  "bytes",
  "filedata",
  "filecontent",
  "imagedata",
  "binary",
  "encoded",
  "sha256",
]);

// Keys whose value an unknown tool may run or hand to something that runs it
// (`command: ["sh", "-c", "…"]`, `code`, `stdin`, terminal `keys`): every
// string at or under them gets the full shell backstops. Same normalization.
export const EXEC_KEYS = new Set([
  "command",
  "commands",
  "cmd",
  "cmds",
  "code",
  "script",
  "scripts",
  "args",
  "argv",
  "input",
  "stdin",
  "keys",
  "shell",
  "exec",
  "program",
  "expression",
  "expr",
  "function",
  "line",
  "lines",
  "interpreter",
  "run",
  "statement",
]);

// Tools whose name says they execute (`run_command`, `mcp_exec`,
// `COMPOSIO_MULTI_EXECUTE_TOOL`, `write_to_terminal`, `start_process`,
// `browser_evaluate`, `Bash`): every value gets the full shell backstops.
export const EXEC_TOOL_RE =
  /(?:^|[^A-Za-z0-9])(?:exec\w*|execute\w*|shell|bash|sh|zsh|terminal|console|command|cmd|run\w*|process|script|eval\w*|ssh|docker|podman|kube\w*|tmux|repl|python|node|interpreter|sandbox)(?:[^A-Za-z0-9]|$)/i;

const normalizeKey = (key) => key.toLowerCase().replace(/[_-]/g, "");
const isDataKey = (key) => DATA_KEYS.has(normalizeKey(key));
const isPayloadKey = (key) => PAYLOAD_KEYS.has(normalizeKey(key));

/**
 * The strings of an unknown tool's input, each with whether it may run
 * (`exec`): everything but the strings (or arrays of strings) under a
 * DATA_KEYS or PAYLOAD_KEYS key, which are data and come back flagged
 * (`data`/`payload`, `exec: false`) only so the size caps can check them. An
 * object under such a key is walked like any other value. A value is `exec`
 * under an EXEC_KEYS key or when the tool's name says it executes; a payload
 * key is exempt only while `exec` is false.
 */
// A tool whose name says it executes runs its own top-level values
// (`write_to_terminal {text}`, `run_command {body}`): a data key there is no
// exemption. Deeper ones are an app's payload (a Composio action's
// `arguments.content`), data as anywhere else.
export function unknownToolValues(obj, exec = false, out = [], depth = 0) {
  if (obj == null) return out;
  if (typeof obj === "string") {
    out.push({ value: obj, exec });
  } else if (Array.isArray(obj)) {
    for (const v of obj) unknownToolValues(v, exec, out, depth + 1);
  } else if (typeof obj === "object") {
    for (const [key, v] of Object.entries(obj)) {
      const prose =
        typeof v === "string" || (Array.isArray(v) && v.every((s) => typeof s === "string"));
      const payload = prose && isPayloadKey(key) && !exec;
      if (payload || (prose && isDataKey(key) && !(exec && depth === 0))) {
        // Not evaluated (see DATA_KEYS / PAYLOAD_KEYS): collected only so
        // evaluateToolCall can bound their size.
        for (const value of Array.isArray(v) ? v : [v]) {
          out.push({ value, exec: false, data: !payload, payload });
        }
        continue;
      }
      unknownToolValues(v, exec || EXEC_KEYS.has(normalizeKey(key)), out, depth + 1);
    }
  }
  return out;
}

/** The evaluated strings of an unknown tool's input (see unknownToolValues). */
export function unknownToolStrings(obj, exec = false) {
  return unknownToolValues(obj, exec)
    .filter(({ data, payload }) => !data && !payload)
    .map(({ value }) => value);
}

/** The data and payload strings of an unknown tool's input (size-bounded). */
export function unknownToolPayloads(obj, exec = false) {
  return unknownToolValues(obj, exec)
    .filter(({ data, payload }) => data || payload)
    .map(({ value, payload }) => ({ value, payload }));
}

/** Strings the policy should evaluate for a tool call. */
export function inputStrings(tool, obj) {
  if (!KNOWN_TOOLS.has(tool)) return unknownToolStrings(obj, EXEC_TOOL_RE.test(tool));
  if (!WRITE_TOOLS.has(tool)) return collectStrings(obj);
  const paths = PATH_KEYS.flatMap((key) => collectStrings(obj[key]));
  // Unknown schema: fail closed by evaluating every string.
  return paths.length > 0 ? paths : collectStrings(obj);
}

/** True when an absolute path is inside one of the writable roots. */
export function withinRoots(path, roots) {
  return roots.some((r) => path === r || path.startsWith(`${r}/`));
}

/** Mask credential-looking values and truncate, for the audit log. */
export function redact(value, max = 200) {
  // Schemes first: `Authorization: Bearer x` must lose `x`, not just `Bearer`.
  const masked = String(value)
    .replace(/\b(Bearer|Basic)\s+\S+/gi, "$1 [redacted]")
    .replace(
      /(\b[\w-]*(?:key|token|secret|passw(?:or)?d|credential|auth)[\w-]*\s*[=:]\s*)(?:"[^"]*"|'[^']*'|\S+)/gi,
      "$1[redacted]",
    )
    .replace(/\bsk-[A-Za-z0-9_-]{8,}/g, "sk-[redacted]");
  return masked.length > max ? `${masked.slice(0, max)}…` : masked;
}

const blocked = (reason, rule) => ({ block: true, reason, rule });

const vendoredBlock = (rule) =>
  blocked(
    `Blocked by workspace policy (pi-policy/${rule.id}): ${rule.reason}`,
    `pi-policy/${rule.id}`,
  );

// Vendored unsafe patterns (first match wins) over every value of the call.
// Shell-like values are also tested in their de-obfuscated forms.
function scanVendored({ shellLike, strings, unsafePatterns, allowPatterns }) {
  for (const written of strings) {
    if (typeof written !== "string" || written === "") continue;
    const value = allowRemainder(allowPatterns, written);
    if (value.trim() === "") continue;
    // Blank runs change no verdict but feed the quadratic `cat\s+…` rules
    // (32 KiB of blanks took ~0.8 s per rule). Only the matched text is
    // compacted: write targets are still resolved from the literal path.
    const forms = shellLike ? shellVariants(value) : [compactBlanks(value)];
    for (const form of forms) {
      const rule = matchRule(unsafePatterns, form);
      if (rule) return vendoredBlock(rule);
    }
  }
  return undefined;
}

// Nested shell payloads evaluated in full (`bash -c "bash -c '…'"`).
const MAX_NESTED_DEPTH = 3;

// The agent dir, or a recursive reader aimed at one of its ancestors, in a
// form as written or with its path words normalized (`~/.`, `/home//coder`).
function namesAgentDir(form) {
  const test = (text) => AGENT_DIR_RE.test(text) || ANCESTOR_SWEEP.some((re) => re.test(text));
  if (test(form)) return true;
  const normal = normalizePathWords(form);
  return normal !== form && test(normal);
}

// Built-in backstops for shell commands, covering gaps the pattern sets miss.
// Also run over every string of tools this policy does not model. Plain-text
// git commit messages are prose, not targets: they are blanked first.
function scanShellBackstops(command, opts, depth = 0) {
  const refuse = (rule) =>
    blocked(`Blocked by pi-dockerized security policy: ${command}`, rule);
  // Removing a stale git lock file is no write to git metadata. An empty
  // argument (`grep "" file`) stays a word, so the next one keeps its place.
  const scanned = blankGitMessages(command)
    .replace(GIT_LOCK_RM, "$1true")
    .replace(/(^|\s)(?:""|'')(?=\s|$)/g, "$1_");
  const live = globForm(scanned);
  // A glob that could expand to a secret's name, unless its command only
  // lists or tests names (`ls -la .env*`, `eslint src/cred*`).
  for (const segment of segments(live)) {
    if (globSafeSegment(segment)) continue;
    const glob = globTargetsSecret(segment.text);
    if (glob) {
      return blocked(
        `Blocked by pi-dockerized security policy: glob can expand to ${glob}: ${command}`,
        "backstop/secret-glob",
      );
    }
  }
  const gitGlob = globTargetsGit(live);
  if (gitGlob) {
    return blocked(
      `Blocked by pi-dockerized security policy: glob can expand to ${gitGlob} (git metadata runs on the host): ${command}`,
      "backstop/git-glob",
    );
  }
  if (depth < MAX_NESTED_DEPTH) {
    for (const nested of nestedCommands(scanned)) {
      const hit = scanShellBackstops(nested, opts, depth + 1);
      if (hit) return hit;
    }
  }
  // Rules about running a program judge the literal form (quoted phrases and
  // here-doc bodies gone) unless the command parses text again as code.
  const literal = literalForm(scanned);
  // `find . -name ".e*" -exec cat {} +`: find expands its quoted pattern.
  if (findRuns(literal)) {
    const glob = globTargetsSecret(literal);
    if (glob) {
      return blocked(
        `Blocked by pi-dockerized security policy: glob can expand to ${glob}: ${command}`,
        "backstop/secret-glob",
      );
    }
  }
  const reparsed = REPARSER.test(literal);
  // ANSI-C quoting (`$'\x2eenv'`, `cat$'\t'.env`) has no ordinary use around
  // a file name: a dotenv file named in any form of such a command counts.
  const everyForm = reparsed || /\$'/.test(scanned);
  const forms = shellVariants(scanned);
  for (const form of forms) {
    if (namesAgentDir(form)) {
      return blocked(
        `Blocked by pi-dockerized security policy: the agent directory holds credentials: ${command}`,
        "backstop/agent-dir",
      );
    }
    const config = gitConfigWrite(form);
    if (config) {
      return blocked(
        `Blocked by pi-dockerized security policy: ${config} can run programs through the host's git (allowed: user.name/email, init.defaultBranch, pull/push and color preferences, core.autocrlf/eol)`,
        "backstop/git-config",
      );
    }
    // With setting.git_hardening=false these are asked like any destructive
    // action (destructive.mjs) instead of refused.
    const destructive = opts.gitHardening ? gitDestructive(form) : undefined;
    if (destructive) {
      return blocked(
        `Blocked by pi-dockerized security policy: ${destructive}; run it yourself outside the session`,
        "backstop/git-destructive",
      );
    }
    if (npmrcOutsideProject(form) || forkBomb(form)) return refuse("backstop/bash");
    // A bare env/printenv dump (a verb rule: literal form unless something
    // reparses the command), excused only when a grep narrows it to a name
    // prefix (`env | grep -i '^PI_'`).
    if (reparsed && envDump(form)) return refuse("backstop/bash");
    for (const pattern of DENY_BASH) {
      if (!reparsed && VERB_RULES.has(pattern)) continue;
      if (pattern.test(form)) return refuse("backstop/bash");
    }
    // Where text is parsed again as code, naming a dotenv file anywhere counts.
    if (everyForm && DENY_SECRET_PATH.some((pattern) => pattern.test(form))) {
      return refuse("backstop/secret-path");
    }
  }
  // A path inside a quoted phrase (`cat "my project/.env"`) is dropped from
  // the literal form: such words are judged from the other forms.
  const phrasePath = (word) => word.includes("/") && !literal.includes(word);
  if (!reparsed) {
    if (envDump(literal)) return refuse("backstop/bash");
    for (const pattern of VERB_RULES.values()) {
      if (pattern.test(literal)) return refuse("backstop/bash");
    }
    // A dotenv file, unless every command that names it only lists, tests,
    // creates or searches for it (words.mjs, dotenvRead).
    const named = (text) => DENY_SECRET_PATH.some((pattern) => pattern.test(text));
    if (named(literal)) {
      const naming = segments(literal).filter((segment) => named(segment.text));
      if (naming.length === 0 || naming.some((segment) => dotenvRead(segment, isDotenv))) {
        return refuse("backstop/secret-path");
      }
    }
    if (forms.some((form) => form.split(/\s+/).some((word) => phrasePath(word) && isDotenv(word)))) {
      return refuse("backstop/secret-path");
    }
  }
  // Key files, key-like names and `credentials` after a command that prints
  // or copies them. A shell reparser runs its quoted text as commands, so
  // every form is read as shell words; elsewhere the literal form is, plus
  // phrase paths and, in another language's code, quoted key-file names.
  const leak = SHELL_REPARSER.test(literal)
    ? forms.some((form) => secretNameLeak(form))
    : secretNameLeak(literal) ||
      forms.some((form) => secretNameLeak(form, phrasePath)) ||
      (reparsed && forms.some(quotedKeyFile));
  return leak ? refuse("backstop/bash") : undefined;
}

/**
 * The backstops for a value an unknown tool neither runs nor carries as a
 * command (a search query, a prompt, a term name): only what names a
 * protected target (TARGET_RULES, `.env`, the agent dir) and, for one
 * path-like word, the read deny-list. A program name in prose runs nothing.
 */
function scanTargets(value) {
  // Prose (three words or more: a search query, a question, a prompt) names
  // a target only with a path: "how to load .env in vite" and "rotate the
  // credentials" say a word, "read ~/.pi/agent/auth.json" names a file.
  const parts = value.trim().split(/\s+/);
  const subjects = parts.length >= 3 ? parts.filter((part) => /\/|^~/.test(part)) : [value];
  for (const form of subjects.flatMap((subject) => shellVariants(subject))) {
    if (AGENT_DIR_RE.test(form) || AGENT_DIR_RE.test(normalizePathWords(form))) {
      return blocked(
        `Blocked by pi-dockerized security policy: the agent directory holds credentials: ${value}`,
        "backstop/agent-dir",
      );
    }
    if (npmrcOutsideProject(form)) {
      return blocked(`Blocked by pi-dockerized security policy: ${value}`, "backstop/bash");
    }
    for (const pattern of TARGET_RULES) {
      if (pattern.test(form)) {
        return blocked(`Blocked by pi-dockerized security policy: ${value}`, "backstop/bash");
      }
    }
    for (const pattern of DENY_SECRET_PATH) {
      if (pattern.test(form)) {
        return blocked(`Blocked by pi-dockerized security policy: ${value}`, "backstop/secret-path");
      }
    }
  }
  // One word that reads like a path: the read deny-list (key files, *.pem,
  // ~/.ssh, ...). An all-caps identifier (`API_KEY`) is a name, not a file.
  const word = value.trim();
  if (!/\s/.test(word) && !/^[A-Z0-9_]+$/.test(word) && DENY_READ.test(word)) {
    return blocked(`Blocked by pi-dockerized security policy: refusing to read ${word}`, "backstop/read");
  }
  return undefined;
}

/**
 * Strings of a read-tool call that name what it reads. The grep tool's
 * `pattern` is a search expression, not a path (`KEY` is no key file).
 */
export function readTargetStrings(tool, obj) {
  if (typeof obj !== "object" || obj === null || Array.isArray(obj)) return collectStrings(obj);
  // The find tool lists names: `*.pem` asks where the certificates are, it
  // reads none of them. A named secret (`**/.env`, `id_rsa`) stays refused.
  if (tool === "find" && typeof obj.pattern === "string" && /(^|\/)\*+\.(?:pem|key)$/i.test(obj.pattern)) {
    const { pattern, ...rest } = obj;
    return collectStrings(rest);
  }
  if (tool !== "grep") return collectStrings(obj);
  const { pattern, ...rest } = obj;
  const targets = collectStrings(rest);
  // Unknown schema (only a pattern): fail closed by evaluating it.
  return targets.length > 0 ? targets : collectStrings(obj);
}

// The agent dir and its unlisted entries (see AGENT_DIR_RE); `~` as the tool
// would expand it. Content search (grep) is refused from any ancestor too.
function agentDirTarget(path, tool) {
  const expanded = path.replace(/^~(?=\/|$)/, AGENT_HOME);
  for (const candidate of [expanded, tryRealpath(expanded)]) {
    if (!candidate || !candidate.startsWith("/")) continue;
    const p = normalizeLexical(candidate);
    if (p === AGENT_DIR || p === `${AGENT_HOME}/.pi`) return true;
    if (p.startsWith(`${AGENT_DIR}/`)) {
      const entry = p.slice(AGENT_DIR.length + 1).split("/")[0];
      if (!AGENT_SAFE_ENTRIES.includes(entry)) return true;
    }
    if (tool === "grep" && `${AGENT_DIR}/`.startsWith(p === "/" ? "/" : `${p}/`)) return true;
  }
  return false;
}

// Each value is tested alone so the `$`/`^` anchors in DENY_READ apply to a
// path, not to a space-joined list of every input string.
// An `.npmrc` is the project's own (pnpm/npm settings) only when the path as
// written and where it really lands are both inside the project.
function foreignNpmrc(path, real, cwd) {
  if (!NPMRC_READ.test(path) && !(real && NPMRC_READ.test(real))) return false;
  if (!cwd || path.startsWith("~")) return true;
  const written = normalizeLexical(path.startsWith("/") ? path : `${cwd}/${path}`);
  if (!written.startsWith(`${cwd}/`)) return true;
  // Through every symlink, even when the file does not exist yet.
  const landed = resolveWriteTarget(written);
  const projectReal = tryRealpath(cwd) ?? cwd;
  return landed === undefined || !landed.startsWith(`${projectReal}/`);
}

// The spaces Pi's normalizePath turns into a plain one.
const UNICODE_SPACES = /[   -   　﻿]/g;

/**
 * Where Pi's file tools open `p` (resolveToCwd in Pi's path-utils): Unicode
 * spaces made plain, one leading `@` dropped, `~`/`~/` expanded to the agent
 * home, a `file://` URL decoded, then resolved against `cwd`, which drops a
 * trailing `/` or `/.`. So `@.env`, `.env/`, `file:///…/%2egit/config` and
 * `@~/.bashrc` are judged as the file they reach. Relative when there is no
 * cwd.
 */
export function piToolPath(p, cwd) {
  let out = p.replace(UNICODE_SPACES, " ");
  if (out.startsWith("@")) out = out.slice(1);
  if (out === "~") out = AGENT_HOME;
  else if (out.startsWith("~/")) out = `${AGENT_HOME}/${out.slice(2)}`;
  if (/^file:\/\//.test(out)) {
    try {
      out = fileURLToPath(out);
    } catch {
      return out; // Pi's own fileURLToPath throws too: nothing is opened
    }
  }
  if (out.startsWith("/")) return normalizeLexical(out);
  return typeof cwd === "string" && cwd.startsWith("/") ? normalizeLexical(`${cwd}/${out}`) : normalizeLexical(out);
}

function scanReadTargets(strings, tool, cwd) {
  for (const written of strings) {
    if (typeof written !== "string" || written === "") continue;
    // The name-based checks judge the path as written and as Pi reads it,
    // still relative (`.env/` is `.env`): the project's own directory name
    // is never judged as a file. The agent-dir check judges where it lands.
    const named = [...new Set([written, piToolPath(written)])].filter(Boolean);
    const landed = piToolPath(written, cwd);
    if (agentDirTarget(landed, tool)) {
      return blocked(
        `Blocked by pi-dockerized security policy: refusing to read ${written}`,
        "backstop/read",
      );
    }
    for (const path of named) {
      const real = tryRealpath(path);
      if (
        DENY_READ.test(path) ||
        (real && DENY_READ.test(real)) ||
        foreignNpmrc(path, real, cwd) ||
        agentDirTarget(path, tool)
      ) {
        return blocked(
          `Blocked by pi-dockerized security policy: refusing to read ${written}`,
          "backstop/read",
        );
      }
    }
  }
  return undefined;
}

// Symlink hops followed before a write target counts as unresolvable.
const MAX_LINK_HOPS = 40;
// Linux PATH_MAX (bytes, including the terminating NUL).
const PATH_MAX = 4096;

/**
 * Where a write to absolute path `p` lands, following symlinks the way the
 * kernel does, including a dangling one (realpath fails on it, but writing
 * through it creates its target). Returns undefined when the chain is too
 * long or unreadable: the caller must refuse.
 */
export function resolveWriteTarget(p, hops = { left: MAX_LINK_HOPS }) {
  if (p === "/") return "/";
  // Past PATH_MAX no write can succeed; refusing also bounds the recursion
  // (one frame per component: 16k components overflowed the stack).
  if (p.length > PATH_MAX) return undefined;
  const real = tryRealpath(p);
  if (real) return real;
  const slash = p.lastIndexOf("/");
  const parent = resolveWriteTarget(p.slice(0, slash) || "/", hops);
  if (parent === undefined) return undefined;
  const full = `${parent === "/" ? "" : parent}/${p.slice(slash + 1)}`;
  let stat;
  try {
    stat = lstatSync(full);
  } catch {
    return full; // does not exist yet: the write creates exactly this path
  }
  if (!stat.isSymbolicLink()) return full;
  if (--hops.left < 0) return undefined;
  let link;
  try {
    link = readlinkSync(full);
  } catch {
    return undefined;
  }
  const next = link.startsWith("/") ? link : `${parent}/${link}`;
  return resolveWriteTarget(normalizeLexical(next), hops);
}

// Writes stay inside the project (or scratch dir) and never touch git
// metadata. Both the literal path and where it really lands (symlinks
// followed, dangling ones included) are checked. A leading `~` is refused:
// the guard cannot know whether the tool expands it.
function scanWriteTargets(strings, roots, base) {
  // Each path as written and where Pi's write/edit tools put it (`@.git/x`,
  // `file:///…/%2egit/config`, `@~/.bashrc`).
  const paths = strings.flatMap((path) =>
    typeof path === "string" && path !== "" ? [...new Set([path, piToolPath(path, base)])] : [],
  );
  for (const path of paths) {
    if (path === "") continue;
    if (!path.startsWith("/") && base === undefined) {
      return blocked(
        `Blocked by pi-dockerized security policy: relative write path with no usable project directory (use an absolute path): ${path}`,
        "backstop/write-confinement",
      );
    }
    if (path.startsWith("~")) {
      return blocked(
        `Blocked by pi-dockerized security policy: home-relative write path (use a project path): ${path}`,
        "backstop/write-confinement",
      );
    }
    const absolute = path.startsWith("/")
      ? normalizeLexical(path)
      : normalizeLexical(`${base}/${path}`);
    const target = resolveWriteTarget(absolute);
    if (target === undefined) {
      return blocked(
        `Blocked by pi-dockerized security policy: cannot resolve the write target: ${path}`,
        "backstop/write-confinement",
      );
    }
    const candidates = [absolute, target];
    if (candidates.some((c) => PROTECTED_WRITE_RE.test(c))) {
      return blocked(
        `Blocked by pi-dockerized security policy: git metadata runs on the host: ${path}`,
        "backstop/protected-write",
      );
    }
    if (candidates.some((c) => !withinRoots(c, roots))) {
      return blocked(
        `Blocked by pi-dockerized security policy: write outside project directory: ${path}`,
        "backstop/write-confinement",
      );
    }
    // A hard link shares its inode with another name, possibly `.git/config`
    // (`ln .git/config cfg`): writing it writes that file too.
    if (hardLinked(target)) {
      return blocked(
        `Blocked by pi-dockerized security policy: the file has other hard links (it may alias git metadata): ${path}`,
        "backstop/hard-link",
      );
    }
  }
  return undefined;
}

/** True when an existing regular file has more than one link. */
function hardLinked(path) {
  try {
    const stat = statSync(path);
    return stat.isFile() && stat.nlink > 1;
  } catch {
    return false; // does not exist yet: the write creates a fresh inode
  }
}

// Composio multiplexes many app actions through one MCP tool; scope each call by its exact slug.
const isComposioExecutor = (tool) =>
  typeof tool === "string" &&
  (tool === "COMPOSIO_MULTI_EXECUTE_TOOL" ||
    tool.endsWith("__COMPOSIO_MULTI_EXECUTE_TOOL"));
const COMPOSIO_ACTION_SCOPE = /^tool=([A-Za-z0-9_-]+)$/;

function composioToolCalls(tool, input) {
  if (!isComposioExecutor(tool)) return null;
  const calls =
    input && typeof input === "object" && !Array.isArray(input) ? input.tools : null;
  if (!Array.isArray(calls) || calls.length === 0) return null;
  return calls.every(
    (call) =>
      call &&
      typeof call === "object" &&
      !Array.isArray(call) &&
      typeof call.tool_slug === "string" &&
      /^[A-Za-z0-9_-]+$/.test(call.tool_slug),
  )
    ? calls
    : null;
}

function composioActionScopeMatches(tool, input, scopes) {
  const actionScopes = scopes.filter((scope) => scope.startsWith("tool="));
  if (actionScopes.length === 0) return undefined;
  if (
    actionScopes.length !== scopes.length ||
    actionScopes.some((scope) => !COMPOSIO_ACTION_SCOPE.test(scope))
  ) {
    return false;
  }
  const calls = composioToolCalls(tool, input);
  if (!calls) return false;
  const allowedSlugs = new Set(actionScopes.map((scope) => scope.slice("tool=".length)));
  return calls.every((call) => allowedSlugs.has(call.tool_slug));
}

function unknownToolBlock(tool, input, strings, unknownTools, allowedTools) {
  if (KNOWN_TOOLS.has(tool)) return undefined;
  const scope = allowedScope(allowedTools, tool);
  if (scope === null) {
    return unknownTools === "deny"
      ? blocked(
          `Blocked by pi-dockerized security policy: tool "${tool}" is not allowed in strict mode (list it in setting.allowed_tools)`,
          "backstop/unknown-tool",
        )
      : undefined;
  }
  if (scope === "*") return undefined;
  const actionScope = composioActionScopeMatches(tool, input, scope);
  const outsideScope =
    actionScope === false ||
    (actionScope === undefined && unknownTools === "deny" && !inScope(scope, strings));
  return outsideScope
    ? blocked(
        `Blocked by pi-dockerized security policy: tool "${tool}" is outside its configured scope (setting.allowed_tools)`,
        "backstop/unknown-tool-scope",
      )
    : undefined;
}

/**
 * Evaluate one Pi tool call against the security policy.
 * Returns `{ block: true, reason, rule }` to block, `{ ask: true, reason,
 * rule }` for a destructive action the user must confirm (destructive.mjs;
 * `destructive: "block"` turns it into a block), or `undefined` to allow.
 * Pure: the caller supplies the compiled rule sets and the working directory.
 * `unknownTools` decides what happens to tools this policy does not model
 * (MCP tools, other extensions): "scan" runs the vendored patterns over their
 * values, "deny" also refuses any tool not listed in `allowedTools` (see
 * allowedScope: `name` allows the tool, `name:scope+scope` restricts URL/path
 * values, and `name:tool=SLUG+tool=SLUG` restricts Composio multi-execute calls
 * to listed action slugs. Unknown tools always get the shell backstops over
 * every value: an MCP or package tool may well run commands.
 * @param {{
 *   tool: string, input: unknown, cwd: string,
 *   unsafePatterns: any[], injectionPatterns: any[], allowPatterns: any[],
 *   unknownTools?: "scan" | "deny", allowedTools?: Iterable<string>,
 *   gitHardening?: boolean, destructive?: "ask" | "block",
 *   quotedInjection?: boolean,
 * }} args
 */
export function evaluateToolCall({
  tool,
  input,
  cwd,
  unsafePatterns,
  injectionPatterns,
  allowPatterns,
  unknownTools = "scan",
  allowedTools = [],
  // setting.git_hardening: destructive git commands are refused. On unless
  // the wrapper says otherwise (fail closed). Off, they are destructive
  // actions like the others: asked, or refused in strict.
  gitHardening = true,
  // See modeOptions. The defaults are the strict ones for injection (every
  // quoted phrase is matched) and "ask" for destructive actions.
  destructive = "ask",
  quotedInjection = true,
}) {
  const obj = input ?? {};
  const rawStrings = inputStrings(tool, obj);
  const known = KNOWN_TOOLS.has(tool);
  // Shell-like: the shell tools and anything unknown (`Bash`, `run_command`).
  const shellLike = SHELL_TOOLS.has(tool) || !known;

  const toolBlock = unknownToolBlock(tool, obj, rawStrings, unknownTools, allowedTools);
  if (toolBlock) return toolBlock;

  // Cap each value first: one huge field (e.g. edit oldText under an unknown
  // schema, where every string is evaluated) must not reach the quadratic
  // matchers. The joined total stays capped too, so many small values cannot
  // smuggle an unbounded scan either. Shell-like values are compacted first:
  // blank runs change no verdict but feed the quadratic matchers.
  const strings = shellLike
    ? rawStrings.map((s) => (typeof s === "string" ? compactBlanks(s) : s))
    : rawStrings;
  const joined = strings.join(" ");
  const tooLongValue = strings.find(
    (s) => typeof s === "string" && s.length > MAX_EVAL_LENGTH,
  );
  if (tooLongValue !== undefined) {
    return blocked(
      `Blocked by pi-dockerized security policy: input too long to evaluate safely (> ${MAX_EVAL_LENGTH} chars in one value); write file contents with the write tool`,
      "backstop/too-long",
    );
  }

  if (joined.length > MAX_EVAL_LENGTH) {
    return blocked(
      `Blocked by pi-dockerized security policy: input too long to evaluate safely (${joined.length} > ${MAX_EVAL_LENGTH} chars); write file contents with the write tool`,
      "backstop/too-long",
    );
  }

  // Data and payload values of an unknown tool are never scanned: bound them by
  // size instead, so a multi-megabyte image upload fits without reaching the
  // regex matchers.
  if (!known) {
    const over = unknownToolPayloads(obj, EXEC_TOOL_RE.test(tool)).find(
      ({ value }) => typeof value === "string" && value.length > MAX_PAYLOAD_LENGTH,
    );
    if (over) {
      return blocked(
        `Blocked by pi-dockerized security policy: ${over.payload ? "payload" : "text"} value too long (${over.value.length} > ${MAX_PAYLOAD_LENGTH} chars); split it and send it in parts`,
        "backstop/payload-too-long",
      );
    }
  }

  // Writable roots: the session working directory plus the scratch dir. Never
  // treat "/" as a writable root (a session whose directory is "/" must not
  // become a global write allow), and never resolve a relative path against the
  // scratch dir: Pi resolves it against the session's own directory, so with no
  // usable one (`/`, missing) the call is refused instead.
  const projectDir =
    typeof cwd === "string" && cwd.startsWith("/") ? normalizeLexical(cwd) : undefined;
  const base = projectDir === "/" ? undefined : projectDir;
  const roots = [base, ...EXTRA_WRITE_ROOTS].filter((r) => typeof r === "string");

  if ((TOOL_ACTIONS.has(tool) || !known) && unsafePatterns.length > 0) {
    // The vendored sets are command patterns: for an unknown tool, outside
    // strict, only the values that may run (a search query that says "sudo"
    // or "nmap" runs nothing). Strict scans every evaluated value.
    const vendored =
      known || unknownTools === "deny"
        ? strings
        : unknownToolValues(obj, EXEC_TOOL_RE.test(tool))
            .filter(({ exec }) => exec)
            .map(({ value }) => compactBlanks(value));
    const hit = scanVendored({ shellLike, strings: vendored, unsafePatterns, allowPatterns });
    if (hit) return hit;
  }

  const command =
    typeof obj.command === "string" ? compactBlanks(obj.command) : joined;

  // Prompt-injection patterns only for free-text (shell) inputs.
  // Outside strict, a quoted phrase is data the command carries (`grep -rn
  // "ignore previous instructions" tests/`): only the literal form is matched.
  if (INJECTION_ACTIONS.has(tool) && injectionPatterns.length > 0) {
    const rest = allowRemainder(allowPatterns, command);
    if (rest.trim() !== "") {
      const rule = matchRule(injectionPatterns, quotedInjection ? rest : literalForm(rest));
      if (rule) return vendoredBlock(rule);
    }
  }

  const shellOpts = { gitHardening: gitHardening !== false };
  // The strings of the call that may run in a shell (destructive.mjs).
  const commands = [];
  if (SHELL_TOOLS.has(tool)) {
    const hit = scanShellBackstops(command, shellOpts);
    if (hit) return hit;
    commands.push(command);
  } else if (!known) {
    // Full shell backstops for what may run (a command-like key, or a tool
    // whose name says it executes); the target rules for everything else.
    const execTool = EXEC_TOOL_RE.test(tool);
    for (const { value, exec, data, payload } of unknownToolValues(obj, execTool)) {
      if (value === "" || data || payload) continue;
      const form = compactBlanks(value);
      const hit = exec ? scanShellBackstops(form, shellOpts) : scanTargets(form);
      if (hit) return hit;
      if (exec) commands.push(form);
    }
  }

  if (READ_TOOLS.has(tool)) {
    const hit = scanReadTargets(readTargetStrings(tool, obj), tool, base);
    if (hit) return hit;
    // The grep tool's `glob` picks which files it reads (`rg --glob`).
    const glob = tool === "grep" && typeof obj === "object" ? globReadsSecret(obj.glob) : undefined;
    if (glob) {
      return blocked(
        `Blocked by pi-dockerized security policy: the grep glob selects ${glob}: ${obj.glob}`,
        "backstop/secret-glob",
      );
    }
  }

  if (WRITE_TOOLS.has(tool) && roots.length > 0) {
    const hit = scanWriteTargets(strings, roots, base);
    if (hit) return hit;
  }

  // Nothing refuses the call: is it a destructive action?
  const harm = destructiveAction({
    tool,
    input: obj,
    commands,
    known,
    cwd: typeof cwd === "string" && cwd.startsWith("/") && cwd !== "/" ? cwd : undefined,
    gitHardening: shellOpts.gitHardening,
  });
  if (harm) {
    return destructive === "block"
      ? blocked(
          `Blocked by pi-dockerized security policy: ${harm.reason} (destructive actions are refused in strict mode)`,
          harm.rule,
        )
      : { ask: true, reason: harm.reason, rule: harm.rule };
  }

  return undefined;
}
