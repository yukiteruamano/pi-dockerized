// pi-dockerized security guard — pure policy logic.
//
// Dependency-free (only node:fs) so it can be unit-tested with plain Node
// (`node tests/security-guard.test.mjs`) without Pi installed. The Pi extension
// in index.ts loads the pattern files and wires this into Pi's `tool_call`
// handler; selftest.mjs runs the same logic as a fail-closed boot check.
//
// Layout: backstops.mjs (built-in deny-lists), words.mjs (word-level reading
// of a command), shell.mjs (de-obfuscation), destructive.mjs (destructive
// actions), questions.mjs (push, rebase, pipe-to-shell, decode-exec, the
// project's .pi/, strict's uploads), tools.mjs (the modelled tools), scope.mjs
// (allowed_tools scopes), site.mjs (site.json), audit.mjs (the audit log),
// balanced-excluded.json (what the "balanced" mode drops).

import { existsSync, lstatSync, readFileSync, realpathSync, statSync } from "node:fs";
import {
  AGENT_DATA_DIRS,
  AGENT_DIR,
  AGENT_DIR_RE,
  AGENT_HOME,
  AGENT_HOMES,
  AGENT_SAFE_ENTRIES,
  ANCESTOR_SWEEP,
  DENY_BASH,
  ruleId,
  DENY_LIST,
  DENY_READ,
  DOTGLOB,
  REDEFINES_COMMAND,
  secretNamed,
  DENY_SECRET_PATH,
  EXPRESSION_LOADER,
  GIT_LOCK_RM,
  METADATA_RULES,
  NPMRC_READ,
  REPARSER,
  SECRET_PATH_RE,
  SHELL_REPARSER,
  TARGET_RULES,
  VERB_RULES,
  blankDataWords,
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
  secretVarPrint,
  credentialPrint,
  sedVerdict,
  agentDirWrite,
  guardWrite,
  persistencePath,
  protectedWrite,
  writeRuleExcused,
} from "./backstops.mjs";
import { auditRedact } from "./audit.mjs";
import { joinWords } from "./lex.mjs";
import { destructiveAction } from "./destructive.mjs";
import { shellQuestions, writeQuestion } from "./questions.mjs";
import { MAX_TOOL_PATHS, TOOL_SCRATCH_DIRS, localPathsBounded, toolModel } from "./tools.mjs";
import { ENV_FILE_QUOTED, dotenvRead, envFileWord, globSafeSegment, commandIndex, segments, words, writtenTargets } from "./words.mjs";
import {
  argumentForm,
  assignedForm,
  braceOverflowed,
  cdParts,
  cdResolvedForm,
  compactBlanks,
  dataHereDoc,
  expansionForms,
  globForm,
  literalForm,
  freshForms,
  nestedCommands,
  newNest,
  normalizeShell,
  shellVariants,
} from "./shell.mjs";
import { allowedScope, inScope, normalizeLexical, piToolPath, resolveWriteTarget } from "./scope.mjs";
import { SITE } from "./site.mjs";
import { intentForRule, isDisablable } from "./rules.mjs";
import { diskDestroy } from "./disk.mjs";
import { createBudget } from "./budget.mjs";
import { deriveCommands } from "./derived.mjs";
import { dynamicExecReason } from "./dynamic.mjs";
import { denyPathInCommand, pathInDeny } from "./deny-path.mjs";
import { RESERVED_WRAPPERS, WRAPPER_NAME, cleanPath, homeRoots, realOrLexical } from "./guard-env.mjs";

export {
  DENY_BASH,
  DENY_READ,
  DENY_SECRET_PATH,
  SECRET_PATH_RE,
  allowedScope,
  inScope,
  normalizeLexical,
  normalizeShell,
  piToolPath,
  resolveWriteTarget,
};

// Bump when guard behavior changes (CI requires it to increase with any change
// to the guard or policies/). Single source of truth: pi-guarded and the
// installer read it through `selftest.mjs --version`; refusals carry it.
export const GUARD_VERSION = 30;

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
  // A library path inside the project for one command (`LD_LIBRARY_PATH=./build/lib
  // ./build/tests/unit`, `=$PWD/target/debug cargo test`) loads the project's
  // own build; any other value still matches.
  "ld-library-path": {
    from: "LD_LIBRARY_PATH",
    to: "LD_LIBRARY_PATH(?!=(?:\\.\\/|\\$PWD\\/|\\$\\{PWD\\}\\/)(?![^\\s:;&|]*\\.\\.)[\\w./-]*(?=\\s+[\\w./$-]))",
  },
  // The completion script a known CLI prints about itself (`source <(kubectl
  // completion bash)`, `source <(fzf --bash)`); anything else (a download, a
  // substitution inside) still matches.
  "source-remote": {
    from: "\\bsource\\s+<\\(",
    to: "\\bsource\\s+<\\((?!\\s*(?:[\\w.-]+\\s+(?:completion|completions)\\s+(?:bash|zsh|fish)|fzf\\s+--(?:bash|zsh|fish)|[\\w.-]+\\s+--(?:completion|completions)[= ](?:bash|zsh|fish))\\s*\\))",
  },
};

/**
 * What a policy mode means for one evaluation, for evaluateToolCall: index.ts,
 * the self-test and the tests all take it from here.
 *   strict        strict asks about everything that acts (every shell
 *                 command, every write to the project, the network tools),
 *                 refuses the questions marked for it and uploads of local
 *                 data
 *   unknownTools  strict asks about tools the policy does not model
 *   destructive   strict refuses destructive actions; the others ask
 */
export function modeOptions(mode) {
  const strict = mode === "strict";
  return {
    strict,
    unknownTools: strict ? "ask" : "scan",
    destructive: strict ? "block" : "ask",
  };
}

const rulePattern = (rule) => {
  const override = RULE_OVERRIDES[rule.id];
  return override && override.from === rule.pattern ? override.to : rule.pattern;
};

/**
 * Read balanced-excluded.json: groups that each state a reason and a non-empty
 * list of ids, with every id listed once. A file that cannot be read or fails
 * validation drops every exclusion (stricter, never weaker) and reports the
 * reason through `onWarning`.
 * @param {(message: string) => void} onWarning
 * @param {URL} url
 */
export function loadBalancedExcluded(onWarning = () => {}, url = new URL("./balanced-excluded.json", import.meta.url)) {
  try {
    const data = JSON.parse(readFileSync(url, "utf8"));
    if (!Array.isArray(data?.groups)) throw new Error("no groups array");
    const ids = new Set();
    for (const [index, group] of data.groups.entries()) {
      if (!group || typeof group.reason !== "string" || group.reason.trim() === "") {
        throw new Error(`group ${index} states no reason`);
      }
      if (!Array.isArray(group.ids) || group.ids.length === 0) {
        throw new Error(`group ${index} lists no ids`);
      }
      for (const id of group.ids) {
        if (typeof id !== "string" || id.trim() === "") throw new Error(`group ${index} has an invalid id`);
        if (ids.has(id)) throw new Error(`duplicate id ${id}`);
        ids.add(id);
      }
    }
    return ids;
  } catch (error) {
    // An empty set keeps every rule: stricter, never weaker.
    onWarning(`cannot load balanced-excluded.json (${error.message}); "balanced" enforces every rule`);
    return new Set();
  }
}

const balancedExcludedProblems = [];
// Rules dropped in "balanced" mode (plus upstream `admin_bypass` rules).
// `strict` keeps them all. Grouped with reasons in balanced-excluded.json.
export const BALANCED_EXCLUDED_IDS = loadBalancedExcluded((message) => balancedExcludedProblems.push(message));
/** What went wrong reading balanced-excluded.json at import (empty when it loaded). */
export const BALANCED_EXCLUDED_WARNINGS = Object.freeze([...balancedExcludedProblems]);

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
// The cache is bounded: a host allow file and the tests compile arbitrary
// sources, and the oldest entry is dropped (the Map keeps insertion order)
// instead of growing without limit.
export const REGEXP_CACHE_LIMIT = 512;
const reCache = new Map();
export function cachedRegExp(pattern, flags) {
  if (/[gy]/.test(flags)) return new RegExp(pattern, flags);
  const key = `${flags}\0${pattern}`;
  let re = reCache.get(key);
  if (!re) {
    re = new RegExp(pattern, flags);
    if (reCache.size >= REGEXP_CACHE_LIMIT) reCache.delete(reCache.keys().next().value);
    reCache.set(key, re);
  }
  return re;
}
/**
 * A vendored pattern `A.*B.*C` searched in linear time per start: each `.*B`
 * after the first commits to the earliest B (an atomic group through a
 * lookahead), which matches the same lines when B has one length. Without
 * it, `python.*-c.*while` took 40 s on 32 KiB of `python3 -c x <<`.
 * Patterns with a top-level `|`, a back-reference or fewer than two
 * top-level `.*`/`.+` are returned as they are.
 */
export function linearDotStars(source) {
  const parts = [];
  let depth = 0;
  let cls = false;
  let from = 0;
  for (let i = 0; i < source.length; i++) {
    const c = source[i];
    if (c === "\\") {
      if (/[1-9k]/.test(source[i + 1] ?? "")) return source;
      i++;
    } else if (cls) {
      if (c === "]") cls = false;
    } else if (c === "[") cls = true;
    else if (c === "(") depth++;
    else if (c === ")") depth--;
    else if (depth === 0 && c === "|") return source;
    else if (depth === 0 && c === "." && /[*+]/.test(source[i + 1] ?? "") && !/[?+*{]/.test(source[i + 2] ?? "")) {
      parts.push([source.slice(from, i), source[i + 1]]);
      from = i + 2;
      i++;
    }
  }
  if (parts.length < 2) return source;
  parts.push([source.slice(from), ""]);
  let out = parts[0][0];
  for (let n = 1; n < parts.length; n++) {
    const [text] = parts[n];
    const lazy = `.${parts[n - 1][1]}?`;
    out += n < parts.length - 1 ? `(?=(?<lds${n}>${lazy}(?:${text})))\\k<lds${n}>` : `${lazy}(?:${text})`;
  }
  return out;
}

/** @param {(rule: unknown, message?: string) => void} onSkip */
export function compile(rules, onSkip = () => {}) {
  return rules
    .map((rule) => {
      if (!rule || typeof rule.pattern !== "string") {
        onSkip(rule, "the rule has no pattern string");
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
          re: cachedRegExp(linearDotStars(rulePattern(rule)), flags),
        };
      } catch (error) {
        onSkip(rule, error?.message ?? String(error));
        return undefined;
      }
    })
    .filter(Boolean);
}

/**
 * The rules a mode refuses on. "strict" refuses on the same set as
 * "balanced": the rules that set drops fire on ordinary development, and
 * strict asks about every command anyway (see reviewRules).
 */
export function selectRules(rules, mode) {
  if (mode === "off" || mode === "none") return [];
  return rules.filter(
    (rule) => !rule.adminBypass && !BALANCED_EXCLUDED_IDS.has(rule.id),
  );
}

/**
 * The rules a mode only shows as the reason of its question: under "strict",
 * every vendored rule (what selectRules refuses on never gets that far).
 */
export function reviewRules(rules, mode) {
  return mode === "strict" ? rules : [];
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
export const TOOL_ACTIONS = new Set(["bash", "powershell", "read", "edit", "write", "grep", "find"]);
// Prompt-injection patterns only make sense for free-text inputs, not paths.
export const INJECTION_ACTIONS = new Set(["bash", "powershell"]);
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
// Extra writable locations beyond the project root: the scratch dir, the notes
// of the memory tools in the agent dir, and what a package keeps in the temp
// dir for the model to edit (tools.mjs).
export const EXTRA_WRITE_ROOTS = [SITE.scratchDir, ...AGENT_DATA_DIRS, ...TOOL_SCRATCH_DIRS];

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
  // What a reasoning, memory or review tool is told in words (sequential
  // thinking's `thought`, a knowledge graph's `observations`).
  "thought",
  "thoughts",
  "thinking",
  "reasoning",
  "rationale",
  "explanation",
  "observation",
  "observations",
  "question",
  "answer",
  "feedback",
  "prompt",
  "instructions",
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
export function unknownToolValues(obj, exec = false, out = [], depth = 0, key = "", top = false) {
  if (obj == null) return out;
  if (typeof obj === "string") {
    out.push({ value: obj, exec, key, top });
  } else if (Array.isArray(obj)) {
    for (const v of obj) unknownToolValues(v, exec, out, depth + 1, key, top);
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
      const childExec = exec || EXEC_KEYS.has(normalizeKey(key));
      const childTop = depth === 0;
      // An argv array under an executable key is one command line: scan the
      // joined command too (and instead of every element separately). Keep
      // heterogeneous arrays on the recursive path.
      if (childExec && Array.isArray(v) && v.length > 0 && v.every((s) => typeof s === "string")) {
        out.push({ value: joinWords(v), exec: true, key, top: childTop });
        // A single element may itself be a complete command (`argv: ["rm -rf ~"]`).
        if (v.length === 1) out.push({ value: v[0], exec: true, key, top: false });
        continue;
      }
      unknownToolValues(v, childExec, out, depth + 1, key, childTop);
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
/** Mask credential-looking values, strip control bytes and truncate, for the dialog and the audit log. */
export function redact(value, max = 200) {
  // One redactor for the question and the audit log (audit.mjs); control
  // bytes (a tab becomes a space, everything else but the newline is removed,
  // as audit.mjs `clean` does) would only garble the dialog that prints
  // model-controlled text.
  const masked = auditRedact(String(value ?? ""), "[redacted]")
    .replace(/\t/g, " ")
    .replace(/[\0-\x09\x0b-\x1f\x7f]/g, "");
  return masked.length > max ? `${masked.slice(0, max)}…` : masked;
}

const blocked = (reason, rule, evidence) => ({
  block: true,
  reason,
  rule,
  intent: intentForRule(rule),
  ...(evidence ? { evidence } : {}),
});

const analysisLimitBlock = (budget) =>
  blocked(
    `Blocked by pi-dockerized security policy: analysis budget exceeded (${budget?.exceeded?.kind ?? "limit"} > ${budget?.exceeded?.limit ?? "?"}); simplify or split the command`,
    "backstop/analysis-limit",
  );

const vendoredBlock = (rule) =>
  blocked(
    `Blocked by workspace policy (pi-policy/${rule.id}): ${rule.reason}`,
    `pi-policy/${rule.id}`,
  );

// The file tools' values the vendored command patterns judge: none. A path
// or a search pattern runs nothing (`read docs/nmap.md`, grep for
// `LD_PRELOAD`); the secret and confinement backstops judge paths. Neither
// refused (balanced) nor named as the reason of strict's question. The file
// tools are the exported read and write sets (READ_TOOLS, WRITE_TOOLS): no
// third copy of the list.
const fileToolStrings = (tool, strings) => (READ_TOOLS.has(tool) || WRITE_TOOLS.has(tool) ? [] : strings);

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

// A `$'` outside quotes: the start of an ANSI-C quoted string.
function hasAnsiC(text) {
  let quote = "";
  for (let i = 0; i < text.length - 1; i++) {
    const c = text[i];
    if (quote === "'") {
      if (c === "'") quote = "";
    } else if (c === "\\") i++;
    else if (quote === '"') {
      if (c === '"') quote = "";
    } else if (c === "$" && text[i + 1] === "'") return true;
    else if (c === "'" || c === '"') quote = c;
  }
  return false;
}

// Nested shell payloads evaluated in full (`bash -c "bash -c '…'"`). Each
// distinct form is scanned once per call (freshForms, shell.mjs), and past
// its bounds the call cannot be judged in bounded time: refused (fail closed).
const MAX_NESTED_DEPTH = 3;

// The agent dir, or a recursive reader aimed at one of its ancestors, in a
// form as written or with its path words normalized (`~/.`, `/home//coder`).
// `operands` is the text whose words are the reader's operands: the form
// itself where text is parsed again, else the command's literal form, where a
// quoted phrase (a grep pattern that ends in "/") is no path.
// "named" (the command names the agent dir), "sweep" (it walks an ancestor
// of it: `find /`, `grep -r x ~`), else undefined.
function namesAgentDir(form, operands = form) {
  const sweeps = (text) => ANCESTOR_SWEEP.some((re) => re.test(text));
  if (AGENT_DIR_RE.test(form)) return "named";
  const normal = normalizePathWords(form);
  if (normal !== form && AGENT_DIR_RE.test(normal)) return "named";
  if (sweeps(operands)) return "sweep";
  const plain = normalizePathWords(operands);
  return plain !== operands && sweeps(plain) ? "sweep" : undefined;
}

// Why a protected path may not be written (protectedWrite).
const PROTECTED_WHY = {
  "backstop/guard-install": "belongs to an installed guard; the session does not change it",
  "backstop/persistence": "runs outside the sandbox at the next login",
  "backstop/git-metadata": "is git metadata, which runs on the host",
  "backstop/extension-settings": "is what an extension loads at its next start; change it with the extension's own commands",
};
const protectedReason = ({ rule, path }, command) =>
  `Blocked by pi-dockerized security policy: the command writes ${path}, which ${PROTECTED_WHY[rule]}: ${command}`;

// The reason of an agent-dir refusal. Not `credentials: <command>`: the audit
// redaction (audit.mjs) takes a word after `credentials:` for a secret.
const agentDirReason = (kind, text) =>
  kind === "sweep"
    ? `Blocked by pi-dockerized security policy: this walks the home or the root, the agent directory (which holds credentials) included; search the project or name the directory: ${text}`
    : `Blocked by pi-dockerized security policy: the agent directory holds credentials; it is not named: ${text}`;

// The command with the text it only carries emptied: plain git/gh messages,
// and (unless something in it parses text again as code) search patterns
// and what echo prints.
function carriedTextBlanked(command, isFile, messages = blankGitMessages(command)) {
  // A shell that parses text again may be handed any of it (`echo … | sh`,
  // `bash -c`): nothing is blanked. Another language's code (`awk '…'`,
  // `python3 -c '…'`) is its own command's: the other commands' patterns and
  // echoed text stay text (`awk '{print $1}' f && echo '.env' >> .gitignore`).
  const literal = literalForm(messages);
  if (!REPARSER.test(literal)) return blankDataWords(messages, isFile);
  if (SHELL_REPARSER.test(literal) || REDEFINES_COMMAND.test(messages)) return messages;
  return blankDataWords(messages, isFile, (segment) => REPARSER.test(literalForm(segment)));
}

// A symlink inside the project can point at a secret, the agent dir or another
// protected target; shell text rules cannot see where it lands. Resolve path
// operands (including redirection targets and cd-relative paths) and judge the
// real path too. Only paths that resolve differently are re-checked here:
// direct targets are already covered by the rule sets and backstops.
// Spellings of a path through the agent home's aliases (site.json:
// agentHomeAliases, e.g. /home/me/box for /var/home/me/box, and the
// /home <-> /var/home pair): the same directory seen by another prefix.
function homeAliasVariants(path) {
  if (typeof path !== "string" || path === "" || !path.startsWith("/")) return [];
  const out = new Set([path]);
  const homes = [SITE.agentHome, ...SITE.agentHomeAliases].filter(
    (home) => typeof home === "string" && home.length > 1 && home.startsWith("/"),
  );
  for (const home of homes) {
    if (path !== home && !path.startsWith(`${home}/`)) continue;
    const rest = path.slice(home.length);
    for (const other of homes) out.add(other + rest);
  }
  for (const [prefix, other] of [
    ["/home", "/var/home"],
    ["/var/home", "/home"],
  ]) {
    if (path === prefix || path.startsWith(`${prefix}/`)) out.add(other + path.slice(prefix.length));
  }
  return [...out];
}

// True when `path` (or an alias spelling of it) lies in a root (or an alias
// spelling of it).
function withinAliasedRoots(path, roots) {
  const variants = new Set(
    roots.flatMap((root) => {
      if (typeof root !== "string" || root === "") return [];
      const aliases = homeAliasVariants(root);
      return aliases.length > 0 ? aliases : [root];
    }),
  );
  const paths = homeAliasVariants(path);
  const candidates = paths.length > 0 ? paths : typeof path === "string" ? [path] : [];
  return candidates.some((candidate) => withinRoots(candidate, [...variants]));
}

// Canonical spelling (SITE.agentHome) of a path under an agent home alias.
function canonicalHomeAlias(path) {
  if (typeof path !== "string") return path;
  for (const alias of SITE.agentHomeAliases) {
    if (typeof alias !== "string" || alias === SITE.agentHome) continue;
    if (path === alias) return SITE.agentHome;
    if (path.startsWith(`${alias}/`)) return SITE.agentHome + path.slice(alias.length);
  }
  return path;
}

function aliasOnlyPath(raw, real) {
  for (const [alias, canonical] of [
    ["/home/", "/var/home/"],
    ["/var/home/", "/home/"],
  ]) {
    if (raw.startsWith(alias) && real === canonical + raw.slice(alias.length)) return true;
  }
  for (const alias of SITE.agentHomeAliases) {
    if (typeof alias !== "string" || alias === SITE.agentHome) continue;
    if (raw === alias || raw.startsWith(`${alias}/`)) {
      const mapped = SITE.agentHome + raw.slice(alias.length);
      if (real === mapped) return true;
    }
    if (raw === SITE.agentHome || raw.startsWith(`${SITE.agentHome}/`)) {
      const mapped = alias + raw.slice(SITE.agentHome.length);
      if (real === mapped) return true;
    }
  }
  return false;
}

function resolvedShellPathProblem(command, opts) {
  const home = opts.home ?? SITE.agentHome;
  const baseCwd = typeof opts.cwd === "string" && opts.cwd.startsWith("/") ? opts.cwd : undefined;
  let checks = 0;
  const resolveDir = (dir, base) => {
    if (dir === undefined) return base;
    let d = dir;
    if (/^(?:~|\$HOME|\$\{HOME\})(?=\/|$)/.test(d)) d = d.replace(/^(?:~|\$HOME|\$\{HOME\})/, home);
    if (!d.startsWith("/")) {
      if (!base) return undefined;
      d = `${base}/${d}`;
    }
    return resolveWriteTarget(normalizeLexical(d));
  };
  const parts = cdParts(command) ?? [{ text: command, dir: undefined }];
  for (const part of parts) {
    const dir = resolveDir(part.dir, baseCwd);
    if (!dir) continue;
    let form;
    try {
      form = argumentForm(part.text);
    } catch {
      continue;
    }
    for (const segment of segments(form)) {
      const list = words(segment.text);
      const ci = commandIndex(list);
      if (ci < 0) continue;
      const written = new Set(writtenTargets(list, ci));
      for (const word of list) {
        if (typeof word !== "string" || word === "" || word === "-" || word === ">" || word === "<" || /^\d*>>?$/.test(word) || /^<+$/.test(word)) continue;
        if (/^[a-z][a-z0-9+.-]*:\/\//i.test(word)) continue;
        if (word.startsWith("-") && !word.includes("/")) continue;
        if (++checks > 256) {
          return {
            rule: "backstop/analysis-limit",
            reason: "too many path operands to resolve symlinks safely",
          };
        }
        let raw = word;
        let expandedCwd = false;
        if (raw === "~" || raw.startsWith("~/")) raw = home + raw.slice(1);
        else if (raw.startsWith("${HOME}") || raw.startsWith("$HOME")) raw = home + raw.replace(/^\$\{?HOME\}?/, "");
        else if (/^\$(?:PWD|\{PWD\})(?=\/|$)/.test(raw)) {
          if (!dir) continue;
          expandedCwd = true;
          raw = dir + raw.replace(/^\$(?:PWD|\{PWD\})/, "");
        }
        let relative = false;
        if (!raw.startsWith("/")) {
          if (!dir) continue;
          relative = true;
          raw = `${dir}/${raw}`;
        }
        // A spelling the literal rules cannot see collapses (`..`, `//`,
        // `/./` past a leading `./`): `cat /run/../run/host/…`. A plain
        // `./mykey` is no such trick and is already judged where it names a
        // protected file.
        const spelled = word.replace(/^\.\//, "");
        const rewritten =
          /(?:^|\/)\.\.(?:\/|$)/.test(spelled) || spelled.includes("//") || /\/\.(?:\/|$)/.test(spelled);
        raw = normalizeLexical(raw);
        if (!raw.startsWith("/")) continue;
        const real = resolveWriteTarget(raw);
        // A project's own `.npmrc` is settings; a symlink or an outside path
        // landing on another one is refused even when the literal word looked
        // local (the read tool's foreignNpmrc check).
        if (NPMRC_READ.test(raw) || (real && NPMRC_READ.test(real))) {
          if (foreignNpmrc(raw, real, baseCwd)) {
            return {
              rule: "backstop/npmrc",
              reason: `the .npmrc path ${raw} is outside the project`,
            };
          }
        }
        // A relative operand after `cd` (or against a `/` cwd) resolves
        // against the effective directory the literal rules never saw:
        // `cd /run && cat host/etc/passwd`.
        const moved = relative && (part.dir !== undefined || baseCwd === "/");
        // A direct path is already judged by the literal rules; one whose
        // spelling was rewritten, that moved with the directory, expanded
        // from `$PWD` or that resolves through a symlink is re-judged here.
        if (!real || aliasOnlyPath(raw, real) || (real === raw && !rewritten && !moved && !expandedCwd)) continue;
        // The toolbox links a few files of /etc to the host's; reading them
        // by their /etc name is allowed like the read tool (writing them is
        // still judged normally).
        const readReal = written.has(word) ? real : hostEtcLink(raw, real);
        if (readReal) {
          for (const pattern of TARGET_RULES) {
            if (pattern.test(readReal)) {
              return {
                rule: ruleId(pattern),
                reason: `the resolved path ${readReal} is a protected host path`,
              };
            }
          }
        }
        if (opts.secretDenyPaths?.length) {
          const denied = pathInDeny(real, {
            cwd: dir,
            home,
            denyPaths: opts.secretDenyPaths,
            homeAliases: SITE.agentHomeAliases,
          });
          if (denied) {
            return {
              rule: "backstop/secret-deny-path",
              reason: `the symlink target ${real} is in a configured deny path (secret.deny_paths)`,
            };
          }
        }
        // A write whose destination is a plain relative name in the directory
        // a `cd` entered (`cd backend && cp .env.example .env`) is judged as
        // the write it is by the literal/destructive rules below, not as a
        // credential read through the resolved path. A symlink, a rewritten
        // spelling or a `$PWD` expansion is still re-checked.
        const directWriteAfterCd =
          written.has(word) && real === raw && !rewritten && !expandedCwd;
        if (readReal && !directWriteAfterCd) {
          if (
            SECRET_PATH_RE.test(readReal) ||
            DENY_SECRET_PATH.some((pattern) => pattern.test(readReal)) ||
            secretNamed(readReal) ||
            DENY_READ.test(readReal)
          ) {
            return {
              rule: "backstop/secret-path",
              reason: `the symlink target ${readReal} is a protected credential path`,
            };
          }
          if (agentDirTarget(readReal, "read", dir)) {
            return {
              rule: "backstop/agent-dir",
              reason: `the symlink target ${readReal} is in the agent directory`,
            };
          }
        }
        if (written.has(word)) {
          if (persistencePath(real)) {
            return {
              rule: "backstop/persistence",
              reason: `the symlink target ${real} runs at the next login or session`,
            };
          }
          if (PROTECTED_WRITE_RE.test(real)) {
            return {
              rule: "backstop/protected-write",
              reason: `the symlink target ${real} is git metadata`,
            };
          }
          if (
            real === "/opt/pi-guard" ||
            real.startsWith("/opt/pi-guard/") ||
            /(?:^|\/)\.config\/pi-guard(?:\/|$)/.test(real) ||
            /(?:^|\/)\.local\/share\/pi-guard(?:\/|$)/.test(real)
          ) {
            return {
              rule: "backstop/guard-install",
              reason: `the symlink target ${real} belongs to an installed guard`,
            };
          }
          if (real === AGENT_DIR || real.startsWith(`${AGENT_DIR}/`)) {
            return {
              rule: "backstop/agent-dir",
              reason: `the symlink target ${real} is in the agent directory`,
            };
          }
        }
      }
    }
  }
  return undefined;
}

// Built-in backstops for shell commands, covering gaps the pattern sets miss.
// Also run over every string of tools this policy does not model. Plain-text
// git commit messages are prose, not targets: they are blanked first.
function scanShellBackstops(command, opts, depth = 0, nest = newNest()) {
  const refuse = (rule) =>
    blocked(`Blocked by pi-dockerized security policy: ${command}`, rule);
  // Removing a stale git lock file is no write to git metadata. An empty
  // argument (`grep "" file`) stays a word, so the next one keeps its place.
  const messages = blankGitMessages(command);
  const text = carriedTextBlanked(command, opts.isFile, messages);
  const settle = (cmd) => cmd.replace(GIT_LOCK_RM, "$1true").replace(/(^|\s)(?:""|'')(?=\s|$)/g, "$1_");
  const scanned = settle(text);
  const braceLimitBlock = () =>
    blocked(
      `Blocked by pi-dockerized security policy: brace expansion exceeds the analysis budget: ${command}`,
      "backstop/analysis-limit",
    );
  if (braceOverflowed(scanned)) return braceLimitBlock();
  const symlinkProblem = resolvedShellPathProblem(scanned, opts);
  if (symlinkProblem) {
    return blocked(
      `Blocked by pi-dockerized security policy: ${symlinkProblem.reason}: ${command}`,
      symlinkProblem.rule,
    );
  }
  if (opts.secretDenyPaths?.length) {
    const denied = denyPathInCommand(scanned, {
      cwd: opts.cwd,
      home: opts.home,
      denyPaths: opts.secretDenyPaths,
      homeAliases: SITE.agentHomeAliases,
    });
    if (denied) {
      return blocked(
        `Blocked by pi-dockerized security policy: ${denied} is in a configured deny path (secret.deny_paths)`,
        "backstop/secret-deny-path",
      );
    }
  }
  const live = globForm(scanned);
  // A glob that could expand to a secret's name, unless its command only
  // lists or tests names (`ls -la .env*`, `eslint src/cred*`).
  const dotglob = DOTGLOB.test(live);
  for (const segment of segments(live)) {
    if (globSafeSegment(segment)) continue;
    const glob = globTargetsSecret(segment.text, dotglob);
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
  if (depth >= MAX_NESTED_DEPTH) {
    const more = nestedCommands(scanned);
    if (more.length > 0) {
      return blocked(
        `Blocked by pi-dockerized security policy: nested commands are too deep to judge safely: ${command.slice(0, 200)}`,
        "backstop/too-long",
      );
    }
  }
  if (depth < MAX_NESTED_DEPTH) {
    // Plain variables replaced by their values (`f=.en; cat "${f}v"`), and
    // the command lines a shell parses again (`sh -c`, `echo '…' | sh`).
    // Expansions of unset names as the shell resolves them (`.e${X}nv`).
    const assigned = assignedForm(scanned);
    const expanded = expansionForms(assigned ?? scanned);
    // Names written after a `cd` are that directory's (`cd ~/.config/autostart
    // && echo x > a.desktop`).
    const moved = cdResolvedForm(scanned);
    const payloads = nestedCommands(scanned);
    const fresh = payloads.truncated
      ? undefined
      : freshForms([...(assigned ? [assigned] : []), ...expanded, ...(moved ? [moved] : []), ...payloads], depth + 1, nest);
    if (fresh === undefined) {
      return blocked(
        `Blocked by pi-dockerized security policy: too many nested commands to judge in bounded time: ${command.slice(0, 200)}`,
        "backstop/too-long",
      );
    }
    if (
      fresh.length > 0 &&
      opts.budget &&
      (!opts.budget.charge("nestedForms", fresh.length) ||
        !opts.budget.charge("nestedText", fresh.reduce((sum, form) => sum + form.length, 0)))
    ) {
      return analysisLimitBlock(opts.budget);
    }
    for (const nested of fresh) {
      const hit = scanShellBackstops(nested, opts, depth + 1, nest);
      if (hit) return hit.evidence ? hit : { ...hit, evidence: { segment: nested } };
    }
  }
  // Rules about running a program judge the literal form (quoted phrases and
  // here-doc bodies gone) unless the command parses text again as code.
  const literal = literalForm(scanned);
  const disk = diskDestroy(literal);
  if (disk) return blocked(`Blocked by pi-dockerized security policy: ${disk}`, "backstop/disk-destroy");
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
  // yq's `load("file")` family reads the file its expression names: that
  // quoted text is code too.
  // A command the line redefines (`alias git='bash -c'`, `cat(){ bash; }`)
  // may run its quoted arguments as code.
  const redefined = REDEFINES_COMMAND.test(scanned);
  const reparsed = REPARSER.test(literal) || EXPRESSION_LOADER.test(scanned) || redefined;
  // ANSI-C quoting (`$'\x2eenv'`, `cat$'\t'.env`) has no ordinary use around
  // a file name: a dotenv file named in any form of such a command counts.
  // Only a live `$'` starts one, not the end of a quoted regex (`'^x$'`).
  const ansiC = hasAnsiC(scanned);
  const everyForm = reparsed || ansiC;
  // The text parsed again is a shell's (`sh -c`, `ssh host`, `xargs`), not
  // another language's (`node -e`, `awk`).
  const shellText = SHELL_REPARSER.test(literal) || ansiC || redefined;
  const forms = shellVariants(scanned);
  if (forms.some((form) => braceOverflowed(form))) return braceLimitBlock();
  for (const form of forms) {
    const sed = sedVerdict(form);
    if (sed) {
      return blocked(
        `Blocked by pi-dockerized security policy: ${sed.reason}: ${command}`,
        sed.rule,
      );
    }
  }
  // A protected path written by any writer the guard reads (`sort -o`, `gcc
  // -o`, `git clone`, after a `cd` too): the literal form, or every form where
  // text is parsed again.
  for (const form of reparsed ? forms : [literal]) {
    const written = protectedWrite(form, reparsed ? form : scanned) ?? protectedWrite(normalizePathWords(form));
    if (written) return blocked(protectedReason(written, command), written.rule);
  }
  for (const form of forms) {
    const diskForm = diskDestroy(form);
    if (diskForm) return blocked(`Blocked by pi-dockerized security policy: ${diskForm}`, "backstop/disk-destroy");
    const agentDir = namesAgentDir(form, reparsed ? form : literal);
    if (agentDir) return blocked(agentDirReason(agentDir, command), "backstop/agent-dir");
    const loaded = agentDirWrite(form) ?? agentDirWrite(normalizePathWords(form));
    if (loaded) {
      return blocked(
        `Blocked by pi-dockerized security policy: later sessions load ${loaded}; the shell does not write it: ${command}`,
        "backstop/agent-dir",
      );
    }
    const guard = guardWrite(form) ?? guardWrite(normalizePathWords(form));
    if (guard) {
      return blocked(
        `Blocked by pi-dockerized security policy: ${guard} belongs to an installed guard; the session does not change it: ${command}`,
        "backstop/guard-install",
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
    if (npmrcOutsideProject(form, opts.cwd)) return refuse("backstop/npmrc");
    if (forkBomb(form)) return refuse("backstop/fork-bomb");
    // A bare env/printenv dump (a verb rule: literal form unless something
    // reparses the command), excused only when a grep narrows it to a name
    // prefix (`env | grep -i '^PI_'`).
    if (reparsed && envDump(form)) return refuse("backstop/env-dump");
    for (const pattern of DENY_BASH) {
      if (!reparsed && VERB_RULES.has(pattern)) continue;
      if (!pattern.test(form)) continue;
      // A writer's name before a protected path, where every command naming
      // it only reads it (`sed -n 1p .git/HEAD`, `cp ~/.bashrc /tmp/pi/`).
      if (!reparsed && writeRuleExcused(pattern, form)) continue;
      return refuse(ruleId(pattern));
    }
    // Where text is parsed again as code, naming a dotenv file anywhere counts.
    if (everyForm && DENY_SECRET_PATH.some((pattern) => pattern.test(form))) {
      return refuse("backstop/secret-path");
    }
    // The `*.env` spelling: a word of a shell's text, a string of another
    // language's code (`config.env` unquoted is a property there).
    if (everyForm && (shellText ? form.split(/\s+/).some(envFileWord) : ENV_FILE_QUOTED.test(form))) {
      return refuse("backstop/secret-path");
    }
  }
  // A path inside a quoted phrase (`cat "my project/.env"`) is dropped from
  // the literal form: such words are judged from the other forms.
  const phrasePath = (word) => word.includes("/") && !literal.includes(word);
  // One variable named like a credential, printed (`echo $GITHUB_TOKEN`).
  if (secretVarPrint(scanned)) return refuse("backstop/env-dump");
  // A client asked to print the credential it stores (`gh auth token`).
  // (The literal form drops a here-string's text: it is read as what `echo`
  // would print, `cat <<< "$(gh auth token)"`.)
  const printer =
    credentialPrint(literal) ??
    credentialPrint(scanned) ??
    credentialPrint(command) ??
    scanned.split("<<<").slice(1).map((text) => credentialPrint(literalForm(`echo ${text}`))).find(Boolean);
  if (printer) {
    return blocked(
      `Blocked by pi-dockerized security policy: ${printer} would print a stored credential into the session; use it in place (as "$(...)" in the command that needs it, or piped into --password-stdin): ${command}`,
      "backstop/credential-print",
    );
  }
  if (!reparsed) {
    // With its search patterns: `env | grep '^PI_'` is excused by what it keeps.
    if (envDump(text === messages ? literal : literalForm(settle(messages)))) return refuse("backstop/env-dump");
    for (const [rule, pattern] of VERB_RULES) {
      if (pattern.test(literal)) return refuse(ruleId(rule));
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
  // The `*.env` spelling as a word of the command itself, whatever the
  // program does with its quoted text (`awk '{print}' prod.env`).
  const envFiles = segments(literal).filter((segment) => words(segment.text).some(envFileWord));
  if (envFiles.some((segment) => dotenvRead(segment, isDotenv))) return refuse("backstop/secret-path");
  // Key files, key-like names and `credentials` after a command that prints
  // or copies them. A shell reparser runs its quoted text as commands, so
  // every form is read as shell words; elsewhere the literal form is, plus
  // phrase paths and, in another language's code, quoted key-file names.
  const leak = SHELL_REPARSER.test(literal)
    ? forms.some((form) => secretNameLeak(form))
    : secretNameLeak(literal) ||
      forms.some((form) => secretNameLeak(form, phrasePath)) ||
      (reparsed && forms.some(quotedKeyFile));
  if (leak) return refuse("backstop/key-material");
  // Commands hidden inside awk programs, xargs/parallel and interpreter
  // inline code: judged like a typed command, bounded by the call's budget.
  // A truncated derived result (an extractor hit its cap) fails closed on its
  // own: a budget that could not record the overrun must not let it through.
  const derived = deriveCommands(scanned, { budget: opts.budget, wrappers: opts.transparentWrappers });
  if (opts.budget?.exceeded || derived.truncated === true) return analysisLimitBlock(opts.budget);
  if (opts.collected) for (const derivedCommand of derived.commands) opts.collected.add(derivedCommand);
  if (opts.dynamic) {
    for (const entry of derived.dynamic) {
      if (!opts.dynamic.some((seen) => seen.kind === entry.kind && seen.reason === entry.reason)) opts.dynamic.push(entry);
    }
  }
  if (depth < MAX_NESTED_DEPTH) {
    for (const derivedCommand of derived.commands) {
      const hit = scanShellBackstops(derivedCommand, opts, depth + 1, nest);
      if (opts.budget?.exceeded) return analysisLimitBlock(opts.budget);
      if (hit) return hit.evidence ? hit : { ...hit, evidence: { segment: derivedCommand } };
    }
  }
  return undefined;
}

/**
 * The backstops for a value an unknown tool neither runs nor carries as a
 * command (a search query, a prompt, a term name): only what names a
 * protected target (TARGET_RULES, `.env`, the agent dir) and, for one
 * path-like word, the read deny-list. A program name in prose runs nothing.
 */
// Keys whose value is a file name (`path`, `file_path`, `sourceFile`), not
// ones that only end in those letters (`profile`).
const PATH_VALUE_KEY =
  /^(?:(?:\w*_)?(?:path|paths|file|files|filename|dir|directory|source|src|target|dest|destination)|[a-z]\w*(?:Path|File|Dir|FileName)s?)$/;
function scanTargets(value, key = "", cwd) {
  // Prose (three words or more: a search query, a question, a prompt) names
  // a target only with a path: "how to load .env in vite" and "rotate the
  // credentials" say a word, "read ~/.pi/agent/auth.json" names a file.
  const parts = value.trim().split(/\s+/);
  const subjects = parts.length >= 3 ? parts.filter((part) => /\/|^~/.test(part)) : [value];
  for (const form of subjects.flatMap((subject) => shellVariants(subject))) {
    if (AGENT_DIR_RE.test(form) || AGENT_DIR_RE.test(normalizePathWords(form))) {
      return blocked(agentDirReason("named", value), "backstop/agent-dir");
    }
    if (npmrcOutsideProject(form, cwd)) {
      return blocked(`Blocked by pi-dockerized security policy: ${value}`, "backstop/npmrc");
    }
    for (const pattern of TARGET_RULES) {
      if (pattern.test(form)) {
        return blocked(`Blocked by pi-dockerized security policy: ${value}`, ruleId(pattern));
      }
    }
    for (const pattern of DENY_SECRET_PATH) {
      if (pattern.test(form)) {
        return blocked(`Blocked by pi-dockerized security policy: ${value}`, "backstop/secret-path");
      }
    }
  }
  // One word that reads like a path: the read deny-list (key files, *.pem,
  // ~/.ssh, ...). An all-caps identifier (`API_KEY`) is a name, not a file,
  // and so is a JSONPath (`$.data.key`). A bare word (`prod_key`, a file id
  // that ends in "key") names a file only under a key that takes one.
  const word = value.trim();
  const pathLike = /[/~]/.test(word) || /\.[\w-]+$/.test(word) || /^\./.test(word) || PATH_VALUE_KEY.test(key);
  if (
    pathLike &&
    !/\s/.test(word) &&
    !/^[A-Z0-9_]+$/.test(word) &&
    !/^\$[.[]/.test(word) &&
    (DENY_READ.test(word) || secretNamed(word))
  ) {
    return blocked(`Blocked by pi-dockerized security policy: refusing to read ${word}`, "backstop/read");
  }
  return undefined;
}

// The words a brace expansion makes (`a{b,c}d` gives `abd`, `acd`), nested
// groups included, bounded; none when there is no group.
const MAX_BRACE_WORDS = 64;
function braceAlternatives(value) {
  if (!value.includes("{") || value.length > 4096) return [];
  let words = [value];
  for (let round = 0; round < 8; round++) {
    let changed = false;
    const next = [];
    for (const word of words) {
      const match = /\{([^{}]*,[^{}]*)\}/.exec(word);
      if (!match) {
        next.push(word);
        continue;
      }
      changed = true;
      for (const part of match[1].split(",")) {
        next.push(word.slice(0, match.index) + part + word.slice(match.index + match[0].length));
      }
    }
    words = next.slice(0, MAX_BRACE_WORDS);
    if (!changed) break;
  }
  return words.filter((word) => word !== value);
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
    const targets = collectStrings(rest);
    // No path given: find searches the working directory, as grep does.
    return targets.length > 0 ? targets : ["."];
  }
  if (tool !== "grep") return collectStrings(obj);
  const { pattern, ...rest } = obj;
  // A glob's alternatives each name files (`{src/*.ts,.env}` reads `.env`).
  const targets = collectStrings(rest).flatMap((value) => [value, ...braceAlternatives(value)]);
  // Only a pattern: Pi's grep searches the working directory, judged as `.`
  // (the pattern `process.env` names no file). Anything else unknown is
  // judged whole (fail closed).
  if (targets.length > 0) return targets;
  return typeof pattern === "string" && Object.keys(rest).length === 0 ? ["."] : collectStrings(obj);
}

// The agent dir and its unlisted entries (see AGENT_DIR_RE); `~` as the tool
// would expand it. A search (grep, find) is refused from a root that walks
// what the session has no business listing (broadSearchRoot).
function agentDirTarget(path, tool, cwd) {
  const expanded = path.replace(/^~(?=\/|$)/, AGENT_HOME);
  for (const candidate of [expanded, tryRealpath(expanded)]) {
    if (!candidate || !candidate.startsWith("/")) continue;
    const p = normalizeLexical(candidate);
    if (p === AGENT_DIR || p === `${AGENT_HOME}/.pi`) return true;
    if (p.startsWith(`${AGENT_DIR}/`)) {
      const entry = p.slice(AGENT_DIR.length + 1).split("/")[0];
      if (!AGENT_SAFE_ENTRIES.includes(entry)) return true;
    }
    if ((tool === "grep" || tool === "find") && broadSearchRoot(p, cwd)) return true;
  }
  return false;
}

// Search roots a grep or find walks too much from: the root, the kernel's and
// the runtime's trees (/proc holds every process's environment), each home
// and its ancestors, a directory right below a home (`~/Documents`) and
// anything inside a hidden one (`~/.local/share`, `~/.config/x`): the agent
// dir, the key stores and other programs' tokens live there. The project and
// the agent dir's readable entries (skills, sessions) are not.
function broadSearchRoot(p, cwd) {
  if (p === "/") return true;
  // One regular file is no walk (`~/.config/nvim/init.lua`, `/proc/meminfo`);
  // its name is still judged by DENY_READ. A link may lead to a directory.
  try {
    if (lstatSync(p).isFile()) return false;
  } catch {
    // missing: judged by its name below
  }
  if (/^\/(?:proc|sys|dev)(?:\/|$)|^\/run(?:\/(?:host|user)(?:\/.*)?)?$|^\/var\/run(?:\/|$)/.test(p)) return true;
  if (cwd && withinRoots(p, [cwd])) return false;
  if (p.startsWith(`${AGENT_DIR}/`)) return false;
  for (const home of AGENT_HOMES) {
    if (p === home || home.startsWith(`${p}/`)) return true;
    if (!p.startsWith(`${home}/`)) continue;
    const rest = p.slice(home.length + 1);
    if (rest.startsWith(".") || rest.includes("/.") || !rest.includes("/")) return true;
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

// A toolbox links a few files of /etc to the host's (`/etc/hosts` ->
// `/run/host/etc/hosts`, resolv.conf, host.conf), and the launcher binds
// exactly those back: read by their /etc name they are no way into /run/host.
// Returns the resolved path unless it is such a link.
const hostEtcLink = (path, real) => {
  const name = /^\/etc\/([\w.-]+)$/.exec(path)?.[1];
  return name !== undefined && real === `/run/host/etc/${name}` ? undefined : real;
};

function scanReadTargets(strings, tool, cwd, denyPaths = []) {
  for (const written of strings) {
    if (typeof written !== "string" || written === "") continue;
    const landed = piToolPath(written, cwd);
    if (denyPaths.length > 0) {
      const realLanded = tryRealpath(landed);
      for (const candidate of [written, landed, realLanded]) {
        if (typeof candidate !== "string" || candidate === "") continue;
        const denied = pathInDeny(candidate, { cwd, home: SITE.agentHome, denyPaths });
        if (denied) {
          return blocked(
            `Blocked by pi-dockerized security policy: ${candidate} is in a configured deny path (secret.deny_paths)`,
            "backstop/secret-deny-path",
          );
        }
      }
    }
    // The name-based checks judge the path as written and as Pi reads it,
    // still relative (`.env/` is `.env`): the project's own directory name
    // is never judged as a file. With cwd `/` there is no project directory
    // name to protect: relative paths resolve at the root and are judged by
    // where they land (`run/host/etc/passwd`).
    const named = [...new Set([written, piToolPath(written), ...(cwd === "/" ? [landed] : [])])].filter(Boolean);
    if (agentDirTarget(landed, tool, cwd)) {
      return blocked(
        `Blocked by pi-dockerized security policy: refusing to read ${written}`,
        "backstop/read",
      );
    }
    for (const path of named) {
      const real = hostEtcLink(path, tryRealpath(path.startsWith("/") ? path : landed) ?? tryRealpath(path));
      // `ls` lists names: only the key stores themselves are refused there
      // (`ls ~/.ssh`), not a project directory named like a secret
      // (`ls src/credentials`), which `ls` in the shell may list too.
      const denied = tool === "ls" ? DENY_LIST : DENY_READ;
      const namedSecret = (p) => tool !== "ls" && secretNamed(p);
      if (
        denied.test(path) ||
        (real && denied.test(real)) ||
        namedSecret(path) ||
        (real && namedSecret(real)) ||
        foreignNpmrc(path, real, cwd) ||
        agentDirTarget(path, tool, cwd)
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

// Writes stay inside the project (or scratch dir) and never touch git
// metadata. Both the literal path and where it really lands (symlinks
// followed, dangling ones included) are checked. A leading `~` is refused:
// the guard cannot know whether the tool expands it.
function scanWriteTargets(strings, roots, base, denyPaths = []) {
  // Each path as written and where Pi's write/edit tools put it (`@.git/x`,
  // `file:///…/%2egit/config`, `@~/.bashrc`).
  const paths = strings.flatMap((path) =>
    typeof path === "string" && path !== "" ? [...new Set([path, piToolPath(path, base)])] : [],
  );
  for (const path of paths) {
    if (path === "") continue;
    if (denyPaths.length > 0) {
      const denied = pathInDeny(path, { cwd: base, home: SITE.agentHome, denyPaths });
      if (denied) {
        return blocked(
          `Blocked by pi-dockerized security policy: ${path} is in a configured deny path (secret.deny_paths)`,
          "backstop/secret-deny-path",
        );
      }
    }
    if (!path.startsWith("/") && base === undefined) {
      return blocked(
        `Blocked by pi-dockerized security policy: relative write path with no usable project directory (use an absolute path): ${path}`,
        "backstop/write-confinement",
      );
    }
    // `~/.pi/agent/memory/x.md` is judged where it lands (the next path).
    if (path.startsWith("~") && withinRoots(normalizeLexical(piToolPath(path, base)), AGENT_DATA_DIRS)) continue;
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
    if (denyPaths.length > 0) {
      for (const candidate of [absolute, target]) {
        const denied = pathInDeny(candidate, { cwd: base, home: SITE.agentHome, denyPaths });
        if (denied) {
          return blocked(
            `Blocked by pi-dockerized security policy: ${candidate} is in a configured deny path (secret.deny_paths)`,
            "backstop/secret-deny-path",
          );
        }
      }
    }
    const candidates = [absolute, target];
    if (candidates.some((c) => PROTECTED_WRITE_RE.test(c))) {
      return blocked(
        `Blocked by pi-dockerized security policy: git metadata runs on the host: ${path}`,
        "backstop/protected-write",
      );
    }
    if (candidates.some((c) => !withinAliasedRoots(c, roots))) {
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


/**
 * What `setting.allowed_tools` says about a call: `{ block }` when a Composio
 * batch leaves its listed action slugs (refused in every mode), else
 * `{ approved }`: listed, and inside its scope when it has one. Under the
 * strict policy an approved tool is not asked about; a listed tool outside
 * its scope is asked about like an unlisted one.
 */
function toolApproval(tool, input, strings, allowedTools) {
  const scope = allowedScope(allowedTools, tool);
  if (scope === null) return { approved: false };
  if (scope === "*") return { approved: true };
  const actionScope = composioActionScopeMatches(tool, input, scope);
  if (actionScope === false) {
    return {
      block: blocked(
        `Blocked by pi-dockerized security policy: tool "${tool}" is outside its configured scope (setting.allowed_tools)`,
        "backstop/unknown-tool-scope",
      ),
    };
  }
  return { approved: actionScope === true || inScope(scope, strings) };
}

/** What is judged of a call, for the dialog and the audit log: never file content. */
export function auditInput(tool, input) {
  const obj = input ?? {};
  if (SHELL_TOOLS.has(tool) && typeof obj.command === "string") return obj.command;
  const model = typeof tool === "string" ? toolModel(tool) : undefined;
  if (model) {
    const fields = [...(model.paths ?? []), ...(model.urls ?? [])];
    return fields.map((field) => obj[field]).filter((value) => typeof value === "string").join(" ");
  }
  return inputStrings(tool, obj)
    .filter((value) => typeof value === "string")
    .join(" ");
}

const OTHER_URL = /^(?!file:)[A-Za-z][A-Za-z0-9+.-]*:\/\//i;

// A remote URL names no local file: `https://host/certs/ca.pem` is somebody's
// public file. Only the address counts (the metadata service).
function scanUrl(value) {
  for (const form of shellVariants(value)) {
    if (METADATA_RULES.some((pattern) => pattern.test(form))) {
      return blocked(`Blocked by pi-dockerized security policy: ${value}`, "backstop/metadata");
    }
  }
  return undefined;
}

/**
 * The local paths a tool names that is no file tool of Pi (tools.mjs,
 * localPathsBounded): a secret is refused, git metadata and a path outside the
 * project that exists here (it, or its directory other than `/`) are asked
 * about. `strings` are the paths as written.
 */
function scanToolPaths(tool, strings, base, roots, exists, strict = false, unknown = false, denyPaths = []) {
  if (strings.length > MAX_TOOL_PATHS) {
    return blocked(
      `Blocked by pi-dockerized security policy: tool "${tool}" names more than ${MAX_TOOL_PATHS} local paths in one call; split it`,
      "backstop/too-many-paths",
    );
  }
  const expanded = strings.map((path) => path.replace(/^(?:\$HOME|\$\{HOME\})(?=\/|$)/, "~"));
  if (denyPaths.length > 0) {
    for (const value of expanded) {
      const denied = pathInDeny(value, { cwd: base, home: SITE.agentHome, denyPaths });
      if (denied) {
        return blocked(
          `Blocked by pi-dockerized security policy: ${value} is in a configured deny path (secret.deny_paths)`,
          "backstop/secret-deny-path",
        );
      }
    }
  }
  const secret = scanReadTargets(expanded, "read", base, denyPaths);
  if (secret) return secret;
  // Whether such a tool reads or writes cannot be told: a start-up file, an
  // autostart entry or a guard is refused as the file tools refuse it.
  const persistent = expanded.find((path) => persistencePath(path) || persistencePath(piToolPath(path, base)));
  if (persistent) {
    return blocked(
      `Blocked by pi-dockerized security policy: the tool ${tool} is given ${persistent}, which runs at the next login or session`,
      "backstop/tool-persistence",
    );
  }
  for (const written of expanded) {
    const landed = piToolPath(written, base);
    if (!landed.startsWith("/")) continue; // no project directory to resolve against
    const real = tryRealpath(landed) ?? landed;
    if ([landed, real].some((path) => PROTECTED_WRITE_RE.test(path))) {
      return {
        ask: true,
        rule: "ask/tool-git-metadata",
        intent: intentForRule("ask/tool-git-metadata"),
        reason: `the tool ${tool} is given git metadata, which runs on the host (${written})`,
      };
    }
    // What later sessions load from the project, given to a tool this policy
    // does not model (it may write it): asked about as the write tool asks
    // (refused under strict).
    const projectPi =
      unknown && base && withinAliasedRoots(landed, [base])
        ? writeQuestion(canonicalHomeAlias(landed), canonicalHomeAlias(base))
        : undefined;
    if (projectPi) return question({ ...projectPi, reason: `the tool ${tool} is given ${written}: ${projectPi.reason}` }, strict);
    if ([landed, real].every((path) => withinAliasedRoots(path, roots))) continue;
    const parent = landed.slice(0, landed.lastIndexOf("/")) || "/";
    // Under a home a path is a file whether it exists yet or not (a tool may
    // create it); elsewhere only one that exists here is asked about.
    const homed = AGENT_HOMES.some((home) => landed.startsWith(`${home}/`)) || /^(?:~|\$HOME|\$\{HOME\})\//.test(written);
    if (homed || exists(landed) || (parent !== "/" && exists(parent))) {
      return {
        ask: true,
        rule: "ask/tool-path-outside",
        intent: intentForRule("ask/tool-path-outside"),
        reason: `the tool ${tool} is given a path outside the project (${written})`,
      };
    }
  }
  return undefined;
}

// A question, as the mode in force answers it: refused under strict when the
// entry says so, else asked.
const question = (found, strict) =>
  found.refuse || (strict && found.strict === "deny")
    ? blocked(
        found.refuse
          ? `Blocked by pi-dockerized security policy: ${found.reason}`
          : `Blocked by pi-dockerized security policy: ${found.reason} (refused in strict mode)`,
        found.rule,
      )
    : { ask: true, reason: found.reason, rule: found.rule, intent: intentForRule(found.rule) };

// The blanket question of the strict policy. `review` is the vendored rule
// that flagged the call, if any; `sessionKey` lets the user answer for the
// rest of the session (never for the shell).
const strictAsk = (what, review, sessionKey) => ({
  ask: true,
  blanket: true,
  rule: review ? `review/${review.id}` : "strict/ask",
  intent: intentForRule(review ? `review/${review.id}` : "strict/ask"),
  reason: review
    ? `the strict policy asks about ${what}; it is flagged by pi-policy/${review.id} (${review.reason})`
    : `the strict policy asks about ${what}`,
  ...(sessionKey ? { sessionKey } : {}),
});

/** A tool modelled in tools.mjs: only its paths and URLs are judged. */
export function evaluateModelled({ tool, model, obj, base, roots, strict, approved, exists, secretDenyPaths = [], disabledRules = [] }) {
  const disabled = disabledRules instanceof Set ? disabledRules : new Set(Array.isArray(disabledRules) ? disabledRules : []);
  const over = collectStrings(obj).find((value) => value.length > MAX_PAYLOAD_LENGTH);
  if (over !== undefined) {
    return blocked(
      `Blocked by pi-dockerized security policy: text value too long (${over.length} > ${MAX_PAYLOAD_LENGTH} chars); split it and send it in parts`,
      "backstop/payload-too-long",
    );
  }
  const local = localPathsBounded(obj, model.paths ?? []);
  if (local.truncated) {
    return blocked(
      `Blocked by pi-dockerized security policy: tool "${tool}" input is nested too deeply or too large to check its paths; split it`,
      "backstop/too-many-paths",
    );
  }
  const paths = local.paths;
  for (const field of model.urls ?? []) {
    const fieldValue = obj[field];
    let values;
    if (typeof fieldValue === "string") {
      values = [fieldValue.trim()];
    } else if (fieldValue === undefined || fieldValue === null) {
      values = [""];
    } else {
      // A structured URL field (`{url: ["…"]}`, `{url: {href: "…"}}`) is
      // flattened and judged like a string; a shape with no usable string is
      // refused rather than waved through.
      values = collectStrings(fieldValue)
        .map((value) => value.trim())
        .filter((value) => value !== "");
      if (values.length === 0) {
        return blocked(
          `Blocked by pi-dockerized security policy: the url field "${field}" of tool "${tool}" has no string value to check`,
          "backstop/metadata",
        );
      }
    }
    for (const value of values) {
      if (value === "") continue;
      if (value.length > MAX_EVAL_LENGTH) {
        return blocked(
          `Blocked by pi-dockerized security policy: input too long to evaluate safely (> ${MAX_EVAL_LENGTH} chars in one value)`,
          "backstop/too-long",
        );
      }
      if (OTHER_URL.test(value)) {
        const hit = scanUrl(value);
        if (hit) return hit;
      } else {
        paths.push(value); // `file://…` or a bare path: a local file
      }
    }
  }
  const hit = scanToolPaths(tool, paths, base, roots, exists, strict, false, secretDenyPaths);
  // `rule.off`: a question the configuration disabled is not asked here
  // either (evaluateToolCall passes only disablable ids, and none in strict).
  if (hit && !disabled.has(hit.rule)) return hit;
  if (strict && model.kind === "network" && !approved) {
    return strictAsk(`the network tool ${tool}`, undefined, `tool:${tool}`);
  }
  return undefined;
}

const GUARD_STATE_ROOTS = [".config/pi-guard", ".cache/pi-guard", ".local/share/pi-guard", ".local/state/pi-guard"];

function normalizeConfiguredPaths(paths, deny) {
  if (!Array.isArray(paths) || paths.length === 0) return [];
  const home = normalizeLexical(SITE.agentHome);
  const homes = homeRoots();
  const out = [];
  for (const raw of paths) {
    // `guard-env.cleanPath` refuses `/`, control bytes, a home or an ancestor
    // of one both as written and where symlinks lead (the launcher's own
    // validator, reused).
    const p = cleanPath(raw, homes);
    if (p === undefined) continue;
    if (!deny) {
      const stateRoots = GUARD_STATE_ROOTS.map((rel) => normalizeLexical(`${home}/${rel}`));
      const reachesState = (variant) =>
        stateRoots.some((root) => variant === root || variant.startsWith(`${root}/`) || root.startsWith(`${variant}/`));
      if ([p, realOrLexical(p)].some(reachesState)) continue;
    }
    out.push(p);
  }
  return out;
}

function normalizeWrappers(list) {
  if (!Array.isArray(list)) return [];
  return [...new Set(
    list.filter(
      (name) => typeof name === "string" && WRAPPER_NAME.test(name) && !RESERVED_WRAPPERS.has(name.toLowerCase()),
    ),
  )];
}

function commandToolFor(tool, commandTools) {
  if (!Array.isArray(commandTools) || typeof tool !== "string" || KNOWN_TOOLS.has(tool) || toolModel(tool)) return undefined;
  for (const entry of commandTools) {
    let name;
    let cwdField = "";
    if (typeof entry === "string") {
      const at = entry.indexOf(":");
      name = at >= 0 ? entry.slice(0, at) : entry;
      cwdField = at >= 0 ? entry.slice(at + 1) : "";
    } else if (entry && typeof entry === "object") {
      name = entry.name;
      cwdField = typeof entry.cwdField === "string" ? entry.cwdField : "";
    }
    if (name !== tool || /[\s\x00-\x1f\x7f]/.test(name)) continue;
    if (cwdField && !/^[A-Za-z_][A-Za-z0-9_-]{0,63}$/.test(cwdField)) return { name: tool };
    return { name: tool, cwdField: cwdField || undefined };
  }
  return undefined;
}

/**
 * Evaluate one Pi tool call against the security policy.
 * Returns `{ block: true, reason, rule }` to block, `{ ask: true, reason,
 * rule }` for an action the user must confirm (destructive.mjs,
 * questions.mjs, the local-path rules; `blanket: true` and an optional
 * `sessionKey` mark the blanket question of the strict policy), or
 * `undefined` to allow.
 * Pure but for the file system lookups of the path rules (`exists`): the
 * caller supplies the compiled rule sets and the working directory.
 * `unknownTools` decides what happens to tools this policy does not model
 * (MCP tools, other extensions): "scan" runs the vendored patterns over the
 * values that may run, "ask" also asks about every such call unless
 * `allowedTools` approves it (see allowedScope: `name` approves the tool,
 * `name:scope+scope` its URL/path values inside the scopes, and
 * `name:tool=SLUG+tool=SLUG` restricts Composio multi-execute calls to listed
 * action slugs in every mode). Unknown tools always get the shell backstops
 * over every value that may run: an MCP or package tool may well run commands.
 * @param {{
 *   tool: string, input: unknown, cwd: string,
 *   unsafePatterns: any[], injectionPatterns: any[], allowPatterns: any[],
 *   reviewPatterns?: any[], unknownTools?: "scan" | "ask",
 *   allowedTools?: Iterable<string>, gitHardening?: boolean,
 *   destructive?: "ask" | "block", strict?: boolean,
 *   exists?: (path: string) => boolean,
 *   trace?: any[], budget?: object,
 *   destructiveAllowPaths?: string[], secretDenyPaths?: string[],
 *   disabledRules?: string[], transparentWrappers?: string[],
 *   commandTools?: Array<string | {{ name: string, cwdField?: string }}>,
 * }} args
 */
function evaluateToolCallRaw({
  tool,
  input,
  cwd,
  unsafePatterns,
  injectionPatterns,
  allowPatterns,
  // Strict: every vendored rule, shown as the reason of the question when
  // nothing refuses the call (reviewRules).
  reviewPatterns = [],
  unknownTools = "scan",
  allowedTools = [],
  // setting.git_hardening: destructive git commands are refused. On unless
  // the wrapper says otherwise (fail closed). Off, they are destructive
  // actions like the others: asked, or refused in strict.
  gitHardening = true,
  // See modeOptions.
  destructive = "ask",
  strict = false,
  exists = existsSync,
  // Optional trace sink for `pi-guarded --explain`: an array to push steps
  // into. When omitted nothing is recorded.
  trace,
  // Optional per-call analysis budget (budget.mjs); defaults to a fresh one.
  budget: budgetOption,
  // Launcher configuration (config keys / PI_DOCKERIZED_* environment).
  destructiveAllowPaths = [],
  secretDenyPaths = [],
  disabledRules = [],
  transparentWrappers = [],
  commandTools = [],
}) {
  const budget = budgetOption ?? createBudget();
  const traced = (step, result, extra = {}) => {
    if (Array.isArray(trace)) {
      const entry = {
        step,
        verdict: !result ? "allow" : result.block ? "deny" : result.ask ? "ask" : "allow",
        ...(extra && Object.keys(extra).length > 0 ? extra : {}),
      };
      if (result?.rule) entry.rule = result.rule;
      if (result?.reason) entry.reason = result.reason;
      if (result?.intent) entry.intent = result.intent;
      if (result?.evidence) entry.evidence = result.evidence;
      trace.push(entry);
    }
    return result;
  };
  if (Array.isArray(trace)) {
    trace.push({
      step: "options",
      verdict: "info",
      detail: {
        tool,
        cwd: typeof cwd === "string" ? cwd : "",
        strict,
        unknownTools,
        destructive,
        gitHardening: gitHardening !== false,
        allowedTools: [...allowedTools],
      },
    });
  }
  const obj = input ?? {};
  // A tool is called by its name: anything else cannot be told apart.
  if (typeof tool !== "string" || tool === "") {
    return traced(
      "tool name",
      blocked("Blocked by pi-dockerized security policy: a tool call without a tool name", "backstop/tool-name"),
    );
  }
  const allowPaths = normalizeConfiguredPaths(destructiveAllowPaths, false);
  const denyPaths = normalizeConfiguredPaths(secretDenyPaths, true);
  const disabled = new Set(Array.isArray(disabledRules) ? disabledRules : []);
  const wrappers = normalizeWrappers(transparentWrappers);

  // Writable roots: the session working directory plus the scratch dir. Never
  // treat "/" as a writable root (a session whose directory is "/" must not
  // become a global write allow), but still resolve and judge paths against
  // it: relative reads and relative writes in `/` are judged, and `/` only
  // remains excluded from the write roots.
  const projectDir =
    typeof cwd === "string" && cwd.startsWith("/") ? normalizeLexical(cwd) : undefined;
  const base = projectDir;
  const writeBase = projectDir === "/" ? undefined : projectDir;
  const roots = [
    ...new Set(
      [writeBase, ...EXTRA_WRITE_ROOTS]
        .filter((r) => typeof r === "string")
        .flatMap((r) => {
          const variants = homeAliasVariants(r);
          return variants.length > 0 ? variants : [r];
        }),
    ),
  ];

  // A declared command tool: its `command` field is judged as a shell command,
  // with an optional working-directory field when it is inside the project or
  // the scratch roots.
  let declaredCommand = false;
  let commandCwd;
  let cwdProblem;
  const declaredTool = commandToolFor(tool, commandTools);
  if (declaredTool && typeof obj === "object" && typeof obj.command === "string" && obj.command.trim() !== "") {
    declaredCommand = true;
    if (declaredTool.cwdField) {
      const raw = obj[declaredTool.cwdField];
      if (raw !== undefined && raw !== null && (typeof raw !== "string" || /[\x00-\x1f\x7f]/.test(raw))) {
        // Present but malformed (a non-string, or a control byte): refused like
        // a working directory outside the project, never silently ignored.
        cwdProblem = typeof raw === "string" ? JSON.stringify(raw) : String(raw);
      } else if (typeof raw === "string" && raw.trim() !== "") {
        const candidate = normalizeLexical(raw.startsWith("/") ? raw : base ? `${base}/${raw}` : raw);
        const allowed = [writeBase, ...EXTRA_WRITE_ROOTS].filter((root) => typeof root === "string" && root !== "/");
        const resolved = resolveWriteTarget(candidate);
        const resolvedRoots = allowed.map((root) => resolveWriteTarget(root) ?? root);
        if (
          candidate.startsWith("/") &&
          candidate !== "/" &&
          withinRoots(candidate, allowed) &&
          resolved !== undefined &&
          resolved !== "/" &&
          resolvedRoots.some((root) => withinRoots(resolved, [root]))
        ) {
          commandCwd = resolved;
        } else {
          cwdProblem = raw;
        }
      }
    }
  }

  const model = typeof tool === "string" ? toolModel(tool) : undefined;
  if (model) {
    const approval = toolApproval(tool, obj, collectStrings(obj), allowedTools);
    if (approval.block) return traced("allowed_tools scope", approval.block);
    return traced(
      "modelled tool",
      evaluateModelled({ tool, model, obj, base, roots, strict, approved: approval.approved, exists, secretDenyPaths: denyPaths, disabledRules: disabled }),
      { detail: { kind: model.kind } },
    );
  }

  const rawStrings = inputStrings(tool, obj);
  const known = KNOWN_TOOLS.has(tool);
  // Shell-like: the shell tools and anything unknown (`Bash`, `run_command`).
  const shellLike = SHELL_TOOLS.has(tool) || !known;

  const approval = toolApproval(tool, obj, rawStrings, allowedTools);
  if (approval.block) return traced("allowed_tools scope", approval.block);
  const approved = approval.approved;

  // Cap each value first: one huge field (e.g. edit oldText under an unknown
  // schema, where every string is evaluated) must not reach the quadratic
  // matchers. The joined total stays capped too, so many small values cannot
  // smuggle an unbounded scan either. Shell-like values are compacted first:
  // blank runs change no verdict but feed the quadratic matchers.
  // A here-document that only writes text to a file is judged like the
  // write tool: by where it writes, not by what the text says.
  const isShell = SHELL_TOOLS.has(tool) || declaredCommand;
  if (Array.isArray(trace)) {
    trace.push({ step: "tool kind", verdict: "info", detail: { known, shellLike, isShell } });
  }
  // Nothing larger than the largest payload is transformed at all.
  if (rawStrings.some((s) => typeof s === "string" && s.length > MAX_PAYLOAD_LENGTH)) {
    return traced(
      "size limits",
      blocked(
        `Blocked by pi-dockerized security policy: input too long to evaluate safely (> ${MAX_PAYLOAD_LENGTH} chars in one value)`,
        "backstop/too-long",
      ),
      { detail: "a value exceeds the payload cap" },
    );
  }
  const strings = shellLike
    ? rawStrings.map((s) => (typeof s === "string" ? compactBlanks(isShell ? dataHereDoc(s) : s) : s))
    : rawStrings;
  const joined = strings.join(" ");
  const tooLongValue = strings.find(
    (s) => typeof s === "string" && s.length > MAX_EVAL_LENGTH,
  );
  if (tooLongValue !== undefined) {
    return traced(
      "size limits",
      blocked(
        `Blocked by pi-dockerized security policy: input too long to evaluate safely (> ${MAX_EVAL_LENGTH} chars in one value); write file contents with the write tool`,
        "backstop/too-long",
      ),
      { detail: `a value exceeds ${MAX_EVAL_LENGTH} chars` },
    );
  }

  if (joined.length > MAX_EVAL_LENGTH) {
    return traced(
      "size limits",
      blocked(
        `Blocked by pi-dockerized security policy: input too long to evaluate safely (${joined.length} > ${MAX_EVAL_LENGTH} chars); write file contents with the write tool`,
        "backstop/too-long",
      ),
      { detail: `all values exceed ${MAX_EVAL_LENGTH} chars` },
    );
  }
  traced("size limits", undefined, { detail: "within caps" });

  // Data and payload values of an unknown tool are never scanned: bound them by
  // size instead, so a multi-megabyte image upload fits without reaching the
  // regex matchers.
  const execTool = !known && EXEC_TOOL_RE.test(tool);
  const toolValues = known ? [] : unknownToolValues(obj, execTool);
  if (!known) {
    const over = toolValues.find(
      ({ value, data, payload }) => (data || payload) && typeof value === "string" && value.length > MAX_PAYLOAD_LENGTH,
    );
    if (over) {
      return traced(
        "size limits",
        blocked(
          `Blocked by pi-dockerized security policy: ${over.payload ? "payload" : "text"} value too long (${over.value.length} > ${MAX_PAYLOAD_LENGTH} chars); split it and send it in parts`,
          "backstop/payload-too-long",
        ),
        { detail: "an unknown tool's data value exceeds the payload cap" },
      );
    }
  }

  // The vendored sets are command patterns: for an unknown tool only the
  // values that may run (a search query that says "sudo" or "nmap" runs
  // nothing).
  const shellBase = commandCwd ? normalizeLexical(commandCwd) : base;
  const shellOpts = {
    gitHardening: gitHardening !== false,
    budget,
    collected: new Set(),
    dynamic: [],
    transparentWrappers: wrappers,
    secretDenyPaths: denyPaths,
    cwd: shellBase,
    home: SITE.agentHome,
    // Whether a word of the command is a file of the project (yq's filter).
    // Without a project directory nothing can be told: it counts as one.
    isFile: (word) => {
      if (shellBase === undefined || word.includes("\0")) return true;
      try {
        return exists(normalizeLexical(word.startsWith("/") ? word : `${shellBase}/${word}`));
      } catch {
        return true;
      }
    },
  };
  // What a shell command only carries as text (a commit message, a search
  // pattern, what echo writes to a file) names no command for the vendored
  // sets either: `git commit -m "crontab -e is refused"` runs git.
  const vendoredStrings = known
    ? isShell
      ? strings.map((value) => (typeof value === "string" ? carriedTextBlanked(value, shellOpts.isFile) : value))
      : strings
    : toolValues.filter(({ exec }) => exec).map(({ value }) => compactBlanks(value));
  if ((TOOL_ACTIONS.has(tool) || !known) && unsafePatterns.length > 0) {
    const hit = traced(
      "vendored patterns",
      scanVendored({ shellLike, strings: fileToolStrings(tool, vendoredStrings), unsafePatterns, allowPatterns }),
      { detail: { rules: unsafePatterns.length } },
    );
    if (hit) return hit;
  } else {
    traced("vendored patterns", undefined, { detail: "not applied to this tool" });
  }

  const command =
    typeof obj.command === "string" ? compactBlanks(isShell ? dataHereDoc(obj.command) : obj.command) : joined;

  // Prompt-injection patterns only for free-text (shell) inputs. A quoted
  // phrase is data the command carries (`grep -rn "ignore previous
  // instructions" tests/`): only the literal form is matched.
  if (INJECTION_ACTIONS.has(tool) && injectionPatterns.length > 0) {
    const rest = allowRemainder(allowPatterns, command);
    if (rest.trim() !== "") {
      const rule = matchRule(injectionPatterns, literalForm(rest));
      if (rule) return traced("prompt-injection patterns", vendoredBlock(rule));
      traced("prompt-injection patterns", undefined);
    } else {
      traced("prompt-injection patterns", undefined, { detail: "allow rules cover the command" });
    }
  } else {
    traced("prompt-injection patterns", undefined, { detail: "not applied to this tool" });
  }

  // The strings of the call that may run in a shell (destructive.mjs).
  const commands = [];
  const shellRuns = SHELL_TOOLS.has(tool) || declaredCommand;
  if (shellRuns) {
    const hit = scanShellBackstops(command, shellOpts);
    if (hit) {
      const result = hit.evidence ? hit : { ...hit, evidence: { segment: command } };
      return traced("shell backstops", result);
    }
    traced("shell backstops", undefined);
    commands.push(command);
  }
  if (!SHELL_TOOLS.has(tool) && !known) {
    // Full shell backstops for what may run (a command-like key, or a tool
    // whose name says it executes); the target rules for everything else,
    // and only the address of a remote URL. A declared command tool's
    // `command` field was judged above; its other values still get this scan.
    const otherValues = declaredCommand
      ? toolValues.filter((entry) => !(entry.top && normalizeKey(entry.key) === "command"))
      : toolValues;
    let matched = false;
    for (const { value, exec, data, payload, key } of otherValues) {
      if (value === "" || data || payload) continue;
      const form = compactBlanks(value);
      const remote = !exec && !/\s/.test(form.trim()) && OTHER_URL.test(form.trim());
      const hit = exec ? scanShellBackstops(form, shellOpts) : remote ? scanUrl(form.trim()) : scanTargets(form, key, base);
      if (hit) {
        matched = true;
        const result = hit.evidence ? hit : { ...hit, evidence: { segment: form } };
        return traced(exec ? "shell backstops" : "target rules", result, { detail: { value: form.slice(0, 120) } });
      }
      if (exec) commands.push(form);
    }
    if (!matched) traced("shell backstops / target rules", undefined);
  }
  for (const derivedCommand of shellOpts.collected) {
    if (!commands.includes(derivedCommand)) commands.push(derivedCommand);
  }

  if (READ_TOOLS.has(tool)) {
    const hit = traced("read targets", scanReadTargets(readTargetStrings(tool, obj), tool, base, denyPaths));
    if (hit) return hit;
    // The grep tool's `glob` picks which files it reads (`rg --glob`).
    const glob = tool === "grep" && typeof obj === "object" ? globReadsSecret(obj.glob) : undefined;
    if (glob) {
      return traced(
        "grep glob",
        blocked(
          `Blocked by pi-dockerized security policy: the grep glob selects ${glob}: ${obj.glob}`,
          "backstop/secret-glob",
        ),
      );
    }
  }

  // The edit tool reads the file it changes (its old text must match, and
  // its result shows the lines around the change): a secret it may not read
  // it may not edit either (Claude Code's Read rules cover its Edit tool).
  if (tool === "edit" && typeof obj === "object" && obj !== null) {
    // Every path field the write tools use (path, file_path, filePath,
    // file, paths), not only `path`: an alias the write scan reads is a
    // target the edit tool can write too.
    const editPaths = PATH_KEYS.flatMap((key) => collectStrings(obj[key]));
    if (editPaths.length === 0 && typeof obj.path === "string") editPaths.push(obj.path);
    const hit = traced("read targets", scanReadTargets(editPaths, tool, base, denyPaths));
    if (hit) return hit;
  }

  if (WRITE_TOOLS.has(tool) && roots.length > 0) {
    const hit = traced("write targets", scanWriteTargets(strings, roots, base, denyPaths));
    if (hit) return hit;
  }

  // Nothing refuses the call so far. The first question wins; under strict
  // the entries marked for it are refusals.
  let ask;
  const raise = (verdict) => {
    if (!verdict) return undefined;
    if (verdict.rule && disabled.has(verdict.rule)) return undefined;
    if (verdict.block) return verdict;
    ask ??= verdict;
    return undefined;
  };

  // The local paths a tool that is no file tool of Pi names.
  if (!known) {
    const local = localPathsBounded(obj);
    const pathVerdict = local.truncated
      ? blocked(
          `Blocked by pi-dockerized security policy: tool "${tool}" input is nested too deeply or too large to check its paths; split it`,
          "backstop/too-many-paths",
        )
      : scanToolPaths(tool, local.paths, base, roots, exists, strict, true, denyPaths);
    traced("tool path rules", pathVerdict);
    const refusal = raise(pathVerdict);
    if (refusal) return refusal;
  }

  // A destructive action?
  let harm = destructiveAction({
    tool,
    input: obj,
    commands,
    known,
    cwd:
      typeof commandCwd === "string" && commandCwd !== "/"
        ? commandCwd
        : typeof cwd === "string" && cwd.startsWith("/") && cwd !== "/"
          ? cwd
          : undefined,
    gitHardening: shellOpts.gitHardening,
    budget,
    allowPaths,
    disabledRules: disabled,
  });
  if (!harm) {
    const dynamicDelete = shellOpts.dynamic.find((entry) => /^(?:xargs|parallel)-delete$/.test(entry.kind));
    if (dynamicDelete && !disabled.has("destructive/dynamic-delete")) {
      harm = { rule: "destructive/dynamic-delete", reason: dynamicDelete.reason };
    }
  }
  if (budget.exceeded) return traced("analysis budget", analysisLimitBlock(budget));
  if (harm) {
    if (destructive === "block") {
      return traced(
        "destructive actions",
        blocked(
          `Blocked by pi-dockerized security policy: ${harm.reason} (destructive actions are refused in strict mode)`,
          harm.rule,
        ),
      );
    }
    traced("destructive actions", { ask: true, reason: harm.reason, rule: harm.rule });
    ask ??= { ask: true, reason: harm.reason, rule: harm.rule, intent: intentForRule(harm.rule) };
  } else {
    traced("destructive actions", undefined);
  }

  // Strict refuses commands that will run something built at run time (the
  // strict fail-closed layer); balanced/off leave the recognized ones to the
  // checks above and the user.
  if (strict) {
    const dynamic = shellOpts.dynamic.find((entry) =>
      /^(?:awk-system|awk-pipe|awk-getline|awk-write|interpreter-exec|xargs-shell|parallel-shell)$/.test(entry.kind),
    );
    if (dynamic) {
      return traced(
        "strict dynamic exec",
        blocked(
          `Blocked by pi-dockerized security policy: ${dynamic.reason} (unverifiable execution is refused in strict mode)`,
          "strict/dynamic-exec",
        ),
      );
    }
    for (const text of commands) {
      const reason = dynamicExecReason(text);
      if (reason) {
        return traced(
          "strict dynamic exec",
          blocked(
            `Blocked by pi-dockerized security policy: ${reason} (unverifiable execution is refused in strict mode)`,
            "strict/dynamic-exec",
          ),
        );
      }
    }
  }

  // The other questions: a push, a rebase, a download run as code, what later
  // sessions load from the project; under strict, uploads of local data.
  let shellQuestionHit = false;
  for (const text of commands) {
    for (const found of shellQuestions(text, { uploads: strict, projectRoot: base })) {
      shellQuestionHit = true;
      if (found.rule && disabled.has(found.rule)) continue;
      const refusal = raise(traced("questions", question(found, strict)));
      if (refusal) return refusal;
    }
  }
  if (!shellQuestionHit) traced("questions", undefined, { detail: "no shell question" });
  if (WRITE_TOOLS.has(tool)) {
    let writeQuestionHit = false;
    for (const path of strings) {
      const found =
        typeof path === "string"
          ? writeQuestion(canonicalHomeAlias(piToolPath(path, base)), canonicalHomeAlias(base))
          : undefined;
      if (!found) continue;
      writeQuestionHit = true;
      const refusal = raise(traced("project write questions", question(found, strict)));
      if (refusal) return refusal;
    }
    if (!writeQuestionHit) traced("project write questions", undefined);
  }
  if (cwdProblem) {
    // Through `raise` like every other question: a rule.off question is not
    // asked, and the first question raised still wins.
    raise(
      traced("tool cwd", {
        ask: true,
        rule: "ask/tool-path-outside",
        intent: intentForRule("ask/tool-path-outside"),
        reason: `the tool ${tool} is given a working directory outside the project (${cwdProblem})`,
      }),
    );
  }
  if (ask) return ask;

  // The strict policy asks about everything else that acts.
  if (strict && !approved) {
    const reviewed = fileToolStrings(tool, strings);
    const review =
      reviewPatterns.length > 0 && reviewed.length > 0 ? reviewMatch(reviewPatterns, allowPatterns, shellLike, reviewed) : undefined;
    if (SHELL_TOOLS.has(tool) || declaredCommand) return traced("strict policy", strictAsk("every shell command", review));
    if (WRITE_TOOLS.has(tool)) {
      // The scratch directory is the session's own: no question.
      const inProject = strings.some(
        (path) =>
          typeof path === "string" &&
          base !== undefined &&
          base !== "/" &&
          withinAliasedRoots(piToolPath(path, base), [base]),
      );
      if (inProject || review) {
        return traced("strict policy", strictAsk("every write to the project", review, `tool:${tool}`));
      }
    } else if (!known && unknownTools === "ask") {
      return traced("strict policy", strictAsk(`the tool ${tool}, which it does not model`, review, `tool:${tool}`));
    } else if (review) {
      // A modelled tool that only reads is not asked about, unless a vendored
      // rule flags it (Pi's own read and search tools never are).
      return traced("strict policy", strictAsk(`this ${tool} call`, review));
    }
  }

  traced("verdict", undefined);
  return undefined;
}

/**
 * Evaluate one tool call with the launcher configuration applied. A disabled
 * rule is ignored only outside strict (and only when the catalog says it is
 * disablable); a custom rule.message replaces the reason body, keeping the
 * rule id, evidence and intent. Everything is read once at guard load.
 */
export function evaluateToolCall(options = {}) {
  const disabled = Array.isArray(options?.disabledRules)
    ? options.disabledRules.filter((id) => typeof id === "string" && isDisablable(id))
    : [];
  const active = options?.strict ? [] : disabled;
  const ruleMessages =
    options?.ruleMessages && typeof options.ruleMessages === "object" ? options.ruleMessages : {};
  let result = evaluateToolCallRaw({ ...options, disabledRules: active });
  if (result && typeof result.rule === "string" && Object.prototype.hasOwnProperty.call(ruleMessages, result.rule)) {
    const text = ruleMessages[result.rule];
    if (typeof text === "string" && text.trim() !== "") result = { ...result, reason: text.trim() };
  }
  return result;
}

// The vendored rule that flags a call under the strict policy (the reason
// shown with its question), over the same forms the refusing scan reads.
function reviewMatch(reviewPatterns, allowPatterns, shellLike, strings) {
  for (const written of strings) {
    if (typeof written !== "string" || written === "") continue;
    const value = allowRemainder(allowPatterns, written);
    if (value.trim() === "") continue;
    for (const form of shellLike ? shellVariants(value) : [compactBlanks(value)]) {
      const rule = matchRule(reviewPatterns, form);
      if (rule) return rule;
    }
  }
  return undefined;
}
