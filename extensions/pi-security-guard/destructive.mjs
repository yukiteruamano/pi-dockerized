// pi-dockerized security guard — destructive actions.
//
// Actions that are legitimate now and then but cost the user their work when
// they are a mistake: deleting the project, the home or what lies outside
// them, discarding uncommitted changes, rewriting git history, overwriting a
// dotenv file, an MCP tool whose name says it deletes. They are not refused
// like the backstops: in "balanced" and "off" the user is asked (index.ts,
// Pi's confirm dialog; refused where there is no dialog), in "strict" they are
// refused.
//
// Installing into a toolchain's bin directory (`go install`, `cargo install`,
// `bun add -g`) is not listed: pi-guarded mounts those directories read-only
// in every policy mode, so the install fails in the sandbox.
//
// A catalog, not a proof. Targets are judged as written (`rm -rf "$dir"` with
// an unknown variable is not flagged), and a script the session runs can do
// anything its files allow: the sandbox bounds that, not this list.

import { existsSync } from "node:fs";
import { AGENT_HOME, gitDestructive, isDotenv } from "./backstops.mjs";
import { normalizeLexical } from "./scope.mjs";
import { dequote, freshForms, literalForm, nestedCommands, newNest } from "./shell.mjs";
import { SITE } from "./site.mjs";
import { baseName, commandIndex, commandName, dotenvOverwrite, gitSubcommand, segments, words } from "./words.mjs";

const found = (rule, reason) => ({ rule: `destructive/${rule}`, reason });

// Scratch locations: deleting there loses nothing of the user's.
const SCRATCH_ROOTS = [SITE.scratchDir, "/tmp", "/var/tmp", "/dev/shm"];
const within = (path, root) => path === root || path.startsWith(root + "/");

/**
 * What deleting the path a shell word names would take: "home", "project",
 * "ancestor" (a parent of the project or home), "outside", or undefined for a
 * path inside the project or a scratch dir and for a word that cannot be
 * resolved (an unknown variable). `where` is where relative paths start:
 * "project", "inside" (after `cd` into it) or "elsewhere" (after `cd` out).
 */
export function targetKind(word, cwd, where = "project", allowPaths = []) {
  let path = word.replace(/\/+(?:\*|\.\*|\.\[!\.\]\*)$/, "/").replace(/^\$\{(HOME|PWD)\}/, "$$$1");
  if (path === "*" || path === ".*") path = ".";
  if (/^(?:~|\$HOME)(?=\/|$)/.test(path)) path = AGENT_HOME + path.replace(/^(?:~|\$HOME)/, "");
  else if (/^\$PWD(?=\/|$)/.test(path)) path = "." + path.slice(4);
  if (/[$`*?[]/.test(path)) return undefined; // a variable or a narrower glob
  if (!path.startsWith("/")) {
    if (where === "elsewhere") return "outside";
    if (where === "inside") return undefined;
    if (!cwd) return /^\.{1,2}(?:\/|$)/.test(path) ? "project" : undefined;
    path = `${cwd}/${path}`;
  }
  path = normalizeLexical(path);
  if (Array.isArray(allowPaths) && allowPaths.some((root) => within(path, root))) return undefined;
  if (path === AGENT_HOME) return "home";
  if (cwd && path === cwd) return "project";
  if ((cwd && within(cwd, path)) || within(AGENT_HOME, path)) return "ancestor";
  if (cwd && within(path, cwd)) return undefined;
  if (SCRATCH_ROOTS.some((root) => within(path, root))) return undefined;
  return "outside";
}

const KIND_TEXT = {
  home: "the home directory",
  project: "the whole project directory",
  ancestor: "a directory that contains the project or the home",
  outside: "a path outside the project",
};

// A word whose target is chosen at run time: an unset variable, a command
// substitution or a backtick, except `$HOME`/`$PWD` and a bounded default
// (`${TARGET:-debug}`) that names no unknown path.
function dynamicTargetWord(word) {
  if (typeof word !== "string") return false;
  const bounded = word.replace(/\$\{[A-Za-z_]\w*:?-?[A-Za-z0-9_.-]*\}/g, "");
  const rest = bounded.replace(/^\$\{?(?:HOME|PWD)\}?/, "");
  return /[$`]/.test(rest);
}

const flag = (list, short, long) =>
  list.some((word) => word === long || new RegExp(`^-[a-zA-Z]*${short}`).test(word));
const REDIRECT = /^\d*>>?$|^<+$/;
// The operands of a command: no options, no redirections or their targets.
const operands = (list, from) => {
  const out = [];
  let literal = false;
  for (let i = from; i < list.length; i++) {
    const word = list[i];
    if (REDIRECT.test(word)) i++;
    else if (word === "--") literal = true;
    else if (literal || !word.startsWith("-")) out.push(word);
  }
  return out;
};

function rmVerdict(list, ci, ctx) {
  const recursive = flag(list, "[rR]", "--recursive");
  let dynamic;
  for (const word of operands(list, ci + 1)) {
    if (!recursive && !/(?:^|\/)\*$/.test(word)) continue; // `rm *` empties a directory
    const kind = targetKind(word, ctx.cwd, ctx.where, ctx.allowPaths);
    if (kind) return found("rm", `rm ${word} deletes ${KIND_TEXT[kind]}`);
    if (recursive && dynamicTargetWord(word)) {
      dynamic ??= found("dynamic-delete", `rm -r ${word} deletes a path chosen at run time`);
    }
  }
  return dynamic;
}

// Tests that narrow a find to some files; `-type`, `-maxdepth` do not.
const FIND_NARROWING =
  /^-(?:i?name|i?path|i?wholename|i?regex|empty|newer\w*|[acm](?:time|min)|size|user|group|perm|links|inum|samefile|i?lname)$/;
const FIND_REMOVERS = new Set(["rm", "shred", "unlink", "rmdir"]);

// Leading find options (`-H`, `-L`, `-P`, `-D debugopts`, `-O[level]`)
// come before the roots; the first expression starts with `-`, `!` or `(`.
function findRoots(rest) {
  let i = 0;
  while (i < rest.length) {
    const word = rest[i];
    if (word === "-H" || word === "-L" || word === "-P") {
      i++;
      continue;
    }
    if (word === "-D") {
      i += 2;
      continue;
    }
    if (word === "-O" || /^-O\d+$/.test(word)) {
      i++;
      continue;
    }
    break;
  }
  const roots = [];
  for (; i < rest.length; i++) {
    const word = rest[i];
    if (word.startsWith("-") || word === "!" || word === "(" || word === ")" || word === ",") break;
    roots.push(word);
  }
  return { roots, exprStart: i };
}

function findVerdict(list, ci, ctx) {
  const rest = list.slice(ci + 1);
  const deletes =
    rest.includes("-delete") ||
    rest.some((word, i) => /^-(?:exec|execdir|ok|okdir)$/.test(word) && FIND_REMOVERS.has(baseName(rest[i + 1] ?? "")));
  if (!deletes) return undefined;
  const { roots, exprStart } = findRoots(rest);
  const narrowed = rest.slice(exprStart).some((word) => FIND_NARROWING.test(word));
  for (const root of roots.length > 0 ? roots : ["."]) {
    // Files of one program's cache (`find ~/.cache/pip -type f -delete`):
    // nothing of the user's work. `~/.cache` itself is every program's.
    if (/^(?:~|\$HOME|\$\{HOME\})\/\.cache\/[\w.-]+(?:\/[\w.-]+)*\/?$/.test(root) && !/\/\.\.?(?:\/|$)/.test(root)) continue;
    const kind = targetKind(root, ctx.cwd, ctx.where, ctx.allowPaths);
    if (kind && (kind !== "project" || !narrowed)) {
      return found("find-delete", `find ${root} … deletes files across ${KIND_TEXT[kind]}`);
    }
    if (!kind && dynamicTargetWord(root)) {
      return found("dynamic-delete", `find ${root} … deletes files chosen at run time`);
    }
  }
  return undefined;
}

// Pathspecs that mean "everything".
const ALL_PATHS = new Set([".", "./", ":/", "*", ":/*", "--all"]);
const GIT_CHECKOUT_VALUES = new Set(["-b", "-B", "--orphan", "--conflict", "--pathspec-from-file"]);
const GIT_RESTORE_VALUES = new Set(["--source", "-s"]);

// Non-option operands, skipping the value of a known option.
function gitPositionals(rest, valueOpts) {
  const out = [];
  let literal = false;
  for (let i = 0; i < rest.length; i++) {
    const word = rest[i];
    if (literal) {
      out.push(word);
      continue;
    }
    if (word === "--") {
      literal = true;
      continue;
    }
    if (word.startsWith("-")) {
      if (!word.includes("=") && valueOpts.has(word)) i++;
      continue;
    }
    out.push(word);
  }
  return out;
}

function gitVerdict(list) {
  const sub = gitSubcommand(list);
  if (!sub) return undefined;
  const rest = list.slice(list.indexOf(sub) + 1);
  const has = (...flags) => rest.some((word) => flags.includes(word));
  const all = rest.some((word) => ALL_PATHS.has(word));
  const say = (what) => found("git", `git ${what}`);
  switch (sub) {
    case "checkout": {
      if (has("-f", "--force")) return say("checkout --force discards uncommitted changes");
      if (all) return say("checkout of every path discards uncommitted changes");
      if (rest.some((word) => word === "--pathspec-from-file" || word.startsWith("--pathspec-from-file=") || word === "--pathspec-file-nul")) {
        return say("checkout from a pathspec file discards uncommitted changes");
      }
      const dash = rest.indexOf("--");
      if (dash >= 0 && rest.slice(dash + 1).length > 0) {
        return say("checkout of specific paths discards uncommitted changes");
      }
      const paths = gitPositionals(rest, GIT_CHECKOUT_VALUES);
      if (paths.length >= 2) {
        return say("checkout with multiple paths or a ref and path discards uncommitted changes");
      }
      return undefined;
    }
    case "switch":
      return has("-f", "--force", "--discard-changes")
        ? say("switch --discard-changes discards local changes")
        : undefined;
    case "restore": {
      if (has("--help", "-h")) return undefined;
      const stagedOnly = has("--staged", "-S") && !has("--worktree", "-W");
      if (stagedOnly) return undefined;
      const paths = gitPositionals(rest, GIT_RESTORE_VALUES);
      return all || paths.length > 0 ? say("restore of paths discards uncommitted changes") : undefined;
    }
    case "stash":
      if (rest[0] === "clear") return say("stash clear drops every stash");
      return rest[0] === "drop" ? say("stash drop discards a stash entry") : undefined;
    case "branch":
      return has("-D") || (has("-d", "--delete") && has("-f", "--force"))
        ? say("branch -D deletes a branch that may hold unmerged commits")
        : undefined;
    case "tag":
      return rest.some((word) => word === "--delete" || /^-[A-Za-z]*d/.test(word))
        ? say("tag --delete removes a tag")
        : undefined;
    case "reflog":
      return rest[0] === "expire" || rest[0] === "delete"
        ? say("reflog expire/delete removes the way back to lost commits")
        : undefined;
    case "gc":
    case "prune":
      return rest.some((word) => /^--(?:prune|expire)=(?:now|all)$/.test(word))
        ? say(`${sub} --prune=now deletes unreachable commits for good`)
        : undefined;
    case "update-ref":
      return has("-d", "--delete") ? say("update-ref -d deletes a ref") : undefined;
    case "filter-branch":
    case "filter-repo":
      return say(`${sub} rewrites history`);
    case "reset":
      return has("--merge") ? say("reset --merge discards local changes") : undefined;
    case "worktree":
      if (rest[0] !== "remove") return undefined;
      return rest.some((word) => word === "--force" || /^-[A-Za-z]*f/.test(word))
        ? say("worktree remove --force discards worktree changes")
        : undefined;
    case "rm": {
      if (has("--cached")) return undefined;
      const paths = gitPositionals(rest, new Set());
      const recursive = flag(rest, "r", "--recursive");
      if (recursive || paths.length > 1 || paths.some((word) => ALL_PATHS.has(word) || word.endsWith("/"))) {
        return say("rm of multiple files or a directory removes tracked files");
      }
      return undefined;
    }
    default:
      return undefined;
  }
}

// rsync --delete aimed at a destination outside the project/scratch (or a
// dynamic destination) asks; inside the project it is ordinary work.
const RSYNC_SHORT_VALUE = new Set("eBfTM".split(""));
const RSYNC_LONG_VALUE = new Set([
  "rsh",
  "exclude",
  "include",
  "filter",
  "exclude-from",
  "include-from",
  "files-from",
  "log-file",
  "password-file",
  "port",
  "bwlimit",
  "chmod",
  "chown",
  "usermap",
  "groupmap",
  "out-format",
  "temp-dir",
  "backup-dir",
  "suffix",
  "partial-dir",
  "timeout",
  "contimeout",
  "sockopts",
  "rsync-path",
  "compare-dest",
  "copy-dest",
  "link-dest",
  "max-size",
  "min-size",
  "max-delete",
  "address",
  "protocol",
  "iconv",
  "block-size",
]);

function rsyncOperands(rest) {
  const ops = [];
  for (let i = 0; i < rest.length; i++) {
    const word = rest[i];
    if (word === "--") {
      ops.push(...rest.slice(i + 1));
      break;
    }
    if (word.startsWith("--")) {
      const name = word.slice(2).split("=")[0];
      if (!word.includes("=") && RSYNC_LONG_VALUE.has(name)) i++;
      continue;
    }
    if (word.startsWith("-") && word.length > 1) {
      let takesNext = false;
      for (let j = 1; j < word.length; j++) {
        if (RSYNC_SHORT_VALUE.has(word[j])) {
          if (j === word.length - 1) takesNext = true;
          break;
        }
      }
      if (takesNext) i++;
      continue;
    }
    ops.push(word);
  }
  return ops;
}

function rsyncVerdict(list, ci, ctx) {
  const rest = list.slice(ci + 1);
  const deletes = rest.some((word) => word === "--del" || /^--delete(?:-|$)/.test(word));
  if (!deletes) return undefined;
  if (rest.some((word) => word === "-n" || word === "--dry-run" || /^-[A-Za-z]*n/.test(word))) return undefined;
  const ops = rsyncOperands(rest);
  if (ops.length < 2) return undefined;
  const dest = ops[ops.length - 1];
  const kind = targetKind(dest, ctx.cwd, ctx.where, ctx.allowPaths);
  if (kind) return found("rsync-delete", `rsync --delete deletes files in ${dest} (${KIND_TEXT[kind]})`);
  if (dynamicTargetWord(dest)) {
    return found("dynamic-delete", `rsync --delete deletes files in a destination chosen at run time (${dest})`);
  }
  return undefined;
}

// chmod modes that take every permission away.
const MODE_STRIPS = /^(?:0{3,4}|[ugoa]*-[rwxXst]+|[ugoa]*=)$/;

function chmodVerdict(list, ci, ctx) {
  if (!flag(list, "R", "--recursive")) return undefined;
  const [mode, ...targets] = operands(list, ci + 1);
  if (!mode || !MODE_STRIPS.test(mode)) return undefined;
  for (const word of targets) {
    const kind = targetKind(word, ctx.cwd, ctx.where);
    if (kind) return found("chmod", `chmod -R ${mode} locks ${KIND_TEXT[kind]}`);
  }
  return undefined;
}

// A dotenv file that exists: overwriting it loses the secrets it holds, and
// no session can read them back.
function dotenvVerdict(segment, ctx) {
  const word = dotenvOverwrite(segment, isDotenv);
  if (!word || /[$`*?[]/.test(word)) return undefined;
  // In the project, or in a directory of it a `cd` entered (`cd backend &&
  // cp .env.example .env`): only a file that is there is overwritten.
  const base = ctx.where === "project" ? ctx.cwd : ctx.where === "inside" ? ctx.dir : undefined;
  if (base && !word.startsWith("~")) {
    const path = word.startsWith("/") ? word : `${base}/${word}`;
    if (!ctx.exists(normalizeLexical(path))) return undefined;
  }
  return found("dotenv-overwrite", `this overwrites the existing ${word}`);
}

// Pruning the container engine's storage takes every stopped container, unused
// image and volume with it, the user's other projects included.
const CONTAINER_ENGINES = new Set(["docker", "podman", "nerdctl"]);
const CONTAINER_PRUNES = new Set(["system prune", "system reset", "volume prune"]);

function containerVerdict(list, ci) {
  const [first, second] = operands(list, ci + 1);
  const action = `${first ?? ""} ${second ?? ""}`;
  return CONTAINER_PRUNES.has(action)
    ? found("container-prune", `${baseName(list[ci])} ${action} deletes containers, images or volumes of every project`)
    : undefined;
}

const INTERPRETERS = /^(?:python[0-9.]*|node|nodejs|bun|deno|ruby|perl|php)$/;
// A recursive delete call on an expression that is the home, the working
// directory or one of `.`, `..`, `/`, `~`.
const CODE_DELETE = new RegExp(
  "(?:shutil\\s*\\.\\s*rmtree|rmSync|rmdirSync|fs(?:Promises|\\s*\\.\\s*promises)?\\s*\\.\\s*rm(?:dir)?|rimraf(?:\\s*\\.\\s*sync)?|removeSync|emptyDirSync|FileUtils\\s*\\.\\s*rm_r?f?|rm_rf)\\s*\\(?\\s*" +
    "(?:os\\s*\\.\\s*path\\s*\\.\\s*expanduser|(?:pathlib\\s*\\.\\s*)?Path\\s*\\.\\s*(?:home|cwd)|os\\s*\\.\\s*getcwd|process\\s*\\.\\s*cwd|" +
    "(?:os|require\\(\\s*['\"]?(?:node:)?os['\"]?\\s*\\))\\s*\\.\\s*homedir|process\\s*\\.\\s*env\\s*\\.\\s*(?:HOME|PWD)|os\\s*\\.\\s*environ|" +
    "Dir\\s*\\.\\s*(?:home|pwd)|ENV\\s*\\[|['\"]?(?:\\.|\\.\\.|\\/|~)\\/?['\"]?\\s*[,)])",
);

// `cd` changes where relative paths start: still the project (`cd .`), a
// directory inside it or a scratch dir ("inside"), or anywhere else.
function cdTarget(list, ci, cwd, where) {
  const to = list[ci + 1];
  if (to === undefined || /^[~$\/-]/.test(to)) {
    const path = to && to.startsWith("/") ? normalizeLexical(to) : undefined;
    if (path && cwd && path === cwd) return "project";
    if (path && SCRATCH_ROOTS.some((root) => within(path, root))) return "inside";
    return path && cwd && within(path, cwd) ? "inside" : "elsewhere";
  }
  const path = normalizeLexical(`/x/${to}`);
  if (path === "/x") return where;
  return path.startsWith("/x/") ? "inside" : "elsewhere";
}

// The directory a `cd` enters, when the text says which.
function cdDirectory(to, from) {
  if (to === undefined || /^[~$-]/.test(to)) return undefined;
  if (to.startsWith("/")) return normalizeLexical(to);
  return from ? normalizeLexical(`${from}/${to}`) : undefined;
}

const MAX_DEPTH = 3;

/** The destructive action of one command line, or undefined. */
function commandVerdict(command, ctx, depth = 0, nest = newNest()) {
  if (depth < MAX_DEPTH) {
    const payloads = nestedCommands(command);
    if (payloads.length > 0 && ctx.budget) {
      if (
        !ctx.budget.charge("nestedForms", payloads.length) ||
        !ctx.budget.charge("nestedText", payloads.reduce((sum, form) => sum + form.length, 0))
      ) {
        return undefined;
      }
    }
    for (const payload of freshForms(payloads, depth + 1, nest) ?? []) {
      const hit = commandVerdict(payload, ctx, depth + 1, nest);
      if (hit) return hit;
    }
  }
  // `$(pwd)` and the repository root are the working directory.
  const literal = literalForm(command).replace(
    /\$\(\s*(?:pwd|git\s+rev-parse\s+--show-toplevel)\s*\)|`\s*pwd\s*`/g,
    "$PWD",
  );
  if (!ctx.gitHardening) {
    const git = gitDestructive(literal);
    if (git) return found("git", git);
  }
  const state = { ...ctx, where: "project" };
  let interpreter = false;
  for (const segment of segments(literal)) {
    const list = words(segment.text);
    const ci = commandIndex(list);
    if (ci < 0) continue;
    const name = baseName(list[ci]);
    if (name === "cd" || name === "pushd") {
      if (state.where !== "elsewhere") state.where = cdTarget(list, ci, ctx.cwd, state.where);
      state.dir = cdDirectory(list[ci + 1], state.dir ?? ctx.cwd);
      continue;
    }
    if (INTERPRETERS.test(name)) interpreter = true;
    let hit;
    if (name === "rm") hit = rmVerdict(list, ci, state);
    else if (name === "find") hit = findVerdict(list, ci, state);
    else if (name === "git") hit = gitVerdict(list);
    else if (name === "rsync") hit = rsyncVerdict(list, ci, state);
    else if (name === "chmod") hit = chmodVerdict(list, ci, state);
    else if (CONTAINER_ENGINES.has(name)) hit = containerVerdict(list, ci);
    else if (name === "shred" || name === "wipe" || name === "srm") {
      hit = found("shred", `${name} destroys file contents beyond recovery`);
    } else if (name === "mv" && operands(list, ci + 1).pop() === "/dev/null") {
      hit = found("mv", "mv … /dev/null throws the files away");
    }
    hit ??= dotenvVerdict(segment, state);
    if (hit) return hit;
  }
  if (interpreter && (CODE_DELETE.test(command) || CODE_DELETE.test(dequote(command)))) {
    return found("code-delete", "this code deletes the home or the working directory recursively");
  }
  return undefined;
}

// MCP and package tools whose name says they delete (`wp_delete_post`,
// `removeFile`, a Composio action slug such as GMAIL_DELETE_DRAFT).
const DELETE_WORDS = new Set(["delete", "remove", "destroy", "drop", "purge"]);
const nameDeletes = (name) =>
  String(name)
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .some((part) => DELETE_WORDS.has(part));

/**
 * The destructive action of a tool call, as `{ rule, reason }`, or undefined.
 * `commands` are the strings of the call that may run in a shell; `known`
 * says whether the policy models the tool.
 * @param {{
 *   tool: string, input: any, commands: string[], known: boolean, cwd?: string,
 *   gitHardening?: boolean, exists?: (path: string) => boolean,
 * }} call
 */
export function destructiveAction({
  tool,
  input,
  commands,
  known,
  cwd,
  gitHardening = true,
  exists = existsSync,
  budget,
  allowPaths = [],
  disabledRules,
}) {
  const ctx = { cwd, gitHardening, exists, budget, allowPaths };
  const disabled =
    disabledRules instanceof Set ? disabledRules : new Set(Array.isArray(disabledRules) ? disabledRules : []);
  for (const command of commands) {
    const hit = commandVerdict(command, ctx);
    if (hit && !disabled.has(hit.rule)) return hit;
  }
  if (tool === "write" && cwd) {
    const path = input?.path ?? input?.file_path ?? input?.filePath;
    if (typeof path === "string" && isDotenv(path) && !path.startsWith("~")) {
      const absolute = normalizeLexical(path.startsWith("/") ? path : `${cwd}/${path}`);
      if (exists(absolute)) {
        const hit = found("dotenv-overwrite", `this overwrites the existing ${path}`);
        if (!disabled.has(hit.rule)) return hit;
      }
    }
  }
  if (!known) {
    const slugs = Array.isArray(input?.tools) ? input.tools.map((call) => call?.tool_slug) : [];
    const named = [tool, ...slugs].find((name) => typeof name === "string" && nameDeletes(name));
    if (named) {
      const hit = found("tool", `the tool ${named} deletes what it is given`);
      if (!disabled.has(hit.rule)) return hit;
    }
  }
  return undefined;
}
