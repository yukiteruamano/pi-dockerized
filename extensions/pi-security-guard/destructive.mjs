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
export function targetKind(word, cwd, where = "project") {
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
  for (const word of operands(list, ci + 1)) {
    if (!recursive && !/(?:^|\/)\*$/.test(word)) continue; // `rm *` empties a directory
    const kind = targetKind(word, ctx.cwd, ctx.where);
    if (kind) return found("rm", `rm ${word} deletes ${KIND_TEXT[kind]}`);
  }
  return undefined;
}

// Tests that narrow a find to some files; `-type`, `-maxdepth` do not.
const FIND_NARROWING =
  /^-(?:i?name|i?path|i?wholename|i?regex|empty|newer\w*|[acm](?:time|min)|size|user|group|perm|links|inum|samefile|i?lname)$/;
const FIND_REMOVERS = new Set(["rm", "shred", "unlink", "rmdir"]);

function findVerdict(list, ci, ctx) {
  const rest = list.slice(ci + 1);
  const deletes =
    rest.includes("-delete") ||
    rest.some((word, i) => /^-(?:exec|execdir|ok|okdir)$/.test(word) && FIND_REMOVERS.has(baseName(rest[i + 1] ?? "")));
  if (!deletes) return undefined;
  const firstTest = rest.findIndex((word) => /^[-!(\x02]/.test(word));
  const roots = (firstTest < 0 ? rest : rest.slice(0, firstTest)).filter((word) => !/^-[HLPOD]/.test(word));
  const narrowed = rest.some((word) => FIND_NARROWING.test(word));
  for (const root of roots.length > 0 ? roots : ["."]) {
    // Files of one program's cache (`find ~/.cache/pip -type f -delete`):
    // nothing of the user's work. `~/.cache` itself is every program's.
    if (/^(?:~|\$HOME|\$\{HOME\})\/\.cache\/[\w.-]+(?:\/[\w.-]+)*\/?$/.test(root) && !/\/\.\.?(?:\/|$)/.test(root)) continue;
    const kind = targetKind(root, ctx.cwd, ctx.where);
    if (kind && (kind !== "project" || !narrowed)) {
      return found("find-delete", `find ${root} … deletes files across ${KIND_TEXT[kind]}`);
    }
  }
  return undefined;
}

// Pathspecs that mean "everything".
const ALL_PATHS = new Set([".", "./", ":/", "*", ":/*", "--all"]);

function gitVerdict(list) {
  const sub = gitSubcommand(list);
  if (!sub) return undefined;
  const rest = list.slice(list.indexOf(sub) + 1);
  const has = (...flags) => rest.some((word) => flags.includes(word));
  const all = rest.some((word) => ALL_PATHS.has(word));
  const say = (what) => found("git", `git ${what}`);
  switch (sub) {
    case "checkout":
      if (has("-f", "--force")) return say("checkout --force discards uncommitted changes");
      return all ? say("checkout of every path discards uncommitted changes") : undefined;
    case "restore": {
      const stagedOnly = has("--staged", "-S") && !has("--worktree", "-W");
      return all && !stagedOnly ? say("restore of every path discards uncommitted changes") : undefined;
    }
    case "stash":
      return rest[0] === "clear" ? say("stash clear drops every stash") : undefined;
    case "branch":
      return has("-D") || (has("-d", "--delete") && has("-f", "--force"))
        ? say("branch -D deletes a branch that may hold unmerged commits")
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
    case "rm":
      return all && flag(rest, "r", "--recursive") && !has("--cached")
        ? say("rm -r of every path deletes the tracked files")
        : undefined;
    default:
      return undefined;
  }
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
    for (const payload of freshForms(nestedCommands(command), depth + 1, nest) ?? []) {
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
}) {
  const ctx = { cwd, gitHardening, exists };
  for (const command of commands) {
    const hit = commandVerdict(command, ctx);
    if (hit) return hit;
  }
  if (tool === "write" && cwd) {
    const path = input?.path ?? input?.file_path ?? input?.filePath;
    if (typeof path === "string" && isDotenv(path) && !path.startsWith("~")) {
      const absolute = normalizeLexical(path.startsWith("/") ? path : `${cwd}/${path}`);
      if (exists(absolute)) return found("dotenv-overwrite", `this overwrites the existing ${path}`);
    }
  }
  if (!known) {
    const slugs = Array.isArray(input?.tools) ? input.tools.map((call) => call?.tool_slug) : [];
    const named = [tool, ...slugs].find((name) => typeof name === "string" && nameDeletes(name));
    if (named) return found("tool", `the tool ${named} deletes what it is given`);
  }
  return undefined;
}
