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

import { existsSync, lstatSync, readlinkSync } from "node:fs";
import { AGENT_HOME, gitDestructive, isDotenv } from "./backstops.mjs";
import { normalizeLexical } from "./scope.mjs";
import { argumentForm, dequote, freshForms, literalForm, nestedCommands, newNest } from "./shell.mjs";
import { SITE } from "./site.mjs";
import { baseName, commandIndex, commandName, dotenvOverwrite, gitSubcommandIndex, segments, words } from "./words.mjs";

const found = (rule, reason) => ({ rule: `destructive/${rule}`, reason });

// Scratch locations: deleting there loses nothing of the user's.
const SCRATCH_ROOTS = [SITE.scratchDir, "/tmp/claude"];
const within = (path, root) =>
  root === "/" ? path.startsWith("/") : path === root || path.startsWith(root + "/");

const MAX_SYMLINK_HOPS = 40;
/**
 * Resolve symlinks and `.`/`..` in an absolute path the way the filesystem
 * would, without requiring the path to exist: existing components are
 * followed (symlinks included, with a hop bound), and once a component is
 * missing the rest is read lexically. Undefined when a link loop or an
 * unreadable/failed link cannot be resolved: callers fail closed.
 */
function resolveRealPath(input) {
  if (typeof input !== "string" || !input.startsWith("/")) return undefined;
  let parts = input.split("/").filter((part) => part !== "");
  const resolved = [];
  let hops = 0;
  let missing = false;
  let index = 0;
  while (index < parts.length) {
    const part = parts[index++];
    if (part === "" || part === ".") continue;
    if (part === "..") {
      if (resolved.length > 0) resolved.pop();
      missing = false;
      continue;
    }
    if (missing) {
      resolved.push(part);
      continue;
    }
    const candidate = `/${[...resolved, part].join("/")}`;
    let info;
    try {
      info = lstatSync(candidate);
    } catch (error) {
      if (error && (error.code === "ENOENT" || error.code === "ENOTDIR")) {
        missing = true;
        resolved.push(part);
        continue;
      }
      return undefined;
    }
    if (info.isSymbolicLink()) {
      hops++;
      if (hops > MAX_SYMLINK_HOPS) return undefined;
      let target;
      try {
        target = readlinkSync(candidate, "utf8");
      } catch {
        return undefined;
      }
      if (target === "") return undefined;
      const targetParts = target.split("/").filter((part) => part !== "");
      if (target.startsWith("/")) resolved.length = 0;
      parts = [...targetParts, ...parts.slice(index)];
      index = 0;
      continue;
    }
    resolved.push(part);
  }
  return resolved.length > 0 ? `/${resolved.join("/")}` : "/";
}

/**
 * What deleting the path a shell word names would take: "home", "project",
 * "ancestor" (a parent of the project or home), "outside", or undefined for a
 * path inside the project or a scratch dir and for a word that cannot be
 * resolved (an unknown variable). `where` is where relative paths start:
 * "project", "inside" (after `cd` into it) or "elsewhere" (after `cd` out);
 * `base` is the directory a relative path is resolved against when a `cd`
 * entered one.
 */
export function targetKind(
  word,
  cwd,
  where = "project",
  allowPaths = [],
  base,
  resolvePath = resolveRealPath,
) {
  let path = word
    .replace(/^\$\{(HOME|PWD)\}/, "$$$1")
    .replace(/\/+(?:\*|\.\*|\.\[!\.\]\*)\/?$/, "/");
  if (path === "*" || path === ".*") path = ".";
  if (/^~\+(?=\/|$)/.test(path)) {
    const here = base ?? cwd;
    if (!here || !here.startsWith("/")) return "outside";
    path = here + path.slice(2);
  } else if (/^~(?=\/|$)/.test(path)) {
    path = AGENT_HOME + path.slice(1);
  } else if (/^~/.test(path)) {
    return "outside"; // `~-`, `~user`: a directory this session does not know
  } else if (/^\$HOME(?=\/|$)/.test(path)) {
    path = AGENT_HOME + path.slice(5);
  } else if (/^\$PWD(?=\/|$)/.test(path)) {
    path = "." + path.slice(4);
  }
  if (/[$`*?[]/.test(path)) return undefined; // a variable or a narrower glob
  if (!path.startsWith("/")) {
    if (where === "elsewhere") return "outside";
    if (where === "inside" && base === undefined) return undefined;
    const from = base ?? cwd;
    if (!from) return where === "project" && /^\.{1,2}(?:\/|$)/.test(path) ? "project" : undefined;
    path = `${from}/${path}`;
  }
  const resolved = resolvePath(path);
  if (resolved === undefined) return "outside";
  if (Array.isArray(allowPaths)) {
    for (const root of allowPaths) {
      const realRoot = resolvePath(root) ?? root;
      if (realRoot && within(resolved, realRoot)) return undefined;
    }
  }
  const realHome = resolvePath(AGENT_HOME) ?? AGENT_HOME;
  if (resolved === realHome) return "home";
  const realCwd = cwd ? resolvePath(cwd) ?? cwd : undefined;
  if (realCwd && resolved === realCwd) return "project";
  if ((realCwd && within(realCwd, resolved)) || within(realHome, resolved)) return "ancestor";
  if (realCwd && within(resolved, realCwd)) return undefined;
  for (const root of SCRATCH_ROOTS) {
    const realRoot = resolvePath(root) ?? root;
    if (realRoot && within(resolved, realRoot)) return undefined;
  }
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

const flag = (list, short, long) => {
  const shortRe = new RegExp(`^-[a-zA-Z]*${short}`);
  const full = long?.startsWith("--") ? long.slice(2) : undefined;
  return list.some((word) => {
    if (shortRe.test(word)) return true;
    if (!full || !word.startsWith("--")) return false;
    const name = word.slice(2).split("=")[0];
    // GNU long options may be abbreviated to an unambiguous prefix.
    return name === full || (name.length >= 3 && full.startsWith(name));
  });
};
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
    const kind = targetKind(word, ctx.cwd, ctx.where, ctx.allowPaths, ctx.dir, ctx.resolvePath);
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
const FIND_PATTERN = /^-(?:i?name|i?path|i?wholename|i?regex|i?lname)$/;
const FIND_REGEX = /^-(?:i?regex)$/;
const TRIVIAL_FIND_GLOB = /^(?:(?:\.\/)?\*+(?:\/\*+)+|(?:\.\/|\/)?\*+)$/;
const FIND_REMOVERS = new Set(["rm", "shred", "unlink", "rmdir"]);

// A pattern that matches everything (`*`, `./*`, `.*` as a regex) narrows nothing.
function trivialFindPattern(pattern, regex) {
  if (typeof pattern !== "string" || pattern === "") return false;
  if (regex) {
    const bare = pattern.replace(/^\^/, "").replace(/\$$/, "");
    return bare === "" || /^(?:\.\*|\.\+)[?+]?$/.test(bare);
  }
  return TRIVIAL_FIND_GLOB.test(pattern);
}

function findExpressionNarrows(rest, exprStart) {
  for (let i = exprStart; i < rest.length; i++) {
    const word = rest[i];
    if (!FIND_NARROWING.test(word)) continue;
    if (FIND_PATTERN.test(word)) {
      const pattern = rest[i + 1];
      if (pattern === undefined) continue;
      i++;
      if (!trivialFindPattern(pattern, FIND_REGEX.test(word))) return true;
      continue;
    }
    return true;
  }
  return false;
}

// Leading find options (`-H`, `-L`, `-P`, `-D debugopts`, `-O[level]`)
// come before the roots; the first expression starts with `-`, `!` or `(`.
function findRoots(rest) {
  let i = 0;
  while (i < rest.length) {
    const word = rest[i];
    if (word === "--") {
      i++;
      continue;
    }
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
    if (word === "--") continue;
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
  const narrowed = findExpressionNarrows(rest, exprStart);
  for (const root of roots.length > 0 ? roots : ["."]) {
    // Files of one program's cache (`find ~/.cache/pip -type f -delete`):
    // nothing of the user's work. `~/.cache` itself is every program's.
    if (/^(?:~|\$HOME|\$\{HOME\})\/\.cache\/[\w.-]+(?:\/[\w.-]+)*\/?$/.test(root) && !/\/\.\.?(?:\/|$)/.test(root)) continue;
    const kind = targetKind(root, ctx.cwd, ctx.where, ctx.allowPaths, ctx.dir, ctx.resolvePath);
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
  const at = gitSubcommandIndex(list);
  if (at < 0) return undefined;
  const sub = list[at];
  const rest = list.slice(at + 1);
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
  const kind = targetKind(dest, ctx.cwd, ctx.where, ctx.allowPaths, ctx.dir, ctx.resolvePath);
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
    const kind = targetKind(word, ctx.cwd, ctx.where, ctx.allowPaths, ctx.dir, ctx.resolvePath);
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
const CONTAINER_PRUNES = new Set([
  "container prune",
  "image prune",
  "network prune",
  "volume prune",
  "builder prune",
  "system prune",
  "system reset",
  "resource prune",
]);
// Engine global options that take a separate value (`-H unix:///…`, `--context x`).
const CONTAINER_GLOBAL_VALUE = new Set([
  "-H", "--host", "-c", "--config", "--context", "-l", "--log-level", "--url",
  "--connection", "--config-path", "--namespace", "-n", "-G", "--group", "--identity",
  "--root", "--runroot", "--data-root", "--storage-driver", "--storage-opt", "--tmpdir",
  "--runtime", "--cgroup-manager", "--conmon", "--events-backend", "--events-logger",
  "--network-cmd-path", "--tlscacert", "--tlscert", "--tlskey", "--platform", "--address",
  "--cni-path", "--cni-netconfpath", "--cni-config-dir", "--cni-plugin-dir", "--default-mounts-file",
  "--hooks-dir", "--infra-command", "--infra-image", "--init-path", "--passwd", "--secret",
  "--service-timeout", "--syslog", "--modules", "--volumepath", "--cdi-spec-dirs", "--snapshotter",
]);

function containerOperands(list, from) {
  let i = from;
  while (i < list.length) {
    const word = list[i];
    if (word === "--") {
      i++;
      break;
    }
    if (!word.startsWith("-") || word === "-") break;
    const eq = word.indexOf("=");
    const name = eq >= 0 ? word.slice(0, eq) : word;
    i += eq < 0 && CONTAINER_GLOBAL_VALUE.has(name) ? 2 : 1;
  }
  return operands(list, i);
}

function containerVerdict(list, ci) {
  const [first, second] = containerOperands(list, ci + 1);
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

// `cd ~`, `cd ~+` and `cd "$PWD/src"`: expand what the shell would before
// judging the directory (relative to `here`, the directory in force).
function expandCdWord(word, here) {
  if (typeof word !== "string") return word;
  if (/^~\+(?=\/|$)/.test(word)) return here && here.startsWith("/") ? here + word.slice(2) : word;
  if (/^~(?=\/|$)/.test(word)) return AGENT_HOME + word.slice(1);
  if (/^(?:\$\{PWD\}|\$PWD)(?=\/|$)/.test(word)) {
    return here && here.startsWith("/") ? here + word.replace(/^(?:\$\{PWD\}|\$PWD)/, "") : word;
  }
  if (/^(?:\$\{HOME\}|\$HOME)(?=\/|$)/.test(word)) {
    return AGENT_HOME + word.replace(/^(?:\$\{HOME\}|\$HOME)/, "");
  }
  return word;
}

const MAX_DEPTH = 3;

/** The destructive action of one command line, or undefined. */
function commandVerdict(command, ctx, depth = 0, nest = newNest()) {
  const accept = (hit) => (hit && !ctx.disabled.has(hit.rule) ? hit : undefined);
  if (depth >= MAX_DEPTH) {
    const payloads = nestedCommands(command);
    if (payloads.length > 0) {
      return accept(found("rm", "nested shell commands are too deep to judge safely"));
    }
  }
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
  const cwdSub = /\$\(\s*(?:pwd|git\s+rev-parse\s+--show-toplevel)\s*\)|`\s*pwd\s*`/g;
  const literal = literalForm(command).replace(cwdSub, "$PWD");
  if (!ctx.gitHardening) {
    const git = gitDestructive(literal);
    const hit = git ? accept(found("git", git)) : undefined;
    if (hit) return hit;
  }
  const argument = argumentForm(command).replace(cwdSub, "$PWD");
  const state = { ...ctx, where: "project" };
  let interpreter = false;
  for (const segment of segments(argument)) {
    const list = words(segment.text);
    const ci = commandIndex(list);
    if (ci < 0) continue;
    const name = baseName(list[ci]);
    if (name === "cd" || name === "pushd") {
      const cdTo = expandCdWord(list[ci + 1], state.dir ?? ctx.cwd);
      if (cdTo !== list[ci + 1]) list[ci + 1] = cdTo;
      if (state.where !== "elsewhere") state.where = cdTarget(list, ci, ctx.cwd, state.where);
      state.dir = cdDirectory(list[ci + 1], state.dir ?? ctx.cwd);
      continue;
    }
    if (INTERPRETERS.test(name)) interpreter = true;
    const hits = [];
    if (name === "rm") hits.push(rmVerdict(list, ci, state));
    else if (name === "find") hits.push(findVerdict(list, ci, state));
    else if (name === "git") hits.push(gitVerdict(list));
    else if (name === "rsync") hits.push(rsyncVerdict(list, ci, state));
    else if (name === "chmod") hits.push(chmodVerdict(list, ci, state));
    else if (CONTAINER_ENGINES.has(name)) hits.push(containerVerdict(list, ci));
    else if (name === "shred" || name === "wipe" || name === "srm") {
      hits.push(found("shred", `${name} destroys file contents beyond recovery`));
    } else if (name === "mv" && operands(list, ci + 1).pop() === "/dev/null") {
      hits.push(found("mv", "mv … /dev/null throws the files away"));
    }
    hits.push(dotenvVerdict(segment, state));
    for (const hit of hits) {
      const active = accept(hit);
      if (active) return active;
    }
  }
  if (interpreter && (CODE_DELETE.test(command) || CODE_DELETE.test(dequote(command)))) {
    const hit = accept(found("code-delete", "this code deletes the home or the working directory recursively"));
    if (hit) return hit;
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
 *   resolvePath?: (path: string) => string | undefined,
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
  resolvePath = resolveRealPath,
}) {
  const disabled =
    disabledRules instanceof Set ? disabledRules : new Set(Array.isArray(disabledRules) ? disabledRules : []);
  const ctx = { cwd, gitHardening, exists, budget, allowPaths, disabled, resolvePath };
  for (const command of commands) {
    const hit = commandVerdict(command, ctx);
    if (hit) return hit;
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
