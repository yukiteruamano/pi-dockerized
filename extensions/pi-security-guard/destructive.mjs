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

import { existsSync, statSync } from "node:fs";
import { AGENT_HOME, gitCleanVerdict, gitDestructive, isDotenv } from "./backstops.mjs";
import { normalizeLexical, piToolPath, resolveWriteTarget } from "./scope.mjs";
import { argumentForm, freshForms, literalForm, nestedCommands, newNest } from "./shell.mjs";
import { SITE } from "./site.mjs";
import { INTERPRETER_NAME, MULTICALL, baseName, commandIndex, commandName, dotenvOverwrite, gitSubcommandIndex, runnerCommandIndex, segments, words } from "./words.mjs";

const found = (rule, reason) => ({ rule: `destructive/${rule}`, reason });

// Scratch locations: deleting there loses nothing of the user's.
const SCRATCH_ROOTS = [SITE.scratchDir, "/tmp/claude"];
const within = (path, root) =>
  root === "/" ? path.startsWith("/") : path === root || path.startsWith(root + "/");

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
  resolvePath = resolveWriteTarget,
) {
  let path = word.replace(/^\$\{(HOME|PWD)\}/, "$$$1");
  // Trailing glob components (`/**`, `dist/*`, `**/*`) and repeated slashes
  // name the directory whose contents they select.
  for (;;) {
    while (path.length > 1 && path.endsWith("/")) path = path.slice(0, -1);
    const match = /^(.*?)\/+(?:\*+|\.\*|\.\[!\.\]\*)$/.exec(path);
    if (!match) break;
    path = match[1] || "/";
  }
  if (path === "*" || path === ".*" || /^\*+$/.test(path)) path = ".";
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
  if (/[$`]/.test(path)) return undefined; // a variable or command substitution
  if (/[*?[]/.test(path)) {
    // A glob names files under the longest literal directory prefix before
    // its first wildcard component: judge that directory (`rm -rf ../projec?`
    // empties a parent, `h*` at the root empties the project).
    const absolute = path.startsWith("/");
    const parts = path.split("/").filter((part) => part !== "");
    const first = parts.findIndex((part) => /[*?[]/.test(part));
    const literal = first < 0 ? parts : parts.slice(0, first);
    if (absolute) path = `/${literal.join("/")}`;
    else path = literal.length > 0 ? literal.join("/") : ".";
  }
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
  const scratchRoots = SCRATCH_ROOTS.map((root) => resolvePath(root) ?? root).filter(Boolean);
  // Emptying the scratch directory itself loses nothing, even when a test
  // project happens to live under it.
  if (scratchRoots.some((root) => resolved === root)) return undefined;
  if ((realCwd && within(realCwd, resolved)) || within(realHome, resolved)) return "ancestor";
  if (realCwd && within(resolved, realCwd)) return undefined;
  if (scratchRoots.some((root) => within(resolved, root))) return undefined;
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
const FIND_ARG_NARROWING =
  /^-(?:i?name|i?path|i?wholename|i?regex|newer\w*|[acm](?:time|min)|size|user|group|perm|links|inum|samefile|i?lname)$/;
const FIND_ARG_NON_NARROWING = new Set([
  "-maxdepth",
  "-mindepth",
  "-type",
  "-xtype",
  "-fstype",
  "-printf",
  "-fprint",
  "-fprint0",
  "-fprintf",
  "-fls",
  "-regextype",
  "-used",
  "-context",
  "-files0-from",
]);
const FIND_PATTERN = /^-(?:i?name|i?path|i?wholename|i?regex|i?lname)$/;
const FIND_REGEX = /^-(?:i?regex)$/;
const TRIVIAL_FIND_GLOB = /^(?:(?:\.\/)?\*+(?:\/\*+)+|(?:\.\/|\/)?\*+)$/;
const FIND_REMOVERS = new Set(["rm", "shred", "unlink", "rmdir"]);

// The command a find `-exec` runs, past the wrappers words.mjs peels
// (`env X=1 rm`) and the multi-call binaries (`busybox rm`).
function execCommandName(rest, from) {
  let list = rest.slice(from);
  for (let depth = 0; depth < 8 && list.length > 0; depth++) {
    const ci = commandIndex(list);
    if (ci < 0) return "";
    const name = baseName(list[ci]);
    if (!MULTICALL.has(name)) return name;
    let next = ci + 1;
    while (next < list.length && list[next].startsWith("-")) next++;
    list = list.slice(next);
  }
  return "";
}

// A pattern that matches everything (`*`, `./*`, `.*` as a regex) narrows nothing.
function trivialFindPattern(pattern, regex) {
  if (typeof pattern !== "string" || pattern === "") return false;
  if (regex) {
    const bare = pattern.replace(/^\^/, "").replace(/\$$/, "");
    return bare === "" || /^(?:\.\*|\.\+)[?+]?$/.test(bare);
  }
  return TRIVIAL_FIND_GLOB.test(pattern);
}

// Parse a find expression with AND precedence (`-a`/implicit), OR (`-o`),
// negation and parentheses, and decide whether every delete action is
// guarded by a narrowing test before it in its own AND branch. A narrowing
// test after the action or on the other side of `-o` does not count.
function parseFindExpression(rest, start) {
  const pos = { i: start };
  const parseTerm = () => {
    const word = rest[pos.i];
    if (word === undefined) return { type: "empty" };
    if (word === "-delete") {
      pos.i++;
      return { type: "action", deletes: true };
    }
    if (/^-(?:exec|execdir|ok|okdir)$/.test(word)) {
      const name = execCommandName(rest, pos.i + 1);
      pos.i++;
      while (pos.i < rest.length && rest[pos.i] !== ";" && rest[pos.i] !== "\\;" && rest[pos.i] !== "+") pos.i++;
      if (pos.i < rest.length) pos.i++;
      return { type: "action", deletes: FIND_REMOVERS.has(name) };
    }
    pos.i++;
    if (FIND_NARROWING.test(word)) {
      let narrows = true;
      if (FIND_ARG_NARROWING.test(word) && pos.i < rest.length) {
        const pattern = rest[pos.i++];
        if (FIND_PATTERN.test(word)) narrows = !trivialFindPattern(pattern, FIND_REGEX.test(word));
      }
      return { type: "test", narrows };
    }
    if (FIND_ARG_NON_NARROWING.has(word) && pos.i < rest.length) pos.i++;
    return { type: "test", narrows: false };
  };
  const parseUnary = () => {
    const word = rest[pos.i];
    if (word === "!" || word === "-not") {
      pos.i++;
      return { type: "not", child: parseUnary() };
    }
    if (word === "(") {
      pos.i++;
      const node = parseOr();
      if (rest[pos.i] === ")") pos.i++;
      return node;
    }
    return parseTerm();
  };
  const parseAnd = () => {
    const terms = [];
    while (pos.i < rest.length) {
      const word = rest[pos.i];
      if (word === ")" || word === "-o" || word === "-or" || word === ",") break;
      if (word === "-a" || word === "-and") {
        pos.i++;
        continue;
      }
      const before = pos.i;
      terms.push(parseUnary());
      if (pos.i === before) pos.i++;
    }
    if (terms.length === 0) return { type: "empty" };
    return terms.length === 1 ? terms[0] : { type: "and", children: terms };
  };
  const parseOr = () => {
    const branches = [parseAnd()];
    while (pos.i < rest.length && (rest[pos.i] === "-o" || rest[pos.i] === "-or" || rest[pos.i] === ",")) {
      pos.i++;
      branches.push(parseAnd());
    }
    return branches.length === 1 ? branches[0] : { type: "or", children: branches };
  };
  return parseOr();
}

function evalFindNode(node) {
  switch (node.type) {
    case "test":
      return { hasDelete: false, safe: true, narrows: node.narrows };
    case "action":
      return { hasDelete: node.deletes, safe: !node.deletes, narrows: false };
    case "not": {
      const child = evalFindNode(node.child);
      return { hasDelete: child.hasDelete, safe: child.safe, narrows: false };
    }
    case "or": {
      let hasDelete = false;
      let safe = true;
      let narrows = node.children.length > 0;
      for (const child of node.children) {
        const result = evalFindNode(child);
        hasDelete = hasDelete || result.hasDelete;
        if (result.hasDelete && !result.safe) safe = false;
        if (!result.narrows) narrows = false;
      }
      return { hasDelete, safe, narrows };
    }
    case "and": {
      let hasDelete = false;
      let safe = true;
      let narrowed = false;
      let narrowsAny = false;
      for (const child of node.children) {
        const result = evalFindNode(child);
        if (result.hasDelete) {
          hasDelete = true;
          if (!result.safe && !narrowed) safe = false;
        }
        if (result.narrows) {
          narrowed = true;
          narrowsAny = true;
        }
      }
      return { hasDelete, safe, narrows: narrowsAny };
    }
    default:
      return { hasDelete: false, safe: true, narrows: false };
  }
}

function findExpressionNarrows(rest, exprStart) {
  const result = evalFindNode(parseFindExpression(rest, exprStart));
  return result.hasDelete && result.safe;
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
    rest.some(
      (word, i) =>
        /^-(?:exec|execdir|ok|okdir)$/.test(word) && FIND_REMOVERS.has(execCommandName(rest, i + 1)),
    );
  if (!deletes) return undefined;
  const { roots, exprStart } = findRoots(rest);
  const narrowed = findExpressionNarrows(rest, exprStart);
  for (const root of roots.length > 0 ? roots : ["."]) {
    // Files of one program's cache (`find ~/.cache/pip -type f -delete`):
    // nothing of the user's work. `~/.cache` itself is every program's, and
    // a symlink out of the cache (`find -L ~/.cache/pip/evil -delete`) must
    // resolve inside that program's cache to be exempt.
    const cache = /^(?:~|\$HOME|\$\{HOME\})\/\.cache\/([\w.-]+)(?:\/[\w.-]+)*\/?$/.exec(root);
    if (cache && !/\/\.\.?(?:\/|$)/.test(root)) {
      const expanded = root.replace(/^(?:~|\$\{HOME\}|\$HOME)/, AGENT_HOME);
      const resolved = ctx.resolvePath(expanded);
      const realHome = ctx.resolvePath(AGENT_HOME) ?? AGENT_HOME;
      const cacheBase = ctx.resolvePath(`${AGENT_HOME}/.cache`);
      const cacheRoot = ctx.resolvePath(`${AGENT_HOME}/.cache/${cache[1]}`);
      if (
        resolved !== undefined &&
        cacheBase !== undefined &&
        cacheRoot !== undefined &&
        within(cacheBase, realHome) &&
        cacheBase !== realHome &&
        within(cacheRoot, cacheBase) &&
        within(resolved, cacheRoot)
      ) {
        continue;
      }
    }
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

// A clustered short option (`-df`, `-qf`): true when one of `letters` is an
// option in the cluster. A letter in `valueOpts` takes the rest of the word
// as its value (`-bfeat` names the branch `feat`, not force).
function gitShort(list, letters, valueOpts = "") {
  return list.some((word) => {
    if (!/^-[A-Za-z]/.test(word)) return false;
    for (const ch of word.slice(1)) {
      if (letters.includes(ch)) return true;
      if (valueOpts.includes(ch)) return false;
    }
    return false;
  });
}

// A git long option or an unambiguous abbreviation of it (`--for` for
// `--force`, `--del` for `--delete`), optionally with `=value`.
const gitLongOption = (list, full) => {
  const target = full.slice(2);
  return list.some((word) => {
    if (!word.startsWith("--")) return false;
    const name = word.slice(2).split("=")[0];
    if (name === target) return true;
    return name.length >= 3 && target.startsWith(name);
  });
};

// Inline `-c alias.name=value` definitions before the git subcommand.
function gitInlineAliases(list, ci, at) {
  const aliases = new Map();
  for (let i = ci + 1; i < at; i++) {
    let value;
    if (list[i] === "-c") {
      value = list[i + 1];
      i++;
    } else if (list[i].startsWith("-c") && list[i].length > 2) {
      value = list[i].slice(2);
    } else {
      continue;
    }
    if (typeof value !== "string") continue;
    const match = /^alias\.([^=]+)=(.*)$/s.exec(value);
    if (match) aliases.set(match[1], match[2]);
  }
  return aliases;
}

// Split an alias value into git arguments, honoring simple quoting.
function splitGitAlias(value) {
  const out = [];
  let current = "";
  let quote = "";
  for (let i = 0; i < value.length; i++) {
    const ch = value[i];
    if (quote) {
      if (ch === quote) quote = "";
      else if (ch === "\\" && quote === '"' && i + 1 < value.length) current += value[++i];
      else current += ch;
    } else if (ch === "'" || ch === '"') {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (current !== "") {
        out.push(current);
        current = "";
      }
    } else if (ch === "\\" && i + 1 < value.length) {
      current += value[++i];
    } else {
      current += ch;
    }
  }
  if (current !== "") out.push(current);
  return out;
}

function gitVerdict(list, depth = 0, inheritedAliases = new Map(), seen = new Set()) {
  const at = gitSubcommandIndex(list);
  if (at < 0) return undefined;
  const sub = list[at];
  const rest = list.slice(at + 1);
  const ci = commandIndex(list);
  const aliases = new Map(inheritedAliases);
  if (ci >= 0 && baseName(list[ci]) === "git") {
    for (const [name, value] of gitInlineAliases(list, ci, at)) aliases.set(name, value);
  }
  if (aliases.has(sub) && depth < 8 && !seen.has(sub)) {
    const value = aliases.get(sub).trim();
    if (value.startsWith("!")) return undefined; // shell alias: backstop/git-config denies it
    const words = splitGitAlias(value);
    if (words.length === 0) return undefined;
    const nextSeen = new Set(seen);
    nextSeen.add(sub);
    const expanded = ["git", ...words, ...rest];
    const hit = gitVerdict(expanded, depth + 1, aliases, nextSeen);
    if (hit) return hit;
    // Actions gitDestructive knows (clean/reset --hard/push rewrite) are
    // caught for literal commands elsewhere; an alias hides them.
    const reason = gitDestructive(expanded.join(" "));
    return reason ? found("git", reason) : undefined;
  }
  const has = (...flags) => rest.some((word) => flags.includes(word));
  const all = rest.some((word) => ALL_PATHS.has(word));
  const say = (what) => found("git", `git ${what}`);
  const pathspecFromFile = rest.some(
    (word) => word === "--pathspec-from-file" || word.startsWith("--pathspec-from-file=") || word === "--pathspec-file-nul",
  );
  switch (sub) {
    case "checkout": {
      if (has("-f") || gitLongOption(rest, "--force") || gitShort(rest, "f", "bB")) {
        return say("checkout --force discards uncommitted changes");
      }
      if (all) return say("checkout of every path discards uncommitted changes");
      if (pathspecFromFile) {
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
      return has("-f") ||
        gitLongOption(rest, "--force") ||
        gitLongOption(rest, "--discard-changes") ||
        gitShort(rest, "f", "cC")
        ? say("switch --discard-changes discards local changes")
        : undefined;
    case "restore": {
      if (has("--help") || gitShort(rest, "h", "s")) return undefined;
      if (has("-f") || gitLongOption(rest, "--force") || gitShort(rest, "f", "s")) {
        return say("restore --force discards uncommitted changes");
      }
      const stagedOnly =
        (has("--staged") || gitLongOption(rest, "--staged") || gitShort(rest, "S", "s")) &&
        !(has("--worktree") || gitLongOption(rest, "--worktree") || gitShort(rest, "W", "s"));
      if (stagedOnly) return undefined;
      if (pathspecFromFile) {
        return say("restore from a pathspec file discards uncommitted changes");
      }
      const paths = gitPositionals(rest, GIT_RESTORE_VALUES);
      return all || paths.length > 0 ? say("restore of paths discards uncommitted changes") : undefined;
    }
    case "stash":
      if (rest[0] === "clear") return say("stash clear drops every stash");
      return rest[0] === "drop" ? say("stash drop discards a stash entry") : undefined;
    case "branch": {
      const valueOpts = "ucCmM";
      const deleteUpper = has("-D") || gitShort(rest, "D", valueOpts);
      const deleteLower = has("-d") || gitLongOption(rest, "--delete") || gitShort(rest, "d", valueOpts);
      const force = has("-f") || gitLongOption(rest, "--force") || gitShort(rest, "f", valueOpts);
      return deleteUpper || (deleteLower && force)
        ? say("branch -D deletes a branch that may hold unmerged commits")
        : undefined;
    }
    case "tag":
      return gitLongOption(rest, "--delete") || gitShort(rest, "d", "mFu")
        ? say("tag --delete removes a tag")
        : undefined;
    case "clean":
      return gitCleanVerdict(rest) ? say("clean -f deletes untracked files") : undefined;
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
      if (has("--delete") || gitLongOption(rest, "--delete") || gitShort(rest, "d", "m")) {
        return say("update-ref -d deletes a ref");
      }
      return gitLongOption(rest, "--stdin") ? say("update-ref --stdin can delete or rewrite refs") : undefined;
    case "filter-branch":
    case "filter-repo":
      return say(`${sub} rewrites history`);
    case "reset":
      if (gitLongOption(rest, "--hard")) return say("reset --hard discards uncommitted changes");
      return gitLongOption(rest, "--merge") ? say("reset --merge discards local changes") : undefined;
    case "worktree":
      if (rest[0] !== "remove") return undefined;
      return rest.some((word) => gitLongOption([word], "--force") || /^-[A-Za-z]*f/.test(word))
        ? say("worktree remove --force discards worktree changes")
        : undefined;
    case "push": {
      if (has("--dry-run") || gitLongOption(rest, "--dry-run") || gitShort(rest, "n", "o")) return undefined;
      if (
        gitLongOption(rest, "--force") ||
        gitLongOption(rest, "--force-with-lease") ||
        gitLongOption(rest, "--force-if-includes") ||
        gitLongOption(rest, "--mirror") ||
        gitLongOption(rest, "--delete") ||
        gitLongOption(rest, "--prune") ||
        gitShort(rest, "fd", "o") ||
        rest.some((word) => /^[+:]/.test(word))
      ) {
        return say("a forced, mirroring or deleting push rewrites the remote");
      }
      return undefined;
    }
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

// rsync dry-run, scanning short clusters while honoring value-taking options
// (`-aen` is `-a -e n`, not `-n`; `-an` is dry-run).
function rsyncDryRun(rest) {
  for (let i = 0; i < rest.length; i++) {
    const word = rest[i];
    if (word === "--") break;
    if (word.startsWith("--")) {
      const name = word.slice(2).split("=")[0];
      if (name === "dry-run") return true;
      if (!word.includes("=") && RSYNC_LONG_VALUE.has(name)) i++;
      continue;
    }
    if (word.startsWith("-") && word.length > 1) {
      for (let j = 1; j < word.length; j++) {
        const ch = word[j];
        if (ch === "n") return true;
        if (RSYNC_SHORT_VALUE.has(ch)) {
          if (j === word.length - 1) i++;
          break;
        }
      }
    }
  }
  return false;
}

function rsyncVerdict(list, ci, ctx) {
  const rest = list.slice(ci + 1);
  const deletes = rest.some((word) => word === "--del" || /^--delete(?:-|$)/.test(word));
  if (!deletes) return undefined;
  if (rsyncDryRun(rest)) return undefined;
  const ops = rsyncOperands(rest);
  if (ops.length < 2) return undefined;
  const dest = ops[ops.length - 1];
  // A remote destination (`host:/path`, `user@host:/path`, `rsync://host/mod`)
  // is outside the sandbox: `--delete` removes files there whatever a lexical
  // resolution under cwd would say.
  if (/^[^/:\s]+:/.test(dest)) {
    return found("rsync-delete", `rsync --delete deletes files on the remote destination ${dest}`);
  }
  const kind = targetKind(dest, ctx.cwd, ctx.where, ctx.allowPaths, ctx.dir, ctx.resolvePath);
  if (kind) return found("rsync-delete", `rsync --delete deletes files in ${dest} (${KIND_TEXT[kind]})`);
  if (dynamicTargetWord(dest)) {
    return found("dynamic-delete", `rsync --delete deletes files in a destination chosen at run time (${dest})`);
  }
  return undefined;
}

// Parse one symbolic chmod clause and apply it to a [u, g, o] mode state.
// Returns false when the clause is not symbolic chmod syntax.
function applyModeClause(clause, state) {
  const match = /^([ugoa]*)(.*)$/.exec(clause);
  if (!match || match[2] === "") return false;
  const who = match[1] === "" ? "a" : match[1];
  const selected = [];
  if (who.includes("a")) selected.push(0, 1, 2);
  else {
    if (who.includes("u")) selected.push(0);
    if (who.includes("g")) selected.push(1);
    if (who.includes("o")) selected.push(2);
  }
  if (selected.length === 0) return false;
  const ops = match[2];
  let i = 0;
  while (i < ops.length) {
    const op = ops[i++];
    if (op !== "+" && op !== "-" && op !== "=") return false;
    let bits = 0;
    let copy = -1;
    while (i < ops.length && !"+-=".includes(ops[i])) {
      const ch = ops[i++];
      if (ch === "r") bits |= 4;
      else if (ch === "w") bits |= 2;
      else if (ch === "x" || ch === "X") bits |= 1;
      else if (ch === "u") copy = 0;
      else if (ch === "g") copy = 1;
      else if (ch === "o") copy = 2;
      else if (ch !== "s" && ch !== "t") return false;
    }
    if (copy >= 0) bits = state[copy];
    for (const c of selected) {
      if (op === "+") state[c] |= bits;
      else if (op === "-") state[c] &= ~bits;
      else state[c] = bits;
    }
  }
  return true;
}

// A mode that takes every rwx permission away from every class: octal modes
// with no permission bits, and symbolic modes that leave `u`, `g` and `o`
// with nothing from a full starting mode (`a=`, `a-rwx`, `ugo-rwx`, `-rwx`).
function modeStripsAll(mode) {
  if (/^[0-7]{1,4}$/.test(mode)) return (Number.parseInt(mode, 8) & 0o777) === 0;
  if (!/^[ugoa]*[-+=]/.test(mode)) return false;
  const state = [7, 7, 7];
  for (const clause of mode.split(",")) {
    if (!applyModeClause(clause, state)) return false;
  }
  return state[0] === 0 && state[1] === 0 && state[2] === 0;
}

// `--reference=FILE` / `--reference FILE` / an unambiguous abbreviation
// (`--ref`), the long option chmod copies a mode from.
function chmodReferenceName(word) {
  if (!word.startsWith("--")) return false;
  const eq = word.indexOf("=");
  const name = eq >= 0 ? word.slice(2, eq) : word.slice(2);
  return name.length >= 3 && "reference".startsWith(name);
}

function chmodReference(list, from) {
  for (let i = from; i < list.length; i++) {
    const word = list[i];
    if (REDIRECT.test(word)) {
      i++;
      continue;
    }
    if (word === "--") break;
    if (!chmodReferenceName(word)) continue;
    const eq = word.indexOf("=");
    if (eq >= 0) return { present: true, file: word.slice(eq + 1) };
    return { present: true, file: list[i + 1] };
  }
  return { present: false };
}

// True when the reference file's mode strips every permission (000), or when
// its mode cannot be read (fail closed: it could lock everything).
function referenceStripsAll(file, ctx) {
  if (typeof file !== "string" || file === "" || /[$`]/.test(file)) return true;
  let path = file;
  if (path === "~") path = AGENT_HOME;
  else if (path.startsWith("~/")) path = `${AGENT_HOME}/${path.slice(2)}`;
  else if (!path.startsWith("/")) {
    const base = ctx.dir ?? ctx.cwd;
    if (!base || !base.startsWith("/")) return true;
    path = `${base}/${path}`;
  }
  try {
    return (statSync(path).mode & 0o777) === 0;
  } catch {
    return true;
  }
}

// chmod's operands: options are skipped, but a symbolic mode may itself start
// with `-`, `+` or `=` (`-rwx` removes every rwx bit).
function chmodOperands(list, from) {
  const out = [];
  let literal = false;
  for (let i = from; i < list.length; i++) {
    const word = list[i];
    if (REDIRECT.test(word)) {
      i++;
      continue;
    }
    if (literal) {
      out.push(word);
      continue;
    }
    if (word === "--") {
      literal = true;
      continue;
    }
    if (word.startsWith("--")) {
      if (!word.includes("=") && chmodReferenceName(word)) i++;
      continue;
    }
    if (/^-[cfvR]+$/.test(word)) continue;
    out.push(word);
  }
  return out;
}

function chmodVerdict(list, ci, ctx) {
  if (!flag(list, "R", "--recursive")) return undefined;
  const reference = chmodReference(list, ci + 1);
  const ops = chmodOperands(list, ci + 1);
  let mode;
  let targets;
  if (reference.present) {
    targets = ops;
    if (!referenceStripsAll(reference.file, ctx)) return undefined;
  } else {
    [mode, ...targets] = ops;
    if (!mode || !modeStripsAll(mode)) return undefined;
  }
  const label = reference.present ? `--reference=${reference.file ?? ""}` : mode;
  for (const word of targets) {
    const kind = targetKind(word, ctx.cwd, ctx.where, ctx.allowPaths, ctx.dir, ctx.resolvePath);
    if (kind) return found("chmod", `chmod -R ${label} locks ${KIND_TEXT[kind]}`);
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
  "--service-timeout", "--syslog", "--modules", "--module", "--runtime-flag", "--volumepath", "--cdi-spec-dirs", "--snapshotter",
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

// A recursive delete call on an expression that is the home, the working
// directory, an ancestor of it or one of `.`, `..`, `/`, `~`.
const CODE_DELETE = new RegExp(
  "(?:shutil\\s*\\.\\s*rmtree|rmSync|rmdirSync|fs(?:Promises|\\s*\\.\\s*promises)?\\s*\\.\\s*rm(?:dir)?|rimraf(?:\\s*\\.\\s*sync)?|removeSync|emptyDirSync|FileUtils\\s*\\.\\s*rm_r?f?|rm_rf)\\s*\\(?\\s*" +
    "(?:os\\s*\\.\\s*path\\s*\\.\\s*dirname\\s*\\(\\s*)*" +
    "(?:os\\s*\\.\\s*path\\s*\\.\\s*expanduser|" +
    "(?:pathlib\\s*\\.\\s*)?Path\\s*\\.\\s*(?:home|cwd)|" +
    "(?:pathlib\\s*\\.\\s*)?Path\\s*\\(\\s*['\"]?(?:\\/|~|\\.{1,2})\\/?['\"]?\\s*\\)|" +
    "os\\s*\\.\\s*getcwd|process\\s*\\.\\s*cwd|" +
    "(?:os|require\\(\\s*['\"]?(?:node:)?os['\"]?\\s*\\))\\s*\\.\\s*homedir|process\\s*\\.\\s*env\\s*\\.\\s*(?:HOME|PWD)|os\\s*\\.\\s*environ|" +
    "Dir\\s*\\.\\s*(?:home|pwd)|ENV\\s*\\[|['\"]?(?:\\.|\\.\\.|\\/|~)\\/?['\"]?\\s*[,)])",
);

// argumentForm encodes whitespace, quotes and operators inside quoted
// arguments as private-use characters: decode a segment before reading code.
const decodeArgText = (text) =>
  text.replace(/[\uE100-\uE17F]/g, (c) => String.fromCharCode(c.charCodeAt(0) - 0xe100));

// Interpreters behind project runners (`uv run python -c …`, `poetry run …`).
const RUNNER_TOOLS = new Set(["uv", "poetry", "pipenv", "pdm", "hatch"]);
const RUNNER_VALUE_OPTION =
  /^(?:--with|--with-editable|--python|--directory|--project|--env-file|--index|--extra|--group|--only-group|--no-group|--resolution|--prerelease|--fork-strategy|--index-strategy|--keyring-provider|--reinstall-package|--upgrade-package|--config-file|--exclude-newer|--python-platform|--cache-dir|--editable|-p|-e)$/;

function interpreterIndex(list, ci) {
  const name = baseName(list[ci]);
  if (INTERPRETER_NAME.test(name)) return ci;
  if (!RUNNER_TOOLS.has(name)) return -1;
  let run = -1;
  for (let i = ci + 1; i < list.length; i++) {
    if (list[i] === "run") {
      run = i;
      break;
    }
  }
  if (run < 0) return -1;
  for (let i = run + 1; i < list.length; i++) {
    const word = list[i];
    if (word === "--") continue;
    if (word.startsWith("-")) {
      if (!word.includes("=") && RUNNER_VALUE_OPTION.test(word)) i++;
      continue;
    }
    return INTERPRETER_NAME.test(baseName(word)) ? i : -1;
  }
  return -1;
}

// Character spans of quoted strings (`'…'`, `"…"`, backticks, triple quotes),
// so a call name inside a string literal is not read as code.
function stringSpans(text) {
  const spans = [];
  let i = 0;
  while (i < text.length) {
    const ch = text[i];
    if (ch === "'" || ch === '"' || ch === "`") {
      const start = i;
      const quote = text.startsWith(ch.repeat(3), i) ? ch.repeat(3) : ch;
      i += quote.length;
      while (i < text.length) {
        if (text[i] === "\\" && i + 1 < text.length) {
          i += 2;
          continue;
        }
        if (text.startsWith(quote, i)) {
          i += quote.length;
          break;
        }
        i++;
      }
      spans.push([start, i]);
      continue;
    }
    i++;
  }
  return spans;
}

function codeDeletes(text) {
  const spans = stringSpans(text);
  const pattern = new RegExp(CODE_DELETE.source, "g");
  let match;
  while ((match = pattern.exec(text)) !== null) {
    const start = match.index;
    if (!spans.some(([from, to]) => start >= from && start < to)) return true;
    if (match[0].length === 0) pattern.lastIndex++;
  }
  return false;
}

// The directory a `cd` enters, when the text says which: a relative target
// resolved against the directory in force (`..` included).
function cdDirectory(to, from) {
  if (to === undefined || /^[~$-]/.test(to)) return undefined;
  if (to.startsWith("/")) return normalizeLexical(to);
  return from && from.startsWith("/") ? normalizeLexical(`${from}/${to}`) : undefined;
}

// `cd` changes where relative paths start: the project itself, a directory
// inside it or in a scratch dir ("inside"), or anywhere else.
function cdWhere(dir, cwd) {
  if (dir === undefined) return "elsewhere";
  if (cwd && dir === cwd) return "project";
  if (cwd && within(dir, cwd)) return "inside";
  const root = SCRATCH_ROOTS.map((r) => normalizeLexical(r)).find((r) => within(dir, r));
  if (root && (!cwd || !within(cwd, dir) || dir === root)) return "inside";
  return "elsewhere";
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

// A `cd` into a directory that exists: a failed cd leaves the shell where it was.
function existingDirectory(dir, ctx) {
  if (typeof dir !== "string" || !dir.startsWith("/")) return false;
  try {
    if (typeof ctx.exists === "function" && !ctx.exists(dir)) return false;
  } catch {
    return false;
  }
  try {
    return statSync(dir).isDirectory();
  } catch {
    return false;
  }
}

function hasSinglePipeOperator(run) {
  for (let i = 0; i < run.length; i++) {
    if (run[i] === "|" && run[i - 1] !== "|" && run[i + 1] !== "|") return true;
  }
  return false;
}

function hasAndOrOperator(run) {
  for (let i = 0; i < run.length; i++) {
    if ((run[i] === "&" && run[i + 1] === "&") || (run[i] === "|" && run[i + 1] === "|")) return true;
  }
  return false;
}

const MAX_DEPTH = 3;
const UNKNOWN_POSITION = { dir: undefined, where: "elsewhere", hypothetical: false, real: null, conditional: false };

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
  let state = { ...ctx, where: "project", dir: undefined, hypothetical: false, real: null, conditional: false };
  const cloneState = (snap) => ({ ...snap, real: snap.real ? { ...snap.real } : null });
  const settleList = () => {
    if (state.hypothetical && state.real) {
      state = cloneState(state.real);
    } else if (state.conditional) {
      state = { ...ctx, ...UNKNOWN_POSITION };
    }
  };
  let listState = cloneState(state);
  let inPipeline = false;
  let pipelineSaved = null;
  const frames = [];
  const applyCd = (list, ci, segment) => {
    let idx = ci + 1;
    while (idx < list.length && (list[idx] === "--" || /^-[LPe@]+$/.test(list[idx]))) idx++;
    const raw = list[idx];
    const here = state.dir ?? ctx.cwd;
    const target = cdDirectory(expandCdWord(raw, here), here);
    const conditional = hasAndOrOperator(segment.before || "");
    const followedByAnd = /&&/.test(segment.after || "") && !/\|\|/.test(segment.after || "");
    const previous = cloneState(state);
    if (target === undefined) {
      state = { ...ctx, ...UNKNOWN_POSITION, conditional };
      return;
    }
    if (existingDirectory(target, ctx)) {
      state = { ...state, dir: target, where: cdWhere(target, ctx.cwd), hypothetical: false, real: null, conditional };
      return;
    }
    if (followedByAnd) {
      // The following && chain only runs when the cd succeeds: judge it in the
      // directory the cd names, but remember the old one for after `;`.
      const real = previous.hypothetical && previous.real ? previous.real : previous;
      state = {
        ...state,
        dir: target,
        where: cdWhere(target, ctx.cwd),
        hypothetical: true,
        real: cloneState(real),
        conditional: conditional || previous.conditional,
      };
    }
  };
  const processOperators = (run) => {
    if (inPipeline && !hasSinglePipeOperator(run)) {
      state = cloneState(pipelineSaved);
      inPipeline = false;
      pipelineSaved = null;
    }
    for (let i = 0; i < run.length; i++) {
      const ch = run[i];
      if (ch === "&") {
        if (run[i + 1] === "&") {
          i++;
          continue;
        }
        state = cloneState(listState);
        inPipeline = false;
        pipelineSaved = null;
        listState = cloneState(state);
        continue;
      }
      if (ch === "|") {
        if (run[i + 1] === "|") {
          i++;
          continue;
        }
        if (!inPipeline) {
          pipelineSaved = cloneState(state);
          inPipeline = true;
        }
        state = cloneState(pipelineSaved);
        continue;
      }
      if (ch === ";") {
        if (run[i + 1] === ";" || run[i + 1] === "&" || run[i + 1] === "|") {
          i++;
          continue;
        }
        if (inPipeline) {
          state = cloneState(pipelineSaved);
          inPipeline = false;
          pipelineSaved = null;
        }
        settleList();
        listState = cloneState(state);
        continue;
      }
      if (ch === "\n") {
        if (inPipeline) {
          state = cloneState(pipelineSaved);
          inPipeline = false;
          pipelineSaved = null;
        }
        settleList();
        listState = cloneState(state);
        continue;
      }
      if (ch === "(") {
        frames.push({ kind: "paren", state: cloneState(state) });
        listState = cloneState(state);
        continue;
      }
      if (ch === ")") {
        if (frames.length > 0 && frames[frames.length - 1].kind === "paren") {
          state = cloneState(frames.pop().state);
          inPipeline = false;
          pipelineSaved = null;
          listState = cloneState(state);
        }
        continue;
      }
      if (ch === "{") {
        frames.push({ kind: "group", state: cloneState(state) });
        listState = cloneState(state);
        continue;
      }
      if (ch === "}") {
        if (frames.length > 0 && frames[frames.length - 1].kind === "group") {
          state = cloneState(frames.pop().state);
          inPipeline = false;
          pipelineSaved = null;
          listState = cloneState(state);
        }
        continue;
      }
    }
  };
  const popFrame = (kind) => {
    for (let i = frames.length - 1; i >= 0; i--) {
      if (frames[i].kind === kind) {
        state = cloneState(frames[i].state);
        frames.splice(i, 1);
        listState = cloneState(state);
        return;
      }
    }
  };
  const resetToFrame = (kind) => {
    for (let i = frames.length - 1; i >= 0; i--) {
      if (frames[i].kind === kind) {
        state = cloneState(frames[i].state);
        return;
      }
    }
  };
  let codeDelete = false;
  for (const segment of segments(argument)) {
    processOperators(segment.before || "");
    if (hasSinglePipeOperator(segment.after || "") && !inPipeline) {
      pipelineSaved = cloneState(state);
      inPipeline = true;
    }
    const list = words(segment.text);
    const keyword = list[0];
    if (keyword === "if") {
      frames.push({ kind: "if", state: cloneState(state) });
      listState = cloneState(state);
    } else if (keyword === "for" || keyword === "while" || keyword === "until" || keyword === "select") {
      frames.push({ kind: "loop", state: cloneState(state) });
      listState = cloneState(state);
    } else if (keyword === "case") {
      frames.push({ kind: "case", state: cloneState(state) });
      listState = cloneState(state);
    } else if (keyword === "then" || keyword === "else" || keyword === "elif") {
      resetToFrame("if");
    } else if (keyword === "do") {
      resetToFrame("loop");
    } else if (keyword === "fi") {
      popFrame("if");
      continue;
    } else if (keyword === "done") {
      popFrame("loop");
      continue;
    } else if (keyword === "esac") {
      popFrame("case");
      continue;
    }
    const ci = runnerCommandIndex(list);
    if (ci < 0) continue;
    const name = baseName(list[ci]);
    if (name === "cd" || name === "pushd") {
      applyCd(list, ci, segment);
      continue;
    }
    if (!codeDelete && interpreterIndex(list, ci) >= 0 && codeDeletes(decodeArgText(segment.text))) {
      codeDelete = true;
    }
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
  if (codeDelete) {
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

function inputWritePaths(input) {
  const paths = [];
  const stack = [];
  if (input && typeof input === "object") {
    for (const key of ["path", "file_path", "filePath", "file", "paths"]) {
      if (key in input) stack.push(input[key]);
    }
  }
  while (stack.length > 0) {
    const value = stack.pop();
    if (typeof value === "string") {
      paths.push(value);
    } else if (Array.isArray(value)) {
      for (let i = value.length - 1; i >= 0; i--) stack.push(value[i]);
    } else if (value && typeof value === "object") {
      for (const key of ["path", "file_path", "filePath", "file"]) {
        if (typeof value[key] === "string") paths.push(value[key]);
      }
    }
  }
  return paths;
}

/**
 * The destructive action of a tool call, as `{ rule, reason }`, or undefined.
 * `commands` are the strings of the call that may run in a shell; `known`
 * says whether the policy models the tool.
 * @param {{
 *   tool: string, input: any, commands: string[], known: boolean, cwd?: string,
 *   gitHardening?: boolean, exists?: (path: string) => boolean,
 *   budget?: { charge: (kind: string, units?: number) => boolean },
 *   allowPaths?: string[], disabledRules?: Set<string> | string[],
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
  resolvePath = resolveWriteTarget,
}) {
  const disabled =
    disabledRules instanceof Set ? disabledRules : new Set(Array.isArray(disabledRules) ? disabledRules : []);
  const ctx = { cwd, gitHardening, exists, budget, allowPaths, disabled, resolvePath };
  for (const command of commands) {
    const hit = commandVerdict(command, ctx);
    if (hit) return hit;
  }
  if (tool === "write" && cwd) {
    for (const path of inputWritePaths(input)) {
      const written = piToolPath(path, cwd);
      const resolved = resolvePath(written);
      const candidates = resolved && resolved !== written ? [written, resolved] : [written];
      for (const candidate of candidates) {
        if (!isDotenv(baseName(candidate)) || !exists(candidate)) continue;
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
