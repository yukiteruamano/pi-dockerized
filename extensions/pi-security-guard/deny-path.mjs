// pi-security-guard — path rules for the configured deny/allow paths.
//
// `secret.deny_paths` are extra protected roots: naming a path under one in a
// shell command, a read/write tool call or an unmodelled tool's paths is
// refused as backstop/secret-deny-path in every mode. `destructive.allow_paths`
// are roots where a recursive delete is treated like the scratch directory
// (no question); they never relax backstops or the secret rules.
//
// Reads the filesystem only to tell an existing directory from a missing one
// when tracking `cd`/`pushd`/`popd` (bash keeps the cwd after a failed cd).

import { statSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { normalizeLexical } from "./scope.mjs";
import { decodeAnsiC, expandBraces } from "./shell.mjs";
import * as shell from "./shell.mjs";

const escapeRe = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

// Quoted or escaped characters that must not expand (`$`, backtick, `~`) or
// act as a glob (`*`, `?`, `[`) are prefixed with this marker while the
// command is read; it is stripped before a path is compared.
const MARK = "\u0001";
const PROTECT = "$`~*?[";
const markLiteral = (text) => {
  let out = "";
  for (const ch of text) out += PROTECT.includes(ch) ? MARK + ch : ch;
  return out;
};
const stripMarks = (text) => text.replace(/\u0001/g, "");

function readDollarParen(text, start) {
  let i = start + 2;
  let depth = 1;
  while (i < text.length) {
    const c = text[i];
    if (c === "\\") {
      i += 2;
      continue;
    }
    if (c === "'") {
      i++;
      while (i < text.length && text[i] !== "'") i++;
      i++;
      continue;
    }
    if (c === '"') {
      i++;
      while (i < text.length && text[i] !== '"') {
        if (text[i] === "\\") i++;
        i++;
      }
      i++;
      continue;
    }
    if (c === "`") {
      i++;
      while (i < text.length) {
        if (text[i] === "\\") i++;
        else if (text[i] === "`") {
          i++;
          break;
        }
        i++;
      }
      continue;
    }
    if (c === "(") {
      depth++;
      i++;
      continue;
    }
    if (c === ")") {
      depth--;
      i++;
      if (depth === 0) {
        return { text: text.slice(start, i), inner: text.slice(start + 2, i - 1), end: i };
      }
      continue;
    }
    i++;
  }
  return { text: text.slice(start), inner: text.slice(start + 2), end: text.length };
}

function readBacktick(text, start) {
  let i = start + 1;
  while (i < text.length) {
    if (text[i] === "\\") {
      i += 2;
      continue;
    }
    if (text[i] === "`") {
      i++;
      return { text: text.slice(start, i), inner: text.slice(start + 1, i - 1), end: i };
    }
    i++;
  }
  return { text: text.slice(start), inner: text.slice(start + 1), end: text.length };
}

function scanDoubleQuote(text, start) {
  let i = start + 1;
  let out = "";
  const nested = [];
  while (i < text.length) {
    const c = text[i];
    if (c === '"') {
      i++;
      return { text: out, nested, end: i };
    }
    if (c === "\\") {
      const next = text[i + 1];
      if (next === "\n") {
        i += 2;
        continue;
      }
      if (next === undefined) {
        i++;
        continue;
      }
      if (next === "$" || next === "`" || next === '"' || next === "\\") {
        out += PROTECT.includes(next) ? MARK + next : next;
        i += 2;
        continue;
      }
      out += `\\${next}`;
      i += 2;
      continue;
    }
    if (c === "$" && text[i + 1] === "(") {
      const sub = readDollarParen(text, i);
      out += sub.text;
      nested.push(sub.inner);
      i = sub.end;
      continue;
    }
    if (c === "`") {
      const sub = readBacktick(text, i);
      out += sub.text;
      nested.push(sub.inner);
      i = sub.end;
      continue;
    }
    out += c === "~" ? MARK + c : c;
    i++;
  }
  return { text: out, nested, end: i };
}

// Quote/escape-aware shell word reader. Returns segments of word tokens
// ({text, glob, nested}); redirection targets stay ordinary words (so
// `> "deny space/file"` is one token) and comments are ignored.
function tokenizeCommand(command) {
  const segments = [];
  let segment = [];
  let token = null;
  let redirectNext = false;
  const ensure = () => {
    if (token === null) {
      token = { text: "", glob: false, nested: [], redir: redirectNext };
      redirectNext = false;
    }
    return token;
  };
  const finishToken = () => {
    if (token !== null) {
      if (token.text !== "") segment.push(token);
      token = null;
    }
  };
  const finishSegment = () => {
    finishToken();
    redirectNext = false;
    if (segment.length > 0) {
      segments.push(segment);
      segment = [];
    }
  };
  const len = command.length;
  let i = 0;
  while (i < len) {
    const c = command[i];
    if (c === "\n") {
      finishSegment();
      i++;
      continue;
    }
    if (c === " " || c === "\t" || c === "\r") {
      finishToken();
      i++;
      continue;
    }
    if (c === "#" && token === null) {
      while (i < len && command[i] !== "\n") i++;
      continue;
    }
    if (c === ";") {
      finishSegment();
      i++;
      continue;
    }
    if (c === "&") {
      if (command[i + 1] === ">") {
        finishToken();
        redirectNext = true;
        i += command[i + 2] === ">" ? 3 : 2;
        continue;
      }
      finishSegment();
      i += command[i + 1] === "&" ? 2 : 1;
      continue;
    }
    if (c === "|") {
      finishSegment();
      i += command[i + 1] === "|" ? 2 : 1;
      continue;
    }
    if (c === "(" || c === ")" || c === "{" || c === "}") {
      finishSegment();
      i++;
      continue;
    }
    if (c === "<" || c === ">") {
      finishToken();
      if (command[i + 1] === "&") {
        i += 2;
        let j = i;
        while (j < len && /[0-9-]/.test(command[j])) j++;
        if (j > i) {
          // `2>&1`, `>&-`: a file-descriptor duplication, no file operand.
          i = j;
          continue;
        }
        // `>& file`: bash redirects stdout and stderr to that file.
        redirectNext = true;
        continue;
      }
      redirectNext = true;
      i++;
      while (i < len && (command[i] === c || command[i] === "|" || command[i] === "&" || command[i] === ">")) i++;
      continue;
    }
    if (/[0-9]/.test(c) && token === null && (command[i + 1] === ">" || command[i + 1] === "<")) {
      let j = i;
      while (j < len && /[0-9]/.test(command[j])) j++;
      if (command[j] === ">" || command[j] === "<") {
        i = j;
        continue;
      }
    }
    if (c === "\\") {
      const next = command[i + 1];
      if (next === "\n") {
        i += 2;
        continue;
      }
      if (next === undefined) {
        i++;
        continue;
      }
      ensure().text += PROTECT.includes(next) ? MARK + next : next;
      i += 2;
      continue;
    }
    if (c === "'") {
      let j = i + 1;
      let content = "";
      while (j < len && command[j] !== "'") {
        content += command[j];
        j++;
      }
      ensure().text += markLiteral(content);
      i = command[j] === "'" ? j + 1 : j;
      continue;
    }
    if (c === "$" && command[i + 1] === "'") {
      let j = i + 2;
      while (j < len && command[j] !== "'") {
        if (command[j] === "\\") j += 2;
        else j++;
      }
      const raw = command.slice(i, command[j] === "'" ? j + 1 : j);
      ensure().text += markLiteral(decodeAnsiC(raw));
      i = command[j] === "'" ? j + 1 : j;
      continue;
    }
    if (c === '"') {
      const res = scanDoubleQuote(command, i);
      const t = ensure();
      t.text += res.text;
      t.nested.push(...res.nested);
      i = res.end;
      continue;
    }
    if (c === "$" && command[i + 1] === "{") {
      let j = i + 2;
      let depth = 1;
      while (j < len && depth > 0) {
        if (command[j] === "\\") {
          j += 2;
          continue;
        }
        if (command[j] === "{") depth++;
        else if (command[j] === "}") depth--;
        j++;
      }
      ensure().text += command.slice(i, j);
      i = j;
      continue;
    }
    if (c === "$" && command[i + 1] === "(") {
      const sub = readDollarParen(command, i);
      const t = ensure();
      t.text += sub.text;
      t.nested.push(sub.inner);
      i = sub.end;
      continue;
    }
    if (c === "`") {
      const sub = readBacktick(command, i);
      const t = ensure();
      t.text += sub.text;
      t.nested.push(sub.inner);
      i = sub.end;
      continue;
    }
    const t = ensure();
    t.text += c;
    if (c === "*" || c === "?" || c === "[") t.glob = true;
    i++;
  }
  finishSegment();
  return segments;
}

function addHomeSpelling(set, raw) {
  if (typeof raw !== "string" || !raw.startsWith("/")) return;
  const normalized = normalizeLexical(raw);
  if (!normalized || normalized === "/" || set.has(normalized)) return;
  set.add(normalized);
  let alternate;
  if (normalized.startsWith("/var/home/")) alternate = `/home/${normalized.slice("/var/home/".length)}`;
  else if (normalized.startsWith("/home/")) alternate = `/var/home/${normalized.slice("/home/".length)}`;
  if (alternate) addHomeSpelling(set, alternate);
}

function homeSpellings(home, homeAliases = []) {
  const set = new Set();
  addHomeSpelling(set, home);
  for (const alias of homeAliases) addHomeSpelling(set, alias);
  return [...set];
}

function pathVariants(normalized, spellings) {
  const variants = new Set([normalized]);
  for (const home of spellings) {
    if (normalized === home || normalized.startsWith(`${home}/`)) {
      const rest = normalized.slice(home.length);
      for (const other of spellings) {
        if (other !== home) variants.add(normalizeLexical(`${other}${rest}`));
      }
    }
  }
  return [...variants];
}

// The `~name` spellings that name the session's home (`/home/me` -> `me`).
const homeUserNames = (spellings) =>
  new Set(spellings.map((spelling) => spelling.slice(spelling.lastIndexOf("/") + 1)).filter(Boolean));

function expandText(value, { cwd, home, homeUsers = new Set() }) {
  let unresolved = false;
  let unknownHome = false;
  const valid = (v) => typeof v === "string" && v.startsWith("/");
  const useCwd = () => {
    if (!valid(cwd)) {
      unresolved = true;
      return "";
    }
    return cwd;
  };
  const useHome = () => {
    if (!valid(home)) {
      unresolved = true;
      return "";
    }
    return home;
  };
  let p = value;
  p = p.replace(/(?<!\u0001)(?:\$\(\s*(?:\/bin\/)?pwd\s*\)|`\s*(?:\/bin\/)?pwd\s*`)/g, () => useCwd());
  // A quoted `~` keeps its MARK byte; the shell still expands `"~/x"` to the
  // home directory, so strip the marker before deciding on the expansion.
  const head = p.startsWith(MARK) ? p.slice(1) : p;
  if (head === "~" || head.startsWith("~/")) p = `${useHome()}${head.slice(1)}`;
  else if (head === "~+" || head.startsWith("~+/")) p = `${useCwd()}${head.slice(2)}`;
  else if (head.startsWith("~")) {
    // `~user`: the session's own home when the name matches it, otherwise the
    // passwd home is not known here: fail closed.
    const match = /^~([^/]+)(\/.*)?$/.exec(head);
    if (match && homeUsers.has(match[1])) {
      p = `${useHome()}${match[2] ?? ""}`;
    } else {
      unknownHome = true;
      unresolved = true;
      return { value: "", unresolved, unknownHome };
    }
  }
  p = p.replace(/(?<!\u0001)\$\{(HOME|PWD)(?::?[-=][^{}]*)?\}/g, (_, name) =>
    name === "HOME" ? useHome() : useCwd(),
  );
  p = p.replace(/(?<!\u0001)\$(HOME|PWD)(?![A-Za-z0-9_])/g, (_, name) =>
    name === "HOME" ? useHome() : useCwd(),
  );
  return { value: p, unresolved, unknownHome };
}

// Resolve a path word; `unknownHome` reports a `~user` home that is not the
// session's (its passwd location is unknown here: callers fail closed).
function resolvePath(value, { cwd, home, homeUsers }, keepMarkers = false) {
  if (typeof value !== "string") return { path: undefined };
  let p = value;
  if (p === "" || /\0/.test(p)) return { path: undefined };
  if (p.startsWith("@")) p = p.slice(1);
  if (p.startsWith("-") && p.includes("=")) p = p.slice(p.indexOf("=") + 1);
  if (/^file:\/\//i.test(p)) {
    try {
      p = fileURLToPath(p);
    } catch {
      return { path: undefined };
    }
  } else if (/^[a-z][a-z0-9+.-]*:\/\//i.test(p)) {
    return { path: undefined };
  }
  const expanded = expandText(p, { cwd, home, homeUsers });
  if (expanded.unresolved) return { path: undefined, unknownHome: expanded.unknownHome };
  p = expanded.value;
  const plain = stripMarks(p);
  if (plain === "" || plain.startsWith("~")) return { path: undefined };
  if (!plain.startsWith("/")) {
    if (typeof cwd !== "string" || !cwd.startsWith("/")) return { path: undefined };
    p = `${cwd}/${p}`;
  }
  const normalized = normalizeLexical(p);
  return { path: keepMarkers ? normalized : stripMarks(normalized) };
}

function resolvePathText(value, options, keepMarkers = false) {
  return resolvePath(value, options, keepMarkers).path;
}

function componentRegex(component) {
  let source = "^";
  for (let i = 0; i < component.length; i++) {
    const ch = component[i];
    if (ch === MARK) {
      i++;
      if (i < component.length) source += escapeRe(component[i]);
      continue;
    }
    if (ch === "*") {
      source += "[^/]*";
      continue;
    }
    if (ch === "?") {
      source += "[^/]";
      continue;
    }
    if (ch === "[") {
      let j = i + 1;
      let cls = "[";
      if (component[j] === "!" || component[j] === "^") {
        cls += "^";
        j++;
      }
      let closed = false;
      while (j < component.length) {
        const cj = component[j];
        if (cj === MARK) {
          j++;
          if (j < component.length) {
            cls += escapeRe(component[j]);
            j++;
          }
          continue;
        }
        if (cj === "]" && cls !== "[") {
          cls += "]";
          j++;
          closed = true;
          break;
        }
        if (cj === "\\") {
          cls += "\\\\";
          j++;
          continue;
        }
        cls += cj;
        j++;
      }
      if (closed) {
        try {
          new RegExp(cls);
          source += cls;
          i = j - 1;
          continue;
        } catch {
          // treat an invalid class as a literal below
        }
      }
      source += "\\[";
      continue;
    }
    source += escapeRe(ch);
  }
  source += "$";
  try {
    return new RegExp(source);
  } catch {
    return new RegExp(`^${escapeRe(stripMarks(component))}$`);
  }
}

function staticGlobPrefix(pattern) {
  let prefix = "";
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i];
    if (ch === MARK) {
      if (i + 1 < pattern.length) prefix += pattern[++i];
      continue;
    }
    if (ch === "*" || ch === "?" || ch === "[") break;
    prefix += ch;
  }
  if (prefix.length > 1) prefix = prefix.replace(/\/+$/, "");
  return prefix;
}

function globCanMatchRoot(pattern, root) {
  const prefix = staticGlobPrefix(pattern);
  if (prefix === "/" || prefix === root || prefix.startsWith(`${root}/`) || root.startsWith(`${prefix}/`)) {
    return true;
  }
  const patternParts = pattern.split("/").filter(Boolean);
  const rootParts = root.split("/").filter(Boolean);
  const rootLen = rootParts.length;
  const memo = new Map();
  const regexes = new Map();
  const compRe = (comp) => {
    let re = regexes.get(comp);
    if (!re) {
      re = componentRegex(comp);
      regexes.set(comp, re);
    }
    return re;
  };
  const rec = (pi, ri) => {
    if (pi === patternParts.length) return ri === rootLen || ri === rootLen + 1;
    const key = `${pi}:${ri}`;
    if (memo.has(key)) return memo.get(key);
    const comp = patternParts[pi];
    let ok = false;
    if (stripMarks(comp) === "**") {
      ok = rec(pi + 1, ri);
      if (!ok) {
        if (ri < rootLen) ok = rec(pi, ri + 1);
        else if (ri === rootLen) ok = rec(pi + 1, rootLen + 1);
        else ok = rec(pi + 1, rootLen + 1);
      }
    } else if (ri < rootLen) {
      ok = compRe(comp).test(rootParts[ri]) && rec(pi + 1, ri + 1);
    } else if (ri === rootLen) {
      ok = rec(pi + 1, rootLen + 1);
    } else {
      ok = rec(pi + 1, rootLen + 1);
    }
    memo.set(key, ok);
    return ok;
  };
  return rec(0, 0);
}

function buildRootInfos(denyPaths, spellings) {
  const infos = [];
  for (const root of denyPaths) {
    if (typeof root !== "string" || !root.startsWith("/")) continue;
    const normalized = normalizeLexical(root);
    if (!normalized) continue;
    infos.push({ root, normalized, variants: pathVariants(normalized, spellings) });
  }
  return infos;
}

function matchNormal(normalized, infos, spellings) {
  const candidates = pathVariants(normalized, spellings);
  for (const info of infos) {
    for (const candidate of candidates) {
      for (const root of info.variants) {
        if (candidate === root || candidate.startsWith(`${root}/`)) return info.root;
      }
    }
  }
  return undefined;
}

function matchGlob(pattern, infos, spellings) {
  const patterns = pathVariants(pattern, spellings);
  for (const info of infos) {
    for (const candidate of patterns) {
      for (const root of info.variants) {
        if (globCanMatchRoot(candidate, root)) return info.root;
      }
    }
  }
  return undefined;
}

function checkCandidate(value, glob, { cwd, home, homeUsers, spellings, infos }) {
  const resolved = resolvePath(value, { cwd, home, homeUsers }, glob);
  // An unknown `~user` home cannot be placed: refuse fail-closed against the
  // configured deny roots instead of leaving the path unjudged.
  if (resolved.unknownHome) return stripMarks(value);
  if (resolved.path === undefined) return undefined;
  return glob ? matchGlob(resolved.path, infos, spellings) : matchNormal(resolved.path, infos, spellings);
}

function checkToken(token, cwd, options) {
  const text = token.text;
  if (text === "") return undefined;
  let hit = checkCandidate(text, token.glob, { ...options, cwd });
  if (hit) return hit;
  // Attached short options: `grep -ffoo/x` names `foo/x` after `-f`.
  if (text.startsWith("-") && !text.includes("=")) {
    const body = text.slice(1);
    for (let i = 1; i <= 5 && i < body.length; i++) {
      const prefix = body.slice(0, i);
      if (!/^[A-Za-z]+$/.test(prefix)) break;
      const candidate = body.slice(i);
      if (candidate === "" || candidate.startsWith("-")) continue;
      // Avoid treating an ordinary flag (`-la`) as the relative path `a`:
      // an attached operand names a path by a slash or a path-like start.
      if (!/[/~.$]/.test(candidate[0]) && !candidate.includes("/")) continue;
      const glob = token.glob && /[*?[]/.test(candidate);
      hit = checkCandidate(candidate, glob, { ...options, cwd });
      if (hit) return hit;
    }
  }
  // Assignment value (`FOO=/deny/x`) or an option with `=` is resolved above;
  // this also catches a plain word whose right side names the path.
  if (!text.startsWith("-")) {
    const eq = text.indexOf("=");
    const scheme = text.indexOf("://");
    if (eq > 0 && !(scheme >= 0 && scheme < eq)) {
      const candidate = text.slice(eq + 1);
      if (candidate !== "") {
        const glob = token.glob && /[*?[]/.test(candidate);
        hit = checkCandidate(candidate, glob, { ...options, cwd });
        if (hit) return hit;
      }
    }
  }
  // Fallback for quoted text that itself holds a command or words
  // (`bash -c "cat /deny/x"`): check each piece after lexical normalization,
  // never raw prefix text, so `/deny/../other` stays outside the root.
  if (/[\s;&|()<>'"`=]/.test(text)) {
    const withoutUrls = text.replace(/[a-z][a-z0-9+.-]*:\/\/[^\s'"`<>();|]*/gi, " ");
    for (const piece of withoutUrls.split(/[\s;&|()<>'"`=]+/)) {
      if (piece === "" || piece === withoutUrls || piece.includes("://")) continue;
      const glob = token.glob && /[*?[]/.test(piece);
      hit = checkCandidate(piece, glob, { ...options, cwd });
      if (hit) return hit;
    }
  }
  return undefined;
}

function evaluateCommand(command, options, depth) {
  const hit = evaluateCommandForm(command, options, depth);
  if (hit) return hit;
  if (command.includes("{")) {
    if (typeof shell.braceOverflowed === "function" && shell.braceOverflowed(command)) {
      return "brace expansion exceeded the analysis budget";
    }
    if (command.includes(",") || command.includes("..")) {
      const expanded = expandBraces(command);
      if (expanded !== command) return evaluateCommandForm(expanded, options, depth);
    }
  }
  return undefined;
}

// Whether a resolved directory can be entered: `missing` reproduces bash's
// failed cd/pushd (keeps the current directory); `unknown` fails closed.
function dirState(dir, home) {
  if (typeof dir !== "string" || !dir.startsWith("/")) return "unknown";
  if (/[*?\[\]$`\u0001]/.test(dir)) return "unknown";
  try {
    return statSync(dir).isDirectory() ? "ok" : "missing";
  } catch (error) {
    if (error?.code === "ENOENT" || error?.code === "ENOTDIR") {
      // A home that is not mounted in the sandbox (tests) can exist on the
      // host: do not declare its children missing.
      if (typeof home === "string" && home.startsWith("/") && (home === dir || dir.startsWith(`${home}/`))) {
        try {
          if (!statSync(home).isDirectory()) return "unknown";
        } catch {
          return "unknown";
        }
      }
      return "missing";
    }
    return "unknown";
  }
}

function evaluateCommandForm(command, { cwd, home, homeUsers, spellings, infos }, depth) {
  let effectiveCwd = cwd;
  let previousCwd = cwd;
  const stack = [cwd];
  let uncertain = false;
  const possibleCwds = new Set();
  const remember = (dir) => {
    if (typeof dir === "string" && dir.startsWith("/")) possibleCwds.add(dir);
  };
  const markUncertain = () => {
    uncertain = true;
    for (const dir of stack) remember(dir);
    remember(effectiveCwd);
    remember(previousCwd);
    remember(home);
  };
  const settle = (dir) => {
    uncertain = false;
    possibleCwds.clear();
    effectiveCwd = dir;
  };
  const cwdChoices = () => {
    if (!uncertain) return [effectiveCwd];
    remember(effectiveCwd);
    for (const dir of stack) remember(dir);
    return possibleCwds.size > 0 ? [...possibleCwds] : [effectiveCwd];
  };
  const segments = tokenizeCommand(command);
  for (const segment of segments) {
    let commandIndex = -1;
    for (let i = 0; i < segment.length; i++) {
      const token = segment[i];
      if (token.nested && token.nested.length > 0 && depth < 6) {
        for (const inner of token.nested) {
          for (const dir of cwdChoices()) {
            const nestedHit = evaluateCommand(inner, { cwd: dir, home, homeUsers, spellings, infos }, depth + 1);
            if (nestedHit) return nestedHit;
          }
        }
      }
      for (const dir of cwdChoices()) {
        const hit = checkToken(token, dir, { home, homeUsers, spellings, infos });
        if (hit) return hit;
      }
      if (token.redir) continue;
      if (commandIndex < 0) {
        const plain = stripMarks(token.text);
        if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(plain)) continue;
        if (/^(?:builtin|command|exec|env)$/.test(plain)) continue;
        commandIndex = i;
      }
    }
    if (commandIndex >= 0) {
      const cmd = stripMarks(segment[commandIndex].text);
      if (cmd === "cd" || cmd === "pushd" || cmd === "popd") {
        const args = [];
        for (let i = commandIndex + 1; i < segment.length; i++) {
          if (!segment[i].redir) args.push(segment[i]);
        }
        let argIndex = 0;
        let nflag = false;
        let badOption = false;
        while (argIndex < args.length) {
          const word = stripMarks(args[argIndex].text);
          if (word === "--") {
            argIndex++;
            break;
          }
          if (!word.startsWith("-") || word === "-") break;
          if (/^[+-]\d+$/.test(word)) break;
          const allowed = cmd === "cd" ? /^-[LPe@]+$/ : cmd === "pushd" ? /^-[LPe@n]+$/ : /^-n$/;
          if (!allowed.test(word)) {
            badOption = true;
            break;
          }
          if (word.includes("n")) nflag = true;
          argIndex++;
        }
        const arg = badOption ? undefined : args[argIndex];
        const argText = arg ? stripMarks(arg.text) : undefined;
        if (!badOption) {
          if (cmd === "popd") {
            if (argText !== undefined && !/^[+-]\d+$/.test(argText)) {
              // bash rejects an unknown popd argument and keeps the stack.
            } else if (argText === undefined || argText === "+0") {
              if (nflag) {
                if (stack.length > 1) {
                  previousCwd = effectiveCwd;
                  stack.splice(1, 1);
                }
                // `popd -n` removes without changing the current directory.
              } else if (stack.length > 1) {
                previousCwd = stack.shift();
                effectiveCwd = stack[0];
                if (typeof effectiveCwd === "string" && effectiveCwd.startsWith("/")) settle(effectiveCwd);
                else markUncertain();
              } else {
                markUncertain();
              }
            } else {
              const rawOffset = Number(argText.slice(1));
              const offset = argText[0] === "+" ? rawOffset : stack.length - 1 - rawOffset;
              if (offset >= 0 && offset < stack.length) {
                const removed = stack.splice(offset, 1)[0];
                if (!nflag && offset === 0) {
                  previousCwd = removed;
                  effectiveCwd = stack[0];
                  if (typeof effectiveCwd === "string" && effectiveCwd.startsWith("/")) settle(effectiveCwd);
                  else markUncertain();
                } else if (!nflag && offset > 0) {
                  // removing another entry leaves the current directory alone
                } else if (nflag && offset === 0) {
                  // keep stack[0] as the current directory as bash does
                  stack.unshift(removed);
                  if (stack.length > 1) stack.splice(1, 1);
                }
              }
            }
          } else if (cmd === "pushd") {
            if (argText !== undefined && /^[+-]\d+$/.test(argText)) {
              const rawOffset = Number(argText.slice(1));
              const index = argText[0] === "+" ? rawOffset : stack.length - 1 - rawOffset;
              if (index >= 0 && index < stack.length) {
                const rotated = [...stack.slice(index), ...stack.slice(0, index)];
                stack.splice(0, stack.length, ...rotated);
                previousCwd = effectiveCwd;
                if (!nflag) {
                  effectiveCwd = stack[0];
                  if (typeof effectiveCwd === "string" && effectiveCwd.startsWith("/")) settle(effectiveCwd);
                  else markUncertain();
                }
              }
            } else if (!arg) {
              if (stack.length >= 2) {
                const old = stack[0];
                const other = stack[1];
                stack[0] = other;
                stack[1] = old;
                previousCwd = old;
                if (!nflag) {
                  effectiveCwd = stack[0];
                  if (typeof effectiveCwd === "string" && effectiveCwd.startsWith("/")) settle(effectiveCwd);
                  else markUncertain();
                }
              } else {
                markUncertain();
              }
            } else if (argText === "-") {
              const earlier = previousCwd;
              previousCwd = effectiveCwd;
              effectiveCwd = earlier;
              stack[0] = effectiveCwd;
              if (typeof effectiveCwd === "string" && effectiveCwd.startsWith("/")) settle(effectiveCwd);
              else markUncertain();
            } else {
              const dir = resolvePathText(arg.text, { cwd: effectiveCwd, home, homeUsers }, false);
              const state = dirState(dir, home);
              if (state === "missing") {
                // failed pushd leaves the stack and directory unchanged
              } else {
                previousCwd = effectiveCwd;
                if (nflag) {
                  if (stack.length > 1) stack.splice(1, 0, dir);
                  else stack.push(dir);
                } else {
                  stack.unshift(dir);
                  effectiveCwd = dir;
                }
                if (state === "unknown") markUncertain();
                else if (!nflag) settle(dir);
              }
            }
          } else if (!arg) {
            if (typeof home === "string" && home.startsWith("/")) {
              previousCwd = effectiveCwd;
              const dir = normalizeLexical(home);
              stack[0] = dir;
              settle(dir);
            } else {
              previousCwd = effectiveCwd;
              effectiveCwd = undefined;
              stack[0] = undefined;
              markUncertain();
            }
          } else if (argText === "-") {
            const earlier = previousCwd;
            if (typeof earlier === "string" && earlier.startsWith("/") && dirState(earlier, home) === "ok") {
              previousCwd = effectiveCwd;
              effectiveCwd = earlier;
              stack[0] = effectiveCwd;
              settle(effectiveCwd);
            } else if (typeof earlier === "string" && earlier.startsWith("/") && dirState(earlier, home) === "unknown") {
              previousCwd = effectiveCwd;
              effectiveCwd = earlier;
              stack[0] = effectiveCwd;
              markUncertain();
            }
            // a missing OLDPWD makes bash keep the current directory
          } else {
            const dir = resolvePathText(arg.text, { cwd: effectiveCwd, home, homeUsers }, false);
            const state = dirState(dir, home);
            if (state === "missing") {
              // failed cd keeps the current directory
            } else if (state === "ok") {
              previousCwd = effectiveCwd;
              stack[0] = dir;
              effectiveCwd = dir;
              settle(dir);
            } else {
              previousCwd = effectiveCwd;
              stack[0] = dir;
              effectiveCwd = dir;
              markUncertain();
            }
          }
        }
      }
    }
  }
  return undefined;
}

/**
 * The configured deny root a shell command names (absolute text, quoted
 * paths and redirection targets, globs that can reach one, `$PWD`/`$HOME`
 * expansions, `cd`/`pushd` directories, `~` aliases), or undefined.
 * @param {string} command
 * @param {{ cwd?: string, home?: string, denyPaths?: string[], homeAliases?: string[] }} options
 */
export function denyPathInCommand(
  command,
  { cwd, home = "/", denyPaths = [], homeAliases = [] } = {},
) {
  if (typeof command !== "string" || command === "" || denyPaths.length === 0) return undefined;
  const spellings = homeSpellings(home, homeAliases);
  const infos = buildRootInfos(denyPaths, spellings);
  if (infos.length === 0) return undefined;
  const homeUsers = homeUserNames(spellings);
  return evaluateCommand(command, { cwd, home, homeUsers, spellings, infos }, 0);
}

/**
 * The configured deny root a path value lands under, or undefined.
 * @param {string} value
 * @param {{ cwd?: string, home?: string, denyPaths?: string[], homeAliases?: string[] }} options
 */
export function pathInDeny(value, { cwd, home = "/", denyPaths = [], homeAliases = [] } = {}) {
  if (typeof value !== "string" || value === "" || denyPaths.length === 0) return undefined;
  const raw = value.trim();
  if (raw === "") return undefined;
  const spellings = homeSpellings(home, homeAliases);
  const homeUsers = homeUserNames(spellings);
  const resolved = resolvePath(raw, { cwd, home, homeUsers }, false);
  if (resolved.unknownHome) return raw;
  if (resolved.path === undefined) return undefined;
  const infos = buildRootInfos(denyPaths, spellings);
  if (infos.length === 0) return undefined;
  return matchNormal(resolved.path, infos, spellings);
}
