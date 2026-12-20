// pi-security-guard — path rules for the configured deny/allow paths.
//
// `secret.deny_paths` are extra protected roots: naming a path under one in a
// shell command, a read/write tool call or an unmodelled tool's paths is
// refused as backstop/secret-deny-path in every mode. `destructive.allow_paths`
// are roots where a recursive delete is treated like the scratch directory
// (no question); they never relax backstops or the secret rules.
//
// Pure, no I/O.

import { fileURLToPath } from "node:url";

import { normalizeLexical } from "./scope.mjs";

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
  const ensure = () => {
    if (token === null) token = { text: "", glob: false, nested: [] };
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
        while (i < len && /[0-9-]/.test(command[i])) i++;
        continue;
      }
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

function expandText(value, { cwd, home }) {
  let unresolved = false;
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
  if (p === "~" || p.startsWith("~/")) p = `${useHome()}${p.slice(1)}`;
  else if (p === "~+" || p.startsWith("~+/")) p = `${useCwd()}${p.slice(2)}`;
  else if (p.startsWith("~")) {
    unresolved = true;
    return { value: "", unresolved };
  }
  p = p.replace(/(?<!\u0001)\$\{(HOME|PWD)(?::?[-=][^{}]*)?\}/g, (_, name) =>
    name === "HOME" ? useHome() : useCwd(),
  );
  p = p.replace(/(?<!\u0001)\$(HOME|PWD)(?![A-Za-z0-9_])/g, (_, name) =>
    name === "HOME" ? useHome() : useCwd(),
  );
  return { value: p, unresolved };
}

function resolvePathText(value, { cwd, home }, keepMarkers = false) {
  if (typeof value !== "string") return undefined;
  let p = value;
  if (p === "" || /\0/.test(p)) return undefined;
  if (p.startsWith("@")) p = p.slice(1);
  if (p.startsWith("-") && p.includes("=")) p = p.slice(p.indexOf("=") + 1);
  if (/^file:\/\//i.test(p)) {
    try {
      p = fileURLToPath(p);
    } catch {
      return undefined;
    }
  } else if (/^[a-z][a-z0-9+.-]*:\/\//i.test(p)) {
    return undefined;
  }
  const expanded = expandText(p, { cwd, home });
  if (expanded.unresolved) return undefined;
  p = expanded.value;
  const plain = stripMarks(p);
  if (plain === "" || plain.startsWith("~")) return undefined;
  if (!plain.startsWith("/")) {
    if (typeof cwd !== "string" || !cwd.startsWith("/")) return undefined;
    p = `${cwd}/${p}`;
  }
  const normalized = normalizeLexical(p);
  return keepMarkers ? normalized : stripMarks(normalized);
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

function checkCandidate(value, glob, { cwd, home, spellings, infos }) {
  const normalized = resolvePathText(value, { cwd, home }, glob);
  if (normalized === undefined) return undefined;
  return glob ? matchGlob(normalized, infos, spellings) : matchNormal(normalized, infos, spellings);
}

function checkToken(token, cwd, options) {
  const text = token.text;
  if (text === "" || text.includes("://")) return undefined;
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
    if (eq > 0) {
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
    for (const piece of text.split(/[\s;&|()<>'"`=]+/)) {
      if (piece === "" || piece === text || piece.includes("://")) continue;
      const glob = token.glob && /[*?[]/.test(piece);
      hit = checkCandidate(piece, glob, { ...options, cwd });
      if (hit) return hit;
    }
  }
  return undefined;
}

function evaluateCommand(command, { cwd, home, spellings, infos }, depth) {
  let effectiveCwd = cwd;
  let previousCwd = cwd;
  const segments = tokenizeCommand(command);
  for (const segment of segments) {
    let commandIndex = -1;
    for (let i = 0; i < segment.length; i++) {
      const token = segment[i];
      if (token.nested && token.nested.length > 0 && depth < 6) {
        for (const inner of token.nested) {
          const nestedHit = evaluateCommand(inner, { cwd: effectiveCwd, home, spellings, infos }, depth + 1);
          if (nestedHit) return nestedHit;
        }
      }
      const hit = checkToken(token, effectiveCwd, { home, spellings, infos });
      if (hit) return hit;
      if (commandIndex < 0) {
        const plain = stripMarks(token.text);
        if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(plain)) continue;
        if (/^(?:builtin|command|exec|env)$/.test(plain)) continue;
        commandIndex = i;
      }
    }
    if (commandIndex >= 0) {
      const cmd = stripMarks(segment[commandIndex].text);
      if (cmd === "cd" || cmd === "pushd") {
        let argIndex = commandIndex + 1;
        while (argIndex < segment.length && /^(?:-[LPe@]+|--)$/.test(stripMarks(segment[argIndex].text))) argIndex++;
        const arg = segment[argIndex];
        if (!arg) {
          if (typeof home === "string" && home.startsWith("/")) {
            previousCwd = effectiveCwd;
            effectiveCwd = normalizeLexical(home);
          } else {
            effectiveCwd = undefined;
          }
        } else if (stripMarks(arg.text) === "-") {
          const earlier = previousCwd;
          previousCwd = effectiveCwd;
          effectiveCwd = earlier;
        } else {
          const dir = resolvePathText(arg.text, { cwd: effectiveCwd, home }, false);
          previousCwd = effectiveCwd;
          effectiveCwd = dir;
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
  return evaluateCommand(command, { cwd, home, spellings, infos }, 0);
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
  const normalized = resolvePathText(raw, { cwd, home }, false);
  if (normalized === undefined) return undefined;
  const spellings = homeSpellings(home, homeAliases);
  const infos = buildRootInfos(denyPaths, spellings);
  if (infos.length === 0) return undefined;
  return matchNormal(normalized, infos, spellings);
}
