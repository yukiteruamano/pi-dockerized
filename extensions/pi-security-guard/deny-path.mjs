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

import { lexCommand } from "./lex.mjs";
import { normalizeLexical } from "./scope.mjs";
import { cdParts } from "./shell.mjs";

const escapeRe = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

function normalizeValue(value, { cwd, home }) {
  if (typeof value !== "string") return undefined;
  let p = value.trim();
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
  if (p === "~" || p.startsWith("~/")) p = `${home}${p.slice(1)}`;
  else if (p.startsWith("${HOME}")) p = `${home}${p.slice(7)}`;
  else if (p.startsWith("$HOME")) p = `${home}${p.slice(5)}`;
  if (!p.startsWith("/")) {
    if (typeof cwd !== "string" || !cwd.startsWith("/")) return undefined;
    p = `${cwd}/${p}`;
  }
  return normalizeLexical(p);
}

function resolveCdDir(value, { cwd, home }) {
  if (typeof value !== "string" || value === "") return cwd;
  let p = value;
  if (p === "~" || p.startsWith("~/")) p = `${home}${p.slice(1)}`;
  else if (p.startsWith("${HOME}")) p = `${home}${p.slice(7)}`;
  else if (p.startsWith("$HOME")) p = `${home}${p.slice(5)}`;
  if (!p.startsWith("/")) {
    if (typeof cwd !== "string" || !cwd.startsWith("/")) return undefined;
    p = `${cwd}/${p}`;
  }
  return normalizeLexical(p);
}

/**
 * The configured deny root a shell command names (absolute text or any word
 * resolved against cwd, `cd`/`pushd` directories, `~` and `$HOME`), or
 * undefined.
 * @param {string} command
 * @param {{ cwd?: string, home?: string, denyPaths?: string[] }} options
 */
export function denyPathInCommand(command, { cwd, home = "/", denyPaths = [] } = {}) {
  if (typeof command !== "string" || command === "" || denyPaths.length === 0) return undefined;
  const expanded = command
    .replace(/(^|[\s'"=:(])~(?=\/|$)/g, (_, lead) => `${lead}${home}`)
    .replace(/\$\{HOME\}|\$HOME/g, home);
  for (const root of denyPaths) {
    const boundary = new RegExp(`${escapeRe(root)}(?=$|[/\\s'"):;,&|<>])`);
    if (boundary.test(expanded)) return root;
  }
  // The shell's own word splitting keeps a quoted path one word (including
  // spaces and relative spellings) and a `cd`/`pushd` changes where the
  // next relative word lands. Redirection targets are not words; the text
  // check above still catches absolute ones.
  const parts = cdParts(command) ?? [{ text: command, dir: undefined }];
  for (const part of parts) {
    const partCwd = part.dir === undefined ? cwd : resolveCdDir(part.dir, { cwd, home });
    if (partCwd === undefined) continue;
    let segments;
    try {
      segments = lexCommand(part.text);
    } catch {
      segments = [];
    }
    for (const segment of segments) {
      for (const word of segment) {
        if (word === "" || word.includes("://")) continue;
        const hit = pathInDeny(word, { cwd: partCwd, home, denyPaths });
        if (hit) return hit;
      }
    }
    // Fallback for malformed quoting the lexer skipped past.
    for (const token of part.text.split(/[\s;&|()<>`'"]+/)) {
      if (token === "" || token.includes("://")) continue;
      const hit = pathInDeny(token, { cwd: partCwd, home, denyPaths });
      if (hit) return hit;
    }
  }
  return undefined;
}

/**
 * The configured deny root a path value lands under, or undefined.
 * @param {string} value
 * @param {{ cwd?: string, home?: string, denyPaths?: string[] }} options
 */
export function pathInDeny(value, { cwd, home = "/", denyPaths = [] } = {}) {
  if (typeof value !== "string" || value === "" || denyPaths.length === 0) return undefined;
  const normalized = normalizeValue(value, { cwd, home });
  if (normalized === undefined) return undefined;
  for (const root of denyPaths) {
    if (normalized === root || normalized.startsWith(`${root}/`)) return root;
  }
  return undefined;
}
