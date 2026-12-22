// pi-dockerized security guard — strict-mode tool scopes.
//
// `setting.allowed_tools` URL/path scopes are checked here; policy.mjs also
// handles `tool=SLUG` scopes for Composio's multi-execute tool. Path scopes
// resolve symlinks through the filesystem (lexically when a path is missing).

import { lstatSync, readlinkSync, realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { SITE } from "./site.mjs";

/** Lexically normalize a path (resolve `.`/`..`/duplicate slashes). */
export function normalizeLexical(p) {
  const absolute = p.startsWith("/");
  const parts = p.split("/");
  const stack = [];
  for (const part of parts) {
    if (part === "" || part === ".") continue;
    if (part === "..") {
      if (stack.length > 0) stack.pop();
      continue;
    }
    stack.push(part);
  }
  return (absolute ? "/" : "") + stack.join("/");
}

/**
 * Scope entries in `allowedTools` for one unknown tool. Entries are `name`
 * (or `name:*`, same thing: the tool is allowed, its values still scanned)
 * or `name:scope1+scope2` (checked by inScope). Composio action scopes are
 * interpreted by policy.mjs. Plain names keep working exactly as before.
 * Returns null when the tool is not listed, "*" for unrestricted, or the scope
 * array; the last matching entry wins.
 */
export function allowedScope(allowedTools, tool) {
  let scoped = null;
  for (const raw of allowedTools) {
    const entry = String(raw).trim();
    if (entry === tool) {
      scoped = "*";
      continue;
    }
    if (entry.startsWith(tool + ":")) {
      const scopes = entry
        .slice(tool.length + 1)
        .split("+")
        .map((s) => s.trim())
        .filter(Boolean);
      scoped = scopes.length === 0 || scopes.includes("*") ? "*" : scopes;
    }
  }
  return scoped;
}

const parseUrl = (value) => {
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) return undefined;
  try {
    return new URL(value);
  } catch {
    return undefined;
  }
};

// Path prefix on a segment boundary: /data covers /data and /data/x, never
// /database.
const underPath = (path, prefix) => {
  const base = prefix.replace(/\/+$/, "");
  return path === base || path.startsWith(base + "/") || base === "";
};

// Normalize a path and resolve symlinks in its longest existing prefix; a
// missing tail keeps its lexical spelling so nonexistent paths compare as
// written while a link escaping a scoped directory does not.
function realNormalize(path) {
  const folded = normalizeLexical(path);
  if (!folded.startsWith("/") || folded === "/") return folded;
  let current = folded;
  const tail = [];
  for (;;) {
    try {
      const real = normalizeLexical(realpathSync(current));
      return tail.length > 0 ? normalizeLexical(`${real}/${tail.reverse().join("/")}`) : real;
    } catch {
      const slash = current.lastIndexOf("/");
      if (slash <= 0) return folded;
      const part = current.slice(slash + 1);
      if (part !== "") tail.push(part);
      current = current.slice(0, slash) || "/";
    }
  }
}

// Percent-decode a URL pathname so encoded slashes and dot-segments cannot
// smuggle a different path past lexical normalization.
function decodePath(pathname) {
  if (!/%[0-9a-fA-F]{2}/.test(pathname)) return pathname;
  try {
    return decodeURIComponent(pathname);
  } catch {
    return pathname.replace(/%([0-9a-fA-F]{2})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
  }
}

const DEFAULT_PORTS = { http: "80", https: "443", ws: "80", wss: "443", ftp: "21" };
const defaultPort = (protocol) => DEFAULT_PORTS[protocol.replace(/:$/, "").toLowerCase()];
const normalizePort = (port) => (port === "" || port === undefined ? "" : String(Number(port)));
const effectivePort = (url) => normalizePort(url.port || defaultPort(url.protocol) || "");

// The port written in the scope itself (before URL normalization drops a
// default port), or undefined when the scope names no port. A schemeless
// scope (`localhost:6379`) counts its authority port too.
const explicitScopePort = (scope) => {
  let rest = scope.replace(/^[a-z][a-z0-9+.-]*:\/\//i, "");
  const end = rest.search(/[/?#]/);
  if (end >= 0) rest = rest.slice(0, end);
  const at = rest.lastIndexOf("@");
  if (at >= 0) rest = rest.slice(at + 1);
  let portText;
  if (rest.startsWith("[")) {
    const close = rest.indexOf("]");
    if (close >= 0 && rest[close + 1] === ":") portText = rest.slice(close + 2);
  } else {
    const colon = rest.lastIndexOf(":");
    if (colon >= 0) portText = rest.slice(colon + 1);
  }
  return portText !== undefined && /^\d+$/.test(portText) ? normalizePort(portText) : undefined;
};

/**
 * True when a URL value lies inside one scope. A scope is `host[/path]`
 * (`github.com/myorg`; subdomains of the host count), a full URL, or an
 * absolute path (matches nothing here). Only host, an explicit port and path
 * are compared, so the scope text in a query string or fragment does not count.
 */
function urlInScope(url, scope) {
  const parsed = parseUrl(scope) ?? parseUrl("https://" + scope);
  if (!parsed || scope.startsWith("/")) return false;
  const host = url.hostname.toLowerCase();
  const scopeHost = parsed.hostname.toLowerCase();
  if (host !== scopeHost && !host.endsWith("." + scopeHost)) return false;
  if (parseUrl(scope) && parsed.protocol !== url.protocol) return false;
  const scopePort = explicitScopePort(scope);
  if (scopePort !== undefined && scopePort !== effectivePort(url)) return false;
  return underPath(normalizeLexical(decodePath(url.pathname)), normalizeLexical(decodePath(parsed.pathname)));
}

/**
 * Whether a tool call stays inside its scopes: every URL and every absolute
 * path among its values must be inside one scope, and at least one value must
 * be (URLs and paths by the rules above, other values by equality or a
 * `scope/` prefix). Free text (queries, messages) is otherwise unconstrained.
 */
// `evil.example/x` or `github.com`: a tool may well fetch a bare host. A
// single label counts with a port (`localhost:6379/`).
const HOST_LIKE = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+(?::\d+)?(?:[/?#]\S*)?$/i;
const HOST_PORT = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?:\d+(?:[/?#]\S*)?$/i;
const EMBEDDED_URL = /[a-z][a-z0-9+.-]*:\/\/[^\s'"<>]*/gi;
// Schemes a WHATWG URL parser reads without `//` (`http:evil.com/x`,
// `https:\\evil.com`, `http:/x` all reach a host).
const SPECIAL_SCHEME = /^(?:https?|wss?|ftp|file):/i;

const parseSpecial = (value) => {
  if (!SPECIAL_SCHEME.test(value) || /^[a-z][a-z0-9+.-]*:\/\//i.test(value)) return undefined;
  try {
    return new URL(value);
  } catch {
    return null; // looks like one, cannot be parsed: fail closed
  }
};

// Schemes that are never a URL this guard lets an unknown tool reach.
const REFUSED_SCHEME = /^(?:javascript|data|vbscript|blob|about):/i;

/**
 * The URLs a value points at: itself (also schemeless, host-shaped) or, for
 * free text, every `scheme://` inside it. null when one cannot be parsed.
 */
function valueUrls(value) {
  if (REFUSED_SCHEME.test(value)) return null;
  const special = parseSpecial(value);
  if (special === null) return null;
  if (special) return [special];
  const url =
    parseUrl(value) ??
    (HOST_LIKE.test(value) || HOST_PORT.test(value) ? parseUrl("https://" + value) : undefined);
  if (url) return [url];
  // A scheme-like value that is not a supported URL (`javascript:alert(1)`,
  // `data:…`, `mailto:…`) is refused rather than treated as free text.
  if (/^[a-z][a-z0-9+.-]*:\S/i.test(value)) return null;
  if (!value.includes("://")) return [];
  const urls = (value.match(EMBEDDED_URL) ?? []).map(parseUrl);
  return urls.length > 0 && urls.every(Boolean) ? urls : null;
}

export function inScope(scopes, strings) {
  const scopePaths = scopes
    .filter((s) => typeof s === "string" && s.startsWith("/"))
    .map(realNormalize);
  let matched = false;
  for (const raw of strings) {
    if (typeof raw !== "string") continue;
    const value = raw.trim();
    if (value === "") continue;
    const urls = valueUrls(value);
    if (urls === null) return false; // an unparsable URL: fail closed
    if (urls.length > 0) {
      if (!urls.every((url) => scopes.some((s) => urlInScope(url, s)))) return false;
      matched = true;
    } else if (value.startsWith("/")) {
      const path = realNormalize(value);
      if (!scopePaths.some((s) => underPath(path, s))) {
        return false;
      }
      matched = true;
    } else if (scopes.some((s) => value === s || value.startsWith(s + "/"))) {
      matched = true;
    }
  }
  return matched;
}

// Symlink hops followed before a path counts as unresolvable.
const MAX_SYMLINK_HOPS = 40;
// Linux PATH_MAX (bytes, including the terminating NUL).
const PATH_MAX = 4096;

/**
 * Resolve symlinks and `.`/`..` in an absolute path the way the filesystem
 * would, without requiring the path to exist: existing components are
 * followed (symlinks included, with a hop bound), and once a component is
 * missing the rest is read lexically. Undefined when the input is not an
 * absolute path, is past PATH_MAX, or a link loop or unreadable entry cannot
 * be resolved: callers fail closed.
 */
export function resolveWriteTarget(input) {
  if (typeof input !== "string" || !input.startsWith("/")) return undefined;
  if (input.length > PATH_MAX) return undefined;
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

// The spaces Pi's normalizePath turns into a plain one.
const UNICODE_SPACES = /[\p{Zs}\uFEFF]/gu;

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
  if (out === "~") out = SITE.agentHome;
  else if (out.startsWith("~/")) out = `${SITE.agentHome}/${out.slice(2)}`;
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
