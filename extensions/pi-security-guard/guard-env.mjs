// pi-security-guard — configuration read once from the launcher's environment.
//
// The launcher validates ~/.config/pi-guard/config and passes the accepted
// lists as PI_DOCKERIZED_* newline-separated values (paths canonicalized):
//   PI_DOCKERIZED_DESTRUCTIVE_ALLOW_PATHS  destructive.allow_paths
//   PI_DOCKERIZED_SECRET_DENY_PATHS        secret.deny_paths
//   PI_DOCKERIZED_DISABLED_RULES           rule.off
//   PI_DOCKERIZED_RULE_MESSAGES            rule.message ("id: text" lines)
//   PI_DOCKERIZED_TRANSPARENT_WRAPPERS     wrapper.pass
//   PI_DOCKERIZED_COMMAND_TOOLS            tool.command ("name" or "name:field")
//
// There is no live reload: index.ts calls readGuardConfigEnv() once when the
// session loads the guard; a changed config applies to the next session.
// Everything is validated again here (defense in depth) and unknown/unsafe
// entries are dropped.

import { realpathSync } from "node:fs";
import { isDisablable, ruleMeta } from "./rules.mjs";
import { normalizeLexical } from "./scope.mjs";
import { SITE } from "./site.mjs";

export const WRAPPER_NAME = /^[A-Za-z0-9_.-]{1,64}$/;
export const TOOL_NAME = /^[^\s\x00-\x1f\x7f]{1,128}$/;
export const CWD_FIELD = /^[A-Za-z_][A-Za-z0-9_-]{0,63}$/;
export const MAX_RULE_MESSAGE = 400;

// Wrappers whose meaning the policy owns (shells, interpreters, core file and
// search tools, sandbox/privilege helpers): a user-declared transparent
// wrapper cannot be one of them.
export const RESERVED_WRAPPERS = new Set([
  "git",
  "rm",
  "rmdir",
  "unlink",
  "shred",
  "find",
  "fd",
  "rsync",
  "xargs",
  "parallel",
  "busybox",
  "env",
  "command",
  "exec",
  "nohup",
  "time",
  "timeout",
  "nice",
  "setsid",
  "stdbuf",
  "ionice",
  "chrt",
  "taskset",
  "sudo",
  "su",
  "doas",
  "pkexec",
  "run0",
  "sh",
  "bash",
  "dash",
  "zsh",
  "ksh",
  "ksh93",
  "fish",
  "pwsh",
  "powershell",
  "xonsh",
  "eval",
  "source",
  ".",
  "python",
  "python2",
  "python3",
  "node",
  "nodejs",
  "bun",
  "deno",
  "ruby",
  "perl",
  "php",
  "lua",
  "luajit",
  "awk",
  "gawk",
  "mawk",
  "nawk",
  "sed",
  "cat",
  "tee",
  "cp",
  "mv",
  "ln",
  "link",
  "install",
  "tar",
  "zip",
  "unzip",
  "curl",
  "wget",
  "ssh",
  "scp",
  "sftp",
  "docker",
  "podman",
  "nerdctl",
  "kubectl",
  "pi",
  "pi-guarded",
  "pi-security-guard",
]);

export function parseRuleMessage(entry) {
  if (typeof entry !== "string") return { error: "must be a string" };
  if (/[\x00-\x1f\x7f]/.test(entry)) return { error: "must be one line without control characters" };
  const at = entry.indexOf(":");
  if (at <= 0) return { error: "must be <rule-id>: <message>" };
  const id = entry.slice(0, at).trim();
  const text = entry.slice(at + 1).trim();
  if (!ruleMeta(id)) return { error: `unknown rule "${id}"` };
  if (text === "") return { error: "message is empty" };
  if (text.length > MAX_RULE_MESSAGE) return { error: `message is longer than ${MAX_RULE_MESSAGE} characters` };
  return { id, text };
}

export function parseCommandTool(entry) {
  if (typeof entry !== "string" || entry === "") return { error: "must be a non-empty tool name" };
  if (/[\x00-\x1f\x7f]/.test(entry)) return { error: "must be one line without control characters" };
  const at = entry.indexOf(":");
  const name = at >= 0 ? entry.slice(0, at) : entry;
  const cwdField = at >= 0 ? entry.slice(at + 1) : "";
  if (!TOOL_NAME.test(name)) return { error: "tool name must be 1-128 characters without whitespace" };
  if (at >= 0 && !CWD_FIELD.test(cwdField)) {
    return { error: "the optional working-directory field must be a valid field name (name or name:field)" };
  }
  return { name, cwdField: cwdField || undefined };
}

export function wrapperProblem(name) {
  if (typeof name !== "string" || !WRAPPER_NAME.test(name)) {
    return "wrapper name must be 1-64 characters of letters, digits, _ . -";
  }
  if (RESERVED_WRAPPERS.has(name.toLowerCase())) return "this wrapper name is reserved by the policy";
  return undefined;
}

const linesOf = (value) =>
  typeof value === "string"
    ? value
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter(Boolean)
    : [];

// Resolve symlinks (the deepest existing prefix, rest lexical) so a spelling
// that lands at the home or above it through a link is refused too.
export function realOrLexical(path) {
  const normalized = normalizeLexical(path);
  try {
    return normalizeLexical(realpathSync(normalized));
  } catch {
    const parts = normalized.split("/").filter(Boolean);
    for (let i = parts.length - 1; i >= 1; i--) {
      const prefix = `/${parts.slice(0, i).join("/")}`;
      try {
        const resolved = normalizeLexical(realpathSync(prefix));
        return normalizeLexical(`${resolved}/${parts.slice(i).join("/")}`);
      } catch {
        // keep walking up to an existing ancestor
      }
    }
    return normalized;
  }
}

export function homeRoots() {
  const homes = new Set();
  const names = [SITE.agentHome, ...(Array.isArray(SITE.agentHomeAliases) ? SITE.agentHomeAliases : [])];
  for (const name of names) {
    if (typeof name !== "string" || !name.startsWith("/") || name === "/") continue;
    for (const variant of [normalizeLexical(name), realOrLexical(name)]) {
      if (variant !== "/") homes.add(variant);
    }
  }
  return [...homes];
}

export function cleanPath(value, homes) {
  if (typeof value !== "string" || !value.startsWith("/") || value === "/") return undefined;
  if (/[\x00-\x1f\x7f]/.test(value)) return undefined;
  const normalized = normalizeLexical(value);
  if (normalized === "/") return undefined;
  const variants = [normalized];
  const resolved = realOrLexical(normalized);
  if (resolved !== normalized) variants.push(resolved);
  for (const variant of variants) {
    if (variant === "/") return undefined;
    for (const home of homes) {
      // Equal to a home spelling, or containing (an ancestor of) one.
      if (variant === home || home.startsWith(`${variant}/`)) return undefined;
    }
  }
  return normalized;
}

/**
 * Parse and defensively re-validate the guard configuration from an
 * environment object (default process.env). Called once per process.
 * @param {Record<string, string | undefined>} [env]
 */
export function readGuardConfigEnv(env = process.env) {
  const homes = homeRoots();
  const paths = (name) =>
    linesOf(env[name])
      .map((entry) => cleanPath(entry, homes))
      .filter(Boolean);
  const disabledRules = linesOf(env.PI_DOCKERIZED_DISABLED_RULES).filter((id) => isDisablable(id));
  const ruleMessages = {};
  for (const raw of linesOf(env.PI_DOCKERIZED_RULE_MESSAGES)) {
    const parsed = parseRuleMessage(raw);
    if (!parsed.error) ruleMessages[parsed.id] = parsed.text;
  }
  const transparentWrappers = linesOf(env.PI_DOCKERIZED_TRANSPARENT_WRAPPERS).filter(
    (name) => !wrapperProblem(name),
  );
  const commandTools = [];
  for (const raw of linesOf(env.PI_DOCKERIZED_COMMAND_TOOLS)) {
    const parsed = parseCommandTool(raw);
    if (!parsed.error) commandTools.push(parsed);
  }
  return {
    destructiveAllowPaths: paths("PI_DOCKERIZED_DESTRUCTIVE_ALLOW_PATHS"),
    secretDenyPaths: paths("PI_DOCKERIZED_SECRET_DENY_PATHS"),
    disabledRules,
    ruleMessages,
    transparentWrappers,
    commandTools,
  };
}
