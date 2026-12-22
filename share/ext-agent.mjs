#!/usr/bin/env node
// Keeps the security keys of the Pi settings (~/.pi/agent/settings.json)
// intact. Pi Packages, `pi config` and the user all write that file; this
// script reapplies the keys that are part of the sandbox and refuses keys
// that run commands or load code, leaving everything else alone.
//
//   ext-agent.mjs seed <dir>       create <dir>/settings.json from the reference
//                                  settings when missing, then enforce
//   ext-agent.mjs enforce <dir>    reapply the security keys, keep everything else
//   ext-agent.mjs check <file> [--host]
//                                  exit 1 unless <file> holds the security keys
//                                  and none of PACKAGE_DENIED_KEYS; --host also
//                                  rejects keys that are not preferences (see
//                                  PREFERENCE_KEYS)
//   ext-agent.mjs missing <dir>    list the npm: packages of <dir>/settings.json
//                                  that <dir>/npm does not hold (or not at the
//                                  pinned version): Pi would try to install
//                                  them at start, which a read-only sandbox
//                                  cannot do
//   ext-agent.mjs --base <file> ...  compare with <file> instead of the
//                                  settings.base.json next to this script
//
// install.sh runs `seed`/`enforce`; pi-guarded runs `check` before every
// session and fails closed.

import {
  readFileSync,
  writeFileSync,
  existsSync,
  mkdirSync,
  lstatSync,
  readlinkSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  chmodSync,
} from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

// The reference settings installed next to this script (share/, the data
// dir or /opt/pi-guard). Overridable only in tests.
const BASE_PATH =
  process.env.PI_DOCKERIZED_TEST === "1" && process.env.PI_DOCKERIZED_BASE_SETTINGS
    ? process.env.PI_DOCKERIZED_BASE_SETTINGS
    : join(dirname(fileURLToPath(import.meta.url)), "settings.base.json");

// Settings whose value is part of the sandbox: project trust, telemetry and
// the default tool set, pinned to the reference settings. Everything else
// (packages, theme, model, ...) is the user's.
export const SECURITY_KEYS = [
  "defaultProjectTrust",
  "enableInstallTelemetry",
  "defaultTools",
];

// Keys that must not be set at all: Pi's own defaults are the ones pi-guarded
// binds (the session dir under the agent dir, writable in the sandbox). A
// value written by a package or a host file would move sessions elsewhere, so
// they are violations when present and dropped by enforce.
export const ABSENT_KEYS = ["sessionDir"];

// Keys a host-written settings.json may carry besides the security keys: user
// preferences only. Left out on purpose: packages, extensions, skills, prompts
// and themes (they load code or paths), externalEditor, shellPath,
// shellCommandPrefix, npmCommand and selfUpdateCommand (they run commands),
// httpProxy (routes traffic), enableAnalytics and trackingId (telemetry),
// deviceId (identity).
export const PREFERENCE_KEYS = [
  "$schema",
  "defaultThinkingLevel",
  "hideThinkingBlock",
  "notices",
  // Replaced by `notices` in Pi 1.6.1, which migrates it on load; kept so
  // host files seeded before that still pass `check --host`.
  "showCacheMissNotices",
  "cacheWarming",
  "steeringMode",
  "followUpMode",
  "doubleEscapeAction",
  "treeFilterMode",
  "theme",
  "quietStartup",
  "tuiMode",
  "fullscreenExitOutput",
  "fullscreenScrollbar",
  "fullscreenCopyOnSelect",
  "fullscreenWheelScrollLines",
  "editorPaddingX",
  "outputPad",
  "autocompleteMaxVisible",
  "showHardwareCursor",
  "terminal",
  "images",
  "markdown",
  "transport",
  "httpIdleTimeoutMs",
  "websocketConnectTimeoutMs",
  "retry",
  "compaction",
  "branchSummary",
  "codemode",
  "enableSkillCommands",
  "collapseChangelog",
  "warnings",
  "defaultProvider",
  "defaultModel",
  "modelThinkingLevels",
  "thinkingBudgets",
  "enabledModels",
];

// Keys the packages file (written by `pi install`, and by any install script
// the package runs) may never carry: they run commands, load code from a path
// or route traffic. `pi install` itself only writes `packages`. selfUpdateCommand
// matters because `extensions update` runs `pi update`, which executes it.
// skills/prompts/themes at the top level are paths Pi loads as they are, and
// a session can write to some paths (the project, prompts/, themes/).
export const PACKAGE_DENIED_KEYS = [
  "shellPath",
  "shellCommandPrefix",
  "npmCommand",
  "selfUpdateCommand",
  "externalEditor",
  "httpProxy",
  "extensions",
  "skills",
  "prompts",
  "themes",
];

// Package sources the packages file may declare: registry and remote git only
// (what `pi install` takes from a registry or a remote). A local path would load
// code from wherever it points, possibly a directory the session can write.
const PACKAGE_SOURCE_RE = /^(npm:[^\s]+|git:[^\s]+|https:\/\/[^\s]+)$/;

// Resource filters inside a package entry select paths within the package;
// none may climb out of it or start at the root.
const FILTER_KEYS = ["extensions", "skills", "prompts", "themes"];
const unsafeFilter = (pattern) =>
  typeof pattern !== "string" || /(^|[\\/])\.\.([\\/]|$)/.test(pattern) || /^[!+-]?[\\/~]/.test(pattern);

/**
 * The bare package name and version of an `npm:` source, or undefined when the
 * name is not one npm could serve: a bare name or `@scope/name`, with no `..`,
 * no leading `/` and no other `/`. Any other name would climb out of
 * npm/node_modules when joined into a path.
 */
export function npmPackageName(source) {
  if (typeof source !== "string" || !source.startsWith("npm:")) return undefined;
  const body = source.slice(4);
  const scoped = body.startsWith("@");
  const at = body.indexOf("@", scoped ? 1 : 0);
  const name = at === -1 ? body : body.slice(0, at);
  const version = at === -1 ? undefined : body.slice(at + 1);
  const parts = (scoped ? name.slice(1) : name).split("/");
  if (parts.length !== (scoped ? 2 : 1)) return undefined;
  if (parts.some((part) => part === "" || part === "." || part === ".." || /[\\\s]/.test(part))) {
    return undefined;
  }
  return { name, version };
}

/** Why one `packages` entry is refused, or "" when it is acceptable. */
export function packageProblem(entry) {
  const source = typeof entry === "string" ? entry : entry?.source;
  if (typeof source !== "string" || !PACKAGE_SOURCE_RE.test(source)) {
    return `package source ${JSON.stringify(source)} is not npm:, git: or https:`;
  }
  if (source.startsWith("npm:") && !npmPackageName(source)) {
    return `package source ${JSON.stringify(source)} is not an npm package name`;
  }
  if (typeof entry === "object") {
    for (const key of FILTER_KEYS) {
      if (key in entry && (!Array.isArray(entry[key]) || entry[key].some(unsafeFilter))) {
        return `package ${source}: ${key} filter leaves the package`;
      }
    }
  }
  return "";
}

const packageProblems = (settings) =>
  "packages" in settings
    ? Array.isArray(settings.packages)
      ? settings.packages.map(packageProblem).filter(Boolean)
      : ["packages is not a list"]
    : [];

const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

function readJsonText(path) {
  let text;
  try {
    text = readFileSync(path, "utf8");
  } catch (error) {
    throw new Error(`cannot read ${path}: ${error.message}`);
  }
  try {
    return { text, data: JSON.parse(text) };
  } catch (error) {
    throw new Error(`cannot read ${path}: ${error.message}`);
  }
}

function readJson(path) {
  return readJsonText(path).data;
}

/**
 * Problems with `settings`: security keys that differ from `base`, keys from
 * PACKAGE_DENIED_KEYS, and, with `host`, keys that are neither security keys
 * nor preferences.
 */
export function violations(settings, base, { host = false } = {}) {
  if (settings === null || typeof settings !== "object" || Array.isArray(settings)) {
    return ["settings is not a JSON object"];
  }
  const pinned = SECURITY_KEYS.filter((key) => !same(settings[key], base[key])).map(
    (key) =>
      `${key} is ${JSON.stringify(settings[key])}, expected ${JSON.stringify(base[key])}`,
  );
  const absent = ABSENT_KEYS.filter((key) => settings[key] !== undefined).map(
    (key) => `${key} may not be set (${JSON.stringify(settings[key])})`,
  );
  if (!host) {
    const denied = PACKAGE_DENIED_KEYS.filter((key) => key in settings).map(
      (key) => `${key} may not be set (it runs commands, loads code or routes traffic)`,
    );
    return [...pinned, ...absent, ...denied, ...packageProblems(settings)];
  }
  const foreign = Object.keys(settings)
    .filter((key) => !SECURITY_KEYS.includes(key) && !ABSENT_KEYS.includes(key) && !PREFERENCE_KEYS.includes(key))
    .map((key) => `${key} is not a host setting`);
  return [...pinned, ...absent, ...foreign];
}

/**
 * `settings` with the security keys of `base` applied, denied keys and
 * refused package entries dropped.
 */
export function enforced(settings, base) {
  const out = { ...settings };
  for (const key of SECURITY_KEYS) out[key] = base[key];
  for (const key of ABSENT_KEYS) delete out[key];
  for (const key of PACKAGE_DENIED_KEYS) delete out[key];
  if ("packages" in out) {
    out.packages = Array.isArray(out.packages)
      ? out.packages.filter((entry) => packageProblem(entry) === "")
      : [];
  }
  return out;
}

// Replace `file` in one step (a temporary file renamed over it), so neither a
// crash nor a Pi reading it at the same time sees it half written. A link
// (dotfiles) stays a link: its target is what gets replaced, even when the
// target does not exist yet (a dangling link).
function writeAtomic(file, text) {
  let target = file;
  try {
    target = realpathSync(file);
  } catch {
    // A dangling link resolves to nothing yet: write where the link points, so
    // the link stays a link instead of being replaced by a regular file.
    let link;
    try {
      link = lstatSync(file).isSymbolicLink() ? readlinkSync(file, "utf8") : undefined;
    } catch {
      link = undefined; // not there yet: create it under its own name
    }
    if (link !== undefined) target = resolve(dirname(file), link);
  }
  let mode; // an existing file keeps its permissions, a new one follows the umask
  try {
    mode = statSync(target).mode & 0o777;
  } catch {
    // a new target follows the umask
  }
  const tmp = `${target}.tmp-${process.pid}`;
  try {
    writeFileSync(tmp, text, { flag: "wx" });
    if (mode !== undefined) chmodSync(tmp, mode);
    renameSync(tmp, target);
  } catch (error) {
    rmSync(tmp, { force: true });
    throw error;
  }
}

function enforce(dir, { create, basePath = BASE_PATH }) {
  const base = readJson(basePath);
  const file = join(dir, "settings.json");
  mkdirSync(dir, { recursive: true });
  if (!existsSync(file)) {
    if (!create) throw new Error(`${file} does not exist`);
    writeAtomic(file, JSON.stringify(base, null, 2) + "\n");
    return "seeded";
  }
  // Pi packages and the user write settings.json too: judge and replace one
  // reading of the file, and when another writer got between the read and the
  // rename, start over from what is there instead of dropping their keys.
  for (let attempt = 0; attempt < 3; attempt++) {
    const { text, data } = readJsonText(file);
    if (violations(data, base).length === 0) return "ok";
    const next = JSON.stringify(enforced(data, base), null, 2) + "\n";
    let now;
    try {
      now = readFileSync(file, "utf8");
    } catch {
      now = undefined;
    }
    if (now !== text) continue;
    writeAtomic(file, next);
    return "repaired";
  }
  throw new Error(`${file} keeps changing: nothing written`);
}

/**
 * The npm: package sources of `settings` that `agentDir`/npm/node_modules
 * does not hold, or holds at another version than the exact one pinned.
 */
export function missingPackages(settings, agentDir) {
  const list = Array.isArray(settings?.packages) ? settings.packages : [];
  const missing = [];
  for (const entry of list) {
    const source = typeof entry === "string" ? entry : entry?.source;
    const parsed = npmPackageName(source);
    if (!parsed) continue;
    const { name, version } = parsed;
    let installed;
    try {
      installed = JSON.parse(
        readFileSync(join(agentDir, "npm", "node_modules", name, "package.json"), "utf8"),
      ).version;
    } catch {
      missing.push(source);
      continue;
    }
    if (version && /^\d+\.\d+\.\d+(?:[-+][\w.-]+)?$/.test(version) && installed !== version) {
      missing.push(source);
    }
  }
  return missing;
}

function main(argv) {
  // `--base FILE` replaces the reference copy next to this script.
  const args = [...argv];
  let basePath = BASE_PATH;
  const at = args.indexOf("--base");
  if (at !== -1) {
    basePath = args[at + 1];
    if (!basePath) throw new Error("--base needs a file");
    args.splice(at, 2);
  }
  const [command, target, flag] = args;
  if (!target) {
    throw new Error(
      "usage: ext-agent.mjs [--base FILE] seed|enforce|missing <dir> | check <file> [--host]",
    );
  }
  if (command === "missing") {
    for (const source of missingPackages(readJson(join(target, "settings.json")), target)) {
      console.log(source);
    }
    return 0;
  }
  if (command === "seed" || command === "enforce") {
    const result = enforce(target, { create: command === "seed", basePath });
    if (result !== "ok") console.log(`settings.json ${result}`);
    return 0;
  }
  if (command === "check") {
    const found = violations(readJson(target), readJson(basePath), {
      host: flag === "--host",
    });
    if (found.length === 0) return 0;
    console.error(`${target} breaks the sandbox settings:`);
    for (const line of found) console.error(`  - ${line}`);
    return 1;
  }
  throw new Error(`unknown command "${command}"`);
}

// Run as a script, however it was named: through a link (a home under
// /home -> /var/home), or from a path with spaces or non-ASCII characters,
// which import.meta.url holds resolved and percent-encoded. A mismatch would
// skip main() and exit 0, so `check` would pass any settings. An entry path
// carrying this script's name that cannot be resolved is not an import
// either: it throws, so the process exits non-zero instead of 0.
function invokedDirectly() {
  if (!process.argv[1]) return false;
  const self = fileURLToPath(import.meta.url);
  if (process.argv[1] === self) return true;
  try {
    return realpathSync(process.argv[1]) === realpathSync(self);
  } catch (error) {
    if (basename(process.argv[1]) === basename(self)) {
      throw new Error(`cannot resolve ${process.argv[1]}: ${error.message}`);
    }
    return false;
  }
}

try {
  if (invokedDirectly()) process.exit(main(process.argv.slice(2)));
} catch (error) {
  console.error(`ext-agent: ${error.message}`);
  process.exit(1);
}
