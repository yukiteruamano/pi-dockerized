#!/usr/bin/env node
// Keeps the security keys of the host-managed Pi settings intact.
//
// Extensions are Pi Packages installed with the official `pi install`, run in a
// throwaway container whose agent directory is a host directory (ext-agent/).
// `pi install` writes that directory's settings.json, and sessions later mount
// it read-only in place of the baked one. So the baked security defaults can no
// longer be guaranteed by the image alone; this script guarantees them instead:
//
//   ext-agent.mjs seed <dir>       create <dir>/settings.json from the baked
//                                  defaults when missing, then enforce
//   ext-agent.mjs enforce <dir>    reapply the security keys, keep everything else
//   ext-agent.mjs check <file> [--host]
//   ext-agent.mjs --base <file> ...  compare with <file> instead of the baked
//                                  settings.base.json (native installs)
//                                  exit 1 unless <file> holds the security keys
//                                  and none of PACKAGE_DENIED_KEYS; --host also
//                                  rejects keys that are not preferences (see
//                                  PREFERENCE_KEYS)
//
// `seed`/`enforce` run in the installer container after every `pi install`;
// `check` runs in entrypoint.sh before every session and fails closed.

import { readFileSync, writeFileSync, existsSync, mkdirSync } from "node:fs";
import { join } from "node:path";

// The baked reference copy (settings.base.json is also shadowed by the host
// file inside sessions, so the image keeps one that is never mounted over).
// Overridable only in tests.
const BASE_PATH =
  process.env.PI_DOCKERIZED_TEST === "1" && process.env.PI_DOCKERIZED_BASE_SETTINGS
    ? process.env.PI_DOCKERIZED_BASE_SETTINGS
    : "/usr/local/lib/pi-dockerized/settings.base.json";

// Settings whose value is part of the sandbox: project trust, where sessions
// live, telemetry and the default tool set. Everything else (packages, theme,
// model, ...) is the user's.
export const SECURITY_KEYS = [
  "defaultProjectTrust",
  "sessionDir",
  "enableInstallTelemetry",
  "defaultTools",
];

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
// (what `pi-dockerized extensions install` accepts). A local path would load
// code from wherever it points, possibly a directory the session can write.
const PACKAGE_SOURCE_RE = /^(npm:[^\s]+|git:[^\s]+|https:\/\/[^\s]+)$/;

// Resource filters inside a package entry select paths within the package;
// none may climb out of it or start at the root.
const FILTER_KEYS = ["extensions", "skills", "prompts", "themes"];
const unsafeFilter = (pattern) =>
  typeof pattern !== "string" || /(^|[\\/])\.\.([\\/]|$)/.test(pattern) || /^[!+-]?[\\/~]/.test(pattern);

/** Why one `packages` entry is refused, or "" when it is acceptable. */
export function packageProblem(entry) {
  const source = typeof entry === "string" ? entry : entry?.source;
  if (typeof source !== "string" || !PACKAGE_SOURCE_RE.test(source)) {
    return `package source ${JSON.stringify(source)} is not npm:, git: or https:`;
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

function readJson(path) {
  try {
    return JSON.parse(readFileSync(path, "utf8"));
  } catch (error) {
    throw new Error(`cannot read ${path}: ${error.message}`);
  }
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
  if (!host) {
    const denied = PACKAGE_DENIED_KEYS.filter((key) => key in settings).map(
      (key) => `${key} may not be set (it runs commands, loads code or routes traffic)`,
    );
    return [...pinned, ...denied, ...packageProblems(settings)];
  }
  const foreign = Object.keys(settings)
    .filter((key) => !SECURITY_KEYS.includes(key) && !PREFERENCE_KEYS.includes(key))
    .map((key) => `${key} is not a host setting`);
  return [...pinned, ...foreign];
}

/**
 * `settings` with the security keys of `base` applied, denied keys and
 * refused package entries dropped.
 */
export function enforced(settings, base) {
  const out = { ...settings };
  for (const key of SECURITY_KEYS) out[key] = base[key];
  for (const key of PACKAGE_DENIED_KEYS) delete out[key];
  if ("packages" in out) {
    out.packages = Array.isArray(out.packages)
      ? out.packages.filter((entry) => packageProblem(entry) === "")
      : [];
  }
  return out;
}

function enforce(dir, { create, basePath = BASE_PATH }) {
  const base = readJson(basePath);
  const file = join(dir, "settings.json");
  mkdirSync(dir, { recursive: true });
  if (!existsSync(file)) {
    if (!create) throw new Error(`${file} does not exist`);
    writeFileSync(file, JSON.stringify(base, null, 2) + "\n");
    return "seeded";
  }
  const current = readJson(file);
  if (violations(current, base).length === 0) return "ok";
  writeFileSync(file, JSON.stringify(enforced(current, base), null, 2) + "\n");
  return "repaired";
}

function main(argv) {
  // `--base FILE` replaces the baked reference copy: native installs
  // (native/install.sh) keep their own, with no image path in it.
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
    throw new Error("usage: ext-agent.mjs [--base FILE] seed|enforce <dir> | check <file> [--host]");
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

if (import.meta.url === `file://${process.argv[1]}`) {
  try {
    process.exit(main(process.argv.slice(2)));
  } catch (error) {
    console.error(`ext-agent: ${error.message}`);
    process.exit(1);
  }
}
