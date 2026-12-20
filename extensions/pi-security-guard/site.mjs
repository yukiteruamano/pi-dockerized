// pi-dockerized security guard — where the guard runs.
//
// install.sh writes a site.json next to this file describing the host:
//
//   { "agentHome": "/var/home/me/toolbox", "agentHomeAliases": ["/home/me/toolbox"],
//     "scratchDir": "/tmp/pi", "minPolicy": "balanced", "gitHardening": true }
//
// minPolicy and gitHardening are floors (a system install in /opt/pi-guard
// sets them): the session's PI_DOCKERIZED_POLICY / _GIT_HARDENING may make the
// guard stricter, never weaker, so a plain `pi` started with
// PI_DOCKERIZED_POLICY=off still gets the floor.
//
// The file sits in the guard directory, which a session sees read-only
// (pi-guarded binds it so). An installed guard (policies/ beside this file)
// must have its own site.json: missing or unreadable, it fails to load rather
// than guessing the image defaults. Without one in a development checkout
// (the tests, a guard copied by hand) the DEFAULTS below stand: a placeholder
// home and no floors. A file that exists but cannot be read as a site is
// refused, never guessed around. Tests point at another file
// with PI_DOCKERIZED_SITE_FILE, honored only with PI_DOCKERIZED_TEST=1 and
// only for a guard with no site.json of its own: an installed guard never
// trades its floors for a file a session names (`PI_DOCKERIZED_TEST=1
// PI_DOCKERIZED_SITE_FILE=… pi`).

import { existsSync, readFileSync } from "node:fs";

const DEFAULTS = {
  agentHome: "/home/coder",
  agentHomeAliases: [],
  scratchDir: "/tmp/pi",
  minPolicy: "off",
  gitHardening: false,
};
const MODES = ["off", "balanced", "strict"];

// An absolute path without `.`/`..`/empty segments (`//`), trailing slash or
// control bytes: the guard compares it with normalized paths.
const cleanAbsolute = (value) =>
  typeof value === "string" &&
  /^\/[^\0-\x1f]*$/.test(value) &&
  value !== "/" &&
  !value.endsWith("/") &&
  !value.slice(1).split("/").some((part) => part === "" || part === "." || part === "..");

function load() {
  const own = new URL("./site.json", import.meta.url);
  const installed = existsSync(new URL("./policies", import.meta.url));
  const ownExists = existsSync(own);
  const seam =
    process.env.PI_DOCKERIZED_TEST === "1" && process.env.PI_DOCKERIZED_SITE_FILE && !ownExists
      ? new URL(`file://${process.env.PI_DOCKERIZED_SITE_FILE}`)
      : undefined;
  const url = seam ?? own;
  let raw;
  try {
    raw = readFileSync(url, "utf8");
  } catch (error) {
    // An installed guard has a policies/ directory beside its files: without
    // its own site.json it cannot know the host home or floors, so refuse to
    // guess instead of falling back to the image defaults. A development
    // checkout (no policies/ beside site.mjs) without its own site.json keeps
    // the defaults; a site file that exists but cannot be read is an error.
    if (url === own && !installed && !ownExists) return { ...DEFAULTS, native: false };
    throw new Error(`[pi-security-guard] site.json is missing or unreadable (${error.code || error.message})`);
  }
  let data;
  try {
    data = JSON.parse(raw);
  } catch (error) {
    // A broken site file would silently fall back to /home/coder, which
    // protects nothing on a host: refuse to guess.
    throw new Error(`[pi-security-guard] site.json is not valid JSON (${error.message})`);
  }
  if (!cleanAbsolute(data?.agentHome)) {
    throw new Error("[pi-security-guard] site.json: agentHome must be an absolute path");
  }
  const aliases = Array.isArray(data.agentHomeAliases) ? data.agentHomeAliases : [];
  if (!aliases.every(cleanAbsolute)) {
    throw new Error("[pi-security-guard] site.json: agentHomeAliases must be absolute paths");
  }
  const scratchDir = data.scratchDir ?? DEFAULTS.scratchDir;
  if (!cleanAbsolute(scratchDir)) {
    throw new Error("[pi-security-guard] site.json: scratchDir must be an absolute path");
  }
  const minPolicy = data.minPolicy ?? DEFAULTS.minPolicy;
  if (!MODES.includes(minPolicy)) {
    throw new Error("[pi-security-guard] site.json: minPolicy must be off, balanced or strict");
  }
  const gitHardening = data.gitHardening ?? DEFAULTS.gitHardening;
  if (typeof gitHardening !== "boolean") {
    throw new Error("[pi-security-guard] site.json: gitHardening must be true or false");
  }
  return {
    agentHome: data.agentHome,
    agentHomeAliases: aliases,
    scratchDir,
    minPolicy,
    gitHardening,
    native: true,
  };
}

export const SITE = Object.freeze(load());

/**
 * The policy mode in force: the requested one (unknown or unset means
 * "balanced"), raised to the site's floor.
 */
export function effectivePolicy(requested) {
  const mode = String(requested || "balanced").toLowerCase();
  const named = mode === "none" ? "off" : mode;
  const asked = MODES.includes(named) ? named : "balanced";
  return MODES.indexOf(asked) >= MODES.indexOf(SITE.minPolicy) ? asked : SITE.minPolicy;
}

/** Destructive-git refusal: only an explicit "0" turns it off, never below the floor. */
export function effectiveGitHardening(requested) {
  return requested !== "0" || SITE.gitHardening;
}
