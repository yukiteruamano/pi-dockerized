// pi-dockerized security guard — where the guard runs.
//
// Inside the image the agent home is /home/coder and the scratch dir /tmp/pi.
// A native install (install.sh) drops a site.json next to this file
// describing the host instead:
//
//   { "agentHome": "/var/home/me/toolbox", "agentHomeAliases": ["/home/me/toolbox"],
//     "scratchDir": "/tmp/pi", "minPolicy": "balanced", "gitHardening": true }
//
// minPolicy and gitHardening are floors (a system install in /opt/pi-guard
// sets them): the session's PI_DOCKERIZED_POLICY / _GIT_HARDENING may make the
// guard stricter, never weaker, so a plain `pi` started with
// PI_DOCKERIZED_POLICY=off still gets the floor.
//
// The file sits in the guard directory, which a native session sees read-only
// (pi-guarded binds it so), and the image never has one. Without it, or with
// an unusable value, the image defaults stand. Tests point at another file
// with PI_DOCKERIZED_SITE_FILE, honored only with PI_DOCKERIZED_TEST=1.

import { readFileSync } from "node:fs";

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
  const url =
    process.env.PI_DOCKERIZED_TEST === "1" && process.env.PI_DOCKERIZED_SITE_FILE
      ? new URL(`file://${process.env.PI_DOCKERIZED_SITE_FILE}`)
      : new URL("./site.json", import.meta.url);
  let raw;
  try {
    raw = readFileSync(url, "utf8");
  } catch {
    return { ...DEFAULTS, native: false };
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
