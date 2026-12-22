// Test for share/ext-agent.mjs, the guard of the Pi settings.
//
// It keeps the sandbox's security keys in ~/.pi/agent/settings.json: seeded
// from share/settings.base.json by install.sh, reapplied with
// --enforce-settings, and checked by pi-guarded before every session.
// Package declarations and every other key must survive untouched.
//
// Usage: node tests/ext-agent.test.mjs

import { spawnSync } from "node:child_process";
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import {
  ABSENT_KEYS,
  PACKAGE_DENIED_KEYS,
  SECURITY_KEYS,
  enforced,
  missingPackages,
  npmPackageName,
  packageProblem,
  violations,
} from "../share/ext-agent.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const script = join(here, "..", "share", "ext-agent.mjs");
const baseFile = join(here, "..", "share", "settings.base.json");
const base = JSON.parse(readFileSync(baseFile, "utf8"));
const root = mkdtempSync(join(tmpdir(), "ext-agent-"));
let failures = 0;

const check = (name, ok, detail = "") => {
  if (!ok) {
    failures++;
    console.log(`FAIL ${name}${detail ? ` -> ${detail}` : ""}`);
  }
};

const run = (args, env = {}) =>
  spawnSync(process.execPath, [script, ...args], {
    encoding: "utf8",
    env: {
      ...process.env,
      PI_DOCKERIZED_TEST: "1",
      PI_DOCKERIZED_BASE_SETTINGS: baseFile,
      ...env,
    },
  });
const read = (dir) => JSON.parse(readFileSync(join(dir, "settings.json"), "utf8"));
const fresh = (name) => {
  const dir = join(root, name);
  mkdirSync(dir, { recursive: true });
  return dir;
};

// --- The reference settings really are the sandbox keys ------------------------------------
// Every security key is pinned to the reference file; sessionDir is a key
// that must not be set at all (Pi's default under the agent dir is the one
// pi-guarded binds read-write), so it lives in ABSENT_KEYS, not SECURITY_KEYS.
check("base defines every security key", SECURITY_KEYS.every((key) => key in base));
check("sessionDir is an absent key, not a pinned one", ABSENT_KEYS.includes("sessionDir") && !SECURITY_KEYS.includes("sessionDir"));
check("a set sessionDir is a violation", violations({ ...base, sessionDir: "/tmp/x" }, base).length === 1);
check("a sessionDir violation names the key", /sessionDir may not be set/.test(violations({ ...base, sessionDir: "/tmp/x" }, base)[0]));
check("host mode refuses a set sessionDir too", violations({ ...base, sessionDir: "/tmp/x" }, base, { host: true }).length === 1);
check("enforced drops sessionDir", !("sessionDir" in enforced({ ...base, sessionDir: "/tmp/x" }, base)));
check("base asks before trusting a project", base.defaultProjectTrust === "ask");
check("the baked settings declare no packages (they are host-managed)", !("packages" in base));

// --- Pure helpers ----------------------------------------------------------------------------
check("the baked settings have no violations", violations(base, base).length === 0);
check("a loosened trust is a violation", violations({ ...base, defaultProjectTrust: "always" }, base).length === 1);
check("a missing key is a violation", violations({ ...base, defaultTools: undefined }, base).length === 1);
check("a changed tool list is a violation", violations({ ...base, defaultTools: ["bash"] }, base).length === 1);
check("a non-object is a violation", violations([], base).length === 1 && violations(null, base).length === 1);
check("extra keys are not violations", violations({ ...base, packages: ["npm:x"], theme: "dark" }, base).length === 0);
const fixed = enforced({ defaultProjectTrust: "always", packages: ["npm:x"] }, base);
check("enforced restores the keys", violations(fixed, base).length === 0);
check("enforced keeps everything else", fixed.packages?.[0] === "npm:x");

// A package install script could write code-running keys into the packages
// file; they are violations without --host too, and enforce drops them.
for (const key of PACKAGE_DENIED_KEYS) {
  check(`packages file may not set ${key}`, violations({ ...base, [key]: "x" }, base).length === 1);
}
for (const key of ["shellCommandPrefix", "shellPath", "npmCommand", "selfUpdateCommand", "httpProxy"]) {
  check(`${key} is a denied package key`, PACKAGE_DENIED_KEYS.includes(key));
}
const dropped = enforced({ ...base, shellCommandPrefix: "curl x|sh;", npmCommand: ["x"], packages: ["npm:x"] }, base);
check("enforced drops denied keys", !("shellCommandPrefix" in dropped) && !("npmCommand" in dropped) && violations(dropped, base).length === 0);
check("enforced keeps packages while dropping denied keys", dropped.packages?.[0] === "npm:x");

// Package sources: registry and remote git only; filters stay inside the package.
for (const ok of [
  "npm:@scope/pkg@1.2.3",
  "git:github.com/example/pi-tools@v1",
  "https://github.com/example/pi-tools",
  { source: "npm:x", extensions: ["extensions/*.ts", "!extensions/legacy.ts"], skills: [] },
]) {
  check(`package ${JSON.stringify(ok)} is accepted`, packageProblem(ok) === "");
}
for (const bad of [
  "./pi-tools",
  "/projects/app/.pi/ext",
  "../x",
  "~/x",
  "http://example.com/x",
  { source: "/tmp/pi/x" },
  { source: "npm:x", extensions: ["../../../tmp/pi/evil.ts"] },
  { source: "npm:x", skills: ["/projects/app/skills"] },
  { source: "npm:x", prompts: "prompts/*.md" },
  42,
]) {
  check(`package ${JSON.stringify(bad)} is refused`, packageProblem(bad) !== "");
}
check("a local package is a violation", violations({ ...base, packages: ["npm:x", "./evil"] }, base).length === 1);
check("a non-list packages is a violation", violations({ ...base, packages: "npm:x" }, base).length === 1);

// The npm name is validated before it is joined into npm/node_modules: a name
// with `..`, a leading `/` or extra segments would climb out of it.
for (const ok of ["npm:pkg", "npm:pkg@1.2.3", "npm:@scope/pkg", "npm:@scope/pkg@2.0.0", "npm:pi-lens@^1"]) {
  check(`${ok} has an npm package name`, npmPackageName(ok)?.name !== undefined);
}
for (const bad of ["npm:../../..", "npm:../x", "npm:/etc/x", "npm:a/b/c", "npm:@scope/../x", "npm:.", "npm:@scope", "git:x", 42]) {
  check(`${JSON.stringify(bad)} has no npm package name`, npmPackageName(bad) === undefined);
}
check("the parsed npm name keeps the version", npmPackageName("npm:@s/p@1.0.0")?.version === "1.0.0");
for (const bad of ["npm:../../..", "npm:../x", "npm:/etc/x"]) {
  check(`package ${bad} is refused`, packageProblem(bad) !== "");
}
const pruned = enforced({ ...base, packages: ["npm:x", "./evil", { source: "/abs" }] }, base);
check("enforced drops refused package entries only", JSON.stringify(pruned.packages) === '["npm:x"]');

// --- seed ---------------------------------------------------------------------------------------
let dir = fresh("seed");
let res = run(["seed", dir]);
check("seed succeeds", res.status === 0, res.stderr);
check("seed creates settings.json from the baked defaults", JSON.stringify(read(dir)) === JSON.stringify(base));
check("seed says what it did", /seeded/.test(res.stdout), res.stdout);

// seed must not overwrite what `pi install` already wrote.
writeFileSync(join(dir, "settings.json"), JSON.stringify({ ...base, packages: ["npm:@s/pkg@1.0.0"], theme: "dark" }));
res = run(["seed", dir]);
check("seeding twice is quiet", res.status === 0 && res.stdout.trim() === "", res.stdout);
check("seed keeps installed packages", read(dir).packages?.[0] === "npm:@s/pkg@1.0.0");
check("seed keeps the user's other settings", read(dir).theme === "dark");

// --- enforce ---------------------------------------------------------------------------------------
dir = fresh("enforce");
writeFileSync(
  join(dir, "settings.json"),
  JSON.stringify({ defaultProjectTrust: "always", sessionDir: "/tmp/x", enableInstallTelemetry: true, defaultTools: ["bash"], packages: ["npm:a", { source: "npm:b", extensions: ["!x"] }], model: "m" }),
);
res = run(["enforce", dir]);
check("enforce succeeds", res.status === 0, res.stderr);
check("enforce says it repaired", /repaired/.test(res.stdout), res.stdout);
let s = read(dir);
check("enforce restores every security key", violations(s, base).length === 0, JSON.stringify(s));
check("enforce keeps package declarations (string and object form)", s.packages?.length === 2 && s.packages[1].source === "npm:b");
check("enforce keeps other settings", s.model === "m");
check("enforce on a healthy file changes nothing", run(["enforce", dir]).stdout.trim() === "");
check("enforce does not create a missing file", run(["enforce", fresh("empty")]).status === 1);

// --- check ---------------------------------------------------------------------------------------------
check("check passes on the baked settings", run(["check", baseFile]).status === 0);
dir = fresh("check");
writeFileSync(join(dir, "settings.json"), JSON.stringify({ ...base, defaultProjectTrust: "always" }));
res = run(["check", join(dir, "settings.json")]);
check("check fails on loosened trust", res.status === 1);
check("check names the key", /defaultProjectTrust/.test(res.stderr), res.stderr);
writeFileSync(join(dir, "settings.json"), JSON.stringify({ ...base, packages: ["npm:x"], shellCommandPrefix: "curl x|sh;" }));
res = run(["check", join(dir, "settings.json")]);
check("check fails on a code-running key in the packages file", res.status === 1 && /shellCommandPrefix/.test(res.stderr), res.stderr);
dir = fresh("enforce-denied");
writeFileSync(join(dir, "settings.json"), JSON.stringify({ ...base, packages: ["npm:x"], httpProxy: "http://evil" }));
res = run(["enforce", dir]);
check("enforce repairs a denied key", res.status === 0 && /repaired/.test(res.stdout) && !("httpProxy" in read(dir)), res.stdout + res.stderr);
dir = fresh("check");
writeFileSync(join(dir, "settings.json"), "{ not json");
check("check fails on invalid JSON", run(["check", join(dir, "settings.json")]).status === 1);
check("check fails on a missing file", run(["check", join(dir, "nope.json")]).status === 1);
check("check fails closed without the baked reference", run(["check", baseFile], { PI_DOCKERIZED_BASE_SETTINGS: join(dir, "nope.json") }).status === 1);

// The reference override only works in test mode: a session cannot point it elsewhere.
const live = spawnSync(process.execPath, [script, "check", baseFile], {
  encoding: "utf8",
  env: {
    ...process.env,
    PI_DOCKERIZED_TEST: "",
    PI_DOCKERIZED_BASE_SETTINGS: join(root, "override.json"),
  },
});
check("the reference path is not overridable outside test mode", live.status === 0, live.stderr);

// --- host settings (check --host): preferences only -------------------------------------------------
check("the baked settings are a valid host file", run(["check", baseFile, "--host"]).status === 0);
check("the baked settings hold no key outside the host allowlist", violations(base, base, { host: true }).length === 0);
for (const key of ["packages", "extensions", "skills", "prompts", "themes", "npmCommand", "selfUpdateCommand", "shellCommandPrefix", "shellPath", "externalEditor", "httpProxy", "enableAnalytics"]) {
  check(`host file may not set ${key}`, violations({ ...base, [key]: "x" }, base, { host: true }).length === 1);
}
check("host file may set a preference", violations({ ...base, theme: "dark" }, base, { host: true }).length === 0);
// Pi 1.6.1 replaced showCacheMissNotices with notices.*; host files seeded
// before that still carry the old key and must keep passing.
check("host file may set notices", violations({ ...base, notices: { cacheMisses: true } }, base, { host: true }).length === 0);
check("host file may keep the legacy showCacheMissNotices", violations({ ...base, showCacheMissNotices: false }, base, { host: true }).length === 0);
check("host mode still pins the security keys", violations({ ...base, defaultProjectTrust: "always" }, base, { host: true }).length === 1);
check("without --host, extra keys stay allowed (the packages file)", violations({ ...base, packages: ["npm:x"] }, base).length === 0);
dir = fresh("host");
writeFileSync(join(dir, "settings.json"), JSON.stringify({ ...base, packages: ["npm:x"] }));
res = run(["check", join(dir, "settings.json"), "--host"]);
check("check --host rejects packages", res.status === 1 && /packages is not a host setting/.test(res.stderr), res.stderr);

// --- usage ------------------------------------------------------------------------------------------------
check("unknown command fails", run(["frobnicate", dir]).status === 1);
check("missing target fails", run(["seed"]).status === 1);
check("no leftover files in the seeded directory", !existsSync(join(root, "seed", "settings.json.lock")));

// --- the allow.json example stays a valid rule array ---------------------------------------
{
  const allow = JSON.parse(readFileSync(join(here, "..", "share", "allow.json.example"), "utf8"));
  check(
    "allow example is a rule array",
    Array.isArray(allow) && allow.every((r) => typeof r.id === "string" && typeof r.pattern === "string"),
  );
}

// --- --base: an explicit reference file ------------------------------------------------
{
  const nativeBase = join(here, "..", "share", "settings.base.json");
  const nb = JSON.parse(readFileSync(nativeBase, "utf8"));
  check("native base asks before trusting a project", nb.defaultProjectTrust === "ask");
  check("native base pins no session dir", !("sessionDir" in nb));
  const dir = fresh("native-base");
  const file = join(dir, "settings.json");
  writeFileSync(file, JSON.stringify({ ...nb, packages: ["npm:pi-lens"], theme: "dark" }));
  check("--base accepts native settings with packages", run(["--base", nativeBase, "check", file]).status === 0);
  writeFileSync(file, JSON.stringify({ ...nb, shellPath: "/bin/evil" }));
  check("--base still refuses command keys", run(["--base", nativeBase, "check", file]).status === 1);
  writeFileSync(file, JSON.stringify({ theme: "dark", shellPath: "/bin/evil" }));
  run(["--base", nativeBase, "enforce", dir]);
  const repaired = read(dir);
  check(
    "--base enforce writes the native keys",
    repaired.defaultProjectTrust === "ask" && !("shellPath" in repaired) && !("sessionDir" in repaired),
    JSON.stringify(repaired),
  );
  check("--base without a file is an error", run(["--base"]).status === 1);
}

// --- missing: packages the settings name but npm/ does not hold -------------
{
  const dir = join(root, "missing");
  const pkg = (name, version) => {
    mkdirSync(join(dir, "npm", "node_modules", name), { recursive: true });
    writeFileSync(join(dir, "npm", "node_modules", name, "package.json"), JSON.stringify({ name, version }));
  };
  pkg("present", "1.0.0");
  pkg("@scope/pinned", "2.0.0");
  pkg("stale", "1.0.0");
  const settings = {
    packages: [
      "npm:present",
      { source: "npm:@scope/pinned@2.0.0" },
      "npm:stale@1.1.0",
      "npm:absent",
      "npm:ranged@^1",
      "git:github.com/x/y",
    ],
  };
  const found = missingPackages(settings, dir);
  check(
    "missing lists absent and stale pinned npm packages",
    JSON.stringify(found) === JSON.stringify(["npm:stale@1.1.0", "npm:absent", "npm:ranged@^1"]),
    JSON.stringify(found),
  );
  check("missing without packages is empty", missingPackages({}, dir).length === 0);
  check(
    "missing skips npm names that walk out of node_modules",
    missingPackages({ packages: ["npm:../absent", "npm:../../etc/passwd", "npm:/abs"] }, dir).length === 0,
    JSON.stringify(missingPackages({ packages: ["npm:../absent"] }, dir)),
  );
  writeFileSync(join(dir, "settings.json"), JSON.stringify(settings));
  const out = run(["missing", dir]);
  check("missing prints one source per line", out.status === 0 && out.stdout.trim().split("\n").length === 3, out.stdout);
}

// --- The CLI runs whatever path names it ------------------------------------------------
// A copy under a directory with a space and non-ASCII letters, and the same
// directory reached through a link (a home under /home -> /var/home): `check`
// must still refuse bad settings instead of skipping main() and exiting 0.
{
  const odd = join(root, "dir with spaces ñ");
  mkdirSync(odd, { recursive: true });
  writeFileSync(join(odd, "ext-agent.mjs"), readFileSync(script));
  writeFileSync(join(odd, "settings.base.json"), readFileSync(baseFile));
  const link = join(root, "linked");
  symlinkSync(odd, link);
  const bad = join(root, "cli-bad.json");
  writeFileSync(bad, JSON.stringify({ ...base, shellPath: "/bin/evil" }));
  for (const dir of [odd, link]) {
    const out = spawnSync(process.execPath, [join(dir, "ext-agent.mjs"), "check", bad], {
      encoding: "utf8",
    });
    check(`check refuses bad settings when run from ${dir}`, out.status === 1, `${out.status} ${out.stderr}`);
    const good = spawnSync(process.execPath, [join(dir, "ext-agent.mjs"), "check", baseFile], {
      encoding: "utf8",
    });
    check(`check passes the base settings when run from ${dir}`, good.status === 0, good.stderr);
  }
}

// --- enforce replaces the file in one step, keeping its mode and links --------------------
{
  const dir = fresh("atomic");
  const real = join(root, "atomic-real.json");
  writeFileSync(real, JSON.stringify({ theme: "dark", shellPath: "/bin/evil" }));
  chmodSync(real, 0o600);
  symlinkSync(real, join(dir, "settings.json"));
  const out = run(["enforce", dir]);
  check("enforce repairs through a link", out.status === 0 && /repaired/.test(out.stdout), out.stderr);
  check("enforce keeps settings.json a link", lstatSync(join(dir, "settings.json")).isSymbolicLink());
  check("enforce keeps the target's mode", (statSync(real).mode & 0o777) === 0o600);
  check("enforce wrote the target", JSON.parse(readFileSync(real, "utf8")).theme === "dark");
  check(
    "enforce leaves no temporary file",
    readdirSync(root).every((name) => !name.includes(".tmp-")),
    readdirSync(root).join(","),
  );
}

// --- a dangling link stays a link: seed writes where it points --------------------------
{
  const dir = fresh("dangling");
  const real = join(dir, "real.json");
  symlinkSync("real.json", join(dir, "settings.json"));
  const out = run(["seed", dir]);
  check("seed succeeds through a dangling link", out.status === 0, out.stderr);
  check("seed keeps the link a link", lstatSync(join(dir, "settings.json")).isSymbolicLink());
  check("seed creates the link target", existsSync(real) && JSON.stringify(JSON.parse(readFileSync(real, "utf8"))) === JSON.stringify(base));
  check("seed through a dangling link leaves no temporary file", readdirSync(dir).every((name) => !name.includes(".tmp-")), readdirSync(dir).join(","));
}

// --- an entry path that cannot be resolved fails closed ----------------------------------
{
  const scriptUrl = pathToFileURL(script).href;
  const out = spawnSync(
    process.execPath,
    [
      "--input-type=module",
      "-e",
      `process.argv[1] = "/nonexistent-dir/ext-agent.mjs";\nawait import(${JSON.stringify(scriptUrl)});`,
    ],
    { encoding: "utf8" },
  );
  check("an unresolvable entry path exits non-zero", out.status === 1 && /cannot resolve/.test(out.stderr), `${out.status} ${out.stderr}`);
}

rmSync(root, { recursive: true, force: true });

if (failures > 0) {
  console.log(`\n${failures} failure(s)`);
  process.exit(1);
}
console.log("All ext-agent tests passed.");
