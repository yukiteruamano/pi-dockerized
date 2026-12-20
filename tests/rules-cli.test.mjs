// The `--rules` CLI (extensions/pi-security-guard/rules-cli.mjs): the rule
// catalog with intents and the vendored pattern counts in the policy mode.
//
// The extension is copied with policies/ next to it, the layout an install has.
//
// Run: node tests/rules-cli.test.mjs

import { spawnSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const repo = join(here, "..");
const root = mkdtempSync(join(tmpdir(), "guard-rules-"));
const guard = join(root, "guard");
let failures = 0;
const check = (name, ok, detail = "") => {
  if (!ok) {
    failures++;
    console.log(`FAIL ${name}${detail ? ` -> ${detail}` : ""}`);
  }
};

try {
  cpSync(join(repo, "extensions/pi-security-guard"), guard, { recursive: true });
  mkdirSync(join(guard, "policies"), { recursive: true });
  for (const file of ["unsafe-tool-patterns.json", "prompt-injection-patterns.json", "allow-patterns.json"]) {
    cpSync(join(repo, "policies", file), join(guard, "policies", file));
  }
  writeFileSync(
    join(guard, "site.json"),
    JSON.stringify({ agentHome: "/home/coder", agentHomeAliases: [], scratchDir: "/tmp/pi" }),
  );
  const run = (args, env = {}) =>
    spawnSync(process.execPath, [join(guard, "rules-cli.mjs"), ...args], {
      encoding: "utf8",
      env: { ...process.env, PI_DOCKERIZED_POLICY: "balanced", PI_DOCKERIZED_ALLOW_FILE: "", ...env },
    });

  const balanced = run(["--json"]);
  check("rules-cli --json exits 0", balanced.status === 0, balanced.stderr);
  let report;
  try {
    report = JSON.parse(balanced.stdout);
  } catch {
    report = undefined;
  }
  check("rules-cli --json prints an object", report && typeof report === "object", balanced.stdout);
  check("guardVersion is a number", Number.isInteger(report?.guardVersion));
  check(
    "the catalog lists the built-in rules with intents",
    Array.isArray(report?.catalog) &&
      report.catalog.length > 40 &&
      report.catalog.some((rule) => rule.id === "backstop/secret-path" && rule.intent === "hard_stop") &&
      report.catalog.some((rule) => rule.id === "destructive/rm" && rule.intent === "scope_down"),
  );
  check(
    "the vendored counts are reported",
    report?.ruleCounts?.unsafe > 200 &&
      report.ruleCounts.unsafeSelected > 0 &&
      report.ruleCounts.injection > 20 &&
      report.ruleCounts.allowBuiltin > 0 &&
      report.ruleCounts.balancedExcluded > 0,
    JSON.stringify(report?.ruleCounts),
  );
  check("the effective policy is balanced", report?.policy?.effective === "balanced", JSON.stringify(report?.policy));
  check("no warnings on a healthy guard", report?.warnings?.length === 0, JSON.stringify(report?.warnings));

  const strict = run(["--json"], { PI_DOCKERIZED_POLICY: "strict" });
  const strictReport = JSON.parse(strict.stdout);
  check(
    "strict is reflected and keeps the selected unsafe count",
    strictReport.policy.effective === "strict" &&
      strictReport.ruleCounts.unsafeSelected === report.ruleCounts.unsafeSelected,
    JSON.stringify(strictReport.policy),
  );
  check("strict reports the review rules", strictReport.ruleCounts.review > 0, JSON.stringify(strictReport.ruleCounts));

  const off = run(["--json"], { PI_DOCKERIZED_POLICY: "off" });
  const offReport = JSON.parse(off.stdout);
  check(
    "off selects no vendored patterns",
    offReport.policy.effective === "off" &&
      offReport.ruleCounts.unsafeSelected === 0 &&
      offReport.ruleCounts.injectionSelected === 0 &&
      offReport.ruleCounts.review === 0,
    JSON.stringify(offReport.ruleCounts),
  );

  const human = run([]);
  check(
    "the human list names rules and intents",
    human.status === 0 && human.stdout.includes("backstop/secret-path") && human.stdout.includes("hard_stop"),
    human.stdout,
  );
  check("rules-cli with an unknown option exits 2", run(["--nope"]).status === 2);
  check("rules-cli --help exits 0", run(["--help"]).status === 0);

  // A broken pattern file is reported as a warning; the catalog still lists.
  const brokenGuard = join(root, "broken");
  cpSync(guard, brokenGuard, { recursive: true });
  writeFileSync(join(brokenGuard, "policies/unsafe-tool-patterns.json"), "not json");
  const broken = spawnSync(process.execPath, [join(brokenGuard, "rules-cli.mjs"), "--json"], {
    encoding: "utf8",
    env: { ...process.env, PI_DOCKERIZED_POLICY: "balanced", PI_DOCKERIZED_ALLOW_FILE: "" },
  });
  const brokenReport = broken.status === 0 ? JSON.parse(broken.stdout) : undefined;
  check(
    "a broken pattern file warns in --rules",
    brokenReport?.warnings?.some((w) => /unsafe-tool-patterns/.test(w)) && brokenReport?.catalog?.length > 40,
    broken.stdout,
  );
} finally {
  rmSync(root, { recursive: true, force: true });
}

if (failures > 0) {
  console.log(`\n${failures} failure(s)`);
  process.exit(1);
}
console.log("All rules-cli tests passed.");
