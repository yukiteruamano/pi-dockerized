// The status-report CLI (extensions/pi-security-guard/status-report.mjs):
// the JSON/text report behind `pi-guarded --status` and `--doctor --json`.
//
// The extension is copied with policies/ next to it, the layout an install
// has.
//
// Run: node tests/status-report.test.mjs

import { spawnSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const repo = join(here, "..");
const root = mkdtempSync(join(tmpdir(), "guard-status-"));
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
  const auditDir = join(root, "audit");
  mkdirSync(auditDir);
  const envFile = join(root, "env");
  writeFileSync(envFile, "PLACEHOLDER=1\n");
  const facts = [
    "--policy-effective",
    "balanced",
    "--policy-requested",
    "balanced",
    "--system-floor",
    "",
    "--install-mode",
    "user",
    "--guard-path",
    guard,
    "--system-dir",
    join(root, "data"),
    "--settings-ok",
    "true",
    "--settings-detail",
    "",
    "--git-hardening",
    "true",
    "--allowed-tools",
    "web_search, my_tool",
    "--dotenv",
    "mask",
    "--env-path",
    envFile,
    "--env-pass-missing",
    "MISSING_A, MISSING_B",
    "--audit-dir",
    auditDir,
    "--audit-name",
    "audit.jsonl",
  ];
  const run = (args, env = {}, input) =>
    spawnSync(process.execPath, [join(guard, "status-report.mjs"), ...args], {
      encoding: "utf8",
      env: { ...process.env, PI_DOCKERIZED_ALLOW_FILE: "", ...env },
      input,
    });

  const status = run(["--json", ...facts]);
  check("status-report --json exits 0", status.status === 0, status.stderr);
  let report;
  try {
    report = JSON.parse(status.stdout);
  } catch {
    report = undefined;
  }
  check("status-report prints JSON", report && typeof report === "object", status.stdout);
  check("guardVersion is a number", Number.isInteger(report?.guardVersion));
  check(
    "install facts are reported",
    report?.install?.mode === "user" &&
      report.install.guardPath === guard &&
      report.install.settings.ok === true &&
      report.install.settings.detail === null,
    JSON.stringify(report?.install),
  );
  check(
    "policy facts are reported",
    report?.policy?.effective === "balanced" &&
      report.policy.requested === "balanced" &&
      report.policy.siteFloor === "off" &&
      report.policy.systemFloor === null,
    JSON.stringify(report?.policy),
  );
  check(
    "git and environment facts are reported",
    report?.git?.hardening === true &&
      report.git.allowedTools.includes("web_search") &&
      report.git.allowedTools.includes("my_tool") &&
      report.env.dotenv === "mask" &&
      report.env.envFile === envFile &&
      report.env.envFileExists === true &&
      report.env.envPassMissing.join(",") === "MISSING_A,MISSING_B",
    JSON.stringify({ git: report?.git, env: report?.env }),
  );
  check(
    "audit facts are reported read-only",
    report?.audit?.path === join(auditDir, "audit.jsonl") && report.audit.dirUsable === true,
    JSON.stringify(report?.audit),
  );
  check(
    "rule counts are reported",
    report?.rules?.builtin > 40 &&
      report.rules.unsafe > 200 &&
      report.rules.unsafeSelected > 0 &&
      report.rules.injectionSelected > 20 &&
      report.rules.allowBuiltin > 0 &&
      report.rules.balancedExcluded > 0,
    JSON.stringify(report?.rules),
  );
  check("a plain status has no doctor block", report && !("doctor" in report));
  check("no warnings on a healthy layout", report?.warnings?.length === 0, JSON.stringify(report?.warnings));

  const brokenAudit = run(["--json", ...facts.map((v) => (v === auditDir ? join(root, "missing") : v))]);
  const brokenAuditReport = JSON.parse(brokenAudit.stdout);
  check("a missing audit directory is not usable", brokenAuditReport.audit.dirUsable === false, JSON.stringify(brokenAuditReport.audit));

  const missingEnv = run(["--json", ...facts.map((v) => (v === envFile ? join(root, "no-env") : v))]);
  check("a missing env file run exits 0", missingEnv.status === 0, missingEnv.stderr);
  check("a missing env file is reported", JSON.parse(missingEnv.stdout || "{}").env?.envFileExists === false, missingEnv.stdout);

  const badSettingsFacts = [...facts];
  badSettingsFacts[badSettingsFacts.indexOf("--settings-ok") + 1] = "false";
  badSettingsFacts[badSettingsFacts.indexOf("--settings-detail") + 1] = "loosens shellPath";
  const badSettings = run(["--json", ...badSettingsFacts]);
  const badSettingsReport = JSON.parse(badSettings.stdout);
  check(
    "a failed settings check is reported",
    badSettingsReport.install.settings.ok === false && /shellPath/.test(badSettingsReport.install.settings.detail ?? ""),
    JSON.stringify(badSettingsReport.install.settings),
  );

  const doctor = run(
    ["--json", "--doctor", ...facts],
    {},
    "[pi-guarded] Diagnostics (what the session will find):\n" +
      "[pi-guarded]   pi-memory: memory/ is kept (agent.rw=memory)\n" +
      "[pi-guarded] WARNING: audit log: /x is not a directory of yours\n" +
      "[pi-guarded] Diagnostics: 1 thing(s) to look at above (none stops the session)\n",
  );
  const doctorReport = doctor.status === 0 ? JSON.parse(doctor.stdout) : undefined;
  check("status-report --doctor exits 0", doctor.status === 0, doctor.stderr);
  check(
    "the doctor block separates warnings and diagnostics",
    doctorReport?.doctor?.ok === false &&
      doctorReport.doctor.warnings.some((line) => /WARNING: audit log/.test(line)) &&
      doctorReport.doctor.diagnostics.some((line) => /pi-memory:/.test(line)) &&
      !doctorReport.doctor.diagnostics.some((line) => /WARNING:/.test(line)) &&
      !doctorReport.doctor.diagnostics.some((line) => /\[pi-guarded\]/.test(line)),
    JSON.stringify(doctorReport?.doctor),
  );
  const cleanDoctor = run(["--json", "--doctor", ...facts], {}, "[pi-guarded] Diagnostics: nothing to fix\n");
  check("clean doctor output is ok", JSON.parse(cleanDoctor.stdout).doctor.ok === true);

  const human = run(facts);
  check("status-report prints human text", human.status === 0 && /^Guard: /m.test(human.stdout) && /^Policy: /m.test(human.stdout) && /^Rules: /m.test(human.stdout), human.stdout);

  check("status-report --help exits 0", run(["--help"]).status === 0);
  check("status-report rejects an unknown argument", run(["--nope"]).status === 2);
  check("status-report rejects a missing option value", run(["--policy-effective"]).status === 2);

  // A broken pattern file is reported as a warning and the report still prints.
  const brokenGuard = join(root, "broken");
  cpSync(guard, brokenGuard, { recursive: true });
  writeFileSync(join(brokenGuard, "policies/unsafe-tool-patterns.json"), "not json");
  const broken = spawnSync(process.execPath, [join(brokenGuard, "status-report.mjs"), "--json", ...facts], {
    encoding: "utf8",
    env: { ...process.env, PI_DOCKERIZED_ALLOW_FILE: "" },
  });
  const brokenReport = broken.status === 0 ? JSON.parse(broken.stdout) : undefined;
  check(
    "a broken pattern file warns in the report",
    brokenReport?.warnings?.some((w) => /unsafe-tool-patterns/.test(w)),
    broken.stdout,
  );
} finally {
  rmSync(root, { recursive: true, force: true });
}

if (failures > 0) {
  console.log(`\n${failures} failure(s)`);
  process.exit(1);
}
console.log("All status-report tests passed.");
