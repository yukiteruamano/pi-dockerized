// pi-guarded --status / --doctor --json: report the effective policy,
// installation, settings, environment, audit log, vendored rule counts and
// (for --doctor) the diagnostics the launcher printed.
//
// The launcher passes the shell-side facts it already knows as `--key value`
// arguments (paths, booleans, names; never a secret value) and, with
// --doctor, the diagnostics text on stdin. This module reads the policy
// files next to it, the optional allow file (PI_DOCKERIZED_ALLOW_FILE), and
// nothing else. No writes.
//
// Usage:
//   node status-report.mjs [--json] [--doctor] \
//     --policy-effective balanced --policy-requested balanced \
//     --system-floor off --system-dir /home/me/.local/share/pi-guard \
//     --install-mode user --guard-path ... --settings-ok true \
//     --settings-detail '' --git-hardening true --allowed-tools '' \
//     --dotenv mask --env-path ~/.config/pi-guard/env \
//     --env-pass-missing '' --audit-dir ~/.local/state/pi-guard \
//     --audit-name audit.jsonl

import { existsSync, lstatSync, readFileSync, realpathSync } from "node:fs";
import { join } from "node:path";

import { usableAuditDir, usableAuditFile } from "./audit.mjs";
import { BALANCED_EXCLUDED_IDS, BALANCED_EXCLUDED_WARNINGS, GUARD_VERSION } from "./policy.mjs";
import { loadRuleSets } from "./rule-sets.mjs";
import { RULE_CATALOG_IDS } from "./rules.mjs";
import { SITE, effectivePolicy } from "./site.mjs";

const USAGE = `usage: pi-guarded --status [--json] | pi-guarded --doctor [--json]`;

function usage(message) {
  if (message) console.error(`status: ${message}`);
  console.error(USAGE);
  process.exit(2);
}

// The facts the launcher passes (gather_status_args in bin/pi-guarded); any
// other `--key` is a typo or a caller that drifted: refused, not ignored.
const KNOWN_OPTIONS = new Set([
  "policy-effective",
  "policy-requested",
  "system-floor",
  "system-dir",
  "install-mode",
  "guard-path",
  "settings-ok",
  "settings-detail",
  "git-hardening",
  "allowed-tools",
  "dotenv",
  "env-path",
  "env-pass-missing",
  "audit-dir",
  "audit-name",
]);

let json = false;
let doctorMode = false;
const facts = {};
const argv = process.argv.slice(2);
for (let i = 0; i < argv.length; i++) {
  const arg = argv[i];
  if (arg === "--json") json = true;
  else if (arg === "--doctor") doctorMode = true;
  else if (arg === "--help" || arg === "-h") {
    console.log(USAGE);
    process.exit(0);
  } else if (arg.startsWith("--")) {
    const key = arg.slice(2);
    if (!KNOWN_OPTIONS.has(key)) usage(`unknown option: ${arg}`);
    if (i + 1 >= argv.length) usage(`missing value for ${arg}`);
    facts[key] = argv[++i];
  } else {
    usage(`unknown argument: ${arg}`);
  }
}

const bool = (value) => value === true || value === "true" || value === "1";
const text = (value) => (typeof value === "string" ? value : "");
const list = (value) => text(value).split(/[,\s]+/).map((part) => part.trim()).filter(Boolean);

const requested = text(facts["policy-requested"]) || text(facts["policy-effective"]) || "balanced";
const effective = effectivePolicy(text(facts["policy-effective"]) || requested);
const allowFile = text(process.env.PI_DOCKERIZED_ALLOW_FILE);
const warnings = [...BALANCED_EXCLUDED_WARNINGS];
const sets = loadRuleSets(effective, { allowFile, onWarning: (message) => warnings.push(String(message)) });

// The writer's own predicates (audit.mjs): the directory is a directory of
// ours, not a link, and an existing log file is a regular file of ours — a
// symlinked or foreign-owned audit.jsonl is never written, so the directory
// is not usable either.
function auditDirUsable(dir, name) {
  if (dir === "") return false;
  try {
    const link = lstatSync(dir);
    if (!usableAuditDir(link)) return false;
    if (realpathSync(dir) !== dir) return false;
    const file = join(dir, name);
    try {
      if (!usableAuditFile(lstatSync(file))) return false;
    } catch (error) {
      // No log yet: writeAudit creates it on the first entry.
      if (error?.code !== "ENOENT") return false;
    }
    return true;
  } catch {
    return false;
  }
}

const auditDir = text(facts["audit-dir"]);
const auditName = text(facts["audit-name"]) || "audit.jsonl";
const envFile = text(facts["env-path"]);
const report = {
  guardVersion: GUARD_VERSION,
  install: {
    mode: text(facts["install-mode"]) || "user",
    guardPath: text(facts["guard-path"]) || null,
    systemDir: text(facts["system-dir"]) || null,
    settings: {
      ok: bool(facts["settings-ok"]),
      detail: text(facts["settings-detail"]) || null,
    },
  },
  policy: {
    requested,
    effective,
    siteFloor: SITE.minPolicy,
    systemFloor: text(facts["system-floor"]) || null,
    source: SITE.native ? "site.json" : "defaults",
  },
  git: {
    hardening: bool(facts["git-hardening"]),
    allowedTools: list(facts["allowed-tools"]),
  },
  env: {
    dotenv: text(facts["dotenv"]) || null,
    envFile: envFile || null,
    envFileExists: envFile ? existsSync(envFile) : false,
    envPassMissing: list(facts["env-pass-missing"]),
  },
  audit: {
    path: auditDir ? join(auditDir, auditName) : null,
    dirUsable: auditDirUsable(auditDir, auditName),
  },
  rules: {
    builtin: RULE_CATALOG_IDS.length,
    unsafe: sets.allUnsafe.length,
    unsafeSelected: sets.unsafe.length,
    injection: sets.allInjection.length,
    injectionSelected: sets.injection.length,
    review: sets.review.length,
    allowBuiltin: sets.allowVendored.length,
    allowHost: sets.allowHost.length,
    balancedExcluded: BALANCED_EXCLUDED_IDS.size,
  },
  allowFile: allowFile || null,
  warnings,
};

if (doctorMode) {
  let raw = "";
  let stdinError;
  try {
    raw = readFileSync(0, "utf8");
  } catch (error) {
    // A diagnostics feed that cannot be read is not a clean doctor: report it
    // as a warning instead of defaulting to no warnings.
    stdinError = error?.message ?? String(error);
  }
  const strip = (line) =>
    String(line)
      .replace(/\x1b\[[0-9;]*[A-Za-z]/g, "")
      .replace(/[\x00-\x08\x0b-\x1f\x7f]/g, "")
      .replace(/^\[pi-guarded\]\s*/, "")
      .trim();
  const lines = raw.split(/\r?\n/).map(strip).filter(Boolean);
  const doctorWarnings = lines.filter((line) => line.startsWith("WARNING:"));
  if (stdinError !== undefined) {
    doctorWarnings.push(`the launcher diagnostics could not be read on stdin (${stdinError})`);
  }
  const diagnostics = lines.filter((line) => !line.startsWith("WARNING:"));
  report.doctor = {
    ok: doctorWarnings.length === 0,
    warnings: doctorWarnings,
    diagnostics,
  };
}

if (json) {
  console.log(JSON.stringify(report, null, 2));
  process.exit(0);
}

const lines = [];
lines.push(
  `Guard:    pi-security-guard ${report.guardVersion} (${report.install.mode} install, ${report.install.guardPath ?? "-"})`,
);
lines.push(
  `Policy:   ${report.policy.effective} (requested ${report.policy.requested}; site floor ${report.policy.siteFloor}; ` +
    `system floor ${report.policy.systemFloor ?? "none"}; source ${report.policy.source})`,
);
lines.push(
  `Settings: ${report.install.settings.ok ? "ok" : `PROBLEM: ${report.install.settings.detail ?? "settings loosen the sandbox"}`}`,
);
lines.push(
  `Git:      hardening ${report.git.hardening ? "on" : "off"}; allowed_tools: ${report.git.allowedTools.join(", ") || "none"}`,
);
lines.push(
  `Env:      dotenv=${report.env.dotenv ?? "-"}; env file ${report.env.envFile ?? "none"}` +
    `${report.env.envFile ? ` (${report.env.envFileExists ? "present" : "missing"})` : ""}; ` +
    `env.pass missing in the caller environment: ${report.env.envPassMissing.join(", ") || "none"}`,
);
lines.push(
  `Audit:    ${report.audit.path ?? "off"} (${report.audit.dirUsable ? "usable" : "not a directory of yours"})`,
);
lines.push(
  `Rules:    built-in ${report.rules.builtin}; unsafe ${report.rules.unsafe} (${report.rules.unsafeSelected} in force); ` +
    `prompt-injection ${report.rules.injection} (${report.rules.injectionSelected} in force); ` +
    `review ${report.rules.review}; allow ${report.rules.allowBuiltin}+${report.rules.allowHost}; ` +
    `balanced-excluded ${report.rules.balancedExcluded}`,
);
if (report.warnings.length > 0) {
  lines.push("Warnings:");
  for (const warning of report.warnings) lines.push(`  - ${warning}`);
}
if (report.doctor) {
  lines.push("Diagnostics:");
  for (const line of report.doctor.diagnostics) lines.push(`  ${line}`);
  if (report.doctor.warnings.length > 0) {
    lines.push(`Doctor:   ${report.doctor.warnings.length} warning(s)`);
    for (const warning of report.doctor.warnings) lines.push(`  - ${warning}`);
  } else {
    lines.push("Doctor:   no warnings");
  }
}
console.log(lines.join("\n"));
