// Usage: node rules-cli.mjs [--json] [--help]
//
// Reads the policy files next to this script and the optional host allow file
// (PI_DOCKERIZED_ALLOW_FILE), but nothing else: no sandbox, no project.
// The launcher passes the effective policy in PI_DOCKERIZED_POLICY.
//
// Exit: 0 when listed, 2 usage error, 1 unexpected error (the guard could not
//       be loaded: reported as `rules: …`, never a stack trace).

import { BALANCED_EXCLUDED_IDS, GUARD_VERSION } from "./policy.mjs";
import { loadRuleSets } from "./rule-sets.mjs";
import { INTENTS, INTENT_FOOTERS, RULE_CATALOG_IDS, ruleMeta } from "./rules.mjs";
import { POLICY_MODE_NAMES, SITE, effectivePolicy } from "./site.mjs";

const USAGE = `usage: pi-guarded --rules [--json]

List the built-in rules with their action intent, and the vendored pattern
counts in the current policy mode (--policy M before --rules changes it).

  --json    print one JSON object
  --help    this text`;

function usage(message) {
  if (message) console.error(`rules: ${message}`);
  console.error(USAGE);
  process.exit(2);
}

let json = false;
for (const arg of process.argv.slice(2)) {
  if (arg === "--json") json = true;
  else if (arg === "--help" || arg === "-h") {
    console.log(USAGE);
    process.exit(0);
  } else {
    usage(`unknown argument: ${arg}`);
  }
}

const requestedRaw = String(process.env.PI_DOCKERIZED_POLICY || "balanced").toLowerCase();
const allowPath = process.env.PI_DOCKERIZED_ALLOW_FILE || "";

try {
  const warnings = [];
  const mode = effectivePolicy(requestedRaw);
  if (!POLICY_MODE_NAMES.includes(requestedRaw)) {
    // The mode in force: an unknown name falls back to balanced, raised to the
    // site floor like any other.
    warnings.push(`unknown policy "${requestedRaw}", using "${mode}"`);
  }

  const sets = loadRuleSets(mode, { allowFile: allowPath, onWarning: (message) => warnings.push(String(message)) });
  const unsafeSelected = sets.unsafe.length;
  const injectionSelected = sets.injection.length;
  const reviewCount = sets.review.length;
  const excluded = [...BALANCED_EXCLUDED_IDS];

  const report = {
    guardVersion: GUARD_VERSION,
    policy: {
      requested: requestedRaw,
      effective: mode,
      floor: SITE.minPolicy,
      source: SITE.native ? "site.json" : "defaults",
    },
    ruleCounts: {
      builtin: RULE_CATALOG_IDS.length,
      unsafe: sets.allUnsafe.length,
      unsafeSelected,
      injection: sets.allInjection.length,
      injectionSelected,
      review: reviewCount,
      allowBuiltin: sets.allowVendored.length,
      allowHost: sets.allowHost.length,
      balancedExcluded: excluded.length,
    },
    intents: INTENTS,
    intentFooters: INTENT_FOOTERS,
    catalog: RULE_CATALOG_IDS.map((id) => ruleMeta(id)),
    excluded,
    allowFile: allowPath || null,
    warnings,
  };

  if (json) {
    console.log(JSON.stringify(report, null, 2));
    process.exit(0);
  }

  const p = report.policy;
  const c = report.ruleCounts;
  console.log(`pi-security-guard ${GUARD_VERSION} — policy ${p.effective} (requested ${p.requested}, floor ${p.floor}, source ${p.source})`);
  console.log(`Built-in rules: ${c.builtin}`);
  console.log(
    `Vendored: unsafe ${c.unsafe} (${c.unsafeSelected} in force), prompt-injection ${c.injection} (${c.injectionSelected} in force), ` +
      `review ${c.review}, balanced-excluded ${c.balancedExcluded}`,
  );
  console.log(`Allow rules: ${c.allowBuiltin} built-in, ${c.allowHost} host${report.allowFile ? ` (${report.allowFile})` : ""}`);
  let group = "";
  for (const id of RULE_CATALOG_IDS) {
    const meta = ruleMeta(id);
    if (!meta) continue;
    if (meta.group !== group) {
      group = meta.group;
      console.log(`\n${group}/`);
    }
    console.log(
      `  ${id.padEnd(34)} ${meta.intent.padEnd(17)} ${meta.label}${meta.catastrophic ? " [catastrophic]" : ""}`,
    );
  }
  if (warnings.length > 0) {
    console.log("\nWarnings:");
    for (const warning of warnings) console.log(`  - ${warning}`);
  }
} catch (error) {
  console.error(`rules: ${error?.message ?? error}`);
  process.exit(1);
}
