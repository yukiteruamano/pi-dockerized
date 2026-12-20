// The rule catalog (extensions/pi-security-guard/rules.mjs) and docs/GUARD-RULES.md
// must name the same built-in rules, each with the metadata the guard uses for
// its action intents and footers.
//
// Run: node tests/rules-catalog.test.mjs

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  INTENTS,
  INTENT_FOOTERS,
  RULE_CATALOG,
  RULE_CATALOG_IDS,
  footerForIntent,
  intentForRule,
  ruleMeta,
} from "../extensions/pi-security-guard/rules.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const repo = join(here, "..");
let failures = 0;
const check = (name, ok, detail = "") => {
  if (!ok) {
    failures++;
    console.log(`FAIL ${name}${detail ? ` -> ${detail}` : ""}`);
  }
};

const doc = readFileSync(join(repo, "docs", "GUARD-RULES.md"), "utf8");
const documented = new Set();
for (const line of doc.split("\n")) {
  const cell = /^\|\s*`((?:backstop|destructive|ask|strict|guard)\/[^`]+)`\s*\|/.exec(line);
  if (cell) documented.add(cell[1]);
}
const catalogIds = new Set(RULE_CATALOG_IDS);
check("the catalog is not empty", catalogIds.size > 40, String(catalogIds.size));
for (const id of documented) check(`catalog has documented rule ${id}`, catalogIds.has(id));
for (const id of catalogIds) check(`documented rule exists for catalog entry ${id}`, documented.has(id));

const groups = new Set(["backstop", "destructive", "ask", "strict", "guard"]);
for (const id of RULE_CATALOG_IDS) {
  const meta = ruleMeta(id);
  check(`${id}: group matches its prefix`, groups.has(meta.group) && id.startsWith(`${meta.group}/`), meta.group);
  for (const field of ["category", "label", "description"]) {
    check(`${id}: ${field} is non-empty`, typeof meta[field] === "string" && meta[field].length > 2, meta[field]);
  }
  check(`${id}: intent is known`, INTENTS.includes(meta.intent), meta.intent);
  check(`${id}: intent has a footer`, INTENT_FOOTERS[meta.intent].length > 10);
  check(`${id}: intent lookup agrees`, intentForRule(id) === meta.intent);
}

for (const intent of INTENTS) {
  check(`${intent}: footer is defined`, typeof footerForIntent(intent) === "string" && footerForIntent(intent).length > 10);
}
check("a vendored rule falls back to manual_only", intentForRule("pi-policy/nmap") === "manual_only");
check("a review rule falls back to manual_only", intentForRule("review/some-rule") === "manual_only");
check("an unknown rule falls back to manual_only", intentForRule("backstop/does-not-exist") === "manual_only");
check("a rule without metadata has no meta", ruleMeta("pi-policy/nmap") === undefined);

if (failures > 0) {
  console.log(`\n${failures} failure(s)`);
  process.exit(1);
}
console.log(`All rules-catalog checks passed (${RULE_CATALOG_IDS.length} rules).`);
