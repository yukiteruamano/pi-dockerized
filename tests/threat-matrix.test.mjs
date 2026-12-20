// Traceability: docs/GUARD-RULES.md and docs/THREAT-MODEL.md against the guard
// and the tests.
//
//   - every rule id the guard can give is documented, and every documented id
//     still exists in the guard;
//   - every documented rule is exercised: a corpus entry gets that verdict, or
//     a test names the rule;
//   - every threat names evidence that exists: rules that are documented and
//     exercised, and tests that are in the suite it names.
//
// Run: node tests/threat-matrix.test.mjs
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  compile,
  evaluateToolCall,
  modeOptions,
  reviewRules,
  selectRules,
} from "../extensions/pi-security-guard/policy.mjs";
import { RULE_IDS } from "../extensions/pi-security-guard/backstops.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const repo = join(here, "..");
const guardDir = join(repo, "extensions", "pi-security-guard");
const read = (...path) => readFileSync(join(repo, ...path), "utf8");

let failures = 0;
function check(name, ok, detail = "") {
  if (ok) return;
  failures++;
  console.log(`FAIL ${name}${detail ? ` -> ${detail}` : ""}`);
}

const RULE = /(?<![\w-])(?:backstop|destructive|ask|strict|guard)\/[a-z0-9]+(?:-[a-z0-9]+)*/g;
// Families whose last part is a vendored pattern's id.
const FAMILIES = ["pi-policy/<id>", "review/<id>"];

// --- the rules the guard can give ---------------------------------------------
// Written out in its sources, or built from a name: the named backstop groups,
// `found("x")` in destructive.mjs (destructive/x) and questions.mjs (ask/x).
const sources = readdirSync(guardDir).filter((name) => /\.(?:mjs|ts)$/.test(name));
const emitted = new Set([...RULE_IDS.values()].map((id) => `backstop/${id}`));
for (const name of sources) {
  const text = readFileSync(join(guardDir, name), "utf8");
  // Comments describe rules too; only what the code can return counts.
  const code = text.replace(/^\s*(?:\/\/|\*|\/\*).*$/gm, "");
  for (const id of code.match(RULE) ?? []) {
    // e2e-check.mjs and selftest.mjs only name rules they expect.
    if (!/^(?:e2e-check|selftest|audit-report)\.mjs$/.test(name)) emitted.add(id);
  }
  const family = name === "destructive.mjs" ? "destructive" : name === "questions.mjs" ? "ask" : undefined;
  if (family) for (const [, id] of code.matchAll(/\bfound\(\s*"([a-z0-9-]+)"/g)) emitted.add(`${family}/${id}`);
}

// --- the rules the documents list ---------------------------------------------
const rulesDoc = read("docs", "GUARD-RULES.md");
const documented = new Set();
for (const line of rulesDoc.split("\n")) {
  const cell = /^\|\s*`([^`]+)`\s*\|/.exec(line);
  if (cell) documented.add(cell[1]);
}
check("GUARD-RULES.md lists rules", documented.size > 40, String(documented.size));
for (const id of emitted) check(`rule ${id} is documented in docs/GUARD-RULES.md`, documented.has(id));
for (const id of documented) {
  if (FAMILIES.includes(id)) continue;
  check(`documented rule ${id} exists in the guard`, emitted.has(id));
}
for (const family of FAMILIES) check(`${family} is documented`, documented.has(family));

// --- the rules the corpora and the tests exercise -----------------------------
const corpus = (name) => JSON.parse(read("tests", "corpus", name));
const policies = (name) => JSON.parse(read("policies", name));
const hostile = corpus("hostile.json");
const benign = corpus("benign.json");
const tools = corpus("tools.json");
const unsafe = compile(policies("unsafe-tool-patterns.json"));
const injection = compile(policies("prompt-injection-patterns.json"));
const allow = compile(policies("allow-patterns.json"));
const calls = [hostile.block, hostile.ask, hostile.vendored, benign.asked, benign.uploads, benign.kept, tools.refused, tools.network]
  .flat()
  .map((entry) => entry.call ?? entry);
const exercised = new Set();
for (const mode of ["strict", "balanced", "off"]) {
  const rules = {
    unsafePatterns: selectRules(unsafe, mode),
    injectionPatterns: selectRules(injection, mode),
    reviewPatterns: [...reviewRules(unsafe, mode), ...reviewRules(injection, mode)],
    allowPatterns: allow,
  };
  for (const call of calls) {
    const [tool, input] = typeof call === "string" ? ["bash", { command: call }] : call;
    const res = evaluateToolCall({ tool, input, cwd: "/work/project", exists: () => false, ...rules, ...modeOptions(mode) });
    if (res) exercised.add(res.rule.replace(/^(pi-policy|review)\/.*/, "$1/<id>"));
  }
}
const suites = {
  sandbox: read("tests", "pi-guarded.test.sh"),
  wiring: read("tests", "guard-extension.test.mjs"),
  policy: read("tests", "security-guard.test.mjs"),
  settings: read("tests", "ext-agent.test.mjs"),
  config: read("tests", "guard-config.test.mjs"),
};
// A rule that needs a real file tree, a dialog or a broken guard is proven by
// a test of its own, which names it.
const named = (id) => Object.values(suites).some((text) => text.includes(id));
const proven = (id) => exercised.has(id) || named(id);
for (const id of documented) {
  if (id === "review/<id>") continue; // the strict question with a vendored reason: wiring suite
  check(`rule ${id} is exercised by a corpus entry or named by a test`, proven(id));
}
check("review/<id> is exercised", named("review/") || exercised.has("review/<id>"));

// --- the threat matrix ----------------------------------------------------------
const threats = read("docs", "THREAT-MODEL.md")
  .split("\n")
  .map((line) => /^\|\s*(T-\d+)\s*\|(.*)\|\s*$/.exec(line))
  .filter(Boolean)
  .map(([, id, rest]) => {
    const cells = rest.split("|").map((cell) => cell.trim());
    return { id, status: cells[cells.length - 2] ?? "", evidence: cells[cells.length - 1] ?? "" };
  });
check("the matrix lists threats", threats.length >= 20, String(threats.length));
check("threat ids are unique", new Set(threats.map((t) => t.id)).size === threats.length);
const STATUS = /^(?:mitigated|detected|accepted|opt-in|partial)\b/;
const covered = new Set();
for (const { id, status, evidence } of threats) {
  check(`${id} has a known status`, STATUS.test(status), status.slice(0, 40));
  const rules = evidence.match(RULE) ?? [];
  for (const rule of rules) {
    covered.add(rule);
    check(`${id} names a documented rule (${rule})`, documented.has(rule));
    check(`${id}: ${rule} is exercised`, proven(rule));
  }
  // `suite: "test name", "another"` up to the next `;`.
  let tests = 0;
  for (const [, suite, list] of evidence.matchAll(/\b(sandbox|wiring|policy|settings|config):\s*((?:"(?:[^"\\]|\\.)*"(?:,\s*)?)+)/g)) {
    for (const [, quoted] of list.matchAll(/"((?:[^"\\]|\\.)*)"/g)) {
      tests++;
      const text = quoted.replace(/\\(.)/g, "$1");
      check(`${id}: the ${suite} suite has "${text}"`, suites[suite].includes(text));
    }
  }
  for (const [, file] of evidence.matchAll(/`(tests\/[\w./-]+)`/g)) {
    tests++;
    let found = true;
    try {
      read(...file.split("/"));
    } catch {
      found = false;
    }
    check(`${id}: ${file} exists`, found);
  }
  check(`${id} has evidence`, rules.length + tests > 0);
}
// Every rule belongs to a threat: a rule nobody can say the purpose of is a
// false positive waiting to happen.
for (const id of documented) {
  if (FAMILIES.includes(id)) continue;
  check(`rule ${id} is the evidence of a threat in docs/THREAT-MODEL.md`, covered.has(id));
}

if (failures > 0) {
  console.log(`\n${failures} failure(s)`);
  process.exit(1);
}
console.log(`All threat-matrix checks passed (${documented.size} rules, ${threats.length} threats).`);
