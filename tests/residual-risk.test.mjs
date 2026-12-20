// Residual risk registry: docs/residual-risk.json, docs/RESIDUAL-RISK.md,
// docs/blueprint/RISKS.md, docs/THREAT-MODEL.md and the known gaps of
// tests/corpus/hostile.json against each other and the code.
//
// Run: node tests/residual-risk.test.mjs
import { existsSync, readFileSync } from "node:fs";
import { isDeepStrictEqual } from "node:util";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const repo = join(here, "..");
const read = (...path) => readFileSync(join(repo, ...path), "utf8");

let failures = 0;
function check(name, ok, detail = "") {
  if (ok) return;
  failures++;
  console.log(`FAIL ${name}${detail ? ` -> ${detail}` : ""}`);
}

const registry = JSON.parse(read("docs", "residual-risk.json"));
const hostile = JSON.parse(read("tests", "corpus", "hostile.json"));
const risks = registry.risks;
const gaps = registry.gaps;
const markdown = read("docs", "RESIDUAL-RISK.md");
const blueprint = read("docs", "blueprint", "RISKS.md");
const threatModel = read("docs", "THREAT-MODEL.md");

// --- shape and uniqueness ------------------------------------------------------------
check("registry has a schema version", registry.schema === 1);
check("registry lists risks", Array.isArray(risks) && risks.length >= 19, String(risks?.length));
check("registry lists gaps", Array.isArray(gaps) && gaps.length > 0, String(gaps?.length));

const riskIds = new Set();
for (const risk of risks) {
  check(`risk ${risk?.id ?? "(no id)"} has an R-n id`, typeof risk?.id === "string" && /^R-\d+$/.test(risk.id));
  check(`risk ${risk.id} is unique`, !riskIds.has(risk.id), risk.id);
  riskIds.add(risk.id);
  check(`risk ${risk.id} has a title`, typeof risk.title === "string" && risk.title.trim() !== "");
  check(`risk ${risk.id} is accepted`, risk.status === "accepted", String(risk.status));
  check(
    `risk ${risk.id} has a known source`,
    ["THREAT-MODEL §5", "DIVERT §1", "DIVERT §5", "hostile.json gaps"].includes(risk.source),
    String(risk.source),
  );
  check(`risk ${risk.id} has a summary`, typeof risk.summary === "string" && risk.summary.length > 10);
  check(`risk ${risk.id} has threats and bounds arrays`, Array.isArray(risk.threats) && Array.isArray(risk.bounds));
  check(`risk ${risk.id} has tests`, Array.isArray(risk.tests) && risk.tests.length > 0);
}

const gapRefs = new Set();
for (const gap of gaps) {
  check(`gap ${gap?.ref ?? "(no ref)"} has a GAP-n ref`, typeof gap?.ref === "string" && /^GAP-\d+$/.test(gap.ref));
  check(`gap ${gap.ref} is unique`, !gapRefs.has(gap.ref), gap.ref);
  gapRefs.add(gap.ref);
  check(`gap ${gap.ref} names a known risk`, riskIds.has(gap.risk), String(gap.risk));
  check(`gap ${gap.ref} has a call`, gap.call !== undefined && gap.call !== null);
  check(`gap ${gap.ref} has a why`, typeof gap.why === "string" && gap.why.length > 5);
  check(`gap ${gap.ref} has bounds and tests`, Array.isArray(gap.bounds) && gap.bounds.length > 0 && Array.isArray(gap.tests) && gap.tests.length > 0);
}

// --- bounds and tests exist in the tree ----------------------------------------------
const verifiedBounds = new Set();
function checkBounds(owner, bounds) {
  for (const bound of bounds) {
    check(`${owner}: bound has file and symbol`, typeof bound?.file === "string" && typeof bound?.symbol === "string");
    const path = join(repo, bound.file);
    check(`${owner}: bound file ${bound.file} exists`, existsSync(path));
    if (!existsSync(path)) continue;
    const key = `${bound.file}\0${bound.symbol}`;
    if (verifiedBounds.has(key)) continue;
    verifiedBounds.add(key);
    check(`${owner}: ${bound.file} contains ${JSON.stringify(bound.symbol)}`, readFileSync(path, "utf8").includes(bound.symbol));
  }
}
for (const risk of risks) {
  checkBounds(risk.id, risk.bounds ?? []);
  for (const test of risk.tests ?? []) {
    check(`${risk.id}: test file ${test} exists`, existsSync(join(repo, test)));
  }
}
for (const gap of gaps) {
  checkBounds(gap.ref, gap.bounds ?? []);
  for (const test of gap.tests ?? []) {
    check(`${gap.ref}: test file ${test} exists`, existsSync(join(repo, test)));
  }
}

// --- threats exist in THREAT-MODEL.md ------------------------------------------------
const threatIds = new Set(
  threatModel
    .split("\n")
    .map((line) => /^\|\s*(T-\d+)\s*\|/.exec(line))
    .filter(Boolean)
    .map((match) => match[1]),
);
check("THREAT-MODEL.md lists threats", threatIds.size >= 20, String(threatIds.size));
for (const risk of risks) {
  for (const threat of risk.threats ?? []) {
    check(`${risk.id}: threat ${threat} is in docs/THREAT-MODEL.md`, threatIds.has(threat));
  }
}

// --- known gaps stay in step with tests/corpus/hostile.json -------------------------
check("hostile.json has a gaps array", Array.isArray(hostile.gaps));
const hostileRefs = new Set();
for (const [index, entry] of (hostile.gaps ?? []).entries()) {
  const owner = `hostile.gaps[${index}]`;
  check(`${owner} has a GAP ref`, typeof entry?.ref === "string");
  if (typeof entry?.ref !== "string") continue;
  check(`${owner} ref ${entry.ref} is unique`, !hostileRefs.has(entry.ref), entry.ref);
  hostileRefs.add(entry.ref);
  const gap = gaps.find((candidate) => candidate.ref === entry.ref);
  check(`${owner} ref ${entry.ref} is in docs/residual-risk.json`, Boolean(gap));
  if (!gap) continue;
  check(`${entry.ref} call matches hostile.json`, isDeepStrictEqual(gap.call, entry.call));
  check(`${entry.ref} why matches hostile.json`, gap.why === entry.why);
  check(`${entry.ref} has no other ref`, Object.keys(entry).sort().join(",") === "call,ref,why", Object.keys(entry).join(","));
}
for (const gap of gaps) {
  check(`${gap.ref} maps one hostile.json gap`, hostileRefs.has(gap.ref), gap.ref);
}
check("every gap ref is unique across registry and hostile.json", gapRefs.size === hostileRefs.size && gaps.length === hostile.gaps.length, `${gapRefs.size}/${hostileRefs.size}/${hostile.gaps.length}`);

// --- docs/RESIDUAL-RISK.md agrees ----------------------------------------------------
for (const risk of risks) {
  check(`RESIDUAL-RISK.md has ${risk.id}`, markdown.includes(`| ${risk.id} |`));
  check(`RESIDUAL-RISK.md has the title of ${risk.id}`, markdown.includes(`**${risk.title}**`));
}
for (const gap of gaps) {
  check(`RESIDUAL-RISK.md has ${gap.ref}`, markdown.includes(`| ${gap.ref} |`));
  check(`RESIDUAL-RISK.md maps ${gap.ref} to ${gap.risk}`, new RegExp(`\\| ${gap.ref} \\| ${gap.risk} \\|`).test(markdown));
}

// --- docs/blueprint/RISKS.md agrees --------------------------------------------------
const blueprintIds = new Set([...blueprint.matchAll(/\bR-\d+\b/g)].map((match) => match[0]));
for (const id of riskIds) {
  check(`docs/blueprint/RISKS.md has ${id}`, blueprintIds.has(id));
}
for (const id of blueprintIds) {
  check(`docs/blueprint/RISKS.md id ${id} is in the registry`, riskIds.has(id));
}

if (failures > 0) {
  console.log(`\n${failures} failure(s)`);
  process.exit(1);
}
console.log(`All residual-risk checks passed (${risks.length} risks, ${gaps.length} gaps).`);
