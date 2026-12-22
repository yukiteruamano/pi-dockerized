// pi-security-guard — the vendored rule sets of a policy mode.
//
// Shared by `explain.mjs`, `rules-cli.mjs` and `status-report.mjs`: loads the
// policy files next to this module (`policies/`), the optional host allow
// file, reports every load problem through `onWarning`, and returns the raw
// and selected sets. No sandbox, no Pi, no writes.

import { existsSync } from "node:fs";
import { pathToFileURL } from "node:url";

import { compile, loadRuleFile, reviewRules, selectRules } from "./policy.mjs";
import { policyModeName } from "./site.mjs";

/**
 * @param {string} mode "strict" | "balanced" | "off" ("none" is the other name of "off")
 * @param {{ allowFile?: string, onWarning?: (message: string) => void }} [options]
 */
export function loadRuleSets(mode, { allowFile = "", onWarning = () => {} } = {}) {
  const named = policyModeName(mode);
  const skipped = (name) => (rule, message) =>
    onWarning(`${name}: skipped invalid rule ${rule?.id ?? "(no id)"}${message ? ` (${message})` : ""}`);
  const load = (name) =>
    compile(loadRuleFile(new URL(`./policies/${name}`, import.meta.url), (message) => onWarning(String(message))), skipped(name));
  const allUnsafe = load("unsafe-tool-patterns.json");
  const allInjection = load("prompt-injection-patterns.json");
  const allowVendored = load("allow-patterns.json");
  let allowHost = [];
  if (typeof allowFile === "string" && allowFile !== "") {
    if (!existsSync(allowFile)) {
      // A named allow file that is not there is a configuration mistake, not
      // "no host rules": say so instead of silently loading none.
      onWarning(`allow file not found: ${allowFile}; no host allow rules are loaded`);
    } else {
      allowHost = compile(
        loadRuleFile(pathToFileURL(allowFile), (message) => onWarning(String(message))),
        skipped(allowFile),
      );
    }
  }
  const unsafe = selectRules(allUnsafe, named);
  const injection = selectRules(allInjection, named);
  const review = [...reviewRules(allUnsafe, named), ...reviewRules(allInjection, named)];
  const allow = [...allowVendored, ...allowHost];
  // What was loaded, as selftest.mjs and index.ts check: the mode's selection
  // (`unsafe`) legitimately drops rules (balanced) and is empty in "off".
  if (named !== "off" && allUnsafe.length === 0) {
    onWarning("no vendored unsafe-tool patterns loaded; only built-in backstops are active");
  }
  return { allUnsafe, allInjection, allowVendored, allowHost, unsafe, injection, review, allow };
}
