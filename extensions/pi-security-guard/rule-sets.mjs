// pi-security-guard — the vendored rule sets of a policy mode.
//
// Shared by `explain.mjs`, `rules-cli.mjs` and `status-report.mjs`: loads the
// policy files next to this module (`policies/`), the optional host allow
// file, reports every load problem through `onWarning`, and returns the raw
// and selected sets. No sandbox, no Pi, no writes.

import { existsSync } from "node:fs";
import { pathToFileURL } from "node:url";

import { compile, loadRuleFile, reviewRules, selectRules } from "./policy.mjs";

/**
 * @param {string} mode "strict" | "balanced" | "off"
 * @param {{ allowFile?: string, onWarning?: (message: string) => void }} [options]
 */
export function loadRuleSets(mode, { allowFile = "", onWarning = () => {} } = {}) {
  const load = (name) =>
    compile(
      loadRuleFile(new URL(`./policies/${name}`, import.meta.url), (message) => onWarning(String(message))),
      (rule) => onWarning(`${name}: skipped invalid rule ${rule?.id ?? "(no id)"}`),
    );
  const allUnsafe = load("unsafe-tool-patterns.json");
  const allInjection = load("prompt-injection-patterns.json");
  const allowVendored = load("allow-patterns.json");
  let allowHost = [];
  if (typeof allowFile === "string" && allowFile !== "" && existsSync(allowFile)) {
    allowHost = compile(
      loadRuleFile(pathToFileURL(allowFile), (message) => onWarning(String(message))),
      (rule) => onWarning(`${allowFile}: skipped invalid rule ${rule?.id ?? "(no id)"}`),
    );
  }
  const unsafe = selectRules(allUnsafe, mode);
  const injection = selectRules(allInjection, mode);
  const review = [...reviewRules(allUnsafe, mode), ...reviewRules(allInjection, mode)];
  const allow = [...allowVendored, ...allowHost];
  if (mode !== "off" && unsafe.length === 0) {
    onWarning("no vendored unsafe-tool patterns loaded; only built-in backstops are active");
  }
  return { allUnsafe, allInjection, allowVendored, allowHost, unsafe, injection, review, allow };
}
