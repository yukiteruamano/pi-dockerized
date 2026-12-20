// pi-security-guard — offline explanation of a tool call.
//
// `pi-guarded --explain` uses this to answer: would this command be allowed,
// asked about or refused, by which rule, with which intent, and why? It runs
// the same `evaluateToolCall` as the extension with a trace sink, the same
// policy selection as index.ts, and reads the installed policy files from
// this directory (plus the optional host allow file). No Pi, no sandbox, no
// side effects: it only reads rule files and the filesystem paths the
// evaluator checks (`exists`).
//
// Pure apart from those reads; `explain.mjs` is not imported by the guard's
// hot path.

import { existsSync } from "node:fs";

import { GUARD_VERSION, evaluateToolCall, modeOptions, redact } from "./policy.mjs";
import { readGuardConfigEnv } from "./guard-env.mjs";
import { loadRuleSets } from "./rule-sets.mjs";
import { footerForIntent, intentForRule, ruleMeta } from "./rules.mjs";
import { SITE, effectiveGitHardening, effectivePolicy } from "./site.mjs";

const KNOWN_MODES = ["strict", "balanced", "off", "none"];

/**
 * Explain what the guard would decide for one tool call.
 * @param {{
 *   tool?: string, command?: string, input?: unknown, cwd?: string,
 *   policy?: string, gitHardening?: boolean | string,
 *   allowFile?: string, allowedTools?: string[] | string,
 *   exists?: (path: string) => boolean,
 * }} options
 */
export function explainCall(options = {}) {
  const {
    tool = "bash",
    command,
    input,
    cwd = process.cwd(),
    policy,
    gitHardening,
    allowFile,
    allowedTools,
    exists = existsSync,
  } = options;
  const warnings = [];
  const requestedRaw = String(policy ?? process.env.PI_DOCKERIZED_POLICY ?? "balanced").toLowerCase();
  if (!KNOWN_MODES.includes(requestedRaw)) {
    warnings.push(`unknown policy "${requestedRaw}", using "balanced"`);
  }
  const mode = effectivePolicy(requestedRaw);
  const requestedGit =
    gitHardening === undefined
      ? process.env.PI_DOCKERIZED_GIT_HARDENING === "0"
        ? "0"
        : "1"
      : gitHardening === false || gitHardening === "0"
        ? "0"
        : "1";
  const git = effectiveGitHardening(requestedGit);
  const toolsList = Array.isArray(allowedTools)
    ? allowedTools.map(String).map((name) => name.trim()).filter(Boolean)
    : String(allowedTools ?? process.env.PI_DOCKERIZED_ALLOWED_TOOLS ?? "")
        .split(",")
        .map((name) => name.trim())
        .filter(Boolean);
  const allowPath = allowFile === undefined ? process.env.PI_DOCKERIZED_ALLOW_FILE || "" : String(allowFile || "");

  const {
    unsafe: unsafePatterns,
    injection: injectionPatterns,
    review: reviewPatterns,
    allow: allowPatterns,
  } = loadRuleSets(mode, {
    allowFile: allowPath,
    onWarning: (message) => warnings.push(String(message)),
  });

  const targetInput = input !== undefined ? input : { command: command ?? "" };
  const envConfig = readGuardConfigEnv(process.env);
  const config = {
    destructiveAllowPaths: options.destructiveAllowPaths ?? envConfig.destructiveAllowPaths,
    secretDenyPaths: options.secretDenyPaths ?? envConfig.secretDenyPaths,
    disabledRules: options.disabledRules ?? envConfig.disabledRules,
    ruleMessages: options.ruleMessages ?? envConfig.ruleMessages,
    transparentWrappers: options.transparentWrappers ?? envConfig.transparentWrappers,
    commandTools: options.commandTools ?? envConfig.commandTools,
  };
  const trace = [];
  const result = evaluateToolCall({
    tool,
    input: targetInput,
    cwd,
    unsafePatterns,
    injectionPatterns,
    allowPatterns,
    reviewPatterns,
    allowedTools: toolsList,
    gitHardening: git,
    ...config,
    ...modeOptions(mode),
    exists,
    trace,
  });
  const verdict = !result ? "allow" : result.block ? "deny" : result.ask ? "ask" : "allow";
  const rule = result?.rule ?? null;
  const intent = result ? result.intent ?? (rule ? intentForRule(rule) : null) : null;
  const meta = rule ? ruleMeta(rule) : undefined;
  const evidence =
    result?.evidence && typeof result.evidence.segment === "string"
      ? { segment: redact(result.evidence.segment, 300) }
      : null;
  const stages = trace.map((entry) => {
    const out = { ...entry };
    if (typeof out.reason === "string") out.reason = redact(out.reason, 600);
    if (typeof out.evidence?.segment === "string") {
      out.evidence = { ...out.evidence, segment: redact(out.evidence.segment, 300) };
    }
    if (out.detail && typeof out.detail === "object" && typeof out.detail.value === "string") {
      out.detail = { ...out.detail, value: redact(out.detail.value, 200) };
    }
    return out;
  });
  const commandText =
    typeof command === "string"
      ? redact(command, 600)
      : tool === "bash" && typeof input === "object" && input !== null && typeof input.command === "string"
        ? redact(input.command, 600)
        : null;

  return {
    guardVersion: GUARD_VERSION,
    policy: {
      requested: requestedRaw,
      effective: mode,
      floor: SITE.minPolicy,
      source: SITE.native ? "site.json" : "defaults",
    },
    options: {
      ...modeOptions(mode),
      gitHardening: git,
      allowedTools: toolsList,
      allowFile: allowPath || null,
    },
    tool,
    cwd: typeof cwd === "string" ? cwd : "",
    command: commandText,
    config: {
      destructiveAllowPaths: config.destructiveAllowPaths,
      secretDenyPaths: config.secretDenyPaths,
      disabledRules: config.disabledRules,
      ruleMessages: config.ruleMessages,
      transparentWrappers: config.transparentWrappers,
      commandTools: config.commandTools,
    },
    verdict,
    rule,
    intent,
    label: meta?.label ?? null,
    catastrophic: meta?.catastrophic === true,
    footer: intent ? footerForIntent(intent) || null : null,
    reason: typeof result?.reason === "string" ? redact(result.reason, 600) : null,
    evidence,
    ...(result?.blanket ? { blanket: true } : {}),
    ...(result?.sessionKey ? { sessionKey: result.sessionKey } : {}),
    stages,
    warnings,
  };
}

/** Human-readable explanation for the terminal. */
export function formatExplanation(explanation) {
  const lines = [];
  const p = explanation.policy;
  const o = explanation.options;
  lines.push(
    `Policy: ${p.effective} (requested ${p.requested}, floor ${p.floor}, source ${p.source}; git hardening ${o.gitHardening ? "on" : "off"})`,
  );
  lines.push(
    `Options: strict=${o.strict} unknownTools=${o.unknownTools} destructive=${o.destructive}` +
      (o.allowedTools.length > 0 ? ` allowed_tools=${o.allowedTools.join(",")}` : ""),
  );
  lines.push(`Tool: ${explanation.tool}  Cwd: ${explanation.cwd}`);
  if (explanation.command !== null) lines.push(`Command: ${explanation.command}`);
  lines.push("Stages:");
  if (explanation.stages.length === 0) {
    lines.push("  (none)");
  } else {
    explanation.stages.forEach((step, index) => {
      let line = `  ${index + 1}. ${step.step}: ${step.verdict}`;
      if (step.rule) line += ` [${step.rule}]`;
      if (step.detail !== undefined) {
        const detail = typeof step.detail === "string" ? step.detail : JSON.stringify(step.detail);
        line += ` (${detail.length > 160 ? `${detail.slice(0, 160)}…` : detail})`;
      }
      lines.push(line);
    });
  }
  lines.push(`Verdict: ${explanation.verdict}`);
  lines.push(
    `Rule: ${explanation.rule ?? "-"}${explanation.label ? ` (${explanation.label})` : ""}` +
      (explanation.catastrophic ? " [catastrophic]" : ""),
  );
  lines.push(`Intent: ${explanation.intent ?? "-"}`);
  if (explanation.reason) lines.push(`Reason: ${explanation.reason}`);
  if (explanation.evidence?.segment) lines.push(`Segment: ${explanation.evidence.segment}`);
  if (explanation.blanket) {
    lines.push(`Question: strict blanket question${explanation.sessionKey ? ` (session key ${explanation.sessionKey})` : ""}`);
  }
  if (explanation.footer) lines.push(`Footer: ${explanation.footer}`);
  if (explanation.warnings.length > 0) {
    lines.push("Warnings:");
    for (const warning of explanation.warnings) lines.push(`  - ${warning}`);
  }
  return lines.join("\n");
}
