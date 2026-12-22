// pi-security-guard — the Pi extension of pi-guarded.
//
// Installed by install.sh: root-owned in /opt/pi-guard (system mode) or
// read-only in ~/.pi/agent/extensions (user mode), and bound read-only into
// every pi-guarded session, so a session cannot alter it. Edit it in the repo
// and reinstall.
//
// The guard version lives in policy.mjs (GUARD_VERSION).
//
// Policy modes (env PI_DOCKERIZED_POLICY, set by the launcher from
// `setting.security_policy`; default "balanced"; site.json may hold a floor;
// "none" is accepted as a name for "off"):
//   strict   — for a repository you do not trust. Refuses what balanced
//              refuses, the destructive actions, the changes that reach a
//              later session and uploads of local data; asks about everything
//              else that acts: every shell command, every write to the
//              project, every tool this policy does not model (MCP, other
//              extensions). Reads and searches are not asked about. A tool
//              listed in PI_DOCKERIZED_ALLOWED_TOOLS (`setting.allowed_tools`:
//              `name` or `name:scope+scope`; URL/path scopes compare host and
//              path, `name:tool=SLUG+tool=SLUG` restricts Composio's
//              multi-execute batch to exact action slugs) is not asked about
//              inside its scope. The vendored rules balanced drops are shown
//              as the reason of the question, never refused on.
//   balanced — cloud-tenant-specific rules, upstream `admin_bypass` rules,
//              patterns that fire on ordinary local development and those a
//              backstop enforces more precisely are dropped, while the
//              genuinely dangerous ones stay. Destructive actions and the
//              other catalogued questions (questions.mjs) ask the user first.
//              (recommended)
//   off      — vendored patterns are disabled entirely; the built-in backstops
//              in backstops.mjs stay active, and the questions are still asked.
// In every mode, tools this policy does not model get the shell backstops
// over the values that may run (EXEC_KEYS, or a tool whose name says it
// executes: EXEC_TOOL_RE), the target rules over the rest and the local-path
// rules over what names a file (a secret is refused, a path outside the
// project asked about); prose under data keys (`content`, `title`, `text`,
// ...; DATA_KEYS in policy.mjs) and upload payloads under payload keys
// (`content_base64`, `data`, ...; PAYLOAD_KEYS) are data like the write tool's
// `content`: not scanned, bounded at MAX_PAYLOAD_LENGTH (8 MiB). The tools of
// Pi and of the common extensions are modelled field by field (tools.mjs).
//
// Questions (destructive.mjs, questions.mjs): Pi's dialog decides. A session
// without a dialog of its own (a subagent) asks through the one of the main
// session (process.mjs); with no dialog at all (print mode) the call is
// refused.
//
// Every session of the process is judged, also one created without
// extensions (an `isolated` subagent): process.mjs wraps the SDK's pre-tool
// hook. Where that is not possible the tools that start a subagent are
// refused.
//
// PI_DOCKERIZED_GIT_HARDENING (`setting.git_hardening`): unset or anything but
// an off value ("0", false, "false", "off"; effectiveGitHardening) refuses
// `git clean -f`, `git reset --hard` and forced/deleting pushes in every mode;
// an off value makes them destructive actions like the others (asked, or
// refused in strict).
//
// The vendored unsafe/injection pattern sets in ./policies/*.json (upstream
// opencode-policy, MIT — see policies/README.md) are evaluated with the same
// first-match semantics as upstream (new RegExp(pattern, flags ?? "i")).
//
// Inputs set by the launcher:
//   PI_DOCKERIZED_ALLOW_FILE — extra allow rules (same shape as
//                              policies/allow-patterns.json), bound read-only.
//                              With no variable there is no allow file, so a
//                              session-created one is never read.
// Output:
//   the audit log (audit.mjs) — one JSON line per refusal and per question
//                              with its answer (the strict blanket question
//                              included: a session answer is a lasting grant),
//                              one per guard warning.
//                              PI_DOCKERIZED_AUDIT_FILE names it; an installed
//                              guard defaults to
//                              ~/.local/state/pi-guard/audit.jsonl. Read it
//                              with `pi-guarded --audit`.
//
// Enforcement: Pi has no native permission system, so this extension registers
// a `tool_call` handler and blocks disallowed calls with `{ block, reason }`.
// The policy logic lives in ./policy.mjs so it can be unit-tested with Node.

import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { existsSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { auditEntry, auditFile, auditRedact, writeAudit } from "./audit.mjs";
import { AGENT_HOMES } from "./backstops.mjs";
import {
  BALANCED_EXCLUDED_WARNINGS,
  GUARD_VERSION,
  auditInput,
  compile,
  evaluateToolCall,
  loadRuleFile,
  modeOptions,
  redact,
  reviewRules,
  selectRules,
} from "./policy.mjs";
import {
  askUser,
  contextSession,
  coveredByHook,
  installProcessHook,
  isSubSession,
  pendingQuestion,
  processState,
  rememberUi,
  trackQuestion,
} from "./process.mjs";
import { POLICY_MODE_NAMES, SITE, effectiveGitHardening, effectivePolicy, policyModeName } from "./site.mjs";
import { footerForIntent, intentForRule } from "./rules.mjs";
import { readGuardConfigEnv } from "./guard-env.mjs";
import { SPAWN_TOOLS } from "./tools.mjs";

const REQUESTED_MODE = (process.env.PI_DOCKERIZED_POLICY || "balanced").toLowerCase();
// Raised to the floor of a system install (site.json minPolicy), if any.
// `none` is normalized by the single alias mapping (site.mjs), like every
// layer: the mode in force and the predicates below judge one spelling.
const POLICY_MODE = effectivePolicy(policyModeName(REQUESTED_MODE));
const ALLOW_FILE = process.env.PI_DOCKERIZED_ALLOW_FILE || "";
// An explicit off value ("0", false, "false", "off") turns the destructive-git
// backstop off, and never where site.json pins it (gitHardening).
const GIT_HARDENING = effectiveGitHardening(process.env.PI_DOCKERIZED_GIT_HARDENING);
const AUDIT_FILE = auditFile({ homes: AGENT_HOMES, native: SITE.native });
// Guard configuration lists from the launcher, read once when this module
// loads: changes apply to the next session, never live.
const GUARD_CONFIG = readGuardConfigEnv(process.env);

const state = processState();

// Best effort and silent: auditing must never break or block a tool call.
const record = (entry: Record<string, unknown>) => {
  writeAudit(AUDIT_FILE, entry);
};

// One line per call the guard stopped or asked about.
const audit = (
  event: any,
  ctx: any,
  verdict: "deny" | "ask",
  rule: string | undefined,
  reason: string,
  answer?: string,
) => {
  let input = "";
  try {
    input = auditInput(event?.toolName, event?.input);
  } catch {
    // an input the policy cannot walk: logged without it
  }
  record(
    auditEntry({
      version: GUARD_VERSION,
      mode: POLICY_MODE,
      verdict,
      answer,
      rule,
      intent: rule ? intentForRule(rule) : undefined,
      reason,
      tool: String(event?.toolName ?? ""),
      session: contextSession(ctx),
      agent: isSubSession(ctx) ? "sub" : "",
      project: typeof ctx?.cwd === "string" ? ctx.cwd : "",
      input,
    }),
  );
};

// Load-time warnings (a missing pattern file, a skipped rule, a broken allow
// file): reported on stderr, in the audit log, and on the next refusal or
// question so a degraded load is not silent.
const WARNINGS: string[] = [];
const warningLine = () => {
  if (WARNINGS.length === 0) return "";
  const joined = WARNINGS.slice(0, 3).join("; ");
  return `Config warning: ${joined.length > 300 ? `${joined.slice(0, 300)}…` : joined}`;
};

// Never degrade silently: a missing or broken pattern file leaves only the
// built-in backstops active, so say so on stderr and in the audit log.
const warn = (message: string) => {
  const text = auditRedact(String(message).replace(/[\x00-\x1f\x7f]/g, " ")).slice(0, 400);
  WARNINGS.push(text);
  console.error(`[pi-security-guard] WARNING: ${text}`);
  record({ ts: new Date().toISOString(), hook: "pi", v: GUARD_VERSION, event: "warning", detail: text });
};

if (!POLICY_MODE_NAMES.includes(REQUESTED_MODE)) {
  // The mode actually in force: an unknown name falls back to balanced and is
  // then raised to the site floor like any other (the wording names it).
  warn(`unknown policy "${REQUESTED_MODE}", using "${POLICY_MODE}"`);
}
for (const message of BALANCED_EXCLUDED_WARNINGS) warn(message);

const loadCompiled = (url: URL) =>
  compile(loadRuleFile(url, warn), (rule: any, message?: string) =>
    warn(`${url.pathname}: skipped invalid rule ${rule?.id ?? "(no id)"}${message ? ` (${message})` : ""}`),
  );

const loadVendored = (name: string) =>
  loadCompiled(new URL(`./policies/${name}`, import.meta.url));

// Optional host-side allow rules: a read-only mount the session cannot edit.
const loadHostAllowRules = (): any[] =>
  ALLOW_FILE !== "" && existsSync(ALLOW_FILE) ? loadCompiled(pathToFileURL(ALLOW_FILE)) : [];

const ALL_UNSAFE = loadVendored("unsafe-tool-patterns.json");
const ALL_INJECTION = loadVendored("prompt-injection-patterns.json");
const UNSAFE_PATTERNS = selectRules(ALL_UNSAFE, POLICY_MODE);
const INJECTION_PATTERNS = selectRules(ALL_INJECTION, POLICY_MODE);
// Strict only: the rules balanced drops, shown as the reason of a question.
const REVIEW_PATTERNS = [...reviewRules(ALL_UNSAFE, POLICY_MODE), ...reviewRules(ALL_INJECTION, POLICY_MODE)];
const ALLOW_PATTERNS = [...loadVendored("allow-patterns.json"), ...loadHostAllowRules()];
const ALLOWED_TOOLS = (process.env.PI_DOCKERIZED_ALLOWED_TOOLS || "")
  .split(",")
  .map((name) => name.trim())
  .filter(Boolean);

// What was loaded (as selftest.mjs checks), not what the mode selects: the
// selection legitimately drops rules in balanced and is empty in off/none.
if (POLICY_MODE !== "off" && ALL_UNSAFE.length === 0) {
  warn("no vendored unsafe-tool patterns loaded; only built-in backstops are active");
}

const PREFIX = "Blocked by pi-dockerized security policy";
// Every refusal names its rule: with the guard version it is one place in the
// source, and what `pi-guarded --audit --rule ID` lists. The intent footer
// tells the model what to do next; a matched segment is shown only when the
// rule fired on a nested form (sh -c, a here-document, ...).
const tagged = (reason: string, rule?: string) =>
  `${reason} [pi-guard-${GUARD_VERSION}:${rule || "unknown"}]`;
const refuse = (
  reason: string,
  rule?: string,
  intent?: string,
  evidence?: { segment?: unknown },
  original?: string,
) => {
  const id = rule || "unknown";
  const sections = [tagged(redact(String(reason ?? ""), 600), id)];
  if (
    evidence &&
    typeof evidence.segment === "string" &&
    evidence.segment.trim() !== "" &&
    evidence.segment !== original
  ) {
    sections.push(`Segment: ${redact(evidence.segment, 200)}`);
  }
  const warning = warningLine();
  if (warning) sections.push(warning);
  const footer = footerForIntent(intent || intentForRule(id));
  if (footer) sections.push(footer);
  return { block: true, reason: sections.join("\n\n") };
};

/** Judge one tool call: `{ block, reason }` or undefined. Never throws. */
const judge = async (event: any, ctx: any) => {
  const tool = event?.toolName;
  try {
    rememberUi(ctx);
    // A subagent session this guard cannot follow would run unchecked.
    if (!state.hooked && SPAWN_TOOLS.has(tool)) {
      const reason = `${PREFIX}: the guard cannot follow the tool calls of a subagent on this Pi (${state.hookError || "no process-wide hook"}); do the work in this session`;
      audit(event, ctx, "deny", "guard/subagents-unguarded", reason);
      return refuse(reason, "guard/subagents-unguarded");
    }
    const result = evaluateToolCall({
      tool,
      input: event?.input,
      cwd: ctx?.cwd,
      unsafePatterns: UNSAFE_PATTERNS,
      injectionPatterns: INJECTION_PATTERNS,
      reviewPatterns: REVIEW_PATTERNS,
      allowPatterns: ALLOW_PATTERNS,
      allowedTools: ALLOWED_TOOLS,
      gitHardening: GIT_HARDENING,
      ...GUARD_CONFIG,
      ...modeOptions(POLICY_MODE),
    });
    if (!result) return undefined;
    if (!result.ask) {
      audit(event, ctx, "deny", result.rule, result.reason);
      return refuse(
        result.reason,
        result.rule,
        result.intent,
        result.evidence,
        typeof event?.input?.command === "string" ? event.input.command : undefined,
      );
    }
    // A question. The blanket one of the strict policy can be answered for
    // the rest of the session, per tool (never for the shell) and per
    // session (a main session and its subagents have distinct ids). A
    // context without a usable session id has no "for this session": it
    // must not share one key with every other id-less context.
    const key = result.sessionKey;
    const sessionId = contextSession(ctx);
    const sessionKey =
      key && typeof sessionId === "string" && sessionId.trim() !== "" ? `${sessionId}\0${key}` : undefined;
    if (sessionKey && state.sessionAllowed.has(sessionKey)) return undefined;
    // One dialog per session key: a concurrent call of the same session waits
    // for the answer in flight and re-checks the session grant instead of
    // queueing a second dialog (whose Deny would answer for both calls).
    if (sessionKey) {
      for (let pending = pendingQuestion(sessionKey); pending; pending = pendingQuestion(sessionKey)) {
        await pending;
        if (state.sessionAllowed.has(sessionKey)) return undefined;
      }
    }
    const safeReason = redact(String(result.reason ?? ""), 600);
    let shown = "";
    try {
      shown = redact(auditInput(tool, event?.input), 600);
    } catch {
      // an input the policy cannot walk: shown without it
    }
    const warning = warningLine();
    const question = askUser(ctx, {
      title: result.blanket ? "pi-guarded: confirm (strict policy)" : "pi-guarded: confirm",
      message: `${safeReason}.\n\n${shown}${warning ? `\n\n${warning}` : ""}\n\nAllow it this once?`,
      sessionChoice: sessionKey ? `Allow ${tool} for this session` : undefined,
    });
    if (sessionKey) trackQuestion(sessionKey, question);
    const answer = await question;
    // Every question is logged with its answer, the strict blanket question
    // included: a "for this session" answer is a lasting grant to audit.
    audit(event, ctx, "ask", result.rule, result.reason, answer);
    if (answer === "session" && sessionKey) state.sessionAllowed.add(sessionKey);
    if (answer === "approved" || answer === "session") return undefined;
    const unconfirmed =
      answer === "unknown"
        ? `${PREFIX}: ${safeReason}. The confirmation dialog closed without an answer; tell the user what you wanted to run and ask them how to proceed.`
        : `${PREFIX}: ${safeReason}. This needs the user's confirmation and this session has no dialog to ask; tell the user what you wanted to run.`;
    return answer === "declined"
      ? refuse(
          `${PREFIX}: the user declined this action (${safeReason}). Do not retry or rephrase it; ask the user how to proceed.`,
          result.rule,
          undefined,
          result.evidence,
          typeof event?.input?.command === "string" ? event.input.command : undefined,
        )
      : refuse(
          unconfirmed,
          result.rule,
          undefined,
          result.evidence,
          typeof event?.input?.command === "string" ? event.input.command : undefined,
        );
  } catch (error) {
    // Fail closed: a policy bug must not turn into an open door.
    const reason = `${PREFIX}: guard error (${(error as Error)?.message})`;
    try {
      audit(event, ctx, "deny", "guard/error", reason);
    } catch {
      // nothing more to do
    }
    return refuse(reason, "guard/error");
  }
};

export default async function (pi: ExtensionAPI) {
  // Every session of the process, not only those that load this extension.
  let sdk: unknown;
  try {
    sdk = await import("@earendil-works/pi-coding-agent");
  } catch {
    sdk = undefined; // not running inside Pi (the wiring tests)
  }
  const hooked = installProcessHook(sdk, judge);

  // The process that loaded the guard: which one, in which mode.
  if (!state.started) {
    state.started = true;
    record({
      ts: new Date().toISOString(),
      hook: "pi",
      v: GUARD_VERSION,
      event: "start",
      guard: GUARD_VERSION,
      policy: POLICY_MODE,
      gitHardening: GIT_HARDENING,
      rules: UNSAFE_PATTERNS.length,
      processHook: hooked,
      ...(WARNINGS.length ? { warnings: WARNINGS.slice(0, 10) } : {}),
    });
    if (!hooked && sdk) warn(`${state.hookError}: subagent tools are refused`);
  }

  pi.on("session_start", (_event: unknown, ctx: any) => {
    rememberUi(ctx);
  });

  // Strict is for a repository that is not trusted: it does not get to load
  // its own extensions, MCP servers, skills or settings. The other modes leave
  // the decision where Pi puts it (the user).
  if (POLICY_MODE === "strict") {
    pi.on("project_trust", () => ({ trusted: "no" }));
  }

  pi.on("tool_call", async (event: any, ctx: any) => {
    rememberUi(ctx);
    // The process-wide hook judges the call once every handler has run.
    if (coveredByHook(event?.input)) return undefined;
    return judge(event, ctx);
  });
}
