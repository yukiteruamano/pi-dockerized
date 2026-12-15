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
// `setting.security_policy`; default "balanced"; site.json may hold a floor):
//   strict   — every vendored pattern is enforced as-is, tools this policy
//              does not model (MCP, other extensions) are refused unless
//              listed in PI_DOCKERIZED_ALLOWED_TOOLS (`setting.allowed_tools`:
//              `name` or `name:scope+scope`; URL/path scopes compare host and
//              path, `name:tool=SLUG+tool=SLUG` restricts Composio's
//              multi-execute batch to exact action slugs), and destructive
//              actions are refused.
//   balanced — cloud-tenant-specific rules, upstream `admin_bypass` rules,
//              patterns that fire on ordinary local development and those a
//              backstop enforces more precisely are dropped, while the
//              genuinely dangerous ones stay. Destructive actions ask the
//              user first. (recommended)
//   off      — vendored patterns are disabled entirely; the built-in backstops
//              in backstops.mjs stay active, and destructive actions still ask.
// In every mode, tools this policy does not model also get the shell
// backstops over the values that may run (EXEC_KEYS, or a tool whose name
// says it executes: EXEC_TOOL_RE) and the target rules over the rest; prose
// under data keys (`content`, `title`, `text`, ...; DATA_KEYS in policy.mjs)
// and upload payloads under payload keys (`content_base64`, `data`, ...;
// PAYLOAD_KEYS) are data like the write tool's `content`: not scanned,
// bounded at MAX_PAYLOAD_LENGTH (8 MiB).
//
// Destructive actions (destructive.mjs: deleting the project or the home,
// discarding uncommitted work, rewriting git history, overwriting a dotenv
// file, an MCP tool that deletes, installing into a toolchain's bin
// directory): Pi's confirm dialog decides. A session without a dialog (print
// mode, a subagent) refuses them.
//
// PI_DOCKERIZED_GIT_HARDENING (`setting.git_hardening`): unset or anything but
// "0" refuses `git clean -f`, `git reset --hard` and forced/deleting pushes
// in every mode; "0" makes them destructive actions like the others (asked,
// or refused in strict).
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
//   PI_DOCKERIZED_AUDIT_FILE — JSON lines: one when the guard starts
//                              (version, mode), one per blocked or asked call
//                              with what was decided, one per guard warning or
//                              error. The session can write the file, so it
//                              is a review aid, not tamper-proof evidence.
//
// Enforcement: Pi has no native permission system, so this extension registers
// a `tool_call` handler and blocks disallowed calls with `{ block, reason }`.
// The policy logic lives in ./policy.mjs so it can be unit-tested with Node.

import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import {
  appendFileSync,
  existsSync,
  readFileSync,
  statSync,
  writeFileSync,
} from "node:fs";
import {
  GUARD_VERSION,
  compile,
  evaluateToolCall,
  inputStrings,
  loadRuleFile,
  modeOptions,
  redact,
  selectRules,
} from "./policy.mjs";
import { pathToFileURL } from "node:url";
import { AGENT_DIR } from "./backstops.mjs";
import { effectiveGitHardening, effectivePolicy } from "./site.mjs";

const KNOWN_MODES = ["strict", "balanced", "off"];
const REQUESTED_MODE = (process.env.PI_DOCKERIZED_POLICY || "balanced").toLowerCase();
// Raised to the floor of a system install (site.json minPolicy), if any.
const POLICY_MODE = effectivePolicy(REQUESTED_MODE);
const ALLOW_FILE = process.env.PI_DOCKERIZED_ALLOW_FILE || "";
// Only an explicit "0" turns the destructive-git backstop off, and never
// where site.json pins it (gitHardening).
const GIT_HARDENING = effectiveGitHardening(process.env.PI_DOCKERIZED_GIT_HARDENING);
const AUDIT_FILE = process.env.PI_DOCKERIZED_AUDIT_FILE || `${AGENT_DIR}/audit.log`;
const MAX_AUDIT_BYTES = 1024 * 1024;
const KEEP_AUDIT_BYTES = 256 * 1024;

// Keep the log bounded: past the cap, retain only the newest entries. The file
// is a bind-mounted single file, so it is rewritten in place, never renamed.
const trimAudit = () => {
  if (statSync(AUDIT_FILE).size <= MAX_AUDIT_BYTES) return;
  const tail = readFileSync(AUDIT_FILE).subarray(-KEEP_AUDIT_BYTES).toString("utf8");
  writeFileSync(AUDIT_FILE, tail.slice(tail.indexOf("\n") + 1));
};

// Best effort and silent: auditing must never break or block a tool call.
// Never creates the file: the launcher seeds it, a plain pi has none.
const record = (entry: Record<string, unknown>) => {
  if (!existsSync(AUDIT_FILE)) return;
  try {
    trimAudit();
    appendFileSync(AUDIT_FILE, `${JSON.stringify({ ts: new Date().toISOString(), ...entry })}\n`);
  } catch {
    // ignore
  }
};

// One line per call the guard stopped or asked about. `decision`: "blocked",
// "approved"/"declined" (the user answered) or "no-dialog" (nobody to ask).
const audit = (tool: string, input: unknown, rule: string | undefined, decision: string, detail?: string) => {
  let target = "";
  try {
    target = inputStrings(tool, (input ?? {}) as Record<string, unknown>)[0] ?? "";
  } catch {
    // an input the policy cannot walk: logged without its target
  }
  record({
    tool,
    rule: rule ?? "unknown",
    decision,
    target: redact(target),
    ...(detail ? { detail: redact(detail) } : {}),
  });
};

// Never degrade silently: a missing or broken pattern file leaves only the
// built-in backstops active, so say so on stderr and in the audit log.
const warn = (message: string) => {
  console.error(`[pi-security-guard] WARNING: ${message}`);
  record({ event: "warning", detail: message });
};

if (!KNOWN_MODES.includes(REQUESTED_MODE)) {
  warn(`unknown policy "${REQUESTED_MODE}", using "balanced"`);
}

const loadCompiled = (url: URL) =>
  compile(loadRuleFile(url, warn), (rule: any) =>
    warn(`${url.pathname}: skipped invalid rule ${rule?.id ?? "(no id)"}`),
  );

const loadVendored = (name: string) =>
  loadCompiled(new URL(`./policies/${name}`, import.meta.url));

// Optional host-side allow rules: a read-only mount the session cannot edit.
const loadHostAllowRules = (): any[] =>
  ALLOW_FILE !== "" && existsSync(ALLOW_FILE) ? loadCompiled(pathToFileURL(ALLOW_FILE)) : [];

const UNSAFE_PATTERNS = selectRules(
  loadVendored("unsafe-tool-patterns.json"),
  POLICY_MODE,
);
const INJECTION_PATTERNS = selectRules(
  loadVendored("prompt-injection-patterns.json"),
  POLICY_MODE,
);
const ALLOW_PATTERNS = [...loadVendored("allow-patterns.json"), ...loadHostAllowRules()];
const ALLOWED_TOOLS = (process.env.PI_DOCKERIZED_ALLOWED_TOOLS || "")
  .split(",")
  .map((name) => name.trim())
  .filter(Boolean);

if (POLICY_MODE !== "off" && UNSAFE_PATTERNS.length === 0) {
  warn("no vendored unsafe-tool patterns loaded; only built-in backstops are active");
}

const ASK_TITLE = "pi-guarded: destructive action";

// A destructive action: the user decides, where there is someone to ask.
const confirmDestructive = async (ctx: any, reason: string, target: string) => {
  if (!ctx?.hasUI || typeof ctx.ui?.confirm !== "function") return "no-dialog";
  try {
    const shown = redact(target, 400);
    const ok = await ctx.ui.confirm(ASK_TITLE, `${reason}.\n\n${shown}\n\nAllow it this once?`);
    return ok === true ? "approved" : "declined";
  } catch {
    return "declined";
  }
};

export default function (pi: ExtensionAPI) {
  // The session that loaded the guard: which one, in which mode.
  record({
    event: "start",
    guard: GUARD_VERSION,
    policy: POLICY_MODE,
    gitHardening: GIT_HARDENING,
    rules: UNSAFE_PATTERNS.length,
  });

  pi.on("tool_call", async (event, ctx) => {
    try {
      const result = evaluateToolCall({
        tool: event.toolName,
        input: event.input,
        cwd: ctx?.cwd,
        unsafePatterns: UNSAFE_PATTERNS,
        injectionPatterns: INJECTION_PATTERNS,
        allowPatterns: ALLOW_PATTERNS,
        allowedTools: ALLOWED_TOOLS,
        gitHardening: GIT_HARDENING,
        ...modeOptions(POLICY_MODE),
      });
      if (!result) return undefined;
      if (!result.ask) {
        audit(event.toolName, event.input, result.rule, "blocked");
        return { block: true, reason: result.reason };
      }
      const target = inputStrings(event.toolName, (event.input ?? {}) as Record<string, unknown>)[0] ?? "";
      const decision = await confirmDestructive(ctx, result.reason, target);
      audit(event.toolName, event.input, result.rule, decision);
      if (decision === "approved") return undefined;
      return {
        block: true,
        reason:
          decision === "declined"
            ? `Blocked by pi-dockerized security policy: the user declined this destructive action (${result.reason}). Do not retry or rephrase it; ask the user how to proceed.`
            : `Blocked by pi-dockerized security policy: ${result.reason}. A destructive action needs the user's confirmation and this session has no dialog to ask; tell the user what you wanted to run.`,
      };
    } catch (error) {
      // Fail closed: a policy bug must not turn into an open door.
      audit(event.toolName, event.input, "guard/error", "blocked", (error as Error)?.message);
      return {
        block: true,
        reason: `Blocked by pi-dockerized security policy: guard error (${(error as Error).message})`,
      };
    }
  });
}
