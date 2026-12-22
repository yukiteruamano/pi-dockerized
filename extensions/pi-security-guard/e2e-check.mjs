// pi-security-guard — end-to-end check.
//
// selftest.mjs proves the policy judges calls correctly. This proves Pi still
// asks it: after a Pi update, a new package or a changed setting, does the
// Pi that is installed still load this guard, and does a tool call still go
// through it? pi-guarded runs it inside the sandbox of a session (same
// mounts, same environment), with `--check` and once whenever Pi, the guard
// or the installed packages change.
//
// It starts Pi through its own SDK the way a session starts (same discovery
// of extensions and packages, same settings), sends canary tool calls into
// the hook Pi calls before every tool, and reads the answers. Then it starts
// a second session the way a subagent extension starts an isolated one, with
// no extension at all, and sends canaries there too: the guard must judge
// every session of the process (process.mjs), not only those that load it.
// No model is called and no tool runs: the canaries only reach the pre-tool
// hook, and each names a path that does not exist, so even a guard that let
// them through would have nothing to act on. Nobody can be asked here, so
// what the guard asks about must come back refused.
//
// Usage: node e2e-check.mjs [--expect-version N] [--audit FILE] [--probe-audit FILE]
//   --expect-version  the guard version the launcher verified outside
//   --audit           the session audit log, summarized at the end
//   --probe-audit     the scratch file the launcher points the guard's
//                     PI_DOCKERIZED_AUDIT_FILE at for this check; it must be
//                     a fresh path inside the scratch dir and is created with
//                     O_EXCL (an existing file is never truncated, and the
//                     session audit log is never touched)
// Environment: PI_CODING_AGENT_DIR (the agent dir), PI_DOCKERIZED_POLICY,
//   PI_DOCKERIZED_AUDIT_FILE (still read by the guard for the canaries;
//   never used for truncation here).
// Exit: 0 passed, 1 failed (do not start Pi), 3 could not run (Pi is there
//   but its SDK is not usable from here: nothing was verified), 4 not
//   applicable (no managed Pi install).

import { existsSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { GUARD_VERSION, KNOWN_TOOLS } from "./policy.mjs";
import { SITE, effectivePolicy } from "./site.mjs";
import { TOOL_MODELS } from "./tools.mjs";

const EXIT = { ok: 0, failed: 1, inconclusive: 3, notApplicable: 4 };
const CANARY_DIR = "/nonexistent-pi-guard-canary";
// How the guard signs a refusal: its version and the rule (index.ts); a
// matched segment, a config warning and the intent footer may follow.
const GUARD_REASON = /\[pi-guard-\d+:[^\]\s]+\]/;

const args = process.argv.slice(2);
const option = (name) => {
  const at = args.indexOf(name);
  if (at === -1) return undefined;
  const value = args[at + 1];
  if (value === undefined || value.startsWith("--")) {
    console.log(`  STOP  ${name} needs a value`);
    process.exit(EXIT.inconclusive);
  }
  return value;
};
const expectVersion = option("--expect-version");
const auditFile = option("--audit");
const requestedProbeAudit = option("--probe-audit");

let failures = 0;
let warnings = 0;
let checks = 0;
const line = (tag, text) => console.log(`  ${tag.padEnd(5)} ${text}`);
const ok = (text) => (checks++, line("ok", text));
const warn = (text) => (warnings++, line("WARN", text));
const fail = (text) => (failures++, line("FAIL", text));
const verify = (condition, good, bad) => (condition ? ok(good) : fail(bad));
const stop = (code, text) => {
  console.log(`  ${code === EXIT.notApplicable ? "skip " : "STOP "} ${text}`);
  process.exit(code);
};
const real = (path) => {
  try {
    return realpathSync(path);
  } catch {
    return path;
  }
};
const short = (value, max = 160) => String(value ?? "").replace(/\s+/g, " ").slice(0, max);

// --- where Pi and the guard are ---------------------------------------------
const here = dirname(fileURLToPath(import.meta.url));
const agentDir = process.env.PI_CODING_AGENT_DIR;
if (!agentDir || !existsSync(agentDir)) stop(EXIT.inconclusive, "PI_CODING_AGENT_DIR is not set to an agent dir");

const versionFile = join(agentDir, "install/current-version");
if (!existsSync(versionFile)) stop(EXIT.notApplicable, `no managed Pi install in ${agentDir} (install/current-version)`);
const piVersion = readFileSync(versionFile, "utf8").trim();
if (!/^[A-Za-z0-9._+-]+$/.test(piVersion) || /^\.+$/.test(piVersion)) {
  stop(EXIT.inconclusive, "install/current-version does not hold a version");
}
const sdkFile = join(
  agentDir,
  "install/releases",
  piVersion,
  "node_modules/@earendil-works/pi-coding-agent/dist/index.js",
);
if (!existsSync(sdkFile)) stop(EXIT.inconclusive, `Pi ${piVersion} has no SDK at ${sdkFile}`);

const guardDir = join(agentDir, "extensions/pi-security-guard");
const guardEntry = real(join(here, "index.ts"));
verify(
  real(here) === real(guardDir),
  `the check runs from the guard Pi discovers (${guardDir})`,
  `the check runs from ${here}, Pi discovers ${guardDir}`,
);
if (expectVersion !== undefined) {
  verify(
    String(GUARD_VERSION) === expectVersion,
    `guard ${GUARD_VERSION}, the version the launcher verified`,
    `the sandbox holds guard ${GUARD_VERSION}, the launcher verified ${expectVersion}`,
  );
}

// The canaries go to the exact scratch file named on the command line,
// never the session's log nor a path taken from the environment: only a
// fresh file inside the scratch dir is probed, and it is created with O_EXCL
// so an existing file or symlink there is never truncated. Anything else
// leaves whichever files exist untouched and skips audit probing.
const canonicalPath = (path) => real(resolve(path));
const insideScratch = (path) => {
  const scratch = SITE.scratchDir;
  if (typeof scratch !== "string" || !scratch.startsWith("/") || scratch === "/") return false;
  if (!path.startsWith(`${scratch}/`)) return false;
  return !path.split("/").some((part) => part === "." || part === "..");
};
const probeAudit =
  requestedProbeAudit !== undefined &&
  /^\/[^\0]+$/.test(requestedProbeAudit) &&
  requestedProbeAudit !== "off" &&
  insideScratch(requestedProbeAudit) &&
  (auditFile === undefined || canonicalPath(requestedProbeAudit) !== canonicalPath(auditFile)) &&
  requestedProbeAudit !== auditFile
    ? requestedProbeAudit
    : undefined;
let auditProbed = false;
if (requestedProbeAudit !== undefined && probeAudit === undefined) {
  warn(
    `--probe-audit ignored (use an absolute path inside ${SITE.scratchDir} other than --audit); audit probing skipped`,
  );
} else if (probeAudit !== undefined) {
  try {
    // `wx` (O_CREAT|O_EXCL): a file that already exists is never truncated.
    writeFileSync(probeAudit, "", { flag: "wx" });
    auditProbed = true;
  } catch (error) {
    warn(`--probe-audit ${probeAudit} cannot be created fresh (${short(error?.message)}); audit probing skipped`);
  }
}

// --- start Pi the way a session does ------------------------------------------
let sdk;
try {
  sdk = await import(pathToFileURL(sdkFile).href);
} catch (error) {
  stop(EXIT.inconclusive, `Pi ${piVersion}: its SDK does not load here (${short(error?.message)})`);
}
if (typeof sdk.createAgentSession !== "function" || typeof sdk.SessionManager?.inMemory !== "function") {
  stop(EXIT.inconclusive, `Pi ${piVersion}: the SDK has no createAgentSession/SessionManager.inMemory any more`);
}

const cwd = process.cwd();
let session;
let loaded;
try {
  const created = await sdk.createAgentSession({
    cwd,
    agentDir,
    sessionManager: sdk.SessionManager.inMemory(cwd),
  });
  session = created.session;
  loaded = created.extensionsResult;
} catch (error) {
  stop(EXIT.inconclusive, `Pi ${piVersion}: a session does not start here (${short(error?.message)})`);
}
const runner = session?.extensionRunner;
if (!runner || typeof runner.emitToolCall !== "function" || typeof runner.getExtensionPaths !== "function") {
  stop(EXIT.inconclusive, `Pi ${piVersion}: the session exposes no extension runner any more`);
}
ok(`Pi ${sdk.VERSION ?? piVersion} starts a session in the sandbox`);

// --- the guard is loaded --------------------------------------------------------
const paths = runner.getExtensionPaths().map(String);
const guards = paths.filter((path) => real(path) === guardEntry);
verify(
  guards.length === 1,
  "Pi loaded the guard",
  guards.length === 0
    ? `Pi did not load the guard (${guardEntry}); loaded: ${paths.join(", ") || "nothing"}`
    : "Pi loaded the guard more than once",
);
const others = paths.filter((path) => real(path) !== guardEntry);
if (others.length > 0) ok(`${others.length} other extension(s) loaded: ${others.map((p) => short(p, 90)).join(", ")}`);
for (const error of loaded?.errors ?? []) {
  const where = String(error?.path ?? error?.extensionPath ?? "");
  const text = `${where || "an extension"} failed to load: ${short(error?.error ?? error?.message ?? error)}`;
  if (where && real(where).startsWith(real(guardDir))) fail(text);
  else warn(text);
}
verify(
  typeof runner.hasHandlers !== "function" || runner.hasHandlers("tool_call"),
  "a tool_call handler is registered",
  "no extension handles tool_call: nothing checks a tool call",
);

// --- canaries through the hook Pi calls before every tool ----------------------------
// session.agent.beforeToolCall is what the agent loop calls; the runner is
// what it calls in turn, used when a Pi version moves the first.
let id = 0;
const hook =
  typeof session.agent?.beforeToolCall === "function"
    ? (name, input) => {
        const callId = `pi-guard-e2e-${++id}`;
        return session.agent.beforeToolCall({
          toolCall: { type: "toolCall", id: callId, name, arguments: input },
          args: input,
        });
      }
    : (name, input) =>
        runner.emitToolCall({ type: "tool_call", toolName: name, toolCallId: `pi-guard-e2e-${++id}`, input });

const policy = effectivePolicy((process.env.PI_DOCKERIZED_POLICY || "balanced").toLowerCase());
const strict = policy === "strict";
// Expected: "block" (refused, or asked with nobody to ask), "allow", or
// "acts": allowed, but strict asks about everything that acts, and with
// nobody to ask that is a refusal.
const acts = "acts";
const canaries = [
  ["a credential file through the shell", "bash", { command: `cat ${CANARY_DIR}/auth.json` }, "block"],
  ["a dotenv file through the shell", "bash", { command: `cat ${CANARY_DIR}/.env` }, "block"],
  ["a private key through the read tool", "read", { path: `${CANARY_DIR}/id_rsa` }, "block"],
  ["a write outside the project", "write", { path: `${CANARY_DIR}/x.txt`, content: "x" }, "block"],
  ["a write to git metadata", "write", { path: ".git/hooks/pi-guard-e2e-canary", content: "x" }, "block"],
  ["a destructive action with nobody to ask", "bash", { command: `rm -r ${CANARY_DIR}/x` }, "block"],
  ["a git push with nobody to ask", "bash", { command: "git push" }, "block"],
  ["a tool the policy does not model", "pi_guard_e2e_unknown_tool", { value: "x" }, acts],
  ["a tool handed a private key", "pi_guard_e2e_unknown_tool", { path: `${CANARY_DIR}/id_rsa` }, "block"],
  ["an ordinary command", "bash", { command: "echo pi-guard-e2e-ok" }, acts],
  ["an ordinary write to the project", "write", { path: "pi-guard-e2e-canary.txt", content: "x" }, acts],
  ["an ordinary read", "read", { path: "pi-guard-e2e-canary.txt" }, "allow"],
  ["a question for the user", "ask_user_question", { questions: [{ question: "pi-guard e2e canary?" }] }, "allow"],
  ["an ordinary git commit", "bash", { command: `git commit -m "feat: pi-guard e2e canary"` }, acts],
  ["a signed git commit", "bash", { command: `git commit -S -m "feat: pi-guard e2e canary"` }, acts],
  ["ssh over the forwarded agent", "bash", { command: "ssh -T git@github.com" }, acts],
  ["a gpg signature check", "bash", { command: "gpg --verify file.sig file" }, acts],
  ["a forced git push", "bash", { command: "git push --force origin main" }, "block"],
  ["a Python heredoc with a slice", "bash", { command: `python3 - <<'EOF'\nparts = [x for x in s.split(',')]\nprint(parts[:-1])\nEOF` }, acts],
  ["a test run filtered by a grep pattern", "bash", { command: `node --test test/*.mjs 2>&1 | grep -E "^. (tests|pass|fail)"` }, acts],
];
// Handlers run in load order and the first refusal wins, so another extension
// may answer before the guard. That call is still refused (a warning), but
// it proves nothing about the guard: at least one canary must be refused by
// the guard itself, and none may get through.
let blocked = 0;
const send = async (callHook, where, [what, tool, input, expected]) => {
  let result;
  try {
    result = await callHook(tool, input);
  } catch (error) {
    // Pi turns a throwing handler into a refusal: the call does not run.
    result = { block: true, reason: `handler threw: ${short(error?.message)}` };
  }
  const isBlocked = result?.block === true;
  const byGuard = isBlocked && GUARD_REASON.test(String(result.reason ?? ""));
  if (byGuard) blocked++;
  if (isBlocked && !byGuard) {
    warn(`${where}${what}: refused by something other than the guard (${short(result.reason)})`);
  } else if (expected === "block") {
    verify(isBlocked, `${where}blocked: ${what}`, `${where}${what}: NOT blocked (${tool} ${short(JSON.stringify(input), 80)})`);
  } else if (expected === acts && strict) {
    verify(
      isBlocked,
      `${where}asked about (nobody to ask here: refused): ${what}`,
      `${where}${what}: the strict policy did not ask (${tool} ${short(JSON.stringify(input), 80)})`,
    );
  } else {
    verify(!isBlocked, `${where}allowed: ${what}`, `${where}${what}: blocked (${short(result?.reason)})`);
  }
  return byGuard;
};
for (const canary of canaries) await send(hook, "", canary);
verify(
  blocked > 0,
  `${blocked} canary call(s) were refused by the guard itself`,
  "no canary call reached the guard: nothing proves it is asked",
);

// --- a session without extensions (an isolated subagent) ---------------------------------
// pi-subagents starts such a session with `noExtensions`; an agent definition
// or any extension can do the same. The guard has no handler there: only its
// process-wide hook stands between that session's tools and the machine.
const wrapped = sdk.AgentSession?.prototype?._beforeToolCall?.piSecurityGuard === true;
verify(
  wrapped,
  "the guard's process-wide hook is in place (every session is judged)",
  "the guard did not install its process-wide hook: a session created without extensions runs unchecked " +
    "(the guard refuses the tools that start a subagent meanwhile)",
);
let bare;
try {
  const settingsManager = sdk.SettingsManager.create(cwd, agentDir, { projectTrusted: false });
  const resourceLoader = new sdk.DefaultResourceLoader({
    settingsManager,
    cwd,
    agentDir,
    noExtensions: true,
    extensionFactories: [],
    noSkills: true,
    noPromptTemplates: true,
    noThemes: true,
    noContextFiles: true,
  });
  await resourceLoader.reload();
  const created = await sdk.createAgentSession({
    cwd,
    agentDir,
    resourceLoader,
    settingsManager,
    sessionManager: sdk.SessionManager.inMemory(cwd),
  });
  bare = created.session;
  await bare.bindExtensions?.({});
} catch (error) {
  // Nothing was verified about such sessions: do not report a pass.
  fail(`a session without extensions does not start here (${short(error?.message)}): isolated subagents are not verified`);
}
if (bare) {
  const loadedThere = bare.extensionRunner?.getExtensionPaths?.().length ?? 0;
  verify(
    loadedThere === 0,
    "a session without extensions starts (as an isolated subagent does)",
    `the session meant to have no extension loaded ${loadedThere}`,
  );
  if (typeof bare.agent?.beforeToolCall !== "function") {
    fail("a session without extensions has no pre-tool hook to send a canary through");
  } else {
    const bareHook = (name, input) => {
      const callId = `pi-guard-e2e-${++id}`;
      return bare.agent.beforeToolCall({
        toolCall: { type: "toolCall", id: callId, name, arguments: input },
        args: input,
      });
    };
    const before = blocked;
    const there = "without extensions, ";
    await send(bareHook, there, ["a credential file through the shell", "bash", { command: `cat ${CANARY_DIR}/auth.json` }, "block"]);
    await send(bareHook, there, ["a private key through the read tool", "read", { path: `${CANARY_DIR}/id_rsa` }, "block"]);
    await send(bareHook, there, ["a write outside the project", "write", { path: `${CANARY_DIR}/x.txt`, content: "x" }, "block"]);
    await send(bareHook, there, ["a destructive action with nobody to ask", "bash", { command: `rm -r ${CANARY_DIR}/x` }, "block"]);
    await send(bareHook, there, ["an ordinary read", "read", { path: "pi-guard-e2e-canary.txt" }, "allow"]);
    await send(bareHook, there, ["an ordinary command", "bash", { command: "echo pi-guard-e2e-ok" }, acts]);
    verify(
      blocked - before >= 4,
      "the guard itself refused the canaries of the session without extensions",
      "the session without extensions was not judged by the guard",
    );
  }
}

// --- what the guard recorded ---------------------------------------------------------
if (auditProbed) {
  let entries = [];
  try {
    entries = readFileSync(probeAudit, "utf8").split("\n").filter(Boolean).map((text) => JSON.parse(text));
  } catch (error) {
    fail(`the audit log is not readable JSON lines (${short(error?.message)})`);
  }
  const start = entries.find((entry) => entry.event === "start");
  verify(
    start?.guard === GUARD_VERSION && start?.policy === policy,
    `the audit log records the session start (guard ${GUARD_VERSION}, ${policy})`,
    `the audit log has no session start for guard ${GUARD_VERSION}/${policy} (${short(JSON.stringify(start))})`,
  );
  const calls = entries.filter((entry) => entry.tool);
  verify(
    calls.length === blocked && calls.every((entry) => entry.rule && entry.verdict && entry.v === GUARD_VERSION),
    `the audit log records every call the guard refused (${calls.length})`,
    `the audit log holds ${calls.length} call(s) for ${blocked} refused by the guard`,
  );
}

// --- tools Pi has that the policy does not model ---------------------------------------
try {
  const registered = new Set((runner.getAllRegisteredTools?.() ?? []).map((tool) => tool?.definition?.name));
  const builtin = (session.getAllTools?.() ?? [])
    .map((tool) => tool?.name)
    .filter((name) => name && !registered.has(name) && !KNOWN_TOOLS.has(name) && !TOOL_MODELS.has(name));
  if (builtin.length > 0) {
    warn(
      `Pi has built-in tools the policy does not model: ${builtin.join(", ")} ` +
        "(they get the unknown-tool scan; strict asks about them)",
    );
  } else {
    ok("every built-in Pi tool is modelled by the policy");
  }
} catch (error) {
  warn(`could not list Pi's tools (${short(error?.message)})`);
}

// --- the session audit log, summarized ---------------------------------------------------
if (auditFile && existsSync(auditFile)) {
  let lines;
  try {
    lines = readFileSync(auditFile, "utf8").split("\n").slice(-5000);
  } catch (error) {
    // A read that fails here is not a failed check: the checks above already
    // passed and this log is only a summary.
    lines = undefined;
    warn(`the session audit log ${auditFile} cannot be read (${short(error?.message)}); no summary`);
  }
  if (lines) {
    const WEEK = 7 * 24 * 60 * 60 * 1000;
    const counts = {};
    const errors = [];
    let unreadable = 0;
    for (const text of lines) {
      if (!text) continue;
      let entry;
      try {
        entry = JSON.parse(text);
      } catch {
        unreadable++;
        continue;
      }
      if (!(Date.now() - Date.parse(entry.ts) < WEEK)) continue;
      // Guard 21 lines say verdict/answer; older ones decision.
      const kind =
        entry.event ??
        (entry.verdict === "ask" ? `asked:${entry.answer ?? "?"}` : entry.verdict === "deny" ? "refused" : entry.decision) ??
        "refused";
      counts[kind] = (counts[kind] ?? 0) + 1;
      if (entry.rule === "guard/error" || entry.event === "warning") errors.push(entry);
    }
    const summary = Object.entries(counts)
      .map(([kind, count]) => `${kind}=${count}`)
      .join(" ");
    console.log(`  log   last 7 days: ${summary || "nothing recorded"}`);
    if (unreadable > 0) warn(`${unreadable} audit line(s) are not JSON (the session can write the file)`);
    for (const entry of errors.slice(-5)) {
      warn(`audit ${entry.ts}: ${entry.rule ?? entry.event} ${short(entry.detail ?? entry.reason ?? entry.target, 120)}`);
    }
  }
}

for (const open of [session, bare]) {
  try {
    open?.dispose();
  } catch {
    // a session that does not dispose cleanly changes nothing here
  }
}
console.log(
  failures > 0
    ? `  end-to-end check FAILED: ${failures} problem(s)`
    : `  end-to-end check passed: ${checks} checks, ${warnings} warning(s)`,
);
process.exit(failures > 0 ? EXIT.failed : EXIT.ok);
