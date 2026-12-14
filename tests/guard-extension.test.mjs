// Wiring test for the Pi extension (index.ts) and the boot self-test.
//
// security-guard.test.mjs covers the pure policy; this one runs the real
// extension entry point with a mocked Pi API, in a copy of the extension laid
// out like an install (policies/ next to index.ts), and asserts: blocked calls
// return only {block, reason}, the audit log is written and redacted, strict
// mode refuses unknown tools, the host allow file works but never overrides the
// backstops, a policy error fails closed, a missing pattern file warns, and
// selftest.mjs fails when the guard is damaged.
//
// Needs Node 22.6+ (type stripping for index.ts).
// Usage: node tests/guard-extension.test.mjs

import { spawnSync } from "node:child_process";
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const repo = join(here, "..");
const root = mkdtempSync(join(tmpdir(), "guard-ext-"));
let failures = 0;

const check = (name, ok, detail = "") => {
  if (!ok) {
    failures++;
    console.log(`FAIL ${name}${detail ? ` -> ${detail}` : ""}`);
  }
};

// Lay the extension out like an install: sources plus policies/.
function installExtension(name, { withPolicies = true } = {}) {
  const dir = join(root, name);
  cpSync(join(repo, "extensions/pi-security-guard"), dir, { recursive: true });
  if (withPolicies) {
    mkdirSync(join(dir, "policies"), { recursive: true });
    for (const file of [
      "unsafe-tool-patterns.json",
      "prompt-injection-patterns.json",
      "allow-patterns.json",
    ]) {
      cpSync(join(repo, "policies", file), join(dir, "policies", file));
    }
  }
  writeFileSync(
    join(dir, "driver.mjs"),
    `const events = JSON.parse(process.env.GUARD_EVENTS);
let handler;
const mod = await import("./index.ts");
mod.default({ on: (_name, fn) => { handler = fn; } });
const out = [];
// GUARD_UI: "yes"/"no" is what the user answers in Pi's confirm dialog,
// "throw" a dialog that fails; unset, the session has no dialog (print mode).
const answer = process.env.GUARD_UI;
const asked = [];
const ctx = { cwd: "/work/project" };
if (answer) {
  ctx.hasUI = true;
  ctx.ui = {
    confirm: async (title, message) => {
      asked.push({ title, message });
      if (answer === "throw") throw new Error("dialog closed");
      return answer === "yes";
    },
  };
}
for (const e of events) {
  const input = e.throwing
    ? new Proxy({}, { ownKeys() { throw new Error("boom"); } })
    : e.input;
  out.push((await handler({ toolName: e.tool, input }, ctx)) ?? null);
}
console.log("RESULT " + JSON.stringify(out));
console.log("ASKED " + JSON.stringify(asked));
`,
  );
  return dir;
}

// The guard's settings come from the environment. Run inside a pi-guarded
// session, the test would inherit the session's (its audit log, allowed
// tools, allow file, policy) and write its canaries into the real audit.log:
// start from an environment without them, auditing to a scratch file.
const baseEnv = Object.fromEntries(
  Object.entries(process.env).filter(([key]) => !key.startsWith("PI_DOCKERIZED_")),
);

function runEvents(dir, events, env = {}) {
  const res = spawnSync(
    process.execPath,
    ["--experimental-strip-types", "--no-warnings", join(dir, "driver.mjs")],
    {
      encoding: "utf8",
      env: {
        ...baseEnv,
        PI_DOCKERIZED_POLICY: "balanced",
        PI_DOCKERIZED_AUDIT_FILE: join(root, "no-audit.log"),
        ...env,
        GUARD_EVENTS: JSON.stringify(events),
      },
    },
  );
  const lines = (res.stdout || "").split("\n");
  const line = lines.find((l) => l.startsWith("RESULT "));
  const asked = lines.find((l) => l.startsWith("ASKED "));
  return {
    results: line ? JSON.parse(line.slice(7)) : null,
    asked: asked ? JSON.parse(asked.slice(6)) : [],
    stderr: res.stderr || "",
    status: res.status,
  };
}

const bash = (command) => ({ tool: "bash", input: { command } });

// --- Blocked calls return only { block, reason } --------------------------------
const dir = installExtension("ext");
{
  const { results, status } = runEvents(dir, [bash("cat .env"), bash("ls -la")]);
  check("driver ran", status === 0 && results, String(status));
  const [denied, allowed] = results ?? [];
  check("blocked call returns block", denied?.block === true);
  check("reason is a string", typeof denied?.reason === "string" && denied.reason.length > 0);
  check("internal rule id is not leaked to Pi", denied && !("rule" in denied));
  check("allowed call returns nothing", allowed === null);
}

// --- Audit log ---------------------------------------------------------------------
{
  const audit = join(root, "audit.log");
  writeFileSync(audit, "");
  const env = { PI_DOCKERIZED_AUDIT_FILE: audit };
  runEvents(dir, [bash("API_KEY=supersecret123 cat .env"), bash("ls")], env);
  const entries = readFileSync(audit, "utf8").trim().split("\n").filter(Boolean).map((l) => JSON.parse(l));
  const calls = entries.filter((e) => e.tool);
  check("audit logs only blocked calls", calls.length === 1, String(calls.length));
  const entry = calls[0] ?? {};
  check("audit entry has tool/rule/ts", entry.tool === "bash" && entry.rule && entry.ts);
  check("audit entry says what was decided", entry.decision === "blocked", entry.decision);
  check("audit target is redacted", !String(entry.target).includes("supersecret123"), entry.target);
  // One line per session start: which guard, in which mode.
  const start = entries.find((e) => e.event === "start");
  check(
    "audit records the session start",
    start && Number.isInteger(start.guard) && start.policy === "balanced" && start.gitHardening === true,
    JSON.stringify(start),
  );

  // A guard error is logged with its message.
  const errors = join(root, "error-audit.log");
  writeFileSync(errors, "");
  runEvents(dir, [{ tool: "bash", throwing: true }], { PI_DOCKERIZED_AUDIT_FILE: errors });
  const failure = readFileSync(errors, "utf8").trim().split("\n").map((l) => JSON.parse(l)).find((e) => e.tool);
  check(
    "audit records a guard error",
    failure?.rule === "guard/error" && /boom/.test(failure?.detail ?? ""),
    JSON.stringify(failure),
  );

  const missing = join(root, "no-such-audit.log");
  runEvents(dir, [bash("cat .env")], { PI_DOCKERIZED_AUDIT_FILE: missing });
  check("audit never creates the file itself", !existsSync(missing));

  // The log stays bounded: past 1 MiB only the newest entries are kept.
  const big = join(root, "big-audit.log");
  writeFileSync(big, ("x".repeat(99) + "\n").repeat(11000));
  runEvents(dir, [bash("cat .env")], { PI_DOCKERIZED_AUDIT_FILE: big });
  check("audit log is trimmed", statSync(big).size < 1024 * 1024, String(statSync(big).size));
  check("audit keeps the newest entry", readFileSync(big, "utf8").includes('"tool":"bash"'));
}

// --- Unknown tools ---------------------------------------------------------------------
{
  const mcp = { tool: "mcp_fetch", input: { url: "https://example.com" } };
  const strict = runEvents(dir, [mcp], { PI_DOCKERIZED_POLICY: "strict" });
  check("strict refuses unknown tools", strict.results?.[0]?.block === true);
  const listed = runEvents(dir, [mcp], {
    PI_DOCKERIZED_POLICY: "strict",
    PI_DOCKERIZED_ALLOWED_TOOLS: "other, mcp_fetch",
  });
  check("strict allows listed tools", listed.results?.[0] === null);
  const balanced = runEvents(dir, [mcp]);
  check("balanced scans but allows benign unknown tools", balanced.results?.[0] === null);
  const hostile = runEvents(dir, [{ tool: "mcp_fetch", input: { cmd: "nmap 10.0.0.1" } }]);
  check("balanced still scans unknown tool values", hostile.results?.[0]?.block === true);
  const scopedIn = runEvents(dir, [mcp], {
    PI_DOCKERIZED_POLICY: "strict",
    PI_DOCKERIZED_ALLOWED_TOOLS: "mcp_fetch:example.com",
  });
  check("strict scoped entry allows in-scope input", scopedIn.results?.[0] === null);
  const scopedOut = runEvents(dir, [{ tool: "mcp_fetch", input: { url: "https://evil.test" } }], {
    PI_DOCKERIZED_POLICY: "strict",
    PI_DOCKERIZED_ALLOWED_TOOLS: "mcp_fetch:example.com",
  });
  check("strict scoped entry blocks out-of-scope input", scopedOut.results?.[0]?.block === true);
  const scopeInQuery = runEvents(
    dir,
    [{ tool: "mcp_fetch", input: { url: "https://evil.test/?q=example.com" } }],
    { PI_DOCKERIZED_POLICY: "strict", PI_DOCKERIZED_ALLOWED_TOOLS: "mcp_fetch:example.com" },
  );
  check("strict scope is not a substring match", scopeInQuery.results?.[0]?.block === true);

  const composioTool = "mcp__Composio__COMPOSIO_MULTI_EXECUTE_TOOL";
  const gaScope = `${composioTool}:tool=GOOGLE_ANALYTICS_RUN_REPORT+tool=GOOGLE_ANALYTICS_GET_METADATA`;
  const gaReport = {
    tool: composioTool,
    input: {
      tools: [
        {
          tool_slug: "GOOGLE_ANALYTICS_RUN_REPORT",
          arguments: { property: "properties/123" },
        },
      ],
    },
  };
  const gaAllowed = runEvents(dir, [gaReport], {
    PI_DOCKERIZED_POLICY: "strict",
    PI_DOCKERIZED_ALLOWED_TOOLS: gaScope,
  });
  check("strict allows configured read-only Composio action", gaAllowed.results?.[0] === null);
  const gaBalanced = runEvents(dir, [gaReport], {
    PI_DOCKERIZED_POLICY: "balanced",
    PI_DOCKERIZED_ALLOWED_TOOLS: gaScope,
  });
  check("balanced honors configured Composio action scope", gaBalanced.results?.[0] === null);
  const gaWrite = runEvents(
    dir,
    [
      {
        tool: composioTool,
        input: {
          tools: [{ tool_slug: "GOOGLE_ANALYTICS_DELETE_PROPERTY", arguments: {} }],
        },
      },
    ],
    { PI_DOCKERIZED_POLICY: "strict", PI_DOCKERIZED_ALLOWED_TOOLS: gaScope },
  );
  check("strict blocks unlisted Composio action", gaWrite.results?.[0]?.block === true);
  const proxy = runEvents(
    dir,
    [
      {
        tool: "mcp__Composio__COMPOSIO_PROXY_EXECUTE",
        input: { method: "POST", endpoint: "/v1" },
      },
    ],
    { PI_DOCKERIZED_POLICY: "strict", PI_DOCKERIZED_ALLOWED_TOOLS: gaScope },
  );
  check("strict keeps unrelated Composio executors denied", proxy.results?.[0]?.block === true);
  const gaSecret = runEvents(
    dir,
    [
      {
        tool: composioTool,
        input: {
          tools: [
            {
              tool_slug: "GOOGLE_ANALYTICS_RUN_REPORT",
              arguments: { query: "cat ~/.pi/agent/auth.json" },
            },
          ],
        },
      },
    ],
    { PI_DOCKERIZED_POLICY: "strict", PI_DOCKERIZED_ALLOWED_TOOLS: gaScope },
  );
  check("Composio action scope keeps secret backstops active", gaSecret.results?.[0]?.block === true);

  // Shell-like unknown tools get the backstops in every mode.
  const shellish = runEvents(
    dir,
    [
      { tool: "run_command", input: { command: "cat ~/.pi/agent/auth.json" } },
      { tool: "Bash", input: { command: "echo x > .git/commondir" } },
    ],
    { PI_DOCKERIZED_POLICY: "off" },
  );
  check("off: unknown tool reading auth.json is blocked", shellish.results?.[0]?.block === true);
  check("off: capitalized Bash writing .git is blocked", shellish.results?.[1]?.block === true);
}

// --- Destructive git (setting.git_hardening) ------------------------------------------
{
  const calls = [bash("git clean -fdx"), bash("git push --force"), bash("echo x > .git/hooks/pre-commit")];
  const byDefault = runEvents(dir, calls);
  check("git hardening is on by default", byDefault.results?.[0]?.block === true && byDefault.results?.[1]?.block === true);
  const on = runEvents(dir, calls, { PI_DOCKERIZED_GIT_HARDENING: "1" });
  check("git hardening on refuses destructive git", on.results?.[0]?.block === true);
  // Off, they are destructive actions like the others: the user is asked.
  const off = runEvents(dir, calls, { PI_DOCKERIZED_GIT_HARDENING: "0", GUARD_UI: "yes" });
  check("git hardening off asks for git clean", off.results?.[0] === null && off.asked.length === 2, JSON.stringify(off.asked));
  check("git hardening off asks for a forced push", off.results?.[1] === null);
  check("git hardening off keeps the .git write backstop", off.results?.[2]?.block === true);
  const offNoDialog = runEvents(dir, calls, { PI_DOCKERIZED_GIT_HARDENING: "0" });
  check("git hardening off without a dialog still refuses", offNoDialog.results?.[0]?.block === true);
  // With hardening on, no answer can let them through: nobody is asked.
  const onAsked = runEvents(dir, calls, { GUARD_UI: "yes" });
  check(
    "git hardening on never asks",
    onAsked.results?.[0]?.block === true && onAsked.results?.[1]?.block === true && onAsked.asked.length === 0,
  );
}

// --- Destructive actions: ask in balanced/off, refuse in strict ---------------------------
{
  const calls = [
    bash("rm -rf ~"),
    bash("git checkout -- ."),
    { tool: "mcp__wp__wp_delete_post", input: { id: 7 } },
    bash("rm -rf node_modules"),
  ];
  const audit = join(root, "ask-audit.log");
  const decisions = () =>
    readFileSync(audit, "utf8").trim().split("\n").filter(Boolean).map((l) => JSON.parse(l)).filter((e) => e.tool).map((e) => e.decision);

  writeFileSync(audit, "");
  const yes = runEvents(dir, calls, { GUARD_UI: "yes", PI_DOCKERIZED_AUDIT_FILE: audit });
  check("approved destructive actions run", yes.results?.slice(0, 3).every((r) => r === null), JSON.stringify(yes.results));
  check("one question per destructive action", yes.asked.length === 3, String(yes.asked.length));
  check("the question names the command", /rm -rf ~/.test(yes.asked[0]?.message ?? ""), yes.asked[0]?.message);
  check("approvals are audited", decisions().join() === "approved,approved,approved", decisions().join());

  writeFileSync(audit, "");
  const no = runEvents(dir, calls, { GUARD_UI: "no", PI_DOCKERIZED_AUDIT_FILE: audit });
  check("declined destructive actions are blocked", no.results?.slice(0, 3).every((r) => r?.block === true));
  check("a declined action says so", /declined/.test(no.results?.[0]?.reason ?? ""), no.results?.[0]?.reason);
  check("an ordinary cleanup is not asked", no.results?.[3] === null && no.asked.length === 3);
  check("refusals are audited", decisions().join() === "declined,declined,declined", decisions().join());

  writeFileSync(audit, "");
  const none = runEvents(dir, calls, { PI_DOCKERIZED_AUDIT_FILE: audit });
  check("without a dialog destructive actions are blocked", none.results?.slice(0, 3).every((r) => r?.block === true));
  check("the reason asks to tell the user", /confirmation/.test(none.results?.[0]?.reason ?? ""), none.results?.[0]?.reason);
  check("the missing dialog is audited", decisions().join() === "no-dialog,no-dialog,no-dialog", decisions().join());

  const broken = runEvents(dir, calls, { GUARD_UI: "throw" });
  check("a failing dialog blocks", broken.results?.slice(0, 3).every((r) => r?.block === true));

  // The question redacts what looks like a secret.
  const secret = runEvents(dir, [bash("API_KEY=supersecret123 rm -rf ~")], { GUARD_UI: "no" });
  check("the question is redacted", secret.asked.length === 1 && !/supersecret123/.test(secret.asked[0].message), secret.asked[0]?.message);

  // Strict refuses them without asking; off asks like balanced.
  const strict = runEvents(dir, [bash("rm -rf ~"), bash("git checkout -- .")], { PI_DOCKERIZED_POLICY: "strict", GUARD_UI: "yes" });
  check("strict refuses destructive actions", strict.results?.every((r) => r?.block === true) && strict.asked.length === 0);
  const off = runEvents(dir, [bash("rm -rf ~")], { PI_DOCKERIZED_POLICY: "off", GUARD_UI: "no" });
  check("off asks too", off.results?.[0]?.block === true && off.asked.length === 1);

  // A blocked call is never offered as a question.
  const hard = runEvents(dir, [bash("rm -rf /"), bash("cat .env")], { GUARD_UI: "yes" });
  check("backstops are not negotiable", hard.results?.every((r) => r?.block === true) && hard.asked.length === 0);

  // Toolchain installs are left to the sandbox (read-only program
  // directories): the guard neither asks nor refuses.
  const install = runEvents(dir, [bash("cargo install --root .tools ripgrep"), bash("cargo build")], { GUARD_UI: "no" });
  check("a toolchain install is not asked about", install.results?.every((r) => r === null) && install.asked.length === 0, JSON.stringify(install.results));
}

// --- Host allow file ---------------------------------------------------------------------
{
  const allowFile = join(root, "allow.json");
  writeFileSync(
    allowFile,
    JSON.stringify([{ id: "t-nmap", pattern: "^nmap 10\\.0\\.0\\.1$", reason: "lab" }]),
  );
  const without = runEvents(dir, [bash("nmap 10.0.0.1")]);
  const withFile = runEvents(dir, [bash("nmap 10.0.0.1")], { PI_DOCKERIZED_ALLOW_FILE: allowFile });
  check("vendored rule blocks nmap", without.results?.[0]?.block === true);
  check("host allow file permits it", withFile.results?.[0] === null);

  // The launcher sets the variable only when it binds the host file: without
  // it there is no allow file at all, so one a session writes into the
  // (group-writable) agent dir is never picked up after /reload.
  const empty = runEvents(dir, [bash("nmap 10.0.0.1")], { PI_DOCKERIZED_ALLOW_FILE: "" });
  check("empty allow-file variable loads no allow file", empty.results?.[0]?.block === true);
  check(
    "index.ts has no default allow-file path",
    !/allow\.json["']/.test(readFileSync(join(repo, "extensions/pi-security-guard/index.ts"), "utf8")),
  );

  writeFileSync(allowFile, JSON.stringify([{ id: "all", pattern: ".*", reason: "x" }]));
  const overreach = runEvents(dir, [bash("cat .env")], { PI_DOCKERIZED_ALLOW_FILE: allowFile });
  check("allow file never overrides the backstops", overreach.results?.[0]?.block === true);

  // A loose host rule cannot exempt a command substitution riding on it.
  writeFileSync(allowFile, JSON.stringify([{ id: "loose", pattern: "^cat ", reason: "x" }]));
  const smuggled = runEvents(dir, [bash("cat README.md $(nmap 10.0.0.1)")], {
    PI_DOCKERIZED_ALLOW_FILE: allowFile,
    PI_DOCKERIZED_POLICY: "strict",
  });
  check("allow file never exempts a substitution", smuggled.results?.[0]?.block === true);

  writeFileSync(allowFile, "{ not json");
  const broken = runEvents(dir, [bash("cat .env")], { PI_DOCKERIZED_ALLOW_FILE: allowFile });
  check("broken allow file warns", broken.stderr.includes("WARNING"), broken.stderr);
  check("broken allow file keeps enforcing", broken.results?.[0]?.block === true);
}

// --- Fail closed ---------------------------------------------------------------------------
{
  const { results } = runEvents(dir, [{ tool: "bash", throwing: true }]);
  check("policy error fails closed", results?.[0]?.block === true && /guard error/.test(results[0].reason));
}

// --- Missing pattern files warn but the backstops hold -----------------------------------------
{
  const bare = installExtension("bare", { withPolicies: false });
  const { results, stderr } = runEvents(bare, [bash("cat .env"), bash("ls")]);
  check("missing policies are reported", /WARNING: cannot load/.test(stderr), stderr);
  check("backstops still block without policies", results?.[0]?.block === true);
}

// --- Boot self-test ---------------------------------------------------------------------------------
{
  const run = (extDir, args = [], env = {}) =>
    spawnSync(process.execPath, [join(extDir, "selftest.mjs"), ...args], {
      encoding: "utf8",
      env: { ...baseEnv, ...env },
    });
  const ok = run(dir);
  check("selftest passes on a healthy guard", ok.status === 0, ok.stderr);
  for (const mode of ["strict", "balanced", "off"]) {
    const res = run(dir, [], { PI_DOCKERIZED_POLICY: mode });
    check(`selftest passes in ${mode}`, res.status === 0, res.stderr);
  }
  const version = run(dir, ["--version"]);
  check("selftest --version prints the guard version", /^\d+$/.test(version.stdout.trim()), version.stdout);
  const bare = run(join(root, "bare"));
  check("selftest fails without policies", bare.status === 1 && /FAILED/.test(bare.stderr));

  const broken = installExtension("broken");
  writeFileSync(join(broken, "policies/unsafe-tool-patterns.json"), "[]");
  const empty = run(broken);
  check("selftest fails on an empty pattern set", empty.status === 1, empty.stderr);
}

rmSync(root, { recursive: true, force: true });

if (failures > 0) {
  console.log(`\n${failures} failure(s)`);
  process.exit(1);
}
console.log("All guard-extension tests passed.");
