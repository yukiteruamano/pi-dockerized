// The offline explanation (extensions/pi-security-guard/explain.mjs and
// explain-cli.mjs): it runs evaluateToolCall with a trace, returns the
// verdict, rule, intent and footer, and explains a nested block's segment.
//
// The extension is copied to a temp dir with policies/ next to it, the layout
// an install has (the repo keeps policies/ at its root).
//
// Run: node tests/explain.test.mjs

import { spawnSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { pathToFileURL } from "node:url";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const repo = join(here, "..");
const root = mkdtempSync(join(tmpdir(), "guard-explain-"));
const guard = join(root, "guard");
const project = join(root, "project");
let failures = 0;
const check = (name, ok, detail = "") => {
  if (!ok) {
    failures++;
    console.log(`FAIL ${name}${detail ? ` -> ${detail}` : ""}`);
  }
};

try {
  cpSync(join(repo, "extensions/pi-security-guard"), guard, { recursive: true });
  mkdirSync(join(guard, "policies"), { recursive: true });
  for (const file of ["unsafe-tool-patterns.json", "prompt-injection-patterns.json", "allow-patterns.json"]) {
    cpSync(join(repo, "policies", file), join(guard, "policies", file));
  }
  writeFileSync(
    join(guard, "site.json"),
    JSON.stringify({ agentHome: "/home/coder", agentHomeAliases: [], scratchDir: "/tmp/pi" }),
  );
  mkdirSync(project, { recursive: true });
  writeFileSync(join(project, "README.md"), "hello\n");

  const { explainCall, formatExplanation } = await import(pathToFileURL(join(guard, "explain.mjs")).href);

  // Allowed command.
  const allowed = explainCall({ command: "git status", cwd: project });
  check("an allowed command has verdict allow", allowed.verdict === "allow", JSON.stringify(allowed));
  check("an allowed command has no rule or intent", allowed.rule === null && allowed.intent === null && allowed.footer === null);
  check("an allowed command has no warnings", allowed.warnings.length === 0, JSON.stringify(allowed.warnings));
  check(
    "the trace records the stages",
    Array.isArray(allowed.stages) &&
      allowed.stages[0]?.step === "options" &&
      allowed.stages.some((step) => step.step === "vendored patterns") &&
      allowed.stages.some((step) => step.step === "shell backstops" && step.verdict === "allow") &&
      allowed.stages.at(-1)?.step === "verdict",
    JSON.stringify(allowed.stages),
  );

  // Refused secret read: rule, intent and footer.
  const denied = explainCall({ command: "cat .env", cwd: project });
  check("a secret read is denied", denied.verdict === "deny", JSON.stringify(denied));
  check("the rule is backstop/secret-path", denied.rule === "backstop/secret-path", denied.rule);
  check("the intent is hard_stop", denied.intent === "hard_stop", denied.intent);
  check("the footer is included", /Do not retry this operation/.test(denied.footer ?? ""), denied.footer);
  check(
    "the deciding stage is recorded",
    denied.stages.some((step) => step.step === "shell backstops" && step.verdict === "deny" && step.rule === "backstop/secret-path"),
    JSON.stringify(denied.stages),
  );
  const human = formatExplanation(denied);
  check(
    "the human text names policy, stages, verdict, rule, intent and footer",
    /^Policy: /m.test(human) &&
      /^Stages:/m.test(human) &&
      /^Verdict: deny$/m.test(human) &&
      /^Rule: backstop\/secret-path/m.test(human) &&
      /^Intent: hard_stop$/m.test(human) &&
      /^Footer: Do not retry/m.test(human),
    human,
  );

  // Nested form: the matched segment is shown and redacted by the caller path.
  const nested = explainCall({ command: 'sh -c "cat .env"', cwd: project });
  check("a nested block keeps the rule", nested.verdict === "deny" && nested.rule === "backstop/secret-path", JSON.stringify(nested));
  check("a nested block reports the matched segment", nested.evidence?.segment === "cat .env", JSON.stringify(nested.evidence));

  // Destructive action: asked about in balanced, refused in strict.
  const ask = explainCall({ command: "rm -rf ~", cwd: project });
  check("a destructive action is asked about", ask.verdict === "ask" && ask.rule === "destructive/rm", JSON.stringify(ask));
  check("the destructive ask carries its intent", ask.intent === "scope_down", ask.intent);
  check(
    "the ask is a destructive action stage",
    ask.stages.some((step) => step.step === "destructive actions" && step.verdict === "ask"),
    JSON.stringify(ask.stages),
  );
  const strictRm = explainCall({ command: "rm -rf ~", cwd: project, policy: "strict" });
  check("strict refuses the destructive action", strictRm.verdict === "deny" && strictRm.rule === "destructive/rm", JSON.stringify(strictRm));

  // Strict blanket question.
  const strictLs = explainCall({ command: "ls -la", cwd: project, policy: "strict" });
  check(
    "strict asks about an ordinary command",
    strictLs.verdict === "ask" && strictLs.rule === "strict/ask" && strictLs.blanket === true && strictLs.intent === "manual_only",
    JSON.stringify(strictLs),
  );
  check("strict mode is reported effective", strictLs.policy.effective === "strict", JSON.stringify(strictLs.policy));
  const off = explainCall({ command: "cat .env", cwd: project, policy: "off" });
  check("off still refuses the secret backstop", off.verdict === "deny" && off.rule === "backstop/secret-path", JSON.stringify(off));
  const unknownMode = explainCall({ command: "ls -la", cwd: project, policy: "turbo" });
  check(
    "an unknown policy warns and uses balanced",
    unknownMode.policy.effective === "balanced" && unknownMode.warnings.some((w) => /unknown policy/.test(w)),
    JSON.stringify(unknownMode),
  );

  // A broken allow file is reported as a warning and does not stop the answer.
  const brokenAllow = join(root, "allow.json");
  writeFileSync(brokenAllow, "{ not json");
  const warned = explainCall({ command: "git status", cwd: project, allowFile: brokenAllow });
  check(
    "a broken allow file warns in the explanation",
    warned.verdict === "allow" && warned.warnings.some((w) => /allow\.json/.test(w)),
    JSON.stringify(warned.warnings),
  );

  // The CLI: JSON output, human output and usage errors.
  const runCli = (args, env = {}) =>
    spawnSync(process.execPath, [join(guard, "explain-cli.mjs"), ...args], {
      encoding: "utf8",
      env: { ...process.env, PI_DOCKERIZED_POLICY: "balanced", PI_DOCKERIZED_ALLOW_FILE: "", ...env },
    });
  const cliJson = runCli(["--json", "--cwd", project, "git status"]);
  check("explain-cli --json exits 0", cliJson.status === 0, cliJson.stderr);
  let parsed;
  try {
    parsed = JSON.parse(cliJson.stdout);
  } catch {
    parsed = undefined;
  }
  check(
    "explain-cli --json prints a JSON explanation",
    parsed?.verdict === "allow" && parsed?.tool === "bash" && Array.isArray(parsed?.stages),
    cliJson.stdout,
  );
  const cliDeny = runCli(["--json", "--cwd", project, "rm -rf /"]);
  const deniedJson = cliDeny.status === 0 ? JSON.parse(cliDeny.stdout) : undefined;
  check(
    "explain-cli reports a deny",
    deniedJson?.verdict === "deny" && deniedJson?.rule === "backstop/system-destroy",
    cliDeny.stdout,
  );
  const cliStrict = runCli(["--json", "--cwd", project, "ls -la"], { PI_DOCKERIZED_POLICY: "strict" });
  check(
    "explain-cli follows PI_DOCKERIZED_POLICY",
    cliStrict.status === 0 && JSON.parse(cliStrict.stdout).verdict === "ask",
    cliStrict.stdout,
  );
  const cliHuman = runCli(["--cwd", project, "cat .env"]);
  check(
    "explain-cli prints human-readable text",
    cliHuman.status === 0 && /^Verdict: deny$/m.test(cliHuman.stdout),
    cliHuman.stdout,
  );
  check("explain-cli without a command exits 2", runCli([]).status === 2);
  check("explain-cli with an unknown option exits 2", runCli(["--nope", "ls"]).status === 2);
  check("explain-cli with a missing --cwd directory exits 2", runCli(["--cwd", join(root, "missing"), "ls"]).status === 2);
  check("explain-cli --help exits 0", runCli(["--help"]).status === 0);
} finally {
  rmSync(root, { recursive: true, force: true });
}

if (failures > 0) {
  console.log(`\n${failures} failure(s)`);
  process.exit(1);
}
console.log("All explain tests passed.");
