// Guard configuration: guard-env parsing, the validator CLI used by the
// launcher (rule.off / rule.message / wrapper.pass / tool.command), and the
// evaluateToolCall options for destroy allow paths, secret deny paths,
// disabled rules, rule messages, transparent wrappers and declared command
// tools.
//
// Run: node tests/guard-config.test.mjs
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  parseCommandTool,
  parseRuleMessage,
  readGuardConfigEnv,
  wrapperProblem,
} from "../extensions/pi-security-guard/guard-env.mjs";
import { evaluateToolCall, modeOptions } from "../extensions/pi-security-guard/policy.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const repo = join(here, "..");
const guardDir = join(repo, "extensions/pi-security-guard");
const root = mkdtempSync(join(tmpdir(), "guard-config-"));
const project = join(root, "project");
mkdirSync(join(project, "sub"), { recursive: true });
const privateDir = join(project, "private");
mkdirSync(privateDir, { recursive: true });
writeFileSync(join(privateDir, "x"), "x");
symlinkSync(privateDir, join(project, "link"));
const secretRoot = "/svc-guard-test/secret";
const allowedRoot = "/svc-guard-test/allowed";

let failures = 0;
const check = (name, ok, detail = "") => {
  if (!ok) {
    failures++;
    console.log(`FAIL ${name}${detail ? ` -> ${detail}` : ""}`);
  }
};

try {
  // --- guard-env parsing -------------------------------------------------------------
  const parsed = readGuardConfigEnv({
    PI_DOCKERIZED_DESTRUCTIVE_ALLOW_PATHS: `${allowedRoot}\n/\n/home/coder\nrelative/path`,
    PI_DOCKERIZED_SECRET_DENY_PATHS: `${secretRoot}\n/`,
    PI_DOCKERIZED_DISABLED_RULES: "destructive/rsync-delete\ndestructive/rm\nbackstop/secret-path\nstrict/ask\nask/git-push\nunknown",
    PI_DOCKERIZED_RULE_MESSAGES:
      "destructive/rm: custom: delete text\nno colon\ndestructive/rsync-delete: ",
    PI_DOCKERIZED_TRANSPARENT_WRAPPERS: "mywrap\ngit\nbad name",
    PI_DOCKERIZED_COMMAND_TOOLS: "my_shell:workdir\nbad:extra:field\nother",
  });
  check("allow paths keep only valid absolute non-home paths", JSON.stringify(parsed.destructiveAllowPaths) === JSON.stringify([allowedRoot]), JSON.stringify(parsed.destructiveAllowPaths));
  check("deny paths keep only valid absolute non-root paths", JSON.stringify(parsed.secretDenyPaths) === JSON.stringify([secretRoot]), JSON.stringify(parsed.secretDenyPaths));
  check(
    "disabled rules keep only disablable catalog ids",
    JSON.stringify(parsed.disabledRules) === JSON.stringify(["destructive/rsync-delete", "ask/git-push"]),
    JSON.stringify(parsed.disabledRules),
  );
  check(
    "rule messages parse valid lines only",
    parsed.ruleMessages["destructive/rm"] === "custom: delete text" &&
      Object.keys(parsed.ruleMessages).length === 1,
    JSON.stringify(parsed.ruleMessages),
  );
  check(
    "wrappers drop reserved and malformed names",
    JSON.stringify(parsed.transparentWrappers) === JSON.stringify(["mywrap"]),
    JSON.stringify(parsed.transparentWrappers),
  );
  check(
    "command tools parse name and cwd field",
    parsed.commandTools.some((entry) => entry.name === "my_shell" && entry.cwdField === "workdir") &&
      parsed.commandTools.some((entry) => entry.name === "other" && entry.cwdField === undefined),
    JSON.stringify(parsed.commandTools),
  );
  check("parseRuleMessage rejects unknown ids", parseRuleMessage("nope: text").error?.includes("unknown rule"));
  check("parseRuleMessage accepts own rules", parseRuleMessage("backstop/secret-path: custom").id === "backstop/secret-path");
  check("wrapperProblem rejects reserved names", /reserved/.test(wrapperProblem("git") ?? ""));
  check("wrapperProblem accepts custom names", wrapperProblem("mywrap") === undefined);
  check(
    "parseCommandTool reads the working-directory field",
    parseCommandTool("tool:workdir").cwdField === "workdir" && parseCommandTool("tool").cwdField === undefined,
  );
  check("parseCommandTool rejects malformed fields", Boolean(parseCommandTool("tool:bad:field").error));

  // --- guard-config-check CLI --------------------------------------------------------
  const validator = join(guardDir, "guard-config-check.mjs");
  const runCheck = (args) => spawnSync(process.execPath, [validator, ...args], { encoding: "utf8" });
  const goodCli = runCheck([
    "--rule-off",
    "destructive/rsync-delete",
    "--rule-message",
    "destructive/rm: custom message",
    "--wrapper",
    "mywrap",
    "--tool",
    "my_shell:workdir",
  ]);
  check("validator accepts valid entries", goodCli.status === 0 && goodCli.stdout === "", goodCli.stdout + goodCli.stderr);
  for (const [args, needle] of [
    [["--rule-off", "backstop/secret-path"], /cannot be disabled/],
    [["--rule-off", "destructive/rm"], /cannot be disabled/],
    [["--rule-off", "strict/ask"], /cannot be disabled/],
    [["--rule-off", "unknown/rule"], /unknown rule/],
    [["--rule-message", "no colon"], /rule-id/],
    [["--rule-message", "unknown/rule: text"], /unknown rule/],
    [["--wrapper", "git"], /reserved/],
    [["--wrapper", "bad name"], /wrapper name/],
    [["--tool", "bash"], /built-in or modelled/],
    [["--tool", "my_shell:bad:field"], /working-directory field/],
  ]) {
    const res = runCheck(args);
    check(`validator rejects ${args.join(" ")}`, res.status === 1 && needle.test(res.stdout), res.stdout);
  }

  // --- evaluateToolCall options ------------------------------------------------------
  const base = {
    cwd: project,
    unsafePatterns: [],
    injectionPatterns: [],
    allowPatterns: [],
    ...modeOptions("balanced"),
  };
  const evalCall = (tool, input, extra = {}) =>
    evaluateToolCall({ ...base, ...extra, tool, input });

  // destructive.allow_paths
  check(
    "an allow path makes a recursive delete ordinary",
    evalCall("bash", { command: `rm -rf ${allowedRoot}/sub` }, { destructiveAllowPaths: [allowedRoot] }) === undefined,
  );
  const outsideDelete = evalCall("bash", { command: `rm -rf ${allowedRoot}/sub` });
  check("without the allow path the delete is asked", outsideDelete?.ask === true && outsideDelete.rule === "destructive/rm", JSON.stringify(outsideDelete));
  check(
    "the allow path covers find -delete and rsync --delete too",
    evalCall("bash", { command: `find ${allowedRoot} -delete` }, { destructiveAllowPaths: [allowedRoot] }) === undefined &&
      evalCall("bash", { command: `rsync -a --delete src/ ${allowedRoot}/` }, { destructiveAllowPaths: [allowedRoot] }) === undefined,
  );
  const siblingDelete = evalCall("bash", { command: `rm -rf ${allowedRoot}-other` }, { destructiveAllowPaths: [allowedRoot] });
  check("an allow path does not cover its neighbour", siblingDelete?.ask === true && siblingDelete.rule === "destructive/rm", JSON.stringify(siblingDelete));
  const rootDelete = evalCall("bash", { command: "rm -rf /" }, { destructiveAllowPaths: [allowedRoot, "/"] });
  check("an allow path never relaxes a backstop", rootDelete?.block === true && rootDelete.rule === "backstop/system-destroy", JSON.stringify(rootDelete));

  // secret.deny_paths
  const denyAbsolute = evalCall("bash", { command: `cat ${secretRoot}/x` }, { secretDenyPaths: [secretRoot] });
  check("absolute deny path refused", denyAbsolute?.block === true && denyAbsolute.rule === "backstop/secret-deny-path", JSON.stringify(denyAbsolute));
  const denyRelative = evalCall("bash", { command: "cat private/x" }, { secretDenyPaths: [`${project}/private`] });
  check("relative deny path refused", denyRelative?.block === true && denyRelative.rule === "backstop/secret-deny-path", JSON.stringify(denyRelative));
  const denyReadLink = evalCall("read", { path: `${project}/link/x` }, { secretDenyPaths: [privateDir] });
  check("read through a link to a deny path is refused", denyReadLink?.block === true && denyReadLink.rule === "backstop/secret-deny-path", JSON.stringify(denyReadLink));
  const denyWriteLink = evalCall("write", { path: `${project}/link/y`, content: "x" }, { secretDenyPaths: [privateDir] });
  check("write through a link to a deny path is refused", denyWriteLink?.block === true && denyWriteLink.rule === "backstop/secret-deny-path", JSON.stringify(denyWriteLink));
  const denyRead = evalCall("read", { path: `${secretRoot}/x` }, { secretDenyPaths: [secretRoot] });
  check("read tool denied", denyRead?.block === true && denyRead.rule === "backstop/secret-deny-path", JSON.stringify(denyRead));
  const denyWrite = evalCall("write", { path: `${secretRoot}/x`, content: "x" }, { secretDenyPaths: [secretRoot] });
  check("write tool denied", denyWrite?.block === true && denyWrite.rule === "backstop/secret-deny-path", JSON.stringify(denyWrite));
  const denyTool = evalCall("my_tool", { path: `${secretRoot}/x` }, { secretDenyPaths: [secretRoot] });
  check("unmodelled tool path denied", denyTool?.block === true && denyTool.rule === "backstop/secret-deny-path", JSON.stringify(denyTool));
  check(
    "a deny path only covers its subtree",
    evalCall("bash", { command: `cat ${secretRoot}-other/x` }, { secretDenyPaths: [secretRoot] }) === undefined,
  );
  const denyHome = evalCall("bash", { command: "cat ~/.hidden-deny/x" }, { secretDenyPaths: ["/home/coder/.hidden-deny"] });
  check("a deny path expands ~", denyHome?.block === true && denyHome.rule === "backstop/secret-deny-path", JSON.stringify(denyHome));
  const denySpace = evalCall(
    "bash",
    { command: `cat "deny space/x"` },
    { secretDenyPaths: [`${project}/deny space`] },
  );
  check("a quoted relative deny path with spaces is refused", denySpace?.block === true && denySpace.rule === "backstop/secret-deny-path", JSON.stringify(denySpace));
  const cdDeny = evalCall(
    "bash",
    { command: "cd sub && cat secret/x" },
    { secretDenyPaths: [`${project}/sub/secret`] },
  );
  check("a relative deny path after cd is refused", cdDeny?.block === true && cdDeny.rule === "backstop/secret-deny-path", JSON.stringify(cdDeny));

  // rule.off / rule.message
  check(
    "disabled destructive rule is ordinary outside strict",
    evalCall("bash", { command: "rsync -a --delete src/ /svc-guard-test/out" }, { disabledRules: ["destructive/rsync-delete"] }) === undefined,
  );
  const disabledStrict = evalCall(
    "bash",
    { command: "rsync -a --delete src/ /svc-guard-test/out" },
    { ...modeOptions("strict"), disabledRules: ["destructive/rsync-delete"] },
  );
  check(
    "a disabled destructive rule is still refused in strict",
    disabledStrict?.block === true && disabledStrict.rule === "destructive/rsync-delete",
    JSON.stringify(disabledStrict),
  );
  check(
    "unlisted rule choices are ignored",
    evalCall("bash", { command: "cat .env" }, { disabledRules: ["backstop/secret-path"] })?.block === true &&
      evalCall("bash", { command: "rm -rf ~" }, { disabledRules: ["destructive/rm"] })?.ask === true,
  );
  check(
    "disabling an ask question suppresses it",
    evalCall("bash", { command: "git push" }, { disabledRules: ["ask/git-push"] }) === undefined,
  );
  const customMessage = evalCall("bash", { command: "rm -rf ~" }, { ruleMessages: { "destructive/rm": "custom delete text" } });
  check(
    "a custom rule message replaces the reason",
    customMessage?.ask === true && customMessage.rule === "destructive/rm" && customMessage.reason === "custom delete text",
    JSON.stringify(customMessage),
  );

  // wrapper.pass / tool.command
  const wrappedBlock = evalCall("bash", { command: "mywrap rm -rf /" }, { transparentWrappers: ["mywrap"] });
  check(
    "a transparent wrapper's command is judged",
    wrappedBlock?.block === true && wrappedBlock.rule === "backstop/system-destroy",
    JSON.stringify(wrappedBlock),
  );
  const wrappedAsk = evalCall("bash", { command: "mywrap rm -rf ~" }, { transparentWrappers: ["mywrap"] });
  check(
    "a transparent wrapper exposes the destructive child",
    wrappedAsk?.ask === true && wrappedAsk.rule === "destructive/rm",
    JSON.stringify(wrappedAsk),
  );
  check(
    "an undeclared wrapper is not peeled",
    evalCall("bash", { command: "mywrap rm -rf ~" }) === undefined,
  );
  const wrappedPush = evalCall("bash", { command: "mywrap git push" }, { transparentWrappers: ["mywrap"] });
  check("a wrapped push asks", wrappedPush?.ask === true && wrappedPush.rule === "ask/git-push", JSON.stringify(wrappedPush));
  check(
    "a wrapped safe command is allowed",
    evalCall("bash", { command: "mywrap -v git status" }, { transparentWrappers: ["mywrap"] }) === undefined,
  );

  const declaredShell = evalCall(
    "my_shell",
    { command: "rm -rf /" },
    { commandTools: [{ name: "my_shell" }] },
  );
  check(
    "a declared command tool's command is judged as shell",
    declaredShell?.block === true && declaredShell.rule === "backstop/system-destroy",
    JSON.stringify(declaredShell),
  );
  const declaredOther = evalCall(
    "my_shell",
    { command: "git status", argv: ["rm -rf /"] },
    { commandTools: [{ name: "my_shell" }] },
  );
  check(
    "a declared command tool's other executable fields are still judged",
    declaredOther?.block === true && declaredOther.rule === "backstop/system-destroy",
    JSON.stringify(declaredOther),
  );
  const declaredCwd = evalCall(
    "my_shell",
    { command: "cat secret/x", workdir: "sub" },
    {
      commandTools: [{ name: "my_shell", cwdField: "workdir" }],
      secretDenyPaths: [`${project}/sub/secret`],
    },
  );
  const undeclaredCwd = evalCall(
    "my_shell",
    { command: "cat secret/x", workdir: "sub" },
    { secretDenyPaths: [`${project}/sub/secret`] },
  );
  check(
    "a declared working-directory field is used for relative paths",
    declaredCwd?.block === true && declaredCwd.rule === "backstop/secret-deny-path" && undeclaredCwd === undefined,
    `${JSON.stringify(declaredCwd)} / ${JSON.stringify(undeclaredCwd)}`,
  );
  const declaredMissing = evalCall(
    "my_shell",
    { path: `${secretRoot}/x` },
    { commandTools: [{ name: "my_shell" }], secretDenyPaths: [secretRoot] },
  );
  check(
    "a declared command tool without a command string still gets path rules",
    declaredMissing?.block === true && declaredMissing.rule === "backstop/secret-deny-path",
    JSON.stringify(declaredMissing),
  );
} finally {
  rmSync(root, { recursive: true, force: true });
}

if (failures > 0) {
  console.log(`\n${failures} failure(s)`);
  process.exit(1);
}
console.log("All guard-config tests passed.");
