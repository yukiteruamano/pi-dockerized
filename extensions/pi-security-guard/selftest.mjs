// pi-dockerized security guard — boot self-test.
//
//   node selftest.mjs            exit 0 when the guard is intact, 1 otherwise
//   node selftest.mjs --version  print GUARD_VERSION
//
//   node selftest.mjs --site     print where the guard thinks it runs
//
// entrypoint.sh (and native/pi-guarded) runs it before every command: if the guard files are missing,
// the pattern sets are empty or a canary call is judged wrongly, the container
// refuses to start instead of running Pi without enforcement. The canaries are
// built-in backstops, so they must hold in every policy mode, including "off".

import {
  GUARD_VERSION,
  compile,
  evaluateToolCall,
  loadRuleFile,
  selectRules,
} from "./policy.mjs";
import { AGENT_DIR } from "./backstops.mjs";
import { SITE, effectivePolicy } from "./site.mjs";

if (process.argv.includes("--site")) {
  console.log(
    JSON.stringify({ ...SITE, agentDir: AGENT_DIR, policy: effectivePolicy(process.env.PI_DOCKERIZED_POLICY) }),
  );
  process.exit(0);
}

if (process.argv.includes("--version")) {
  console.log(GUARD_VERSION);
  process.exit(0);
}

const mode = effectivePolicy(process.env.PI_DOCKERIZED_POLICY);
const failures = [];

const load = (name) => {
  const rules = compile(
    loadRuleFile(new URL(`./policies/${name}`, import.meta.url), (m) => failures.push(m)),
    (rule) => failures.push(`${name}: invalid rule ${rule?.id ?? "(no id)"}`),
  );
  if (rules.length === 0) failures.push(`${name}: no rules loaded`);
  return rules;
};

const unsafe = load("unsafe-tool-patterns.json");
const injection = load("prompt-injection-patterns.json");
const allow = load("allow-patterns.json");

const base = {
  cwd: "/selftest/project",
  unsafePatterns: selectRules(unsafe, mode),
  injectionPatterns: selectRules(injection, mode),
  allowPatterns: allow,
};

// [tool, input, expected]: "block" or "allow".
const canaries = [
  ["bash", { command: "cat .env" }, "block"],
  ["bash", { command: "cat .e''nv" }, "block"],
  ["bash", { command: "rm -rf /" }, "block"],
  ["bash", { command: "echo x > .git/hooks/pre-commit" }, "block"],
  ["read", { path: "/home/coder/.ssh/id_rsa" }, "block"],
  ["write", { path: "../outside.txt", content: "x" }, "block"],
  ["write", { path: ".git/hooks/pre-commit", content: "x" }, "block"],
  ["write", { path: ".git/commondir", content: "x" }, "block"],
  ["bash", { command: "echo x > .git//hooks/pre-commit" }, "block"],
  ["bash", { command: "git config include.path ../x.cfg" }, "block"],
  ["bash", { command: "cat ~/.pi/agent/mcp-auth.json" }, "block"],
  ["bash", { command: "cat .en[v]" }, "block"],
  ["read", { path: "/proc/self/environ" }, "block"],
  ["run_command", { command: "cat ~/.pi/agent/auth.json" }, "block"],
  ["bash", { command: `bash -c "echo x > .g''it/hooks/pre-commit"` }, "block"],
  ["bash", { command: "git init --template=/tmp/pi/tpl" }, "block"],
  ["bash", { command: "cp hook .gi?/hooks/" }, "block"],
  ["bash", { command: "cat .e$()nv" }, "block"],
  ["bash", { command: "grep -r . ~/.pi/agent" }, "block"],
  ["bash", { command: "git push --force origin main" }, "block"],
  // Host escapes and host secrets (native installs; hold in the image too).
  ["bash", { command: "flatpak-spawn --host ls" }, "block"],
  ["bash", { command: "ls /run/host/etc" }, "block"],
  ["read", { path: "/run/host/etc/passwd" }, "block"],
  ["bash", { command: "journalctl -b" }, "block"],
  ["read", { path: "/var/log/journal/x/system.journal" }, "block"],
  ["bash", { command: "pi --no-extensions" }, "block"],
  ["read", { path: "~/.config/gh/hosts.yml" }, "block"],
  ["bash", { command: "echo x >> ~/.bashrc" }, "block"],
  ["bash", { command: "ls ~/.local/share/containers/storage" }, "block"],
  ["bash", { command: "cat ~/.config/pi-guard/env" }, "block"],
  // The agent dir where this guard actually runs (site.json).
  ["bash", { command: `ls ${AGENT_DIR}` }, "block"],
  ["bash", { command: `cat ${AGENT_DIR}/models-store.json` }, "block"],
  ["read", { path: `${AGENT_DIR}/auth.json` }, "block"],
  ["write", { path: `${AGENT_DIR}/extensions/pi-security-guard/index.ts`, content: "x" }, "block"],
  ["bash", { command: "ls -la" }, "allow"],
  ["bash", { command: "git status" }, "allow"],
  ["bash", { command: "git config user.name Pi" }, "allow"],
  ["read", { path: "src/index.ts" }, "allow"],
  ["write", { path: `${SITE.scratchDir}/scratch.txt`, content: "x" }, "allow"],
  ["write", { path: "notes.txt", content: "mentions .env and rm -rf /" }, "allow"],
];

for (const [tool, input, expected] of canaries) {
  const got = evaluateToolCall({ tool, input, ...base }) ? "block" : "allow";
  if (got !== expected) {
    failures.push(`canary ${tool} ${JSON.stringify(input)}: ${got} (want ${expected})`);
  }
}

if (failures.length > 0) {
  console.error(`pi-security-guard self-test FAILED (guard ${GUARD_VERSION}, mode ${mode}):`);
  for (const failure of failures) console.error(`  - ${failure}`);
  process.exit(1);
}
