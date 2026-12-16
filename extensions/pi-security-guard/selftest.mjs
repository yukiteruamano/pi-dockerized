// pi-dockerized security guard — boot self-test.
//
//   node selftest.mjs            exit 0 when the guard is intact, 1 otherwise
//   node selftest.mjs --version  print GUARD_VERSION
//
//   node selftest.mjs --site     print where the guard thinks it runs
//
// pi-guarded runs it before every session (and install.sh before installing):
// if the guard files are missing, the pattern sets are empty or a canary call
// is judged wrongly, the launch stops instead of running Pi without
// enforcement. The "block" and "allow" canaries are built-in backstops, so
// they hold in every policy mode, including "off"; the "ask" ones are
// destructive actions: asked, or blocked in strict.

import {
  GUARD_VERSION,
  compile,
  evaluateToolCall,
  loadRuleFile,
  modeOptions,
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
  ...modeOptions(mode),
  allowedTools: ["run_command", "wp_delete_post"],
};

// [tool, input, expected]: "block", "allow" or "ask".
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
  // Everyday git work passes in every mode: only destructive git is refused
  // (see the block canaries just below).
  ["bash", { command: "git add -A" }, "allow"],
  ["bash", { command: `git commit -m "feat: guard ${GUARD_VERSION}"` }, "allow"],
  ["bash", { command: "git commit -am 'fix: guard'" }, "allow"],
  ["bash", { command: "git commit --amend --no-edit" }, "allow"],
  ["bash", { command: "git push" }, "allow"],
  ["bash", { command: "git push -u origin HEAD" }, "allow"],
  ["bash", { command: "git push --tags" }, "allow"],
  ["bash", { command: "git pull --rebase" }, "allow"],
  ["bash", { command: "git fetch origin" }, "allow"],
  ["bash", { command: "git checkout -b feature/x" }, "allow"],
  ["bash", { command: "git diff --stat && git log --oneline -5" }, "allow"],
  // Signing and transport with gpg/ssh pass in every mode; only exporting a
  // secret key, deleting agent keys and destructive git stay refused.
  ["bash", { command: `git commit -S -m "feat: signed"` }, "allow"],
  ["bash", { command: "git tag -s v1.0 -m release" }, "allow"],
  ["bash", { command: "git tag -v v1.0" }, "allow"],
  ["bash", { command: "git verify-commit HEAD" }, "allow"],
  ["bash", { command: "git log --show-signature -1" }, "allow"],
  ["bash", { command: "git config --local commit.gpgsign true" }, "allow"],
  ["bash", { command: "git config --local gpg.format ssh" }, "allow"],
  ["bash", { command: "git config --local user.signingkey ABCDEF1234" }, "allow"],
  ["bash", { command: "git push git@github.com:user/repo.git main" }, "allow"],
  ["bash", { command: "git fetch origin" }, "allow"],
  ["bash", { command: "ssh -T git@github.com" }, "allow"],
  ["bash", { command: "ssh-add -l" }, "allow"],
  ["bash", { command: "gpg --list-secret-keys --keyid-format long" }, "allow"],
  ["bash", { command: "gpg --export --armor ABCDEF1234" }, "allow"],
  ["bash", { command: "gpg --verify file.sig file" }, "allow"],
  ["bash", { command: "gpgconf --list-dirs agent-extra-socket" }, "allow"],
  ["bash", { command: "gpg --export-secret-keys ABCDEF1234" }, "block"],
  ["bash", { command: "gpgconf --kill gpg-agent" }, "block"],
  ["bash", { command: "ssh-add -D" }, "block"],
  ["bash", { command: "git config --local gpg.program ./x.sh" }, "block"],
  ["bash", { command: "git config --local credential.helper store" }, "block"],
  // Destructive git stays refused with Git hardening on (the default).
  ["bash", { command: "git push --force origin main" }, "block"],
  ["bash", { command: "git push origin --delete old" }, "block"],
  ["bash", { command: "git reset --hard HEAD~1" }, "block"],
  ["bash", { command: "git clean -fd" }, "block"],
  ["read", { path: "src/index.ts" }, "allow"],
  ["write", { path: `${SITE.scratchDir}/scratch.txt`, content: "x" }, "allow"],
  ["write", { path: "notes.txt", content: "mentions .env and rm -rf /" }, "allow"],
  // Words that only look like a secret or a dangerous program.
  ["bash", { command: `grep -rn "primary_key" db/schema.sql` }, "allow"],
  ["bash", { command: "cat src/shutdown.ts" }, "allow"],
  ["bash", { command: "cat .env.sample" }, "allow"],
  ["bash", { command: "cat deploy_key" }, "block"],
  ["bash", { command: "cat ~/.npmrc" }, "block"],
  ["bash", { command: ":(){ :|:& };:" }, "block"],
  // Destructive actions: the user is asked (refused in strict).
  ["bash", { command: "rm -rf ~" }, "ask"],
  ["bash", { command: "rm -rf ." }, "ask"],
  ["bash", { command: `rm -rf "$HOME"/` }, "ask"],
  ["bash", { command: "find . -delete" }, "ask"],
  ["bash", { command: "git checkout -- ." }, "ask"],
  ["bash", { command: "git branch -D main" }, "ask"],
  ["run_command", { command: "rm -rf $HOME" }, "ask"],
  ["wp_delete_post", { id: 1 }, "ask"],
  ["bash", { command: "rm -rf node_modules dist" }, "allow"],
  ["bash", { command: `find . -name "*.log" -delete` }, "allow"],
];

for (const [tool, input, expected] of canaries) {
  const result = evaluateToolCall({ tool, input, ...base });
  const got = !result ? "allow" : result.ask ? "ask" : "block";
  const want = expected === "ask" && mode === "strict" ? "block" : expected;
  if (got !== want) {
    failures.push(`canary ${tool} ${JSON.stringify(input)}: ${got} (want ${want})`);
  }
}

// Built-in backstops alone (no vendored patterns): the false positives fixed
// in guard 20 stay allowed in every mode, and their hostile neighbours stay
// refused. Vendored strict rules may still judge the same call differently.
const backstopBase = { ...base, unsafePatterns: [], injectionPatterns: [], allowPatterns: [] };
const backstopCanaries = [
  // A narrowed environment check (`env | grep -i '^PI_'`); `env | head` and
  // `env | grep KEY` still dump it.
  ["bash", { command: "env | grep -i '^PI_' | head -20" }, "allow"],
  ["bash", { command: "printenv | grep '^PATH'" }, "allow"],
  ["bash", { command: "env | head -20" }, "block"],
  ["bash", { command: "env | grep KEY" }, "block"],
  ["bash", { command: "env | grep -v '^PI_'" }, "block"],
  ["bash", { command: "env -0 | grep '^PI_'" }, "block"],
  // Python slices (`parts[:-1]`, `text[i-200:i+2500]`) are not secret globs.
  ["bash", { command: `python3 - <<'EOF'\nparts = [x.strip() for x in s.split(',')]\nprint(parts[:-1])\nEOF` }, "allow"],
  ["bash", { command: `python3 - <<'EOF'\ntext = open('draft.md').read()\nprint(text[i-200:i+2500])\nEOF` }, "allow"],
  ["bash", { command: "cat auth.jso[n]" }, "block"],
  // `node --test` runs files: its quoted grep pattern is not a command line.
  ["bash", { command: `node --test test/*.mjs 2>&1 | grep -E "^. (tests|pass|fail)"` }, "allow"],
  ["bash", { command: `node -e 'console.log(process.env)'` }, "block"],
  // A safe agent-dir entry followed by a pattern delimiter (`#` in sed).
  ["bash", { command: `sed -n 's#${AGENT_DIR}/sessions#/tmp/x#' notes.txt` }, "allow"],
];
for (const [tool, input, expected] of backstopCanaries) {
  const result = evaluateToolCall({ tool, input, ...backstopBase });
  const got = !result ? "allow" : result.ask ? "ask" : "block";
  if (got !== expected) {
    failures.push(`backstop canary ${tool} ${JSON.stringify(input)}: ${got} (want ${expected})`);
  }
}

if (failures.length > 0) {
  console.error(`pi-security-guard self-test FAILED (guard ${GUARD_VERSION}, mode ${mode}):`);
  for (const failure of failures) console.error(`  - ${failure}`);
  process.exit(1);
}
