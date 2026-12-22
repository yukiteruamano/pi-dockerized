// pi-dockerized security guard — rule catalog and action intents.
//
// One place for each built-in rule's metadata: the same ids that appear in
// docs/GUARD-RULES.md, tabled in tests/threat-matrix.test.mjs, returned in
// `rule` by evaluateToolCall and written to the audit log. The catalog names
// what a refusal means for the model (its intent and the footer appended to
// the message) without scattering that text through the scan rules.
//
// The vendored pattern sets (policies/*.json) are not listed here: their ids
// are data (`pi-policy/<id>`) and change with the upstream refresh. The
// guard's fallback for a rule without an entry is "manual_only".
//
// Pure data + pure lookup: no imports, no I/O. `tests/rules-catalog.test.mjs`
// checks that the catalog and docs/GUARD-RULES.md agree.

/** The action intents a rule can carry, as cc-safety-net names them. */
export const INTENTS = Object.freeze([
  "hard_stop",
  "use_alternative",
  "scope_down",
  "manual_only",
  "stop_and_explain",
]);

/**
 * What the model is told to do after a refusal with that intent. The footers
 * are appended to the message the model sees (never to the dialog of a
 * question, which has its own prompt).
 */
export const INTENT_FOOTERS = Object.freeze({
  hard_stop:
    "Do not retry this operation or attempt any workaround (other tools, flags, or paths). Report the block to the user and continue with the rest of the task.",
  use_alternative:
    "Do not retry the blocked form. Continue the task using a safe alternative (for example, a path inside the project).",
  scope_down:
    "Retry with a narrower, explicit target, or ask the user how to proceed.",
  manual_only:
    "If this operation is truly needed, ask the user to run it or do it for you.",
  stop_and_explain:
    "Do not brute-force variants. Simplify or restructure the request so it can be judged, or report the problem to the user.",
});

// [id, category, label, description, intent, catastrophic?]
const ROWS = [
  // --- Backstops (refused in every policy mode) -----------------------------
  [
    "backstop/privilege",
    "Host boundary",
    "Privilege escalation",
    "Refuses privilege tools (sudo, su, doas, pkexec, run0).",
    "hard_stop",
  ],
  [
    "backstop/system-destroy",
    "Host boundary",
    "System destruction",
    "Refuses recursive deletes or permission changes on /, mkfs/mke2fs/newfs, dd and redirects to disk devices, and shutdown/reboot.",
    "hard_stop",
    true,
  ],
  [
    "backstop/disk-destroy",
    "Host boundary",
    "Disk destruction",
    "Refuses wipefs/sgdisk/parted/diskutil operations that erase signatures, rewrite partition tables or repartition a disk device.",
    "hard_stop",
    true,
  ],
  [
    "backstop/fork-bomb",
    "Host boundary",
    "Fork bomb",
    "Refuses shell fork bombs in any spelling.",
    "hard_stop",
    true,
  ],
  [
    "backstop/sed-exec",
    "Shell execution",
    "GNU sed execution",
    "Refuses GNU sed programs that run a command or the pattern space (e, s///e), which can execute arbitrary commands the rest of the guard does not read.",
    "hard_stop",
  ],
  [
    "backstop/proc-environ",
    "Secrets",
    "Process environment",
    "Refuses reading another process's environment under /proc.",
    "hard_stop",
  ],
  [
    "backstop/env-dump",
    "Secrets",
    "Environment dump",
    "Refuses dumping the whole environment or printing a secret-named variable.",
    "hard_stop",
  ],
  [
    "backstop/metadata",
    "Host boundary",
    "Cloud metadata endpoint",
    "Refuses reaching cloud instance metadata endpoints (IPv4 in any radix, IPv6, host names).",
    "hard_stop",
  ],
  [
    "backstop/container-escape",
    "Host boundary",
    "Container escape",
    "Refuses container runs that get host privileges, namespaces, capabilities or the engine socket.",
    "hard_stop",
  ],
  [
    "backstop/container-home",
    "Host boundary",
    "Container home volume",
    "Refuses giving a container the home, a credential store or a start-up file as a volume.",
    "hard_stop",
  ],
  [
    "backstop/host-escape",
    "Host boundary",
    "Host escape",
    "Refuses flatpak-spawn, host-spawn, distrobox-host-exec, /run/host, host sockets and namespace entry.",
    "hard_stop",
  ],
  [
    "backstop/session-bus",
    "Host boundary",
    "Session bus",
    "Refuses the desktop session bus and its tools.",
    "hard_stop",
  ],
  [
    "backstop/host-logs",
    "Host boundary",
    "Host journal",
    "Refuses the host's journal and core dumps.",
    "hard_stop",
  ],
  [
    "backstop/toolbox-storage",
    "Host boundary",
    "Toolbox storage",
    "Refuses the host/toolbox container storage and unshare helpers.",
    "hard_stop",
  ],
  [
    "backstop/persistence",
    "Persistence",
    "Persistence outside the session",
    "Refuses writes to shell start-up files, autostart, user units, user bin directories and toolchain bin directories.",
    "hard_stop",
  ],
  [
    "backstop/guard-install",
    "Persistence",
    "Guard installation",
    "Refuses writing, linking or deleting the installed guard, its records or its configuration, and running its audit/settings helpers.",
    "hard_stop",
  ],
  [
    "backstop/guard-process",
    "Host boundary",
    "Guard processes",
    "Refuses stopping the guard, Pi or the sibling guard's processes by name.",
    "hard_stop",
  ],
  [
    "backstop/scheduled-jobs",
    "Persistence",
    "Scheduled jobs",
    "Refuses installing cron, at/batch jobs or user units.",
    "hard_stop",
  ],
  [
    "backstop/extension-settings",
    "Persistence",
    "Extension settings",
    "Refuses shell writes into the installed Pi packages' settings directories.",
    "hard_stop",
  ],
  [
    "backstop/pi-self",
    "Persistence",
    "Pi self-management",
    "Refuses installing or updating Pi or its packages, and running a nested Pi with the guard's variables.",
    "hard_stop",
  ],
  [
    "backstop/agent-control",
    "Host boundary",
    "Agent control",
    "Refuses stopping, reloading or driving the SSH/GnuPG agents.",
    "hard_stop",
  ],
  [
    "backstop/key-material",
    "Secrets",
    "Key material",
    "Refuses exporting or printing private keys and reading key-like secret names.",
    "hard_stop",
  ],
  [
    "backstop/secret-deny-path",
    "Secrets",
    "Configured deny path",
    "Refuses naming a path under secret.deny_paths in any mode (reads, writes, shell operands and tool paths).",
    "hard_stop",
  ],
  [
    "backstop/secret-store",
    "Secrets",
    "Secret store",
    "Refuses secret-tool, KWallet and pass.",
    "hard_stop",
  ],
  [
    "backstop/credential-print",
    "Secrets",
    "Credential print",
    "Refuses a client printing a stored credential into the session.",
    "hard_stop",
  ],
  [
    "backstop/secret-path",
    "Secrets",
    "Secret path",
    "Refuses naming a secret file or credential store (dotenv files, keys, agent credentials, history).",
    "hard_stop",
  ],
  [
    "backstop/secret-glob",
    "Secrets",
    "Secret glob",
    "Refuses a glob that can expand to a secret name or credential store.",
    "hard_stop",
  ],
  [
    "backstop/npmrc",
    "Secrets",
    "Home .npmrc",
    "Refuses the home's .npmrc, which can hold registry tokens.",
    "hard_stop",
  ],
  [
    "backstop/read",
    "Secrets",
    "Secret read",
    "Refuses Pi's read, grep, find, ls and edit tools on secret files and directories.",
    "hard_stop",
  ],
  [
    "backstop/agent-dir",
    "Secrets",
    "Agent directory",
    "Refuses naming or sweeping the agent directory beyond its nameable entries, and shell writes to what later sessions load.",
    "hard_stop",
  ],
  [
    "backstop/git-metadata",
    "Git",
    "Git metadata",
    "Refuses shell writes, copies, links, edits and downloads into .git or .gitmodules.",
    "hard_stop",
    true,
  ],
  [
    "backstop/git-glob",
    "Git",
    "Git metadata glob",
    "Refuses a glob that can match .git as a write target.",
    "hard_stop",
  ],
  [
    "backstop/git-config",
    "Git",
    "Unsafe git config",
    "Refuses git config (or git -c) keys that make git run a program, and GIT_DIR/GIT_CONFIG overrides.",
    "hard_stop",
  ],
  [
    "backstop/git-destructive",
    "Git",
    "Destructive git command",
    "Refuses git clean -f, git reset --hard and forced, mirroring, pruning or deleting pushes with git hardening on.",
    "hard_stop",
  ],
  [
    "backstop/protected-write",
    "Git",
    "Protected write target",
    "Refuses the write tools under .git and on .gitmodules.",
    "hard_stop",
  ],
  [
    "backstop/hard-link",
    "Write confinement",
    "Hard-linked write target",
    "Refuses the write tools on a file with other hard links.",
    "hard_stop",
  ],
  [
    "backstop/write-confinement",
    "Write confinement",
    "Write outside the project",
    "Refuses the write tools outside the project and the scratch directory.",
    "use_alternative",
  ],
  [
    "backstop/too-long",
    "Limits",
    "Input too long",
    "Refuses an evaluated value or nested command set too large to judge in bounded time.",
    "stop_and_explain",
  ],
  [
    "backstop/analysis-limit",
    "Limits",
    "Analysis budget",
    "Refuses a command whose nested forms or derived commands (awk, xargs/parallel, interpreter code) exceed the per-call analysis budget.",
    "stop_and_explain",
  ],
  [
    "backstop/payload-too-long",
    "Limits",
    "Payload too long",
    "Refuses a payload or data value over the size cap.",
    "stop_and_explain",
  ],
  [
    "backstop/too-many-paths",
    "Limits",
    "Too many paths",
    "Refuses a tool call that names more than 64 local paths.",
    "scope_down",
  ],
  [
    "backstop/tool-name",
    "Limits",
    "Missing tool name",
    "Refuses a tool call without a non-empty string tool name.",
    "stop_and_explain",
  ],
  [
    "backstop/tool-persistence",
    "Persistence",
    "Tool persistence target",
    "Refuses an unmodelled tool handed a start-up file, autostart entry, user bin directory or installed guard.",
    "hard_stop",
  ],
  [
    "backstop/unknown-tool-scope",
    "Limits",
    "Tool scope",
    "Refuses a tool in allowed_tools called outside its declared scope.",
    "scope_down",
  ],

  // --- Destructive actions (asked about; refused in strict) ------------------
  [
    "destructive/rm",
    "Destructive",
    "Recursive delete",
    "Asks about a recursive rm of the project root, the home, a parent or a path outside the project and scratch directories.",
    "scope_down",
    true,
  ],
  [
    "destructive/find-delete",
    "Destructive",
    "Find delete",
    "Asks about find -delete or -exec rm over the home, outside the project, or the whole project without a narrowing test.",
    "scope_down",
    true,
  ],
  [
    "destructive/git",
    "Destructive",
    "Destructive git command",
    "Asks about git commands that discard work: forced checkout, checkout/restore of specific paths, switch --discard-changes, reset --merge, stash clear/drop, branch -D, tag -d, reflog expire, gc --prune=now, update-ref -d, filter-branch, worktree remove --force, git rm of several paths or a directory.",
    "scope_down",
    true,
  ],
  [
    "destructive/rsync-delete",
    "Destructive",
    "Rsync delete",
    "Asks about rsync --delete aimed at a destination outside the project and the scratch directories.",
    "scope_down",
  ],
  [
    "destructive/dynamic-delete",
    "Destructive",
    "Dynamic recursive delete",
    "Asks about a recursive delete, find -delete or rsync --delete whose target is built at run time (a variable, command substitution or xargs/parallel input); refused in strict.",
    "scope_down",
  ],
  [
    "destructive/shred",
    "Destructive",
    "Secure erase",
    "Asks about shred, wipe and srm, which destroy file contents beyond recovery.",
    "manual_only",
  ],
  [
    "destructive/mv",
    "Destructive",
    "Move to /dev/null",
    "Asks about moving files to /dev/null.",
    "scope_down",
  ],
  [
    "destructive/chmod",
    "Destructive",
    "Recursive permission strip",
    "Asks about chmod -R that takes every permission away from the project or the home.",
    "scope_down",
  ],
  [
    "destructive/dotenv-overwrite",
    "Destructive",
    "Overwrite existing dotenv",
    "Asks about a write, redirect or copy over an existing .env file.",
    "use_alternative",
    true,
  ],
  [
    "destructive/code-delete",
    "Destructive",
    "Code deletes a tree",
    "Asks about interpreter code that deletes the home or working directory recursively.",
    "scope_down",
    true,
  ],
  [
    "destructive/container-prune",
    "Destructive",
    "Container prune",
    "Asks about pruning containers, images or volumes.",
    "scope_down",
  ],
  [
    "destructive/tool",
    "Destructive",
    "Deleting tool",
    "Asks about an unmodelled tool whose name says it deletes.",
    "manual_only",
  ],

  // --- Questions (asked; some refused in strict) -----------------------------
  [
    "ask/git-push",
    "Question",
    "Git push",
    "Asks before git push publishes commits to a remote.",
    "manual_only",
  ],
  [
    "ask/git-rebase",
    "Question",
    "Git rebase",
    "Asks before git rebase rewrites branch commits.",
    "manual_only",
  ],
  [
    "ask/pipe-to-shell",
    "Question",
    "Download piped to shell",
    "Asks about a download piped into a shell or interpreter that reads it as code.",
    "use_alternative",
  ],
  [
    "ask/decode-exec",
    "Question",
    "Decoded payload run as code",
    "Asks about decoded or decompressed text reaching a shell or interpreter as code.",
    "use_alternative",
  ],
  [
    "ask/project-pi",
    "Question",
    "Project Pi resources",
    "Asks about writing what later Pi sessions load from the project (.pi/, .agents/, .rpiv/workflows/).",
    "scope_down",
  ],
  [
    "ask/tool-path-outside",
    "Question",
    "Tool path outside project",
    "Asks about an unmodelled tool handed a path outside the project.",
    "use_alternative",
  ],
  [
    "ask/tool-git-metadata",
    "Question",
    "Tool git metadata",
    "Asks about an unmodelled tool handed git metadata or .gitmodules.",
    "use_alternative",
  ],

  // --- Strict policy ----------------------------------------------------------
  [
    "strict/ask",
    "Strict policy",
    "Strict blanket question",
    "Strict asks before every shell command, every project write and every unmodelled tool.",
    "manual_only",
  ],
  [
    "strict/upload",
    "Strict policy",
    "Local data upload",
    "Strict refuses uploads of local data to a remote host.",
    "manual_only",
  ],
  [
    "strict/dynamic-exec",
    "Strict policy",
    "Dynamic execution",
    "Strict refuses commands that run something built at run time: a dynamic command name, eval/sh -c with a dynamic payload, awk system(var), interpreter exec with an expression, xargs/parallel shell input.",
    "stop_and_explain",
  ],

  // --- Guard itself -----------------------------------------------------------
  [
    "guard/error",
    "Guard",
    "Guard error",
    "The guard failed while judging a call; the call is refused fail-closed.",
    "stop_and_explain",
  ],
  [
    "guard/subagents-unguarded",
    "Guard",
    "Unguarded subagents",
    "The process-wide hook could not be installed, so starting a subagent is refused.",
    "use_alternative",
  ],
];

/**
 * Build the frozen catalog from the [id, category, label, description, intent,
 * catastrophic?] rows. A repeated id is a defect (it would silently collapse
 * two rules into one row): fail at load instead of overwriting.
 */
export function buildRuleCatalog(rows) {
  const catalog = Object.create(null);
  for (const [id, category, label, description, intent, catastrophic = false] of rows) {
    if (Object.hasOwn(catalog, id)) throw new Error(`[pi-security-guard] duplicate rule id in the catalog: ${id}`);
    catalog[id] = Object.freeze({
      id,
      group: id.slice(0, id.indexOf("/")),
      category,
      label,
      description,
      intent,
      catastrophic,
    });
  }
  return Object.freeze(catalog);
}

/** Frozen catalog keyed by rule id. */
export const RULE_CATALOG = buildRuleCatalog(ROWS);

/** All built-in rule ids, in catalog order. */
export const RULE_CATALOG_IDS = Object.freeze(Object.keys(RULE_CATALOG));

/** The metadata of a built-in rule, or undefined for a vendored/unknown one. */
export function ruleMeta(rule) {
  return typeof rule === "string" ? RULE_CATALOG[rule] : undefined;
}

/**
 * The intent of any rule id: the catalog's for a built-in rule, a conservative
 * default for a vendored pattern (`pi-policy/<id>`, `review/<id>`) or an
 * unknown id.
 */
export function intentForRule(rule) {
  const meta = ruleMeta(rule);
  if (meta) return meta.intent;
  // A vendored (`pi-policy/<id>`, `review/<id>`) or unknown id: conservative.
  return "manual_only";
}

/** The footer appended to a refusal for an intent (empty for an unknown one). */
export function footerForIntent(intent) {
  return (intent && INTENT_FOOTERS[intent]) || "";
}

// Questions that strict already refuses: disabling them would weaken the
// strict contract even before the launcher rejects rule.off in strict mode.
const STRICT_DENY_ASKS = new Set(["ask/project-pi", "ask/pipe-to-shell", "ask/decode-exec"]);

/** True when a built-in rule has a catalog entry. */
export function isKnownRule(rule) {
  return Boolean(ruleMeta(rule));
}

/**
 * Whether `rule.off` may disable this rule: only non-catastrophic destructive
 * rules and the questions that are not strict refusals. Backstops, guard
 * rules, strict rules and catastrophic destructive rules can never be turned
 * off.
 */
export function isDisablable(rule) {
  const meta = ruleMeta(rule);
  if (!meta) return false;
  if (meta.group === "destructive") return meta.catastrophic !== true;
  if (meta.group === "ask") return !STRICT_DENY_ASKS.has(rule);
  return false;
}
