// pi-security-guard — read the audit log (see audit.mjs): what the guard
// refused or asked about, by rule, so the rules can be tuned.
//
// Usage: node audit-report.mjs [OPTIONS]      (or: pi-guarded --audit [OPTIONS])
//   --log FILE        the log to read (default: PI_DOCKERIZED_AUDIT_FILE when
//                     it is a path, else ~/.local/state/pi-guard/audit.jsonl);
//                     the rotated FILE.1 is read first when it exists
//   --since WHEN      only entries since WHEN: 30m, 12h, 7d or an ISO date
//   --verdict V       deny | ask
//   --answer A        approved | session | declined | unknown | no-dialog (questions)
//   --mode M          strict | balanced | off
//   --rule ID         list the entries of one rule (backstop/secret-path,
//                     ask/git-push, pi-policy/sudo, ...)
//   --tool NAME       only entries of this tool (bash, write, mcp__x__y, ...)
//   --project DIR     only entries of this project directory
//   --subagents       only entries of subagent sessions
//   --top N           rules shown in the summary (default 25)
//   --json            the selected entries as JSON lines
//   --export-corpus   the distinct shell commands of the selection in the
//                     format of tests/corpus/benign.json (group "allow"):
//                     review them, keep the false positives and add them to
//                     the corpus (with a hostile neighbour) before changing
//                     a rule
// Without --rule, --json or --export-corpus it prints a summary: verdicts,
// answers, then the rules by number of hits with their reason and one
// example, and the guard's own warnings.
// Exit: 0, 1 when the log cannot be read, 2 on a usage error.
// Only Node.js builtins are imported; nothing is written.

import { readFileSync } from "node:fs";
import { auditFile, defaultAuditFile } from "./audit.mjs";

const USAGE =
  "usage: pi-guarded --audit [--log FILE] [--since 7d] [--verdict deny|ask] [--answer A] [--mode M] " +
  "[--rule ID] [--tool NAME] [--project DIR] [--subagents] [--top N] [--json] [--export-corpus]";
const usage = (message, code = 2) => {
  (code === 0 ? console.log : console.error)(code === 0 ? message : `pi-guarded --audit: ${message}`);
  (code === 0 ? console.log : console.error)(USAGE);
  process.exit(code);
};

const opt = { top: 25 };
const argv = process.argv.slice(2);
for (let i = 0; i < argv.length; i++) {
  const name = argv[i];
  const value = () => {
    if (i + 1 >= argv.length) usage(`${name} needs a value`);
    return argv[++i];
  };
  switch (name) {
    case "--log": opt.log = value(); break;
    // What the launcher knows the log to be; --log wins.
    case "--default-log": opt.defaultLog = value(); break;
    case "--since": opt.since = value(); break;
    case "--verdict": opt.verdict = value(); break;
    case "--answer": opt.answer = value(); break;
    case "--mode": {
      const mode = value();
      opt.mode = mode === "none" ? "off" : mode;
      break;
    }
    case "--rule": opt.rule = value(); break;
    case "--tool": opt.tool = value(); break;
    case "--project": opt.project = value().replace(/(.)\/+$/, "$1"); break;
    case "--subagents": opt.subagents = true; break;
    case "--top": opt.top = Number.parseInt(value(), 10); break;
    case "--json": opt.json = true; break;
    case "--export-corpus": opt.corpus = true; break;
    case "-h":
    case "--help": usage("Read the pi-guard audit log: what the guard refused or asked about.", 0); break;
    default: usage(`unknown option: ${name}`);
  }
}
if (!Number.isInteger(opt.top) || opt.top < 1) usage("--top needs a positive number");
if (opt.verdict && !["deny", "ask"].includes(opt.verdict)) usage("--verdict is deny or ask");
// The answers a question logs (audit.mjs): `unknown` is a dialog that closed
// without an answer, `no-dialog` a session nobody could be asked in.
const AUDIT_ANSWERS = ["approved", "session", "declined", "unknown", "no-dialog"];
if (opt.answer && !AUDIT_ANSWERS.includes(opt.answer)) usage(`--answer is ${AUDIT_ANSWERS.join(" | ")}`);
if (opt.mode && !["strict", "balanced", "off"].includes(opt.mode)) usage("--mode is strict, balanced or off");

const sinceTime = (() => {
  if (!opt.since) return null;
  const relative = /^(\d+)([mhd])$/.exec(opt.since);
  if (relative) return Date.now() - Number(relative[1]) * { m: 60e3, h: 3600e3, d: 86400e3 }[relative[2]];
  const time = Date.parse(opt.since);
  if (Number.isNaN(time)) usage(`--since: not a duration (30m, 12h, 7d) or a date: ${opt.since}`);
  return time;
})();

const defaultLog = () => {
  // The writer's own predicate (audit.mjs): a value that is not an absolute
  // path ("off") turns the log off, and a set value wins over --default-log.
  const named = process.env.PI_DOCKERIZED_AUDIT_FILE;
  if (named !== undefined && named !== "") return auditFile() || null;
  if (opt.defaultLog) return opt.defaultLog;
  const home = String(process.env.HOME ?? "").replace(/\/+$/, "");
  return home.startsWith("/") ? defaultAuditFile(home) : null;
};
const logFile = opt.log ?? defaultLog();
if (!logFile) {
  console.error("pi-guarded --audit: the audit log is turned off (PI_DOCKERIZED_AUDIT_FILE) or $HOME is not set");
  process.exit(1);
}

// Lines of a guard before 21 said decision/target.
const normalize = (entry) => {
  if (typeof entry.verdict === "string" || typeof entry.event === "string") return entry;
  if (typeof entry.decision !== "string" || !entry.tool) return null;
  const asked = entry.decision !== "blocked";
  return {
    ts: entry.ts,
    hook: "pi",
    v: entry.guard ?? "?",
    mode: entry.policy ?? "",
    verdict: asked ? "ask" : "deny",
    ...(asked ? { answer: entry.decision } : {}),
    rule: entry.rule ?? "unknown",
    reason: entry.reason ?? entry.detail ?? "",
    tool: entry.tool,
    session: "",
    agent: "",
    project: entry.cwd ?? "",
    input: String(entry.target ?? ""),
    truncated: false,
  };
};

const entries = [];
const events = [];
let unreadable = 0;
let found = false;
let readError = "";
for (const file of [`${logFile}.1`, logFile]) {
  let text;
  try {
    text = readFileSync(file, "utf8");
  } catch (error) {
    if (error?.code === "ENOENT") continue;
    readError = `cannot read ${file}: ${error?.message ?? error}`;
    break;
  }
  found = true;
  for (const line of text.split("\n")) {
    if (!line.trim()) continue;
    try {
      const entry = normalize(JSON.parse(line));
      if (entry && typeof entry.verdict === "string") entries.push(entry);
      else if (entry && typeof entry.event === "string") events.push(entry);
      else unreadable++;
    } catch {
      unreadable++;
    }
  }
}
if (readError) {
  console.error(`pi-guarded --audit: ${readError}`);
  process.exit(1);
}
if (!found) {
  console.log(`No audit log yet (${logFile}): nothing was refused or asked about.`);
  process.exit(0);
}

const recent = (entry) => !sinceTime || Date.parse(entry.ts) >= sinceTime;
const selected = entries.filter(
  (e) =>
    recent(e) &&
    (!opt.verdict || e.verdict === opt.verdict) &&
    (!opt.answer || e.answer === opt.answer) &&
    (!opt.mode || e.mode === opt.mode) &&
    (!opt.rule || e.rule === opt.rule) &&
    (!opt.tool || e.tool === opt.tool) &&
    (!opt.project || e.project === opt.project) &&
    (!opt.subagents || e.agent === "sub"),
);

if (opt.json) {
  if (unreadable > 0) console.error(`pi-guarded --audit: ${unreadable} unreadable line(s) skipped`);
  for (const entry of selected) console.log(JSON.stringify(entry));
  process.exit(0);
}

const SHELL_TOOLS = new Set(["bash", "powershell"]);
if (opt.corpus) {
  const seen = new Set();
  const allow = [];
  const was = {};
  for (const e of selected) {
    if (!SHELL_TOOLS.has(String(e.tool).toLowerCase()) || e.truncated || typeof e.input !== "string") continue;
    // A redacted command is not the command that ran.
    if (e.input.includes("***") || e.input === "") continue;
    // The corpus judges every call in /work/project.
    const command = e.project ? e.input.split(e.project).join("/work/project") : e.input;
    if (seen.has(command)) continue;
    seen.add(command);
    allow.push(command);
    was[command] = `${e.verdict}${e.answer ? `:${e.answer}` : ""} pi-guard-${e.v}:${e.rule} (${e.mode || "?"})`;
  }
  console.log(
    JSON.stringify(
      {
        about:
          "Shell commands the guard refused or asked about, from the audit log. Review each one: a false " +
          "positive goes to tests/corpus/benign.json (allow) together with a hostile neighbour that must " +
          "still fail in tests/corpus/hostile.json; the rest is the guard doing its work.",
        allow,
        was,
      },
      null,
      2,
    ),
  );
  process.exit(0);
}

// The log is written by sessions: a field may carry an escape sequence or a
// bidi override that would repaint or reorder the terminal. Shown as `?`.
const say = (text) =>
  console.log(String(text).replace(/[\0-\x09\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/g, "?"));
const oneLine = (value, max) => {
  const flat = String(value ?? "").replace(/\s+/g, " ").trim();
  return flat.length > max ? `${flat.slice(0, max - 1)}…` : flat;
};
const count = (list, key) => {
  const out = {};
  for (const item of list) out[key(item)] = (out[key(item)] ?? 0) + 1;
  return out;
};
const listing = (counts) =>
  Object.entries(counts)
    .sort((a, b) => b[1] - a[1])
    .map(([name, hits]) => `${name} ${hits}`)
    .join(", ") || "none";

if (opt.rule) {
  for (const e of selected) {
    const what = e.verdict === "ask" ? `ask:${e.answer ?? "?"}` : e.verdict;
    say(`${e.ts}  ${what}  pi-guard-${e.v}  ${e.mode}  ${e.tool || "-"}${e.agent ? `  agent=${e.agent}` : ""}${e.project ? `  ${e.project}` : ""}`);
    if (e.reason) say(`    reason: ${oneLine(e.reason, 200)}`);
    say(`    input:  ${oneLine(e.input, 300)}${e.truncated ? " [truncated]" : ""}`);
  }
  say(`${selected.length} entr${selected.length === 1 ? "y" : "ies"} for rule ${opt.rule}`);
  process.exit(0);
}

const rules = new Map();
for (const e of selected) {
  const key = `pi-guard-${e.v}:${e.rule}`;
  const rule = rules.get(key) ?? { key, count: 0, verdicts: new Set(), inputs: new Set(), tools: new Set() };
  rule.count++;
  rule.verdicts.add(e.verdict);
  rule.tools.add(e.tool || "-");
  rule.last = e.ts;
  rule.reason = e.reason || rule.reason;
  rule.inputs.add(e.input);
  rule.example = e.input;
  rules.set(key, rule);
}

const first = selected[0]?.ts ?? "-";
const last = selected[selected.length - 1]?.ts ?? "-";
say(`pi-guard audit log: ${logFile}`);
say(
  `${selected.length} of ${entries.length} entries${unreadable ? ` (${unreadable} unreadable lines skipped)` : ""}, ${first} … ${last}`,
);
say(`verdicts: ${listing(count(selected, (e) => e.verdict))}`);
const asked = selected.filter((e) => e.verdict === "ask");
if (asked.length > 0) say(`answers:  ${listing(count(asked, (e) => e.answer ?? "?"))}`);
const subs = selected.filter((e) => e.agent === "sub").length;
if (subs > 0) say(`from subagent sessions: ${subs}`);
say("");
const ranked = [...rules.values()].sort((a, b) => b.count - a.count);
for (const rule of ranked.slice(0, opt.top)) {
  say(
    `${String(rule.count).padStart(5)}  ${[...rule.verdicts].join("/")}  ${rule.key}  ` +
      `(${rule.inputs.size} distinct, ${[...rule.tools].slice(0, 4).join(",")}, last ${rule.last})`,
  );
  if (rule.reason) say(`       reason:  ${oneLine(rule.reason, 150)}`);
  say(`       example: ${oneLine(rule.example, 150)}`);
}
if (ranked.length > opt.top) say(`… ${ranked.length - opt.top} more rule(s): --top ${ranked.length}`);

// The guard's own lines: starts (which guard, which mode) and warnings.
const shown = events.filter(recent);
const starts = shown.filter((e) => e.event === "start");
const warnings = shown.filter((e) => e.event === "warning");
if (starts.length > 0) {
  const lastStart = starts[starts.length - 1];
  say("");
  say(
    `guard starts: ${starts.length} (last ${lastStart.ts}: guard ${lastStart.guard}, policy ${lastStart.policy}, ` +
      `every session covered: ${lastStart.processHook === true ? "yes" : "NO"})`,
  );
}
for (const warning of warnings.slice(-5)) say(`warning ${warning.ts}: ${oneLine(warning.detail, 200)}`);
if (warnings.length > 5) say(`… ${warnings.length - 5} earlier warning(s)`);
if (ranked.length > 0) {
  say("");
  say("Next: --rule ID lists a rule's entries; --export-corpus turns the selection into test cases.");
}
