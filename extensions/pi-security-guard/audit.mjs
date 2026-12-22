// pi-security-guard — the audit log.
//
// One JSON line per refusal and per question, so the rules can be tuned from
// what they really refuse (`pi-guarded --audit`, audit-report.mjs):
//
//   {"ts","hook":"pi","v","mode","verdict":"deny|ask","answer","rule",
//    "intent","reason","tool","session","agent","project","input","truncated"}
//
// `rule` is the guard's own rule (`backstop/secret-path`, `ask/git-push`) or a
// vendored one (`pi-policy/<id>`); with `v` (GUARD_VERSION) it names one place
// in the source. `answer` is what the user said to a question: "approved",
// "declined", "session" (approved for the rest of the session), "unknown"
// (the dialog closed without an answer) or "no-dialog" (nobody to ask:
// refused). `agent` is "sub" for a session without a dialog
// of its own in a process that has one (a subagent). `input` is what was
// judged: the command, or the tool's paths and evaluated values; never file
// content, credentials redacted, cut at AUDIT_INPUT_MAX.
//
// The log is the user's own file, for tuning and not for forensics: the
// session runs as the same user (the guard refuses the tool calls that name
// it, the sandbox binds only its directory). PI_DOCKERIZED_AUDIT_FILE names
// the file (the launcher sets it); a value that is not an absolute path turns
// the log off. Without it an installed guard (site.json) logs to
// ~/.local/state/pi-guard/audit.jsonl of a home the installer recorded:
// `$HOME` can be moved by the environment, and the log never goes to a place a
// session picks. The directory and the file must be this user's and no
// symlink. Logging never changes a verdict: when the log cannot be written,
// nothing is.
//
// Dependency-free (node:fs only), no Pi imports: the launcher's reader and the
// tests load it with plain Node.

import { appendFileSync, lstatSync, mkdirSync, renameSync } from "node:fs";
import { dirname } from "node:path";

export const AUDIT_MAX_BYTES = 5 * 1024 * 1024; // then rotated: audit.jsonl -> .1, .1 -> .2
export const AUDIT_INPUT_MAX = 2000;
export const AUDIT_DIR_NAME = ".local/state/pi-guard";
export const AUDIT_FILE_NAME = "audit.jsonl";

/** The default log of a home. */
export const defaultAuditFile = (home) => `${home}/${AUDIT_DIR_NAME}/${AUDIT_FILE_NAME}`;

/**
 * Where the log goes, or "" when it is off.
 * @param {{ env?: Record<string, string | undefined>, homes?: string[], native?: boolean }} where
 */
export function auditFile({ env = process.env, homes = [], native = false } = {}) {
  const named = env.PI_DOCKERIZED_AUDIT_FILE;
  if (named !== undefined && named !== "") return /^\/[^\0]+$/.test(named) ? named : "";
  // No site.json: a development checkout or a test, never the user's log.
  if (!native) return "";
  const home = String(env.HOME ?? "").replace(/\/+$/, "");
  if (!home.startsWith("/") || !homes.includes(home)) return "";
  return defaultAuditFile(home);
}

/**
 * Values that look like credentials never reach the log (nor the question the
 * user reads): Authorization values, `-u user:password`, the value after an
 * option or a NAME with a secret-like name (`--token x`, `TOKEN=x`,
 * `password: "x y"`), well-known token prefixes, the credentials of a URL and
 * signed query strings. Schemes go first: `Authorization: Bearer x` must lose
 * `x`, not the word `Bearer`.
 */
const SECRET_NAME =
  "(?:TOKEN|SECRET|PASSWORD|PASSWD|PASSPHRASE|APIKEY|API[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY|CREDENTIAL|AUTH)";
const REDACTIONS = [
  /\b((?:Bearer|Basic)\s+)[A-Za-z0-9._~+/=-]{4,}/gi,
  /((?:^|\s)(?:authorization|cookie|x-api-key|api-key)\s*:\s*(?:(?:Bearer|Basic|Token|token)\s+)?)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;\r\n]+)/gi,
  /((?:^|\s)(?:-u(?:\s+|=)?|--user(?:\s+|=)|--proxy-user(?:\s+|=))["']?[^\s:"'=]+:)[^\s"']+/g,
  new RegExp(
    `((?:^|\\s)--?[A-Za-z0-9-]*${SECRET_NAME}(?!-stdin|-file|-path)[A-Za-z0-9-]*\\s+)(?:"[^"]*"|'[^']*'|(?![-<>|&;])[^\\s"']+)`,
    "gi",
  ),
  new RegExp(
    `(\\b[A-Za-z0-9_-]*${SECRET_NAME}[A-Za-z0-9_-]*["']?\\s*[=:]\\s*)(?:"[^"]*"|'[^']*'|[^\\s"'&;|)]+)`,
    "gi",
  ),
  // Shorter secret names (PASS, PWD, KEY) and option forms that are only
  // credentials in context: never a bare `-p` (ssh port) or `-b`.
  /((?:^|[\s;&|(`"'])(?:export\s+)?(?:[A-Za-z0-9_]+_)?(?:PASS|PWD|KEY)=)(?:"[^"]*"|'[^']*'|[^\s"'&;|)]+)/gi,
  /(\baws\s+configure\s+set\s+(?:(?:--profile|-profile)(?:\s+|=)[^\s]+\s+)?(?:profile\.[A-Za-z0-9_.-]+\.)?(?:aws_secret_access_key|aws_session_token|aws_access_key_id)\s+)(?:"[^"]*"|'[^']*'|[^\s"'&;|)]+)/gi,
  /(\bsshpass\b[^;|&\n]*?\s-p\s*)(?:"[^"]*"|'[^']*'|[^\s"'&;|)]+)/gi,
  /(\b(?:docker|podman|nerdctl)\s+login\b[^;|&\n]*?\s-p\s*)(?:"[^"]*"|'[^']*'|[^\s"'&;|)]+)/gi,
  /(\bcurl\b[^;|&\n]*?\s--key(?:\s+|=))(?:"[^"]*"|'[^']*'|[^\s"'&;|)]+)/gi,
  /(\bcurl\b[^;|&\n]*?\s(?:--cookie(?:\s+|=)|-b\s*))(?:"[^"]*"|'[^']*'|[^\s"'&;|)]+)/gi,
  /\b(gh[pousr]_|github_pat_|glpat-|sk-|xox[abprs]-|AKIA|ASIA)[A-Za-z0-9_-]{8,}/g,
  /\b((?:npm_|pypi-|rk_(?:live|test)_|sk_(?:live|test)_|gsk_|xai-|pplx-|bastn_|tgp_v1_|flp_|wfr_|tp-|psk-))[A-Za-z0-9_-]{8,}/g,
  /(\b)eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b/g,
  /(^|[\s\S]?)-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
  /(\b(?:DATABASE|POSTGRES|POSTGRESQL|MYSQL|MARIADB|REDIS|MONGO(?:DB)?)_(?:URL|URI|DSN|CONNECTION_STRING)\s*=\s*)("[^"]*"|'[^']*'|[^\s]+)/gi,
  /(\b[A-Za-z0-9_]*(?:DSN|CONNECTION_STRING)\s*=\s*)("[^"]*"|'[^']*'|[^\s]+)/gi,
  /(:\/\/[^/:@\s]+:)[^@/\s]+(?=@)/g,
  /(:\/\/)[^/:@\s]{16,}(?=@)/g,
  /([?&](?:sig|signature|key|code|X-Amz-Signature|X-Amz-Credential|X-Amz-Security-Token)=)[^&\s"']+/gi,
];
export function auditRedact(value, mark = "***") {
  let text = redactHeaders(String(value), mark);
  for (const pattern of REDACTIONS) text = text.replace(pattern, (_, lead) => `${lead}${mark}`);
  return text;
}

// Header values carry credentials inside curl `-H "…"` / `'…'`, unquoted
// header lines and JSON objects. Redact the whole value through the closing
// quote/end of the header, whatever the scheme (Bearer, Basic, Token, ApiKey,
// Digest, Negotiate, SSH, …) and for every Cookie pair.
const QUOTED_HEADER_RE =
  /"(\s*(?:(?:proxy-)?authorization|cookie|x-api-key|api-key)\s*:\s*)((?:\\[^\r\n]|[^"\\\r\n])*)"|'(\s*(?:(?:proxy-)?authorization|cookie|x-api-key|api-key)\s*:\s*)((?:\\[^\r\n]|[^'\\\r\n])*)'/gi;
const JSON_HEADER_RE =
  /((?:"(?:(?:proxy-)?authorization|cookie|x-api-key|api-key)"|'(?:(?:proxy-)?authorization|cookie|x-api-key|api-key)')\s*:\s*)(?:"([^"\r\n]*)"|'([^'\r\n]*)'|[^\s,}\]]+)/gi;
const BARE_HEADER_RE =
  /(^|[\s;,(])((?:(?:proxy-)?authorization|cookie|x-api-key|api-key)\s*:\s*)(?:"((?:\\[^\r\n]|[^"\\\r\n])*)"|'((?:\\[^\r\n]|[^'\\\r\n])*)'|([^\r\n"']+))/gi;

function redactHeaders(value, mark) {
  let out = value.replace(QUOTED_HEADER_RE, (whole, dname, dval, sname, sval) => {
    if (dname !== undefined) return dval.trim() === "" ? whole : `"${dname}${mark}"`;
    return sval.trim() === "" ? whole : `'${sname}${mark}'`;
  });
  out = out.replace(JSON_HEADER_RE, (whole, lead, dval, sval) => {
    if (dval === undefined && sval === undefined) {
      const raw = whole.slice(lead.length);
      return raw.trim() === "" ? whole : `${lead}${mark}`;
    }
    const secret = dval ?? sval;
    if (secret.trim() === "") return whole;
    return dval !== undefined ? `${lead}"${mark}"` : `${lead}'${mark}'`;
  });
  return out.replace(BARE_HEADER_RE, (whole, lead, name, dq, sq, plain) => {
    const secret = dq ?? sq ?? plain;
    if (secret === undefined || secret.trim() === "") return whole;
    return `${lead}${name}${mark}`;
  });
}

// A newline stays readable as \n (JSON does that); other control characters
// would only garble a terminal that prints the log.
const clean = (value, max) =>
  String(value ?? "")
    .replace(/\t/g, " ")
    .replace(/[\0-\x09\x0b-\x1f\x7f]/g, "")
    .slice(0, max);

/** The log line of one verdict (an object; see the header). */
export function auditEntry({ version, mode, verdict, answer, rule, intent, reason, tool, session, agent, project, input }) {
  const redacted = auditRedact(String(input ?? "").slice(0, 65536));
  const truncated = redacted.length > AUDIT_INPUT_MAX;
  return {
    ts: new Date().toISOString(),
    hook: "pi",
    v: version,
    mode: clean(mode, 20),
    verdict,
    ...(answer ? { answer } : {}),
    rule: clean(rule || "unknown", 120),
    ...(intent ? { intent: clean(intent, 40) } : {}),
    reason: clean(auditRedact(reason ?? ""), 400),
    tool: clean(tool, 120),
    session: clean(session, 120),
    agent: clean(agent, 40),
    project: clean(project, 1024),
    input: clean(redacted, AUDIT_INPUT_MAX),
    truncated,
  };
}

const own = (stat) => typeof process.getuid !== "function" || stat.uid === process.getuid();

/**
 * Whether an `lstat` of the log's directory makes it the log's directory: a
 * directory of this user, never a symlink (lstat of a link is not a
 * directory). Shared with status-report.mjs so `--status` reports what
 * `writeAudit` will do.
 * @param {import("node:fs").Stats} stat
 */
export const usableAuditDir = (stat) => stat.isDirectory() && own(stat);

/**
 * Whether an `lstat` of the log file can be appended to: a regular file of
 * this user, never a symlink. Shared with status-report.mjs.
 * @param {import("node:fs").Stats} stat
 */
export const usableAuditFile = (stat) => stat.isFile() && own(stat);

/**
 * Append one entry (an object) to the log. Best effort and silent: returns
 * whether the line was written. The directory is made private; a directory or
 * file that is a symlink, or somebody else's, is not written.
 */
export function writeAudit(file, entry) {
  if (!file) return false;
  try {
    const dir = dirname(file);
    let dirStat;
    try {
      dirStat = lstatSync(dir);
    } catch {
      // Its parents with the default mode, the log's own directory private.
      mkdirSync(dirname(dir), { recursive: true });
      try {
        mkdirSync(dir, { mode: 0o700 });
      } catch {
        // another session may be making it at the same moment
      }
      dirStat = lstatSync(dir);
    }
    if (!usableAuditDir(dirStat)) return false;
    let size = 0;
    try {
      const stat = lstatSync(file);
      if (!usableAuditFile(stat)) return false;
      size = stat.size;
    } catch {
      // not there yet: created below
    }
    if (size >= AUDIT_MAX_BYTES) {
      // One previous archive is kept: `.1` shifts to `.2` before the live
      // file takes its place. A file that cannot be renamed (bound alone, or
      // something in the way) stops being appended to at twice the cap, so
      // the log stays bounded instead of growing without limit.
      try {
        renameSync(`${file}.1`, `${file}.2`);
      } catch {
        // no `.1` to shift (or it cannot move: the rename below fails too)
      }
      try {
        renameSync(file, `${file}.1`);
      } catch {
        if (size >= 2 * AUDIT_MAX_BYTES) return false;
      }
    }
    appendFileSync(file, `${JSON.stringify(entry)}\n`, { mode: 0o600 });
    return true;
  } catch {
    return false;
  }
}
