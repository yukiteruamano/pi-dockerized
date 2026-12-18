// pi-security-guard — questions.
//
// Actions that are ordinary work but that the user should see before they
// happen, because they leave the session: publishing commits (`git push`),
// rewriting them (`git rebase`), running what a server sends (a download piped
// into a shell or an interpreter) and changing what later Pi sessions load
// from the project (`.pi/`, `.agents/`, rpiv workflow code). In "balanced" and "off" the
// user is asked (index.ts: Pi's dialog; refused where nobody can be asked).
// Each entry says what "strict" does with it: `ask` (it asks about every
// command anyway) or `deny`.
//
// Also here: uploads of local data, which only strict refuses (balanced keeps
// remote flows open, and its secret rules already keep credentials away from
// every command).
//
// Like destructive.mjs, a catalog and not a proof: a command is judged as
// written, in command position, past its wrappers and inside `sh -c`/`eval`.
// A push through an alias configured earlier (`git config alias.p push`)
// still evades it.

import { literalForm, nestedCommands } from "./shell.mjs";
import { baseName, commandIndex, gitSubcommand, piped, segments, words } from "./words.mjs";

const found = (rule, reason, strict = "ask") => ({ rule: `ask/${rule}`, reason, strict });

// --- what later sessions load from the project --------------------------------
// The resources Pi's project trust protects (docs/security.md), plus the
// subagent definitions: a session that writes them changes what the next one
// runs or is told.
const PROJECT_PI_RE =
  /(?:^|\/)\.pi\/(?:settings\.json|mcp\.json|subagents\.json|SYSTEM\.md|APPEND_SYSTEM\.md|(?:extensions|skills|prompts|themes|agents|workflows)(?:\/|$))|(?:^|\/)\.agents\/(?:skills|agents|workflows)(?:\/|$)|(?:^|\/)\.rpiv\/workflows\/(?:config\.ts$|packs(?:\/|$))/;
const PROJECT_PI_REASON = "this changes what later Pi sessions load from the project";

/** The project resource a path names (`.pi/settings.json`, `.agents/skills/x`), else undefined. */
export function projectPiPath(path) {
  if (typeof path !== "string") return undefined;
  return PROJECT_PI_RE.test(path) || PROJECT_PI_RE.test(lexical(path)) ? path : undefined;
}

// The path with `//`, `/./` and `dir/../` folded (`.pi//settings.json`,
// `.pi/x/../settings.json` are `.pi/settings.json`).
function lexical(path) {
  if (!/\/\/|(?:^|\/)\.\.?(?:\/|$)/.test(path)) return path;
  const out = [];
  for (const part of path.split("/")) {
    if (part === "" || part === ".") continue;
    if (part === ".." && out.length > 0 && out[out.length - 1] !== "..") out.pop();
    else out.push(part);
  }
  return (path.startsWith("/") ? "/" : "") + out.join("/");
}

/** The question for a file tool writing `path`, or undefined. */
export function writeQuestion(path) {
  return projectPiPath(path) ? found("project-pi", `${PROJECT_PI_REASON} (${path})`, "deny") : undefined;
}

// Commands that write, link or remove the file they name.
const WRITE_VERBS = new Set([
  "cp", "mv", "tee", "ln", "link", "install", "sed", "perl", "truncate", "dd", "touch", "rm", "mkdir",
  "rmdir", "patch", "unzip", "rsync", "sponge", "tar", "git",
]);
const REDIRECT_OUT = /^\d*>>?$/;

function projectPiVerdict(list, ci) {
  const name = baseName(list[ci]);
  for (let i = ci + 1; i < list.length; i++) {
    if (!projectPiPath(list[i])) continue;
    const redirected = REDIRECT_OUT.test(list[i - 1] ?? "");
    // `git add .pi/skills/x` records what is there; `git checkout`/`restore`/`rm`/`mv` change it.
    const writes =
      name === "git"
        ? ["checkout", "restore", "rm", "mv", "apply", "stash"].includes(gitSubcommand(list))
        : WRITE_VERBS.has(name);
    if (redirected || writes) return found("project-pi", `${PROJECT_PI_REASON} (${list[i]})`, "deny");
  }
  return undefined;
}

// --- git --------------------------------------------------------------------
const REBASE_RESUME = new Set(["--continue", "--abort", "--skip", "--quit", "--edit-todo", "--show-current-patch"]);

// `git -c alias.p=push p`: the subcommand an inline alias stands for.
function aliasTarget(list, sub) {
  for (let i = 0; i < list.length - 1; i++) {
    if (list[i] !== "-c") continue;
    const match = /^alias\.([\w-]+)=(.*)$/.exec(list[i + 1]);
    if (match && match[1] === sub) return match[2].replace(/^!?\s*(?:git\s+)?/, "").split(/\s+/)[0];
  }
  return undefined;
}

function gitVerdict(list) {
  let sub = gitSubcommand(list);
  if (!sub) return undefined;
  const at = list.indexOf(sub);
  sub = aliasTarget(list, sub) ?? sub;
  const rest = list.slice(at + 1);
  if (sub === "push") {
    if (rest.includes("--dry-run") || rest.includes("-n")) return undefined;
    return found("git-push", "git push publishes commits to the remote");
  }
  if (sub === "rebase") {
    if (rest.some((word) => REBASE_RESUME.has(word))) return undefined;
    return found("git-rebase", "git rebase rewrites the commits of the branch");
  }
  return undefined;
}

// --- a download run as code -----------------------------------------------------
const DOWNLOADERS = new Set(["curl", "wget", "fetch", "aria2c", "http", "https", "xh"]);
const SHELLS = /^(?:r?bash|sh|zsh|dash|ksh|ksh93|mksh|ash|fish)$/;
const INTERPRETERS = /^(?:python[0-9.]*|node|nodejs|perl|ruby|php|deno|bun|lua|pwsh)$/;
const runsCode = (name) => SHELLS.test(name) || INTERPRETERS.test(name);
const PIPE_REASON = "this runs whatever the server sends";

/** True when the pipeline that starts at `segs[i]` ends in a shell or an interpreter. */
function pipedIntoCode(segs, i) {
  for (let k = i; k < segs.length && piped(segs[k]); k++) {
    const next = segs[k + 1];
    if (!next) return false;
    const list = words(next.text);
    const ci = commandIndex(list);
    if (ci >= 0 && runsCode(baseName(list[ci]))) return true;
  }
  return false;
}

// A decoder whose output reaches a shell or an interpreter runs code nobody
// can read in the command (`echo aWQ= | base64 -d | sh`). claude-guard
// refuses it; here it is asked about, and refused under strict (DIVERT.md).
const DECODE_REASON = "this runs code that is only readable once decoded";
const DECODERS = new Set(["base64", "base32", "basenc", "openssl", "xxd", "uudecode", "gunzip", "zcat", "xz", "unxz", "bunzip2", "zstd", "unzstd"]);
function decodes(name, list, ci) {
  if (!DECODERS.has(name)) return false;
  const args = list.slice(ci + 1);
  if (name === "base64" || name === "base32" || name === "basenc") {
    return args.some((word) => /^(?:-[a-zA-Z]*[dD][a-zA-Z]*|--decode)$/.test(word));
  }
  if (name === "openssl") return args.includes("-d");
  if (name === "xxd") return args.some((word) => /^-[a-zA-Z]*r/.test(word));
  if (["xz", "zstd"].includes(name)) return args.some((word) => /^(?:-[a-zA-Z]*d|--decompress)$/.test(word));
  return true;
}

// `bash <(curl …)`, `sh -c "$(curl …)"`, `source <(wget -qO- …)`.
const SUBSTITUTED_DOWNLOAD =
  /(?:^|[\s;&|(])(?:(?:[\w.-]*\/)*(?:r?bash|sh|zsh|dash|ksh|fish|source|eval|python[0-9.]*|node|perl|ruby)|\.)\s[^\n;&|]*(?:<\(|\$\(|`)\s*(?:[\w.-]*\/)*(?:curl|wget)\s/;

// --- uploads of local data (strict) ---------------------------------------------
const LOCAL_URL = /^(?:[a-zA-Z][a-zA-Z0-9+.-]*:\/\/)?(?:[^/@]*@)?(?:localhost|127\.[0-9.]+|0\.0\.0\.0|\[::1\])(?::[0-9]+)?(?:[/?#]|$)/;
const URL_WORD = /:\/\/|^[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?:[/:]|$)|^(?:localhost|[0-9.]+|\[[0-9a-fA-F:]+\])(?:[/:]|$)/;
const CURL_SENDS = /^(?:--data|--json|--form|--upload-file|--post-data|--post-file|--body-data|--body-file)/;
const CURL_VALUE_LONG = new Set([
  "--output", "--output-dir", "--output-document", "--output-file", "--directory-prefix", "--header",
  "--user-agent", "--referer", "--cookie", "--cookie-jar", "--load-cookies", "--save-cookies", "--user",
  "--proxy-user", "--proxy", "--write-out", "--max-time", "--connect-timeout", "--timeout", "--tries",
  "--wait", "--retry", "--retry-delay", "--retry-max-time", "--max-redirs", "--limit-rate", "--range",
  "--cacert", "--capath", "--cert", "--key", "--dump-header", "--resolve", "--oauth2-bearer",
  "--ca-certificate", "--certificate", "--private-key",
]);
const REMOTE_COPY = new Set(["scp", "rsync", "sftp", "rclone", "gsutil", "s3cmd", "aws", "az", "gh", "ftp", "lftp", "tftp"]);
const NETCAT = new Set(["nc", "ncat", "netcat", "socat", "telnet"]);
const operands = (list, from) => list.slice(from).filter((word) => !word.startsWith("-") && !/^\d*[<>]/.test(word));

function downloaderUpload(name, list, ci) {
  let upload = false;
  let expands = false;
  let remote = false;
  let url = false;
  let opaque = false;
  for (let k = ci + 1; k < list.length; k++) {
    const word = list[k];
    if (CURL_SENDS.test(word)) upload = true;
    else if (word === "-X" || word === "--request" || word === "--method") {
      if (/^(?:POST|PUT|PATCH)$/i.test(list[k + 1] ?? "")) upload = true;
      k++;
    } else if (/^(?:-X(?:POST|PUT|PATCH)|--(?:request|method)=P)/i.test(word)) upload = true;
    else if (CURL_VALUE_LONG.has(word)) k++;
    else if (word.startsWith("--")) continue;
    else if (word.startsWith("-")) {
      if (name === "curl" && /^-[A-Za-z0-9]*[dFT]/.test(word)) upload = true;
      const takesValue = name === "curl" ? /^-[A-Za-z0-9]*[oHAebcuwmxDrEYyz]$/ : /^-[A-Za-z0-9]*[OoPUtTwQlARDIXa]$/;
      if (takesValue.test(word)) k++;
    } else if (/^[$`]/.test(word)) {
      // A whole argument from an expansion: a URL, or options, that cannot be read here.
      opaque = true;
    } else if (URL_WORD.test(word)) {
      url = true;
      if (/[$`]/.test(word)) expands = true;
      if (!LOCAL_URL.test(word)) remote = true;
    }
  }
  // A request to this machine itself is not an upload.
  if (!opaque && url && !remote) return undefined;
  if (opaque) return `${name} takes its URL or its options from an expansion (write them out)`;
  if (expands) return `${name} requests a URL built from local data`;
  return upload ? `${name} sends data to a remote host` : undefined;
}

/** Why one segment uploads local data, or undefined. */
function uploadReason(segs, i) {
  const list = words(segs[i].text);
  const ci = commandIndex(list);
  if (ci < 0) return undefined;
  const name = baseName(list[ci]);
  if (name === "curl" || name === "wget") return downloaderUpload(name, list, ci);
  if (/^[$`]/.test(list[ci])) {
    // `c=curl; $c -d @f https://…`: the program is not readable, the remote URL is.
    const remote = list.slice(ci + 1).some((word) => /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(word) && !LOCAL_URL.test(word));
    return remote ? "a program named by an expansion is given a remote URL (write the command out)" : undefined;
  }
  if (NETCAT.has(name)) {
    const fed = list.some((word) => /^<{1,3}$/.test(word)) || (i > 0 && piped(segs[i - 1]));
    return fed ? `${name} sends what it reads to a remote host` : undefined;
  }
  if (!REMOTE_COPY.has(name)) return undefined;
  const ops = operands(list, ci + 1);
  const last = ops[ops.length - 1] ?? "";
  if (name === "scp" || name === "rsync") {
    return /^[^/:\s]+:.*$/.test(last) || last.startsWith("rsync://") ? `${name} copies local files to a remote host` : undefined;
  }
  if (["sftp", "ftp", "lftp", "tftp"].includes(name)) return `${name} can upload local files to a remote host`;
  if (name === "rclone") {
    return ["copy", "copyto", "sync", "move", "moveto", "rcat"].includes(ops[0]) ? "rclone copies local files to a remote" : undefined;
  }
  if (name === "gh") {
    const pair = `${ops[0] ?? ""} ${ops[1] ?? ""}`;
    return pair === "gist create" || pair === "release upload" ? `gh ${pair} publishes local files` : undefined;
  }
  return /^(?:s3|gs|az|https?):\/\//.test(last) ? `${name} copies local files to cloud storage` : undefined;
}

const MAX_DEPTH = 3;

function commandQuestion(command, opts, depth) {
  if (depth < MAX_DEPTH) {
    for (const payload of nestedCommands(command)) {
      const hit = commandQuestion(payload, opts, depth + 1);
      if (hit) return hit;
    }
  }
  const literal = literalForm(command);
  if (SUBSTITUTED_DOWNLOAD.test(literal)) return found("pipe-to-shell", PIPE_REASON, "deny");
  const segs = segments(literal);
  let question;
  for (const [i, segment] of segs.entries()) {
    const list = words(segment.text);
    const ci = commandIndex(list);
    if (ci < 0) continue;
    const name = baseName(list[ci]);
    if (opts.uploads) {
      const upload = uploadReason(segs, i);
      if (upload) {
        return {
          rule: "strict/upload",
          reason: `${upload} (the strict policy refuses uploads of local data; ask the user to run it themselves)`,
          strict: "deny",
          refuse: true,
        };
      }
    }
    if (DOWNLOADERS.has(name) && pipedIntoCode(segs, i)) question ??= found("pipe-to-shell", PIPE_REASON, "deny");
    if (decodes(name, list, ci) && pipedIntoCode(segs, i)) question ??= found("decode-exec", DECODE_REASON, "deny");
    question ??= (name === "git" ? gitVerdict(list) : undefined) ?? projectPiVerdict(list, ci);
  }
  return question;
}

/**
 * The question a shell command raises: `{ rule, reason, strict }` (`strict` is
 * what the strict policy does with it: "ask" or "deny"; `refuse` marks a
 * refusal in the mode that asked for it), or undefined.
 * @param {string} command
 * @param {{ uploads?: boolean }} [opts] `uploads`: refuse uploads of local data
 */
export function shellQuestion(command, opts = {}) {
  return commandQuestion(command, opts, 0);
}
