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

import { argumentForm, cdParts, freshForms, literalForm, nestedCommands, newNest } from "./shell.mjs";
import {
  baseName,
  commandIndex,
  gitSubcommandIndex,
  piped,
  sedWriteFiles,
  segments,
  words,
  writtenTargets,
} from "./words.mjs";

const found = (rule, reason, strict = "ask") => ({ rule: `ask/${rule}`, reason, strict });

// --- what later sessions load from the project --------------------------------
// The resources Pi's project trust protects (docs/security.md), plus the
// subagent definitions: a session that writes them changes what the next one
// runs or is told.
const PROJECT_PI_RE =
  /(?:^|\/)\.pi\/(?:settings\.json|mcp\.json|subagents\.json|SYSTEM\.md|APPEND_SYSTEM\.md|(?:extensions|skills|prompts|themes|agents|workflows)(?:\/|$))|(?:^|\/)\.agents\/(?:skills|agents|workflows)(?:\/|$)|(?:^|\/)\.rpiv\/workflows\/(?:[^/]+$|packs(?:\/|$))/;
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

// The directories that hold those resources: a write right into one may
// create any of them (`cp settings.json .pi/`, `cd .pi && tar xf x.tar`).
const PROJECT_PI_ROOT = /(?:^|\/)(?:\.pi|\.agents|\.rpiv(?:\/workflows)?)\/*$/;

/** The resource (or its directory) a written path reaches, run in `dir` (undefined: the session's). */
function projectPiTarget(target, dir) {
  const path = dir === undefined || /^[/~$]/.test(target) ? target : target === "." ? dir : `${dir}/${target}`;
  // `DIR/.` (writtenTargets): names chosen by an archive, a server or a repository.
  const folded = lexical(path).replace(/(?:^|\/)\.$/, "") || ".";
  return projectPiPath(path) || PROJECT_PI_ROOT.test(folded) ? path : undefined;
}

// What a command writes (writtenTargets: redirections, `cp`'s last operand,
// `sed -i`, `tar x`, `curl -o`, …) that later sessions load. Reading is not
// asked about: `sed -n`, `cp .agents/skills/x/t.md /tmp/claude/`, `tar t`.
function projectPiVerdict(list, ci, dir) {
  for (const target of writtenTargets(list, ci)) {
    const path = projectPiTarget(target, dir);
    if (path) return found("project-pi", `${PROJECT_PI_REASON} (${path})`, "deny");
  }
  return undefined;
}

// A sed script in quotes with a blank is one masked word in literalForm: its
// `w FILE` commands are read from the command as written.
function sedScriptVerdict(text, dir) {
  if (!/(?:^|[\s;&|({/])sed\s/.test(text)) return undefined;
  // A quote starts a script like a new line does (`sed -n 'w FILE'`).
  for (const file of sedWriteFiles(text.replace(/['"]/g, "\n"))) {
    const path = projectPiTarget(file, dir);
    if (path) return found("project-pi", `${PROJECT_PI_REASON} (${path})`, "deny");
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
  const at = gitSubcommandIndex(list);
  if (at < 0) return undefined;
  const raw = list[at];
  const sub = aliasTarget(list, raw) ?? raw;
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
// Multi-call binaries: `busybox sh` is sh.
const MULTICALL = new Set(["busybox", "toybox"]);

/** The program a word list runs and its index, past `busybox`/`toybox`. */
function program(list) {
  let ci = commandIndex(list);
  if (ci >= 0 && MULTICALL.has(baseName(list[ci])) && list[ci + 1] !== undefined) ci++;
  return ci < 0 ? [undefined, ci] : [baseName(list[ci]), ci];
}

// Inline code that runs text it is handed (`python3 -c 'exec(sys.stdin.read())'`,
// `perl -e 'do "/dev/stdin"'`, `node -e 'require("/dev/stdin")'`, `lua -e
// 'load(io.read("a"))()'`). `require` of a plain module name is not.
const DYNAMIC_CODE =
  /\b(?:exec|eval|compile|__import__|importlib|runpy|system|popen|subprocess|spawn\w*|exec\w*Sync|execFile|Function|loadstring|dofile|loadfile|instance_eval|load_source|include|include_once|require_once)\b|\bvm\s*\.|(?<![.\w])load\s*\(|(?<![.\w])load\s+["'$]|(?<![.\w])do\s*["'$]|\brequire\s*\(\s*(?!['"](?:node:)?[\w@.][\w@./-]*['"]\s*\))|\brequire\s*\(\s*['"](?:\/dev\/|\/proc\/)|\/dev\/stdin|\/dev\/fd\/|\/proc\/self\/fd|php:\/\/stdin|`|\$\(/;
// Options whose value is code (the program is on the command line, its input
// is data) or another operand, per interpreter.
const CODE_OPTION = [
  [/^python/, /^-[a-zA-Z]*c$/],
  [/^perl$/, /^-[a-zA-Z]*[eE]$/],
  [/^ruby$/, /^-[a-zA-Z]*e$/],
  [/^(?:node|nodejs|bun|deno)$/, /^(?:-e|-p|--eval|--print)$/],
  [/^php$/, /^-r$/],
  [/^lua$/, /^-e$/],
  [/^pwsh$/, /^(?:-c|-Command)$/i],
];
const codeOption = (name, word) => CODE_OPTION.some(([who, re]) => who.test(name) && re.test(word));
// Interpreter options known to take the next word as their value.
const VALUE_OPTION =
  /^(?:-[WXIMrCdl]|--require|--import|--loader|--experimental-loader|--input-type|--title|--env-file|--conditions|-[A-Za-z]*[cC]onfig|--check-hash-based-pycs)$/;
// Shell options that take the next word (`-o errexit`, `+O extglob`, `--rcfile f`).
const SHELL_VALUE_OPTION = /^(?:[-+][oO]|--rcfile|--init-file)$/;
// The process's own input under another name.
const STDIN_PATH = /^(?:-|\/dev\/stdin|\/dev\/fd\/\d+|\/proc\/(?:self|\d+|thread-self)\/fd\/\d+|php:\/\/stdin)$/;
// A script operand: a file name with a script extension, or a path. Anything
// else (a subcommand such as `deno run`, an option's value it cannot tell)
// is not taken for one: fail closed.
const SCRIPT_OPERAND = /^(?!\/dev\/|\/proc\/)(?:[^\s$`<>]*\/[^\s$`<>]+|[^\s/$`<>]+\.(?:py|pyc|pyz|js|mjs|cjs|ts|mts|cts|jsx|tsx|pl|pm|rb|php|phar|lua|ps1|sh|bash|zsh))$/;

/**
 * True when a shell or an interpreter reads its program from its input:
 * `sh`, `bash -s`, `bash -o errexit`, `python3`, `python3 -`, `node
 * /dev/stdin`, `node -r /dev/stdin`. A script operand, `-m module` or inline
 * code (with nothing in it that runs text, `dynamic(code)`) makes the input
 * data: `| python3 -m json.tool`, `| node scripts/parse.js`, `| perl -ne
 * 'print if /x/'`. Fail closed: what it cannot read is code.
 */
function readsProgram(name, list, ci, dynamic) {
  const args = list.slice(ci + 1);
  if (SHELLS.test(name)) {
    for (let k = 0; k < args.length; k++) {
      const word = args[k];
      if (word === "--") return args[k + 1] === undefined || !SCRIPT_OPERAND.test(args[k + 1]);
      // `-c` is fail closed: its command may read its input again.
      if (/^-[a-zA-Z]*[sci][a-zA-Z]*$/.test(word)) return true;
      if (SHELL_VALUE_OPTION.test(word)) {
        if (STDIN_PATH.test(args[k + 1] ?? "")) return true;
        k++;
        continue;
      }
      if (/^[-+]/.test(word) && word !== "-") continue;
      return !SCRIPT_OPERAND.test(word);
    }
    return true;
  }
  for (let k = 0; k < args.length; k++) {
    const word = args[k];
    if (STDIN_PATH.test(word)) return true;
    if (word === "-m" && /^python/.test(name)) return false;
    if (codeOption(name, word)) {
      const code = args[k + 1];
      return code === undefined || code === "-" || dynamic(code);
    }
    // `-ne'…'`, `-e'…'`: the code attached to its option.
    const attached = /^(-[a-zA-Z]*[eEc])(.+)$/.exec(word);
    if (attached && codeOption(name, attached[1])) return dynamic(attached[2]);
    if (VALUE_OPTION.test(word)) {
      if (STDIN_PATH.test(args[k + 1] ?? "")) return true;
      k++;
      continue;
    }
    if (/^--?[\w-]+=/.test(word)) {
      if (STDIN_PATH.test(word.slice(word.indexOf("=") + 1))) return true;
      continue;
    }
    if (word.startsWith("-")) continue;
    if (SCRIPT_OPERAND.test(word)) return false;
  }
  return true;
}

/**
 * True when the pipeline that starts at `segs[i]` ends in a shell or an
 * interpreter reading it as code. `dynamic(k, code)`: whether the inline
 * code of segment `k` runs text it is handed.
 */
function pipedIntoCode(segs, i, dynamic = () => true) {
  for (let k = i; k < segs.length && piped(segs[k]); k++) {
    const next = segs[k + 1];
    if (!next) return false;
    const list = words(next.text);
    const [name, ci] = program(list);
    if (name !== undefined && runsCode(name)) return readsProgram(name, list, ci, (code) => dynamic(k + 1, code));
    // `source /dev/stdin`, `. /dev/stdin`: the input is sourced.
    if (name === "source" || list[ci] === ".") return list.slice(ci + 1).some((word) => STDIN_PATH.test(word)) || list[ci + 1] === undefined;
  }
  return false;
}

// A decoder whose output reaches a shell or an interpreter runs code nobody
// can read in the command (`echo aWQ= | base64 -d | sh`). claude-guard
// refuses it; here it is asked about, and refused under strict (DIVERT.md).
const DECODE_REASON = "this runs code that is only readable once decoded";
const DECODERS = new Set([
  "base64", "base32", "basenc", "openssl", "xxd", "uudecode",
  "gunzip", "zcat", "gzcat", "bzcat", "xzcat", "lzcat", "zstdcat", "lz4cat", "unxz", "unlzma", "bunzip2", "unzstd", "uncompress",
  "gzip", "bzip2", "xz", "lzma", "zstd", "lz4", "brotli", "unzip", "tar",
]);
// Compressors that only decompress with an option (`gzip -dc`, `xz -d`).
const DECOMPRESS_FLAG = new Set(["gzip", "bzip2", "xz", "lzma", "zstd", "lz4", "brotli"]);
function decodes(name, list, ci) {
  if (!DECODERS.has(name)) return false;
  const args = list.slice(ci + 1);
  if (name === "base64" || name === "base32" || name === "basenc") {
    return args.some((word) => /^(?:-[a-zA-Z]*[dD][a-zA-Z]*|--decode)$/.test(word));
  }
  if (name === "openssl") return args.includes("-d");
  if (name === "xxd") return args.some((word) => /^-[a-zA-Z]*r/.test(word));
  if (DECOMPRESS_FLAG.has(name)) return args.some((word) => /^(?:-[a-zA-Z0-9]*d[a-zA-Z0-9]*|--decompress|--uncompress)$/.test(word));
  // `unzip -p` and `tar -xO` write an archive member to their output.
  if (name === "unzip") return args.some((word) => /^-[a-zA-Z]*[pc][a-zA-Z]*$/.test(word));
  if (name === "tar") {
    return args.some((word) => word === "--to-stdout" || /^-?[a-zA-Z]*O[a-zA-Z]*$/.test(word) && !word.startsWith("--"));
  }
  return true;
}

// `bash <(curl …)`, `sh -c "$(curl …)"`, `source <(wget -qO- …)`.
const SUBSTITUTED_DOWNLOAD =
  /(?:^|[\s;&|(])(?:(?:[\w.-]*\/)*(?:r?bash|sh|zsh|dash|ksh|fish|source|eval|python[0-9.]*|node|perl|ruby)|\.)\s[^\n;&|]*(?:<\(|\$\(|`)\s*(?:[\w.-]*\/)*(?:curl|wget)\s/;
// The same with a decoder: `bash <(base64 -d p)`, `eval "$(… | base64 -d)"`.
const CODE_TAKES_SUBSTITUTION =
  /(?:^|[\s;&|(])(?:(?:[\w.-]*\/)*(?:busybox\s+|toybox\s+)?(?:r?bash|sh|zsh|dash|ksh|mksh|ash|fish|source|eval|python[0-9.]*|node|nodejs|perl|ruby|php|bun|deno)|\.)\s[^\n;&]*?(?:<\(|\$\(|`)/g;

// Bounds on what substitutedBodies reads: past them the call is not readable
// in bounded time and counts as decoding (fail closed).
const MAX_BODIES = 16;
const MAX_BODY_TEXT = 64 * 1024;

/**
 * The text of each substitution a code runner takes (`sh -c "$(…)"`, `bash
 * <(…)`), or undefined past MAX_BODIES or MAX_BODY_TEXT.
 */
function substitutedBodies(text) {
  const bodies = [];
  let total = 0;
  for (const match of text.matchAll(CODE_TAKES_SUBSTITUTION)) {
    if (bodies.length >= MAX_BODIES) return undefined;
    const open = match[0].endsWith("`") ? "`" : "(";
    let depth = 1;
    let i = match.index + match[0].length;
    const from = i;
    for (; i < text.length && depth > 0; i++) {
      if (open === "`") {
        if (text[i] === "`") depth = 0;
      } else if (text[i] === "(") depth++;
      else if (text[i] === ")") depth--;
    }
    const body = text.slice(from, depth === 0 ? i - 1 : i);
    total += body.length;
    if (total > MAX_BODY_TEXT) return undefined;
    bodies.push(body);
  }
  return bodies;
}

/** True when a substitution a code runner takes decodes something. */
function substitutedDecode(text) {
  const bodies = substitutedBodies(text);
  if (bodies === undefined) return true;
  return bodies.some((body) =>
    segments(body).some((segment) => {
      const list = words(segment.text);
      const [name, ci] = program(list);
      return name !== undefined && decodes(name, list, ci);
    }),
  );
}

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
  // Cloud storage: a copy verb to a bucket (`aws s3 cp dist/ s3://b/`,
  // `gsutil rsync`, `s3cmd put`, `az storage blob upload`). Listing or
  // reading a bucket (`aws s3 ls`, `gsutil cat`) uploads nothing.
  if (name === "az") {
    return ops[0] === "storage" && ops.some((op) => /^(?:upload|upload-batch|sync)$/.test(op))
      ? "az storage uploads local files to cloud storage"
      : undefined;
  }
  if (!ops.some((op) => CLOUD_COPY.test(op))) return undefined;
  return /^(?:s3|gs|az|https?):\/\//.test(last) ? `${name} copies local files to cloud storage` : undefined;
}
const CLOUD_COPY = /^(?:cp|mv|sync|rsync|put|copy|upload|put-object|upload-part|sync-dir)$/;

const MAX_DEPTH = 3;

const decodeArgChars = (text) =>
  text.replace(/[\uE100-\uE17F]/g, (c) => String.fromCharCode(c.charCodeAt(0) - 0xe100));

function collectQuestions(command, opts, depth, nest, out, seen) {
  const add = (hit) => {
    if (!hit) return;
    const key = `${hit.rule}\0${hit.reason}`;
    if (seen.has(key)) return;
    seen.add(key);
    out.push(hit);
  };
  if (depth < MAX_DEPTH) {
    for (const payload of freshForms(nestedCommands(command), depth + 1, nest) ?? []) {
      collectQuestions(payload, opts, depth + 1, nest, out, seen);
    }
  }
  const literal = literalForm(command);
  if (SUBSTITUTED_DOWNLOAD.test(literal)) add(found("pipe-to-shell", PIPE_REASON, "deny"));
  if (substitutedDecode(literal)) add(found("decode-exec", DECODE_REASON, "deny"));
  // Inline code that runs text: what is piped into it counts as code.
  const argForm = argumentForm(command);
  const segs = segments(argForm);
  // The literal form drops a quoted phrase (inline code with a blank): then
  // the whole command is read, URLs left out (`…/system/status` is a path).
  let unlinked;
  const withoutUrls = () =>
    (unlinked ??= command
      .split(/(\s+)/)
      .map((word) => (word.includes("://") ? " " : word))
      .join(""));
  const dynamic = (_k, code) => DYNAMIC_CODE.test(code.includes("\x02") ? withoutUrls() : code);
  for (const [i, segment] of segs.entries()) {
    const list = words(segment.text);
    const [name, ci] = program(list);
    if (name === undefined) {
      add(projectPiVerdict(list, ci));
      continue;
    }
    if (opts.uploads) {
      const upload = uploadReason(segs, i);
      if (upload) {
        add({
          rule: "strict/upload",
          reason: `${upload} (the strict policy refuses uploads of local data; ask the user to run it themselves)`,
          strict: "deny",
          refuse: true,
        });
      }
    }
    if (DOWNLOADERS.has(name) && pipedIntoCode(segs, i, dynamic)) add(found("pipe-to-shell", PIPE_REASON, "deny"));
    if (decodes(name, list, ci) && pipedIntoCode(segs, i, dynamic)) add(found("decode-exec", DECODE_REASON, "deny"));
    if (name === "git") add(gitVerdict(list));
    add(projectPiVerdict(list, ci));
  }
  // Names written after a `cd` are that directory's (`cd .pi && echo x >
  // extensions/x.ts`). The raw text keeps the quote boundaries a sed script
  // writes; argumentForm keeps quoted paths as one operand.
  add(sedScriptVerdict(command));
  for (const part of cdParts(argForm) ?? []) {
    if (part.dir === undefined) continue;
    const dir = decodeArgChars(part.dir);
    for (const segment of segments(part.text)) {
      const list = words(segment.text);
      const [name, ci] = program(list);
      if (name !== undefined) add(projectPiVerdict(list, ci, dir));
    }
  }
  for (const part of cdParts(command) ?? []) {
    if (part.dir === undefined) continue;
    add(sedScriptVerdict(part.text, part.dir));
  }
}

/**
 * Every question a shell command raises, in discovery order, deduplicated by
 * rule and reason: `{ rule, reason, strict }` (`strict` is what the strict
 * policy does with it: "ask" or "deny"; `refuse` marks a refusal in the mode
 * that asked for it).
 * @param {string} command
 * @param {{ uploads?: boolean }} [opts] `uploads`: refuse uploads of local data
 */
export function shellQuestions(command, opts = {}) {
  const out = [];
  collectQuestions(command, opts, 0, newNest(), out, new Set());
  return out;
}

/**
 * The first question a shell command raises (see `shellQuestions`), or
 * undefined.
 * @param {string} command
 * @param {{ uploads?: boolean }} [opts] `uploads`: refuse uploads of local data
 */
export function shellQuestion(command, opts = {}) {
  return shellQuestions(command, opts)[0];
}
