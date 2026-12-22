// pi-dockerized security guard — built-in backstops.
//
// Regex deny-lists that stay active in every policy mode (including "off"):
// secret paths, destructive commands, Git host-execution vectors and Pi
// self-management. They back up the vendored pattern sets, which are
// replaceable data. Plus two parsers a regex cannot express (`git config`
// writes, globs aimed at secret names). Pure, no I/O (site.mjs reads the
// optional site.json once, at load).

import { SITE } from "./site.mjs";
import { lexCommand } from "./lex.mjs";
import { commandWrites, expandBraces } from "./shell.mjs";
import {
  CODE_EXTENSIONS,
  DEFERRED_RUNNERS,
  DOTENV_TAIL,
  DOTENV_TEMPLATES,
  ENV_FILE_NAME,
  SAFE_KEY_WORDS,
  SHELL_NAMES,
  baseName,
  commandIndex,
  envFileWord,
  gitSubcommand,
  grepPatternIndex,
  piped,
  secretFileKind,
  sedScriptExec,
  sedScriptReads,
  sedWriteFiles,
  segments,
  splitCommands,
  words,
  writtenTargets,
} from "./words.mjs";

// Secret file names/paths referenced from a shell command (any tool).
// `credentials` and key-like names are ordinary words too (`grep -rn
// credentials src/`): secretNameLeak judges them by position. A project's own
// `.npmrc` is configuration; the home's is refused by npmrcOutsideProject.
export const SECRET_PATH_RE =
  /(^|[\/\s'"=:(<>@,])[\w.-]*auth\.json([\s'"\/):;,@<>]|$)|(^|[\/\s'"=:(<>@,])trust\.json([\s'"\/):;,@<>]|$)|(^|[\/\s'"=:(<>@,])\.mcp-auth([\/\s'"=:;,@<>]|$)|(^|[\/\s'"=:(<>@,])\.gitconfig([\s'"\/):;,@<>]|$)|(^|[\/\s'"=:(<>@,])\.composio([\/\s'"=:;,@<>]|$)|(^|[\/\s'"=:(<>@,])\.ssh(?:\.(?:bak|backup|copy|disabled|old|orig|save|tmp))?(?!\/(?:[^\s'"\/):;]*\.pub|known_hosts2?|authorized_keys2?|allowed_signers)(?![\w.-]))([\/\s'"):;,@<>]|$)|(^|[\/\s'"=:(<>@,])\.(?:git-credentials|netrc|aws|kube|gcp)(?:\.(?:bak|backup|copy|disabled|old|orig|save|tmp))?([\s'"\/):;,@<>]|$)|(^|[\/\s'"=:(<>@,])\.pypirc(?:\.(?:bak|backup|copy|disabled|old|orig|save|tmp))?(?=[\s'"\/):;,@<>]|$)|(^|[\/\s'"=:(<>@,])\.m2\/settings\.xml(?:\.(?:bak|backup|copy|disabled|old|orig|save|tmp))?([\s'"\/):;,@<>]|$)|(^|[\/\s'"=:(<>@,])\.gradle\/(?:gradle\.properties|init(?:\.d\/[^\/\s'"):;,]+)?\.gradle)(?:\.(?:bak|backup|copy|disabled|old|orig|save|tmp))?([\s'"\/):;,@<>]|$)|(^|[\/\s'"=:(<>@,])\.nuget\/(?:[^\/\s'"=:;,()]+\/)*nuget\.config(?:\.(?:bak|backup|copy|disabled|old|orig|save|tmp))?([\s'"\/):;,@<>]|$)|(^|[\/\s'"=:(<>@,])\.docker\/config\.json(?:\.(?:bak|backup|copy|disabled|old|orig|save|tmp))?([\s'"):;,@<>]|$)|(^|[\/\s'"=:(<>@,])id_(rsa|dsa|ecdsa|ed25519|ed25519_sk|ecdsa_sk|eddsa)([\s'"\/):;,@<>]|$)|(^|[\/\s'"=:(<>@,])\.(?:config\/(?:gh|gcloud|google-chrome[\w-]*|chromium|BraveSoftware|microsoft-edge[\w-]*|vivaldi|opera|pi-guard|claude-guard|rpiv-web-tools)|local\/share\/keyrings|local\/state\/(?:pi|claude)-guard|password-store|mozilla|librewolf|waterfox|thunderbird|keychain)([\/\s'"):;,@<>]|$)|(^|[\/\s'"=:(<>@,])\.gnupg(?:\.(?:bak|backup|copy|disabled|old|orig|save|tmp))?(?!\/public-keys\.d(?![\w.-]))([\/\s'"):;,@<>]|$)|\.var\/app\/[^\s'"\/]+\/config\/(?:google-chrome[\w-]*|chromium|BraveSoftware|microsoft-edge[\w-]*|vivaldi|opera)([\/\s'"):;,@<>]|$)|(^|[\/\s'"=:(<>@,])\.claude(?:\.json|\/\.credentials\.json)([\s'"):;,@<>]|$)|(^|[\/\s'"=:(<>@,])\.(?:(?:bash|zsh|python|psql|mysql|sqlite|node_repl)_history|pgpass|my\.cnf|vault-token)([\s'"):;,@<>]|$)|(^|[\/\s'"=:(<>@,])fish_history([\s'"):;,@<>]|$)|[\w.-]\.(?:p12|pfx|jks|keystore)([\s'"):;,@<>]|$)/i;

const LEAK_VERB =
  "cat|tac|less|more|head|tail|grep|egrep|fgrep|rg|sed|awk|cut|strings|xxd|od|" +
  "hexdump|base64|base32|cp|mv|install|scp|rsync|tar|zip|gzip|bzip2|xz|curl|wget|" +
  "nc|ncat|socat|telnet|python[0-9.]*|node|deno|bun|perl|ruby|php|" +
  "sort|nl|rev|tr|split|comm|join|paste|pr|fmt|expand|unexpand|fold|csplit|" +
  "diff|cmp|xargs|dd|bat|batcat|zcat|zless|zmore|uniq|iconv|column|jq|yq|gojq|" +
  "vi|vim|nvim|view|ex|ed|emacs|nano";

// The subset that prints or copies a file whole (a bare `*key` word after
// `grep` is a search term far more often than a file).
const READ_VERB =
  "cat|tac|less|more|head|tail|cp|mv|install|scp|rsync|tar|zip|gzip|bzip2|xz|" +
  "base64|base32|xxd|od|hexdump|strings|dd|python[0-9.]*|node|deno|bun|perl|ruby|php|" +
  "bat|batcat|zcat|zless|zmore|vi|vim|nvim|view|ex|ed|emacs|nano";

// A dotenv file by any name (`.env`, `.env.local`, `x/.env.production`), but
// not its templates (`.env.example`, `.env.sample`, ...) nor direnv's `.envrc`.
export const DENY_SECRET_PATH = [
  // After a dash only when the name is no source or documentation file
  // (`docs/how-to-.env.md`, `notes-about-.env-files.md` are prose about it).
  new RegExp(
    `(^|[\\s'"=:(/@,<>]|-(?!\\.env[\\w.-]*\\.(?:${CODE_EXTENSIONS})(?![\\w.-])))\\.env${DOTENV_TAIL}`,
    "i",
  ),
];
/**
 * True when a shell word names a dotenv file: `.env` and its variants
 * wherever the word holds them, the `*.env` spelling (`prod.env`) when the
 * word is that path (words.mjs, envFileWord).
 */
export const isDotenv = (word) => DENY_SECRET_PATH[0].test(word) || envFileWord(word);
const FILE_URL_DOTENV = new RegExp(
  `file:\\/\\/[^\\s'"|;&<>]*\\.env${DOTENV_TAIL}(?=[\\s'"|;&<>?#]|$)`,
  "i",
);

// The home's `.npmrc` (registry tokens), reached through `~`, `$HOME`, an
// absolute path or a parent directory; and any `.npmrc` once the command
// leaves the project (`cd ~ && cat .npmrc`). A relative one is the project's.
const CD_AWAY_RE = /(?:^|[;&|(`\n{]\s*)(?:cd|pushd)(?:\s+['"]?(?:~|\$|\/|\.\.|-)|\s*(?:[;&|\n)]|$))/;
const NPMRC_WORD_RE = /(?:^|[\s'"=:(<>@,])((?:[^\s'"<>|;&(){},]*?\/)?\.npmrc)(?=[\s'"\/):;,|&<>]|$)/g;
const normalizeAbsolute = (path) => {
  const parts = [];
  for (const part of path.split("/")) {
    if (part === "" || part === ".") continue;
    if (part === "..") {
      if (parts.length > 0) parts.pop();
      continue;
    }
    parts.push(part);
  }
  return "/" + parts.join("/");
};
const underCwd = (path, cwd) => {
  if (typeof cwd !== "string" || !cwd.startsWith("/")) return false;
  const normalized = normalizeAbsolute(path);
  const base = normalizeAbsolute(cwd);
  return normalized === base || normalized.startsWith(base === "/" ? "/" : `${base}/`);
};
// `${HOME%/}`, `${HOME:-…}`, `${PWD}` name the same home/working directory as
// their bare spellings.
const normalizeNpmrcCommand = (command) =>
  command.replace(/\$\{(HOME|PWD)[^}]*\}/g, (_, name) => `$${name}`);
// The local path of a `file://` URL (`file:///x`, `file://localhost/x`); an
// authority naming another host is not local (fail closed: undefined).
const fileUrlLocalPath = (path) => {
  const rest = path.slice("file://".length);
  const slash = rest.indexOf("/");
  const authority = slash < 0 ? rest : rest.slice(0, slash);
  if (authority !== "" && !/^localhost$/i.test(authority)) return undefined;
  const local = slash < 0 ? "/" : rest.slice(slash);
  try {
    return decodeURIComponent(local);
  } catch {
    return local;
  }
};
/** True when a (de-obfuscated) command names an `.npmrc` outside the project. */
export const npmrcOutsideProject = (command, cwd) => {
  const cdAway = CD_AWAY_RE.test(command);
  for (const match of normalizeNpmrcCommand(command).matchAll(NPMRC_WORD_RE)) {
    let path = match[1];
    if (/^file:\/\//i.test(path)) {
      path = fileUrlLocalPath(path);
      if (path === undefined) return true;
    }
    if (/(?:^|\/)\.\.(?:\/|$)/.test(path)) return true;
    if (path.startsWith("$PWD/") || path.startsWith("${PWD}/")) continue;
    if (path.startsWith("~") || /^\$(?:HOME|\{HOME\})/.test(path)) return true;
    if (path.startsWith("/")) {
      if (cwd === undefined || !underCwd(path, cwd)) return true;
      continue;
    }
    if (cdAway) return true;
  }
  return false;
};

// The lookbehind anchors each name scan to a token start: unanchored, the
// `[\w.-]*` is retried at every offset and long tokens make it quadratic.
const KEY_FILE =
  "(?<![\\w.-])(?:[\\w.-]*(?:_key|-key|_priv)|id_(?:rsa|dsa|ecdsa|ed25519|eddsa))(?![A-Za-z0-9])(?!\\.pub\\b)";
// SAFE_KEY_WORDS (words.mjs): `cat monkey.py` and reading `hotkey` must pass.
const BARE_KEY = `(?<![\\w.-])(?!(?:${SAFE_KEY_WORDS})(?![A-Za-z0-9]))(?:[\\w.-]*key)(?![A-Za-z0-9])(?!\\.pub\\b)`;
// Each part somewhere later in the same command segment, in any order. One
// lookahead per part keeps the scan linear; chained `[^\n|;&]*a[^\n|;&]*b`
// is cubic on a long line of repeated flags.
const allOf = (...parts) => parts.map((part) => `(?=[^\\n|;&]*${part})`).join("");

// Start of a simple command, past common wrappers and assignments.
const COMMAND_START =
  "(?:^|[;|&(`\\n{]\\s*)\\s*(?:(?:env|exec|nohup|time|command|xargs|(?:ba|z|da)?sh\\s+-c|[A-Za-z_]\\w*=\\S*)\\s+)*";

// Commands that write, link or edit a file they name (the `.git` backstops).
// `link`/`ln` (hard links) alias a git file so a project path writes it.
const GIT_WRITE_VERB =
  "cp|mv|tee|ln|link|install|chmod|chown|sed|perl|truncate|dd|touch|rm|mkdir|rmdir|" +
  "patch|unzip|rsync|sponge|vi|vim|nvim|ex|ed|tar";

// Wrappers that run their argument as a command (`command env`, `nohup env`).
const ENV_WRAPPERS =
  "(?:(?:command|exec|nohup|builtin|time|setsid|busybox|nice(?:\\s+-n)?(?:\\s+-?\\d+)?|timeout(?:\\s+-\\S+)*\\s+\\S+|stdbuf(?:\\s+-\\S+)*)\\s+)*";

// A nested Pi: `pi`, `npx @earendil-works/pi-coding-agent`, past wrappers and
// assignments, or its CLI run by a runtime.
const PI_RUN =
  `(?:${COMMAND_START}${ENV_WRAPPERS}(?:(?:npx|bunx|pnpx)\\s+(?:-\\S+\\s+)*)?(?:[\\w.@-]*\\/)*(?:pi|pi-coding-agent)(?=[\\s;&|)]|$)` +
  `|\\b(?:node|nodejs|bun|deno)\\b[^\\n;|&]*pi-coding-agent\\/)`;
// One of the guard's variables set: `NAME=`, `NAME+=`, `printf -v NAME`,
// `read NAME`, `export NAME`, `declare NAME`.
const PI_GUARD_VARIABLE =
  `(?:\\bPI_(?:DOCKERIZED|GUARD)\\w*\\s*\\+?=|\\b(?:printf\\s+-v|read(?:\\s+-\\S+)*|export(?:\\s+-\\S+)*|declare(?:\\s+-\\S+)*|typeset(?:\\s+-\\S+)*|local)\\s+PI_(?:DOCKERIZED|GUARD)\\w*\\b)`;
// git's environment variables set without `=`, by a name assignment.
const GIT_VARIABLE_NAME = "GIT_(?:TEMPLATE_DIR|DIR|WORK_TREE|COMMON_DIR|CONFIG_\\w+|CONFIG)";
const GIT_VARIABLE =
  `(?:\\b${GIT_VARIABLE_NAME}\\s*\\+?=|\\b(?:printf\\s+-v|read(?:\\s+-\\S+)*|export(?:\\s+-\\S+)*|declare(?:\\s+-\\S+)*|typeset(?:\\s+-\\S+)*|local)\\s+${GIT_VARIABLE_NAME}\\b)`;
// Config keys that make git run a program (or copy hooks) on the host.
const UNSAFE_GIT_CONFIG_KEY =
  "(?:core\\.(?:hookspath|fsmonitor|sshcommand|editor|pager|askpass)|credential\\.helper|gpg\\.(?:ssh\\.)?program|include(?:if)?\\.|diff\\.external|filter\\.[^\\s=]*\\.(?:clean|smudge|process)|init\\.templatedir)";

// Files the host runs later (shell start-up, autostart, user units, SSH
// logins) and the PATH directory in front of the system: writing them turns
// one session into code that runs outside the sandbox, at the next login.
const PERSIST_TARGET =
  "(?:\\.(?:bashrc|bash_profile|bash_login|bash_logout|profile|zshrc|zshenv|zprofile|zlogin|zlogout|xprofile|xinitrc|xsessionrc|pam_environment)(?![\\w.-])" +
  "|\\.config\\/(?:autostart|systemd\\/user|environment\\.d|fish\\/config\\.fish|plasma-workspace\\/(?:env|shutdown)|git\\/(?:config|hooks|attributes))(?![\\w.-])" +
  // The drop-in directories a start-up file sources (Fedora's ~/.bashrc.d).
  "|\\.(?:bashrc|zshrc|bash_profile|profile|zshenv)\\.d(?:\\/|(?![\\w.-]))|\\.ssh\\/rc(?![\\w.-])" +
  "|\\.local\\/share\\/(?:systemd\\/user|applications)(?![\\w.-])|\\.local\\/bin\\/|\\.ssh\\/authorized_keys2?(?![\\w.-])" +
  "|(?:~|\\$HOME|\\$\\{HOME\\})\\/(?:go\\/)?bin\\/|\\.(?:cargo|bun|deno|volta|pyenv|nvm|golang)\\/(?:[\\w.-]+\\/)*bin\\/)";

/**
 * True when a path (as written, `~` allowed) is a start-up file, an
 * autostart entry, a user bin directory or an installed guard: what a tool
 * that may write it would turn into code run outside the session.
 */
let persistencePathRe;
export function persistencePath(path) {
  persistencePathRe ??= new RegExp(`(?:^|\\/)${PERSIST_TARGET}|${GUARD_TARGET}|(?:^|\\/)\\.local\\/bin\\/`, "i");
  let p = path.replace(/^(?:\$HOME|\$\{HOME\})(?=\/|$)/, "~");
  for (const home of [...AGENT_HOMES].sort((a, b) => b.length - a.length)) {
    if (p === home) {
      p = "~";
      break;
    }
    if (p.startsWith(`${home}/`)) {
      p = `~${p.slice(home.length)}`;
      break;
    }
  }
  if (!p.startsWith("~")) p = p.replace(/^(?:\/var)?\/home\/[^\/]+(?=\/|$)/, "~");
  if (p.startsWith("~/")) {
    const stack = [];
    for (const part of p.slice(2).split("/")) {
      if (part === "" || part === ".") continue;
      if (part === "..") {
        if (stack.length > 0) stack.pop();
        continue;
      }
      stack.push(part);
    }
    p = `~/${stack.join("/")}`;
  }
  return persistencePathRe.test(p.endsWith("/") ? p : `${p}/`);
}

// The installed guards (this one and claude-guard, which share a toolbox) and
// their records: a shell write to them would change what judges the next
// session. Root-owned in a system install; the user-mode manifest and the
// support files live in ~/.local/share/pi-guard.
const GUARD_TARGET =
  "(?:\\/opt\\/(?:pi|claude)-guard|\\/etc\\/claude-code|\\.local\\/share\\/(?:pi-guard|claude)|\\.local\\/state\\/(?:pi|claude)-guard|\\.config\\/pi-guard|\\.cache\\/pi-guard)(?:\\/|(?![\\w.-]))";

// Calls of another language that write, copy, move or link a file.
const CODE_WRITE_API =
  /(?:write_text|write_bytes|writeFileSync|writeFile|appendFileSync|appendFile|createWriteStream|copyFileSync|copyFile|copyfile|copy2|renameSync|symlinkSync|linkSync|os\s*\.\s*(?:rename|replace|symlink|link)|shutil\s*\.\s*(?:copy|move)|File\s*\.\s*(?:write|open)|IO\s*\.\s*write)\s*\(|\bopen\s*\([^)]*,\s*['"][wax+]/;

// A volume source that hands a container the home (any spelling), one of its
// credential stores, the host's root or the session's runtime directory.
const CONTAINER_HOME = "(?:~|\\$HOME|\\$\\{HOME\\}|\\/(?:var\\/)?home\\/[^\\/:,\\s'\"]+|\\/root)";
const CONTAINER_CREDENTIAL =
  "\\.(?:ssh|aws|gnupg|kube|docker|azure|oci|password-store|mozilla|mcp-auth|pi|claude|local\\/share\\/keyrings|" +
  "config\\/(?:gh|gcloud|pi-guard|claude-guard|op|doppler))(?:\\/[^:,\\s'\"]*)?" +
  "|\\.(?:netrc|git-credentials|npmrc|pypirc|pgpass|claude\\.json|config)\\/?";
// Also what the host runs at the next login (`-v ~/.bashrc:/root/.bashrc`,
// `-v ~/.config/autostart:/a`: the container would write it), and the
// host's root (`-v /:/host`).
const CONTAINER_SOURCE =
  `(?:${CONTAINER_HOME}\\/?(?:${CONTAINER_CREDENTIAL}|${PERSIST_TARGET}[^:,\\s'"]*|\\.(?:local|config)\\/?)?|\\/(?=['"]?:)|\\/run\\/(?:host|user)(?:\\/[^:,\\s'"]*)?|\\/etc\\/(?:shadow|gshadow|sudoers|ssh)(?:\\/[^:,\\s'"]*)?)`;

// One credential printed by another language's code, the variable named like
// one: `print(os.environ["GITHUB_TOKEN"])`, `console.log(process.env.NPM_TOKEN)`,
// `puts ENV["X_TOKEN"]`, also inside an f-string, a template literal or an
// interpolation. Using it (`headers={"Authorization": os.environ["X_TOKEN"]}`),
// testing it (`print(bool(os.environ.get("X_TOKEN")))`) and other names
// (`os.environ["API_URL"]`) stay code.
const CRED_NAME =
  "(?:[A-Z][A-Z0-9]*_)*(?:API_?KEY|(?:ACCESS|SECRET|PRIVATE|AUTH|SIGNING|ENCRYPTION|MASTER|LICENSE)_KEY|TOKEN|SECRET|PASSWORD|PASSWD|PAT|CREDENTIALS?)";
const CRQ = "[\"'`]";
const CREDENTIAL_CODE_PRINTS = [
  `(?:^|[^\\w.])(?:print|sys\\s*\\.\\s*stdout\\s*\\.\\s*write)\\s*\\((?:[^()]*[,{+%]\\s*)?(?:os\\s*\\.\\s*)?(?:environ\\s*(?:\\[|\\.\\s*get\\s*\\()|getenv\\s*\\()\\s*${CRQ}${CRED_NAME}${CRQ}`,
  `(?:console\\s*\\.\\s*(?:log|error|info|warn|debug|dir|table|trace)|process\\s*\\.\\s*std(?:out|err)\\s*\\.\\s*write)\\s*\\((?:[^()]*[,{+]\\s*)?(?:process|Bun|import\\s*\\.\\s*meta)\\s*\\.\\s*env\\s*(?:\\.\\s*${CRED_NAME}(?![\\w])|\\[\\s*${CRQ}${CRED_NAME}${CRQ})`,
  `console\\s*\\.\\s*(?:log|error|info|warn|debug)\\s*\\((?:[^()]*[,{+]\\s*)?Deno\\s*\\.\\s*env\\s*\\.\\s*get\\s*\\(\\s*${CRQ}${CRED_NAME}${CRQ}`,
  `(?:^|[^\\w.])node\\b[^|;&]*\\s-(?:p|pe|-print)(?:\\s[^|;&]*)?process\\s*\\.\\s*env\\s*(?:\\.\\s*${CRED_NAME}(?![\\w])|\\[\\s*${CRQ}${CRED_NAME}${CRQ})`,
  `(?:^|[^\\w.])(?:puts|print|p|pp|warn)[\\s(]+(?:[^()]*[,{+]\\s*)?ENV\\s*(?:\\[|\\.\\s*fetch\\s*\\()\\s*${CRQ}${CRED_NAME}${CRQ}`,
  `(?:^|[^\\w.])(?:print|say|printf|warn)\\s[^;]*\\$ENV\\s*\\{\\s*["']?${CRED_NAME}["']?\\s*\\}`,
  `(?:^|[^\\w.])(?:echo|print|printf|var_dump|print_r)[\\s(][^;]*(?:getenv\\s*\\(\\s*${CRQ}${CRED_NAME}${CRQ}|\\$_(?:ENV|SERVER)\\s*\\[\\s*${CRQ}${CRED_NAME}${CRQ})`,
  `(?:^|[^\\w.])print[^;}]*ENVIRON\\s*\\[\\s*"${CRED_NAME}"`,
  // jq reads the environment too: `jq -n 'env.GITHUB_TOKEN'`, `$ENV.X_TOKEN`,
  // `$ENV["X_TOKEN"]`.
  `(?:^|[^\\w.])jq\\b[^|;&]*(?:\\benv|\\$ENV)\\s*(?:\\.\\s*${CRED_NAME}(?![\\w])|\\[\\s*"${CRED_NAME}"\\s*\\])`,
  // A here-string of a credential to a program that prints it (`cat <<<
  // "$GITHUB_TOKEN"`); handed to a login (`--password-stdin <<<`) it is used.
  `(?:^|[\\s;|&(])(?:cat|tee|head|tail|less|more|xxd|od|hexdump|base64|base32|rev|tac|nl|strings|fold)\\b[^|;&]*<<<\\s*["']?\\$\\{?${CRED_NAME}\\b`,
].map((source) => new RegExp(source));

// The settings directories of the Pi packages (rpiv-*, ponytail) and of qmd.
const EXT_CONFIG = "\\.config\\/(?:rpiv-[\\w-]+|ponytail|qmd)(?:\\/|(?![\\w.-]))";

const KEY_TOKEN = `(?:\\.pem\\b(?!\\.pub\\b)|\\.key\\b(?!\\.pub\\b)|${KEY_FILE}|${BARE_KEY})`;

// DENY_BASH rules about running a program (`su`, `env`, `journalctl`, `pi
// install`): only a command the shell actually starts counts, so they are
// tested on literalForm (shell.mjs), where quoted phrases (`grep -E
// '(su|doas)'`, `-m "a; su b"`) and quoted here-doc bodies are gone, unless
// the command reparses text as code (REPARSER), when every form is tested.
// Rules that need only a name (secret paths, the agent dir, `.git`, mounts,
// key files) are never tagged: quoting cannot make a named path harmless.
// Each rule has two forms. The one in DENY_BASH is tested on every form of a
// command that reparses text; the other on the literal form of one that does
// not, and is the same regex unless the rule names a program (`program`).
export const VERB_RULES = new Map();
const verb = (re) => (VERB_RULES.set(re, re), re);

// Start of a simple command for the program rules: COMMAND_START plus the
// shell keywords a command follows (`if x; then y`), a `case` arm, the
// options of `env`/`xargs` and what `find -exec` runs. `command -v name`
// only asks whether a program exists.
// `coproc cmd` and `exec -a NAME cmd` start `cmd` too.
const PROGRAM_START =
  "(?:^|[;|&(`\\n{)]\\s*|\\s-(?:exec|execdir|ok|okdir)\\s)\\s*(?:(?:(?:env|xargs|time)(?:\\s+-\\S+)*|exec(?:\\s+-[cl]+|\\s+-a\\s+\\S+)*|command(?:\\s+-p)?|nohup|coproc|if|then|else|elif|do|while|until|!|(?:ba|z|da)?sh\\s+-c|[A-Za-z_]\\w*=\\S*)\\s+)*";

// A rule about running one of `names` (a regex alternation). Where nothing
// reparses text, only a command the shell starts counts: `grep -rn shutdown
// src/`, `cat src/shutdown.ts` and `--grep=nsenter` name a word. Where
// something does (`ssh host '…'`, `watch`, `python -c`), the program's name
// as a word of its own counts in any form: not a flag (`--shutdown-timeout`),
// a file (`shutdown.ts`) or a function call (`shutdown()`).
const program = (names) => {
  const loose = new RegExp(`(?<![\\w.\\/-])(?:[\\w.-]*\\/)*(?:${names})(?![\\w.-])(?!\\s*\\()`);
  const anchored = new RegExp(
    `${PROGRAM_START}${ENV_WRAPPERS}(?:[\\w.-]*\\/)*(?:${names})(?=[\\s;&|)\`]|$)`,
  );
  VERB_RULES.set(loose, anchored);
  return loose;
};

// DENY_BASH rules where naming the target is the danger (a secret path,
// another process's environment, the metadata service, the host's root,
// session bus, journal or the toolbox's storage). The only rules applied to
// values of an unknown tool that neither runs commands nor carries them
// (see policy.mjs, unknownToolValues): a search query or a post title that
// says `positivo; su composición` or "how to use sudo" names no target.
export const TARGET_RULES = new Set();
const target = (re) => (TARGET_RULES.add(re), re);

// Something in the command parses text again as code: a shell (`sh -c`,
// `bash <<'EOF'`, `| sh`), `eval`/`source`, remote or deferred runners
// (`ssh`, `watch`, `xargs`, `tmux`, `flock -c`, `env -S`), interpreters whose
// code is a quoted argument (`python -c`, `node -e`, `awk`, `perl`), an
// editor or database client with shell escapes, `git -c alias.x='!…'`, or a
// variable used as a command (`"$SHELL" -c`). Tested on literalForm, so a
// quoted phrase that merely names one (`grep -E '(ssh|sudo)'`) does not count.
// Two kinds. A shell reparser runs its argument as a command line (`sh -c`,
// `ssh host '…'`, `watch`, `xargs`, tracers and namespace tools that exec
// what follows). A code reparser runs another language (`python -c`, `node
// -e`, `awk`, an editor or database client): its quoted text is code, where
// `o.key` is a property and `d['api_key']` a dictionary key.
// The privilege tools are not listed: as a command they are refused outright
// (program rules below), as an argument (`grep -rn doas docs/`) they are a word.
// `trap '…' EXIT` runs its quoted argument as a command line later.
// The shell names are the shared vocabulary (words.mjs): a shell one layer
// recognises cannot be invisible to the reparser.
const SHELL_REPARSER_SHELLS = [...SHELL_NAMES].sort((a, b) => b.length - a.length).join("|");
const SHELL_REPARSER_WORDS =
  `(?:${SHELL_REPARSER_SHELLS})|eval|source|trap|watch|ssh|` +
  // `xargs` runs what follows it: a shell or interpreter named there counts
  // by its own name; a search it runs (`xargs grep -n 'id_rsa'`) reads no
  // code. Any other command after its plain flags keeps it a reparser.
  "xargs(?!(?:\\s+-[0-9A-Za-z]+)*\\s+(?:[\\w./-]*\\/)?(?:[ezf]?grep|rg|ag|ack)\\s)|" +
  "parallel|tmux|screen|script|flock|runuser|busybox|expect|" +
  "strace|ltrace|chroot|unshare|ionice|taskset|chrt|setpriv|fakeroot|bwrap|firejail";
// Interpreters whose quoted text is code only when they are handed inline
// code: `node -e`, `python -c`, `python3 - <<EOF` (a bare `-` reads stdin),
// `perl -e`, `deno eval`. `node --test test/*.mjs` and `python3 scripts/x.py`
// run files, not the quoted arguments that follow, so their `grep -E
// '^. (tests|pass|fail)'` stays a grep pattern instead of a command line.
const INLINE_CODE_REPARSERS = [
  ["python[0-9.]*", "-[A-Za-z]*c|-"],
  ["perl", "-[A-Za-z]*[eE]"],
  ["ruby", "-[A-Za-z]*e"],
  ["node|nodejs", "-[A-Za-z]*[ep]|--eval(?:=|\\s)\\S|--print(?:=|\\s)\\S"],
  ["bun", "-[A-Za-z]*e|--eval"],
  ["deno", "eval"],
  ["php", "-[A-Za-z]*r"],
  ["lua|luajit", "-[A-Za-z]*e"],
  ["Rscript|R", "-[A-Za-z]*e"],
];
// Always code: a program quoted as their argument (awk), a REPL or a tool with
// a shell escape. `irb` reads code from its terminal or stdin.
const ALWAYS_CODE_REPARSERS =
  "[gmn]?awk|irb|vim?|nvim|ex|view|emacs|gdb|sqlite3|psql|mysql|osascript";
const reparserWord = (names) =>
  `(?:^|[\\s;|&(\`{=!\\x02])(?:[\\w.-]*\\/)*(?:${names})(?=[\\s;|&)<>\\x02]|$)`;
// An interpreter with inline code: the flag must come before the next operator
// (in the same simple command) and stand as a word of its own.
// A here-document or here-string is its stdin, so its code too (`python3
// <<'EOF'`, `node <<< "…"`).
const inlineReparser = ([names, flags]) =>
  `(?:^|[\\s;|&(\`{=!\\x02])(?:[\\w.-]*\\/)*(?:${names})(?=[\\s;|&)<>\\x02])` +
  `(?=[^\\n;|&]*(?:\\s(?:${flags})(?=[\\s;|&)]|$)|<<))`;
// `. file` (POSIX `source`) in command position only: `cd .` and `grep x .`
// name the current directory.
const REPARSER_SYNTAX =
  `(?:^|[;|&(\`{\\n]|\\b(?:then|do|else|elif)\\s)\\s*\\.\\s+\\S` +
  `|\\benv\\b[^\\n|;&]*\\s(?:-S|--split-string)\\b` +
  `|\\bgit\\b[^\\n|;&]*\\s-c\\s` +
  `|${COMMAND_START}${ENV_WRAPPERS}\\$` +
  // A word holding an expansion, then `-c`/`-e` (`$SHELL -c`, `ba$X -c`). It
  // is read from word starts only, and taken whole (an atomic group through
  // a lookahead): from every `$` with backtracking, `$a$a$a…` was quadratic.
  `|(?<![^\\s;|&])(?=[^\\s;|&]*\\$\\{?[\\w@*#?$!-])(?=(?<reparserRun>[^\\s;|&]*))\\k<reparserRun>\\s+-[a-zA-Z]*[ce]\\b`;
export const SHELL_REPARSER = new RegExp(
  `${reparserWord(SHELL_REPARSER_WORDS)}|${REPARSER_SYNTAX}`,
);
// An expression language that opens the file it names: yq's `load("x")`,
// `load_str`, `load_props`, `load_xml`, `load_base64` (tested on the command
// as written: the literal form drops the quoted expression).
export const EXPRESSION_LOADER = /\byq\b[^\n]*\b(?:str)?load(?:_[a-z0-9]+)?\s*\(/;
export const REPARSER = new RegExp(
  `${reparserWord(`${SHELL_REPARSER_WORDS}|${ALWAYS_CODE_REPARSERS}`)}` +
    `|${INLINE_CODE_REPARSERS.map(inlineReparser).join("|")}|${REPARSER_SYNTAX}`,
);

// The cloud metadata service (instance credentials), by every spelling of its
// address a resolver accepts: dotted, a single decimal or hex number, octal
// and hex octets, the shortened forms (`169.254.43518`, `169.16689662`), the
// IPv4-mapped IPv6 forms and the IPv6 endpoint of EC2.
const M169 = "(?:169|0+251|0x0*a9)";
const M254 = "(?:254|0+376|0x0*fe)";
export const METADATA_RULES = [
  /169\.254\.169\.254/,
  /\b2852039166\b|\b0x[aA]9[fF][eE][aA]9[fF][eE]\b|0x[aA]9\s*\.\s*0x[fF][eE]\s*\.\s*0x[aA]9\s*\.\s*0x[fF][eE]\b|\b0251\.0376\.0251\.0376\b|::ffff:(a9fe:a9fe|169\.254\.169\.254)/i,
  /(?<![\d.])169\.254\.43518(?![\d.])|(?<![\d.])169\.16689662(?![\d.])|\bfd00:ec2::254\b|\bmetadata\.google\.internal\b/i,
  // The IPv4-mapped and -compatible IPv6 forms written out
  // (`[0:0:0:0:0:ffff:a9fe:a9fe]`, `[::0:ffff:a9fe:a9fe]`, `[::a9fe:a9fe]`).
  /(?<![\w:])(?:(?:0{1,4}:){1,6}|::(?:0{1,4}:){0,5})(?:ffff:)?(?:0*a9fe:0*a9fe|169\.254\.169\.254)(?![\w:])/i,
  // A name a wildcard DNS service resolves to it (`169-254-169-254.sslip.io`,
  // `a9fea9fe.nip.io`), the ECS task credentials endpoint and Alibaba's
  // metadata service.
  /(?<![\w-])169-254-169-254(?![\w-])|(?<![\w-])(?:0x)?a9fea9fe(?=\.[a-z])|(?<![\d.])169\.254\.170\.2(?![\d])|(?<![\d.])100\.100\.100\.200(?![\d])/i,
  // Every part in any radix inet_aton accepts, mixed (`0251.254.169.254`,
  // `169.254.0xa9fe`, `169.0xfe.0xa9fe`), in four, three, two or one parts.
  new RegExp(
    `(?<![\\w.])(?:${M169}\\.${M254}\\.${M169}\\.${M254}|${M169}\\.${M254}\\.(?:43518|0+124776|0x0*a9fe)` +
      `|${M169}\\.(?:16689662|0+77524776|0x0*fea9fe)|0+25177524776|0x0*a9fea9fe)(?![\\w]|\\.\\d)`,
    "i",
  ),
];

// Every rule of DENY_BASH belongs to a named group: the name is the rule id of
// a refusal (`backstop/persistence`), what the audit log counts by.
export const RULE_IDS = new Map();
const named = (id, ...rules) => {
  for (const rule of rules) RULE_IDS.set(rule, id);
  return rules;
};
// A rule that is only tried where a cheap, linear test finds its flag.
const gated = (gate, re) =>
  Object.assign(re, { test: (text) => gate.test(text) && RegExp.prototype.test.call(re, text) });
/** The rule id of a DENY_BASH (or TARGET_RULES) pattern. */
/**
 * The rule id of a DENY_BASH (or TARGET_RULES) pattern. A pattern no `named()`
 * group registered has no rule id: failing loudly beats recording a refusal
 * under a rule the docs do not list (`backstop/bash`).
 */
export const ruleId = (pattern) => {
  const id = RULE_IDS.get(pattern);
  if (id === undefined) throw new Error("ruleId: pattern is not in a named backstop group");
  return `backstop/${id}`;
};

// --- writes, judged by what a command writes ----------------------------------
// The GIT_WRITE_VERB rules find a writer's name anywhere before a protected
// path, so a write through a program the guard does not read (`fakeroot cp x
// .git/hooks/y`, a `$(…)`) is still refused. Where nothing parses text again,
// a segment the guard reads whole (writeExcusable) that writes no protected
// path is excused (writeRuleExcused): `sed -n 1p .git/HEAD`, `cp ~/.bashrc
// /tmp/pi/`, `tar czf /tmp/pi/g.tgz .git`. protectedWrite is the other side:
// a writer the verb list does not name (`sort -o`, `gcc -o`, `git clone`).
export const WRITE_RULES = new Map();
const writeRule = (re, isProtected) => (WRITE_RULES.set(re, isProtected), re);
// A written path with its trailing `/.` (writtenTargets: names chosen elsewhere) folded.
const folded = (path) => path.replace(/\/+\.$/, "") || path;
const EXT_CONFIG_RE = new RegExp(EXT_CONFIG, "i");
const GUARD_PATH_RE = new RegExp(GUARD_TARGET, "i");
const gitMetadataPath = (path) => /(?:^|\/)\.git(?:\/|$)/i.test(folded(path));
const gitmodulesPath = (path) => /\.gitmodules\b/i.test(path);
const extConfigPath = (path) => EXT_CONFIG_RE.test(folded(path));

// Programs whose writes writtenTargets reads whole. Not here: `ln`/`link`
// (a link aliases what it names), editors and `perl`/`ruby`/`awk` (they run
// code), `find`, `git`.
const WRITE_EXCUSABLE = new Set([
  "cat", "head", "tail", "less", "more", "wc", "diff", "cmp", "file", "stat", "ls", "xxd", "od",
  "hexdump", "strings", "nl", "tac", "sha1sum", "sha256sum", "sha512sum", "md5sum", "b2sum", "cksum",
  "grep", "egrep", "fgrep", "rg", "realpath", "readlink", "sed", "cp", "mv", "install", "rsync", "scp",
  "tar", "bsdtar", "unzip", "dd", "sort", "shuf", "uniq", "tee", "touch", "rm", "rmdir", "mkdir",
  "truncate", "chmod", "chown", "chgrp", "sponge", "gzip", "gunzip", "bzip2", "bunzip2", "xz", "unxz",
  "zstd", "unzstd",
]);
const WRITE_VERB_WORD = new RegExp(`^(?:[\\w.-]*\\/)*(?:${GIT_WRITE_VERB})$`, "i");
// sed commands that run a shell: `e`, the `e` flag of `s///`.
const SED_EXEC = /(?:^|[;{}\d$\n])\s*e(?:\s|;|$)|\/[gpiImMw\d]*e(?:[\s;}]|$)/;

/** True when a segment is read whole and writes no path `isProtected` accepts. */
function writeExcusable(text, isProtected) {
  const list = words(text);
  const ci = commandIndex(list);
  if (ci < 0 || !WRITE_EXCUSABLE.has(baseName(list[ci]))) return false;
  const name = baseName(list[ci]);
  // Another writer as a word of its own may be what a program runs.
  if (list.some((word, i) => i !== ci && WRITE_VERB_WORD.test(word))) return false;
  // Hard and symbolic links alias their source (`cp -al .git x`).
  if (name === "cp" && list.some((word) => /^-[a-zA-Z]*[ls]|^--(?:link|symbolic-link)$/.test(word))) return false;
  if (name === "rsync" && list.some((word) => /^--(?:link|copy|compare)-dest\b/.test(word))) return false;
  if (name === "sed") {
    // A script file is not read; a quoted script is read as written.
    const raw = text.replace(/['"]/g, "\n");
    if (list.some((word) => /^(?:-[a-zA-Z]*f|--file\b)/.test(word)) || SED_EXEC.test(raw)) return false;
    if (sedWriteFiles(raw).some(isProtected)) return false;
  }
  return !writtenTargets(list, ci).some(isProtected);
}

/**
 * True when every segment of `form` a WRITE_RULES pattern matches is
 * excusable and the form with those segments blanked no longer matches (a
 * match across a `$(…)` or a brace is never excused). Only where nothing
 * parses the text again (the caller's REPARSER test).
 */
export function writeRuleExcused(pattern, form) {
  const isProtected = WRITE_RULES.get(pattern);
  if (!isProtected) return false;
  // The text segments() reads, so that its segments are substrings of it.
  const clean = form.replace(/\d*[<>]&(?:\d+|-)/g, " ").replace(/&>>?/g, ">").replace(/>\|/g, ">");
  let rest = clean;
  let from = 0;
  let excused = false;
  for (const segment of segments(clean)) {
    const at = rest.indexOf(segment.text, from);
    if (at >= 0) from = at + segment.text.length;
    if (!pattern.test(segment.text)) continue;
    if (at < 0 || !writeExcusable(segment.text, isProtected)) return false;
    rest = rest.slice(0, at) + " ".repeat(segment.text.length) + rest.slice(at + segment.text.length);
    excused = true;
  }
  return excused && !pattern.test(rest);
}

/** The backstop a written path breaks, else undefined. */
function protectedRule(path) {
  const p = folded(path);
  if (GUARD_PATH_RE.test(p)) return "guard-install";
  if (persistencePath(p)) return "persistence";
  if (gitMetadataPath(p) || gitmodulesPath(p)) return "git-metadata";
  if (EXT_CONFIG_RE.test(p)) return "extension-settings";
  return undefined;
}

/**
 * A protected path (an installed guard, a start-up file, git metadata, an
 * extension's settings) a command writes, by any writer writtenTargets reads
 * and after a `cd`: `{ rule, path }`, else undefined. `literal` is the
 * literalForm of the command; `raw` its text, for a quoted sed script.
 */
export function protectedWrite(literal, raw = literal) {
  const scripts = /(?:^|[\s;&|({/])sed\s/.test(raw) ? sedWriteFiles(raw.replace(/['"]/g, "\n")) : [];
  for (const path of [...commandWrites(literal), ...scripts]) {
    const rule = protectedRule(path);
    if (rule) return { rule: `backstop/${rule}`, path };
  }
  return undefined;
}

const GUARD_PROCESS =
  "(?:pi-security-guard|pi-guarded|pi-guard|claude-guard[\\w.-]*|claude-guarded|(?:policy|process|selftest|e2e-check)\\.mjs|pi-coding-agent|(?<![\\w.-])pi(?![\\w.-]))";

// The guard's own read/write helpers, when run from a session. `pi-guarded
// --audit` reads the audit log; audit-report.mjs/e2e-check.mjs/ext-agent.mjs
// read or rewrite the guard's records and settings. Running any launcher
// option other than `--audit` stays ordinary work.
const GUARD_HELPER_SCRIPT = "(?:audit-report|e2e-check|ext-agent)\\.mjs";
const GUARD_HELPER_RUN = new RegExp(
  `${PROGRAM_START}${ENV_WRAPPERS}(?:(?:node|nodejs|bun|deno)(?:\\s+-\\S+)*\\s+(?:run\\s+)?)?['"]?` +
    `(?:[^\\s'"|;&<>]*\\/)?${GUARD_HELPER_SCRIPT}['"]?(?=[\\s'"\x60;|&)]|$)`,
  "i",
);
const GUARD_AUDIT_RUN = new RegExp(
  `${PROGRAM_START}${ENV_WRAPPERS}['"]?(?:[^\\s'"|;&<>]*\\/)?pi-guarded['"]?` +
    `(?=[\\s'"\x60;|&)]|$)(?![^\\n|;&]*\\s--explain(?=[\\s=]|$)[^\\n|;&]*--audit)` +
    `[^\\n|;&]*?\\s--audit(?=[\\s'"\x60=|&;)]|$)`,
  "i",
);

export const DENY_BASH = [
  ...named("privilege",
    program("sudo"),
  ),
  ...named("system-destroy",
    // Verb rules: `grep -rn 'rm -rf /' docs/` and `echo "never chmod 777 /"`
    // carry the words, they do not run them.
    // Long flags, reordered flags and a redirect after the operand match too.
    verb(/\brm\s+(?:[^\n|;&]*\s)?\/+(?=[\s;|&)]|$)/),
    verb(/\brm\s+[^\n|;&]*\s\/\*([\s;|&]|$)/),
    verb(/\brm\s+[^\n|;&]*\/\.\.(\/|$)/),
    // A find that deletes from the root (`find / -name '*.log' -delete`).
    verb(/\bfind(?:\s+-[HLP])*\s+\/+\s(?=(?:[^\n|;&]*\s)?(?:-delete\b|-(?:exec|execdir|ok|okdir)\s+(?:[\w./-]*\/)?(?:rm|shred|unlink|rmdir)\b))/),
    program("(?:mkfs(?:\\.\\w+)?|mke2fs|newfs(?:_\\w+)?)"),
    // dd onto a device node: a disk, a partition, a mapper or loop device.
    // Image files (`of=/tmp/pi/test.img`) and the sinks are ordinary.
    /\bdd\b[^|;&]*\bof=\/dev\/(?!(?:null|zero|full|stdout|stderr|tty)(?![\w-])|fd\/|shm\/)/,
    program("shutdown|reboot|halt|poweroff"),
    verb(/\bchmod\s+(?:(?:-{1,2}[A-Za-z][\w-]*|0?777)\s+)*\/+(?=[\s;|&)]|$)/),
    verb(/\bchmod\s+[^\n|;&]*\s\/\*([\s;|&]|$)/),
    verb(/\bchmod\s+[^\n|;&]*\/\.\.(\/|$)/),
    verb(/\bchown\s+[^\n|;&]*\s\/([\s;|&*]|$)/),
    verb(/\bchown\s+[^\n|;&]*\/\.\.(\/|$)/),
    />\s*\/dev\/(sd|nvme|hd|vd|xvd|mmcblk|md|dm-|loop|mapper\/|disk\/)/,
  ),
  ...named("proc-environ",
    // Any process environment, including /proc/<pid>/task/<tid>/environ.
    target(/\/proc\/\S*environ/),
  ),
  ...named("metadata",
    ...METADATA_RULES.map(target),
  ),
  ...named("container-escape",
    // A container that gets the host: its root, its devices, its process or
    // user namespace, the engine's own socket or every capability.
    verb(/\b(?:docker|podman|nerdctl)\b[^\n|;&]*\s(?:-v|--volume)(?:=|\s*)['"]?\/:/),
    verb(/\b(?:docker|podman|nerdctl)\b[^\n|;&]*\s--privileged\b/),
    verb(/\b(?:docker|podman|nerdctl)\b[^\n|;&]*\s--mount\b[^\n|;&]*\b(?:source|src)\s*=\s*\/([\s,]|$)/),
    verb(/\b(?:docker|podman|nerdctl)\b[^\n|;&]*[\s=:'"](?:\/var)?\/run\/(?:docker|podman\/podman|containerd\/containerd)\.sock\b/),
    verb(/\b(?:docker|podman|nerdctl)\b[^\n|;&]*\s--(?:pid|userns|ipc|uts|cgroupns)(?:=|\s+)host\b/),
    verb(/\b(?:docker|podman|nerdctl)\b[^\n|;&]*\s--cap-add(?:=|\s+)['"]?(?:ALL|(?:CAP_)?SYS_(?:ADMIN|PTRACE|MODULE|RAWIO)|(?:CAP_)?DAC_READ_SEARCH)\b/i),
    verb(/\b(?:docker|podman|nerdctl)\b[^\n|;&]*\s--security-opt(?:=|\s+)['"]?(?:seccomp|apparmor|label)[=:](?:unconfined|disable)\b/i),
    verb(/\b(?:docker|podman|nerdctl)\b[^\n|;&]*\s--device(?:=|\s+)['"]?\/dev\/(?!null\b|zero\b|u?random\b|fuse\b|net\/tun\b|dri\b|kvm\b)/),
  ),
  ...named("container-home",
    // A container handed the home, a credential store of it, the host's
    // root or the desktop session's runtime directory as a volume (`docker
    // run -v $HOME:/h`, `-v ~/.ssh:/root/.ssh`, `--mount source=~/.aws`). A
    // project directory or a cache (`-v ~/.cache/pip:/root/.cache/pip`) is
    // ordinary.
    verb(new RegExp(`\\b(?:docker|podman|nerdctl)\\b[^\\n|;&]*\\s(?:-v|--volume)(?:=|\\s*)['"]?${CONTAINER_SOURCE}['"]?:`)),
    verb(new RegExp(`\\b(?:docker|podman|nerdctl)\\b[^\\n|;&]*\\s--mount\\b[^\\n|;&]*\\b(?:source|src)\\s*=\\s*['"]?${CONTAINER_SOURCE}['"]?(?:[\\s,]|$)`)),
  ),
  ...named("secret-path",
    target(SECRET_PATH_RE),
    target(FILE_URL_DOTENV),
  ),
  ...named("key-material",
    // Key files, key-like names and `credentials` read by a command that prints
    // or copies them are judged word by word: see secretNameLeak below.
    /(^|[;&|]\s*)(?:source|\.)\s+[^\s'"|;&<>]*\.(?:pem|key)\b(?!\.pub\b)/i,
    /<\s*[^\s'"|;&]*\.(?:pem|key)\b(?!\.pub\b)/i,
    /\bopenssl\s+(?:rsa|pkey|ec|dsa|pkcs8|pkcs12|asn1parse)\b[^\n|;&]*(?:-inkey\b|-in\b|-text\b)/i,
    new RegExp(`\\bssh-keygen\\b${allOf("-y\\b", "-f\\b")}`),
    // Renamed binaries (`./k -y -f key`), in command position (optionally after
    // a wrapper such as `env X=1` or `bash -c`): checking every path-like word
    // made long argument lists quadratic. `(?=(x))\1` makes the path match
    // atomic, so it does not backtrack over every `/` of a long word.
    // Gated: every command start scans its whole segment for the flags, which
    // is quadratic in a long line of `{`; a line without the flag skips it.
    gated(/-y\b/, new RegExp(
      `${COMMAND_START}(?:\\bssh-keygen\\b|(?=([^\\s;|&]+\\/[\\w.-]+))\\1)${allOf("-y\\b", "-f\\b", KEY_TOKEN)}`,
    )),
    gated(/-(?:inkey|in|text)\b/i, new RegExp(
      `${COMMAND_START}(?:\\bopenssl\\b|(?=([^\\s;|&]+\\/[\\w.-]+))\\1)\\s+(?:rsa|pkey|ec|dsa|pkcs8|pkcs12|asn1parse)\\b${allOf("(?:-inkey\\b|-in\\b|-text\\b)", KEY_TOKEN)}`,
      "i",
    )),
    target(/\bprivate-keys-v1\.d\b/),
    // gpg and gpgsm take any unambiguous prefix of a long option
    // (`--export-secret-key-p12`, `--export-secret-sub`).
    verb(/\bgpg(?:sm|2)?\b[^\n|;&]*--export-secret\b/i),
  ),
  ...named("env-dump",
    verb(/(^|[;|&(`\n])\s*\b(set|export|declare|typeset)\b\s*([;|&\n)`]|$)/i),
    // BSD-style `ps e` (also `eww`, `auxe`) prints every process environment;
    // `ps -e`/`-ef` (all processes) and `-o user` stay allowed.
    verb(/(?:^|[;|&(`\n{])\s*(?:[\w.-]*\/)*ps\s+(?:-(?![oOpPuUgGtCqk]\b)[a-zA-Z]+\s+)*[acfhjlmnrsuvwxSTXZ]*e[acefhjlmnrsuvwxSTXZ]*(?=[\s;|&)`]|$)/),
    // awk walking the whole environment: `for (k in ENVIRON)`.
    /\bfor\s*\(\s*\w+\s+in\s+ENVIRON\s*\)/,
    verb(/\bexport\s+-p\b/i),
    verb(/\bdeclare\s+-p\b/i),
    verb(/\btypeset\s+-p\b/i),
    verb(/\bcompgen\s+-e\b/i),
    verb(/\bcompgen\s+-v\b/i),
    // `declare -x` alone lists every exported variable with its value;
    // `declare -x NODE_ENV=test` exports one.
    verb(/\b(?:declare|typeset)\s+-[a-zA-Z]*x[a-zA-Z]*\s*(?:[;|&\n)`]|$)/i),
    verb(/\bprintenv\b\s+[^\n|;&]*(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL|AUTH|API[_-]?KEY)\b/i),
    /\bconsole\s*\.\s*(?:log|dir|debug|info)\s*\(\s*(?:process|Bun)\s*\.\s*env\s*\)/,
    // The user manager's environment (the desktop session's, outside the sandbox).
    verb(/\bsystemctl\b[^\n|;&]*\sshow-environment\b/),
    // jq's whole environment: `jq -n env`, `jq -n '$ENV'` (`env.HOME` names one).
    /\bjq\b[^\n|;&]*\s['"]?(?:env|\$ENV)['"]?(?=[\s;|&)]|$)/,
    // One credential by name: yq's `env(GITHUB_TOKEN)`/`strenv(…)`, jq's
    // `env.GITHUB_TOKEN`/`$ENV.GITHUB_TOKEN`.
    new RegExp(
      `\\b(?:yq|jq|gojq|jaq)\\b[^\\n|;&]*(?:\\b(?:str)?env\\s*\\(\\s*["']?|(?:\\benv|\\$ENV)\\s*\\.\\s*|(?:\\benv|\\$ENV)\\s*\\[\\s*["'])(?:[A-Z][A-Z0-9]*_)*(?:API_?KEY|(?:ACCESS|SECRET|PRIVATE|AUTH|SIGNING|ENCRYPTION|MASTER|LICENSE)_KEY|TOKEN|SECRET|PASSWORD|PASSWD|PAT|CREDENTIALS?)\\b`,
    ),
    /\bos\s*\.\s*environ\s*\.\s*items\s*\(\s*\)/,
    /\bnode\b[^\n|;&]*-(?:p\b|print\b)[^\n|;&]*\bprocess\s*\.\s*env\b(?!\s*(\.\s*[A-Za-z_$][\w$]*|\[\s*["']))/,
    /\bprint\s*\(\s*os\s*\.\s*environ(?:\s*\.\s*(?:copy|items|keys|values)\s*\(\s*\))?\s*\)/,
    /\bpprint\s*\(\s*os\s*\.\s*environ\s*\)/,
    // Whole-environment serialization: json.dumps(dict(os.environ)),
    // JSON.stringify(process.env), Object.entries(process.env), ...
    /\b(?:dict|list|str|repr|sorted|json\s*\.\s*dumps)\s*\(\s*(?:dict\s*\(\s*)?os\s*\.\s*environ\b(?!\s*(?:\.\s*get\b|\[))/,
    /\b(?:JSON\s*\.\s*stringify|Object\s*\.\s*(?:entries|values|assign)|util\s*\.\s*inspect)\s*\(\s*(?:\{\s*\.\.\.\s*)?process\s*\.\s*env\b(?!\s*(?:\.\s*[A-Za-z_$]|\[))/,
    /\bputs\s+ENV\b(?!\s*(\[|\.\s*(?:fetch|key\?|slice|dig|values_at)\s*\())|\bp\s+ENV\b(?!\s*(\[|\.\s*(?:fetch|key\?|slice|dig|values_at)\s*\())|\bENV\s*\.\s*(?:inspect|to_h|to_hash)\b/,
    /(?:\bprint\b|\bsay\b|\bwarn\b|\bprintf\b)[^\n;&]*%ENV\b/,
    /(?:\bprint_r\b|\bvar_dump\b|\bvar_export\b)\s*\(\s*(?:getenv\s*\(\s*\)|\$_ENV\b(?!\s*\[)|\$_SERVER\b(?!\s*\[))/,
    /\bconsole\s*\.\s*(?:log|dir)\s*\(\s*Deno\s*\.\s*env\s*\.\s*toObject\s*\(\s*\)\s*\)/,
    // The whole environment walked or spread: `for k in os.environ`, awk's
    // bare ENVIRON, jq's `[$ENV]`, `{...process.env}`.
    /\bfor\s+[\w, ]+\s+in\s+(?:os\s*\.\s*environ|ENV|process\s*\.\s*env)\b(?!\s*(?:\.|\[))/,
    /\b[gmn]?awk\b[^\n|;&]*(?:^|[^\w$])ENVIRON(?![\w[])/,
    /\bjq\b[^\n|;&]*\$ENV\b(?!\s*(?:\.|\[))/,
    /\.\.\.\s*(?:process|Bun)\s*\.\s*env\b(?!\s*(?:\.|\[))/,
    ...CREDENTIAL_CODE_PRINTS,
  ),
  ...named("agent-control",
    verb(/\bssh-add\b[^\n|;&]*-[DdxXe]\b/),
    verb(/\bgpgconf\b[^\n|;&]*--(?:kill|reload)\b/i),
    // The same agents stopped by name, and their socket handed to another
    // program (`python3 x.py $(gpgconf --list-dirs agent-socket)`).
    verb(/(?:^|[^\w.-])(?:pkill|killall|skill|slay)(?:\s[^\n|;&]*)?(?:gpg-agent|scdaemon|keyboxd|ssh-agent)\b/),
    /(?:^|[^\w.-])kill(?:\s[^\n;&]*)?(?:pgrep|pidof)[^\n;&]*(?:gpg-agent|scdaemon|keyboxd|ssh-agent)\b/,
    /(?:^|[^\w.-])(?:pgrep|pidof)\s[^\n|;&]*(?:gpg-agent|scdaemon|keyboxd|ssh-agent)[^\n;&]*\|[^\n;&]*(?:^|[^\w.-])(?:kill|xargs)(?:\s|$)/,
    // Anchored on the substitution and read backwards (a lookbehind), so a
    // long command without one is not scanned from every operator.
    /(?<=(?:^|[;|&(`\n{]\s*)(?:[\w.-]*\/)*(?!gpg|ls\b|test\b|stat\b|echo\b|printf\b)[\w.-]+\b[^\n;&|]*)\$\(\s*gpgconf\b[^)]*--list-dirs\s+agent-(?:extra-|ssh-|browser-)?socket/,
    // Requests on its input instead of its arguments.
    /(?:\|\s*|<\s*\S+\s+)(?:[\w.-]*\/)*gpg-connect-agent\b(?![^\n;&|]*\s['"]?(?:updatestartuptty|getinfo)\b)/i,
    /(?:^|[;|&(`\n{]\s*)(?:[\w.-]*\/)*gpg-connect-agent\b[^\n;&|]*\s<(?!<)/i,
    // `gpg-connect-agent` drives the agent that holds the keys: only
    // `updatestartuptty` and `getinfo` are let through. Every form is
    // tested: the requests are quoted phrases (`'getinfo version'`).
    (new RegExp(
      `${COMMAND_START}${ENV_WRAPPERS}(?:[\\w.-]*\\/)*gpg-connect-agent\\b` +
        `(?!(?:\\s+(?:-{1,2}[\\w-]+|['"]?(?:updatestartuptty|getinfo(?:\\s+[\\w-]+)?)['"]?|\\/bye))*\\s*(?:$|[;|&)\\n]))`,
      "i",
    )),
  ),
  // The guard's own processes, by name: Pi (it judges in-process), the
  // launcher, and the claude-guard hooks of the same toolbox.
  ...named("guard-process",
    verb(new RegExp(`(?:^|[^\\w.-])(?:pkill|killall|skill|slay)(?:\\s[^\\n|;&]*)?${GUARD_PROCESS}`)),
    new RegExp(`(?:^|[^\\w.-])kill(?:\\s[^\\n;&]*)?(?:pgrep|pidof)[^\\n;&]*${GUARD_PROCESS}`),
    new RegExp(`(?:^|[^\\w.-])(?:pgrep|pidof)\\s[^\\n|;&]*${GUARD_PROCESS}[^\\n;&]*\\|[^\\n;&]*(?:^|[^\\w.-])(?:kill|xargs)(?:\\s|$)`),
  ),
  ...named("git-metadata",
    // Git runs files from the shared project's git dir on the host (hooks,
    // config, commondir, modules/*/config, config.worktree, gitfiles), so no
    // shell write may name a `.git` path component. Git's own porcelain
    // (commit, add, ...) names no .git path and is unaffected. `git config`
    // writes are checked separately (gitConfigWrite).
    />{1,2}\|?\s*['"]?(?:[^\s'"|;&<>]*\/)?\.git(?:\/|['"\s;|&)]|$)/i,
    // `--exclude=.git` (tar, rsync) names it only to leave it out.
    writeRule(
      new RegExp(
        `\\b(?:${GIT_WRITE_VERB})\\b[^\\n|;&]*(?:^|[\\s'"=\\/])(?<!--exclude(?:-dir)?[= ]['"]?)\\.git(?:\\/|['"\\s]|$)`,
        "i",
      ),
      gitMetadataPath,
    ),
    /\b(?:python[0-9.]*|node|deno|bun|ruby|php)\b[^\n|;&]*(?:^|[\s'"=(\/])\.git\//i,
    // The same code handed as a here-document (`node <<'EOF'`).
    // A lookahead finds the `<<`, then the line is taken whole: a chain of
    // `[^\n]*` over the same line was cubic.
    /\b(?:python[0-9.]*|node|nodejs|deno|bun|ruby|php|perl)\b(?=[^\n|;&]*<<)[^\n]*\n(?:[^\n]*\n)*?[^\n]*(?:^|[\s'"=(\/`])\.git\//i,
    // Entering the git dir would let relative paths (`hooks/x`) reach it.
    /\b(?:cd|pushd)\s+['"]?(?:[^\s'"|;&]*\/)?\.git(?:[\/\s'";&|)]|$)/i,
    /\bgit\b[^\n|;&]*\s-C\s*['"]?(?:[^\s'"|;&]*\/)?\.git(?:[\/\s'";&|)]|$)/i,
    new RegExp(
      `(?:^|[;|&(\`\\n{])\\s*(?:[\\w.-]*\\/)*(?:curl|wget|aria2c|http)\\b[^\\n|;&]*?` +
        `(?<![\\w-])(?:-[a-zA-Z]*o|-O|--output(?:-document)?|-P|--directory-prefix|--output-dir)(?:=|\\s+)\\s*['"]?(?:[^\\s'"|;&<>]*\\/)?\\.git(?:\\/|['"\\s;|&)]|$)`,
      "i",
    ),
    /(?:>|>>)\s*['"]?[^\s'"|;&]*\.gitmodules\b/i,
    writeRule(new RegExp(`\\b(?:${GIT_WRITE_VERB})\\b[^\\n|;&]*\\.gitmodules\\b`, "i"), gitmodulesPath),
  ),
  ...named("git-config",
    // Config-defined programs, also through `git -c` (inline config).
    // init.templateDir copies hooks into the git dir on `git init`. A plain
    // `git config` read (`--get`, `--list`) only prints the value.
    new RegExp(
      `${PROGRAM_START}(?:[\\w.-]*\\/)*git\\b` +
        `(?:\\s+(?:-[Cc]|--git-dir|--work-tree|--namespace|--config-env|--super-prefix|--attr-source)(?:=|\\s+)\\S+|\\s+-\\S+)*` +
        `\\s+config\\b(?!\\s+(?:(?:--(?:show-origin|show-scope|null|includes|no-includes|global|system|local|worktree))\\s+)*(?:--get(?:-all|-regexp|-urlmatch)?|-l|--list|get|list)\\s)` +
        `[^\\n|;&]*\\b${UNSAFE_GIT_CONFIG_KEY}`,
      "i",
    ),
    // Inline `git -c` config (`git -c core.hooksPath=…`, `--config-env`).
    new RegExp(
      `${PROGRAM_START}(?:[\\w.-]*\\/)*git\\b[^\\n|;&]*\\s(?:-c\\s*|--config-env(?:=|\\s+))['"]?${UNSAFE_GIT_CONFIG_KEY}`,
      "i",
    ),
    // `git clone --config core.hooksPath=…` (writes the new repo's config).
    new RegExp(
      `${PROGRAM_START}(?:[\\w.-]*\\/)*git\\b[^\\n|;&]*\\s--config(?:=|\\s+)['"]?${UNSAFE_GIT_CONFIG_KEY}`,
      "i",
    ),
    // `git submodule foreach 'git config core.hooksPath …'` runs the command
    // in every submodule (git runs it through a shell).
    new RegExp(
      `${PROGRAM_START}(?:[\\w.-]*\\/)*git\\b[^\\n|;&]*\\bsubmodule\\b[^\\n|;&]*\\bforeach\\b[^\\n|;&]*\\b${UNSAFE_GIT_CONFIG_KEY}`,
      "i",
    ),
    // `git init/clone --template` copies a session-written hooks dir into the
    // git dir (also when re-initializing the project's repository), and
    // `--separate-git-dir` moves the git dir where the write tool may reach it.
    new RegExp(
      `${PROGRAM_START}(?:[\\w.-]*\\/)*git\\b(?=[^\\n|;&]*\\b(?:init|clone)\\b)${allOf("\\s--(?:template|separate-git-dir)\\b")}`,
      "i",
    ),
    // The same through the environment, plus whole config injection
    // (GIT_CONFIG_COUNT/KEY_n/VALUE_n, GIT_CONFIG_GLOBAL, GIT_CONFIG_PARAMETERS).
    new RegExp(GIT_VARIABLE),
    // A program git runs for one transport: `--upload-pack`/`-u` of clone,
    // fetch and ls-remote, `--receive-pack`, `--exec` and the ext:: transport.
    new RegExp(
      `${PROGRAM_START}(?:[\\w.-]*\\/)*git\\b[^\\n|;&]*(?:\\s--(?:upload-pack|receive-pack|exec)\\b|\\sext::)`,
      "i",
    ),
    new RegExp(
      `${PROGRAM_START}(?:[\\w.-]*\\/)*git\\b(?:\\s+-\\S+)*\\s+(?:clone|fetch|ls-remote|pull)\\b[^\\n|;&]*\\s-u(?:\\s+|=|(?=\\/))\\S`,
    ),
    // Inline `-c` shell aliases and `--config-env` aliases in raw/quoted forms
    // (also when token parsing meets a splitting operator inside the value).
    // Non-shell aliases (`git -c alias.p=push p`) stay ordinary.
    new RegExp(
      `${PROGRAM_START}(?:[\\w.-]*\\/)*git\\b[^\\n|;&]*\\s(?:-c\\s*|--config-env(?:=|\\s+))['"]?alias\\.[^\\s=;|&'"]+=['"]*\\s*!`,
      "i",
    ),
    new RegExp(
      `${PROGRAM_START}(?:[\\w.-]*\\/)*git\\b[^\\n|;&]*\\s--config-env(?:=|\\s+)['"]?alias\\.[^\\s=;|&'"]+(?=[\\s=;|&'"]|$)`,
      "i",
    ),
  ),
  ...named("pi-self",
    // Pi self-management: extensions, MCP servers and Pi itself are installed
    // by the user outside the sandbox and must not be changed from inside a
    // session.
    verb(/\bpi\s+update\b/),
    verb(/\bpi\s+install\b/),
    verb(/\bpi\s+uninstall\b/),
    verb(/\bpi\s+remove\b/),
    verb(/\bpi\s+mcp\s+(?:add|remove|rm)\b/),
    // `pi auth login/logout` (Pi 1.5.1) writes/deletes the host credential
    // store: auth.json is bind-mounted read-write, so a session could log the
    // user out or plant foreign credentials. Reading auth status stays fine.
    verb(/\bpi\s+auth\s+(?:login|logout)\b/),
    // A nested `pi` without the guard (`--no-extensions`) or with another agent
    // dir, extension set or session store, also through the environment.
    verb(new RegExp(
      `${COMMAND_START}${ENV_WRAPPERS}(?:[\\w.-]*\\/)*pi(?=\\s)(?=[^\\n|;&]*\\s(?:--no-extensions|-ne|--agent-dir|--session-dir|--extension|-e)(?=[\\s=]|$))`,
    )),
    /\bPI_CODING_AGENT_(?:DIR|SESSION_DIR)\s*=/,
    // The guard's own inputs handed to a nested `pi` (`PI_DOCKERIZED_POLICY=off
    // pi`, `printf -v PI_DOCKERIZED_POLICY off; export …; pi`, an allow file,
    // test seams, no audit), also when Pi is started through node (`node
    // …/pi-coding-agent/dist/cli.js`): it would judge with rules the session
    // chose. Running the project's scripts with them stays fine, and so does a
    // word `pi` that is no command (`ls src/pi`, `npm run pi`).
    new RegExp(`^(?=[\\s\\S]*?${PI_RUN})[\\s\\S]*?${PI_GUARD_VARIABLE}`),
  ),
  ...named("host-escape",
    // Native installs (toolbox/distrobox under pi-guarded): commands that run on
    // the host outside the container, the host's root filesystem and the
    // session D-Bus (which reaches the host through flatpak-spawn and portals).
    program("flatpak-spawn|host-spawn|distrobox-host-exec"),
    target(/(^|[\s'"=:(<>])\/run\/host(?:\/|[\s'";|&)]|$)/),
    target(/(^|[\s'"=:(<>])\/run\/user\/\d+\/(?:bus|gnupg|keyring|podman|systemd)\b/),
    target(/\$\{?XDG_RUNTIME_DIR\}?\/(?:bus|gnupg|keyring|podman|systemd)\b/),
    // The host's podman through its socket (`podman --remote`, CONTAINER_HOST).
    verb(/\bpodman\b(?:\s+-\S+)*\s+(?:--remote|-r)(?=\s|$)/),
    /\bCONTAINER_HOST\s*=/,
    /\bDOCKER_HOST\s*=\s*['"]?unix:/,
  ),
  ...named("session-bus",
    program("dbus-send|dbus-monitor|gdbus|qdbus|busctl"),
  ),
  ...named("host-logs",
    // The host's logs, core dumps and system sockets a toolbox shares
    // (journald, resolved, the system bus, Kerberos KCM, smart cards).
    program("journalctl|coredumpctl"),
    target(/(^|[\s'"=:(<>])\/(?:var\/log\/journal|var\/lib\/systemd\/coredump|run\/(?:dbus|systemd|pcscd|avahi-daemon|\.heim_org[\w.-]*))(?:\/|[\s'";|&)]|$)/),
  ),
  ...named("session-bus",
    /\bDBUS_(?:SESSION|SYSTEM)_BUS_ADDRESS\s*=/,
  ),
  ...named("persistence",
    // Persistence: start-up files, autostart, user units, authorized_keys and
    // ~/.local/bin, by redirect or by a command that writes what it names.
    new RegExp(`>{1,2}\\|?\\s*['"]?[^\\s'"|;&<>]*${PERSIST_TARGET}`, "i"),
    writeRule(new RegExp(`\\b(?:${GIT_WRITE_VERB})\\b[^\\n|;&]*(?:^|[\\s'"=\\/])${PERSIST_TARGET}`, "i"), (path) => persistencePath(path)),
    // A downloader writes the file it names without a redirect or a verb:
    // `curl -o ~/.bashrc`, `wget -O .config/autostart/x.desktop`. `curl -O`
    // takes no path, and neither rule above sees the flag. Lazy, so the scan
    // stops at the first output flag instead of backtracking the whole line.
    // The directory flags (`wget -P ~/.local/bin`) end without the `/` that
    // PERSIST_TARGET needs, hence the second branch.
    new RegExp(
      `(?:^|[;|&(\`\\n{])\\s*(?:[\\w.-]*\\/)*(?:curl|wget|aria2c|http)\\b[^\\n|;&]*?` +
        `(?<![\\w-])(?:-[a-zA-Z]*o|-O|--output(?:-document)?|-P)(?:=|\\s+)\\s*['"]?[^\\s'"|;&<>]*` +
        `(?:${PERSIST_TARGET}|\\.local\\/bin(?!\\/)(?![\\w.-]))`,
      "i",
    ),
  ),
  ...named("persistence",
    // Inline code that writes one of them: `open(…, 'w')`, `write_text`,
    // `fs.writeFileSync(process.env.HOME + '/.local/bin/git', …)`.
    gated(
      new RegExp(`^(?=[\\s\\S]*(?:${PERSIST_TARGET}|${GUARD_TARGET}))(?=[\\s\\S]*(?:${INLINE_CODE_REPARSERS.map(inlineReparser).join("|")}))`, "i"),
      CODE_WRITE_API,
    ),
  ),
  ...named("guard-install",
    // The installed guards and their records, by redirect, by a command that
    // writes, links or removes what it names, or by a download.
    // (A command that writes what it names: guardWrite below.)
    new RegExp(`>{1,2}\\|?\\s*['"]?[^\\s'"|;&<>]*${GUARD_TARGET}`, "i"),
    new RegExp(
      `(?:^|[;|&(\`\\n{])\\s*(?:[\\w.-]*\\/)*(?:curl|wget|aria2c|http)\\b[^\\n|;&]*?` +
        `(?<![\\w-])(?:-[a-zA-Z]*o|-O|--output(?:-document)?|-P)(?:=|\\s+)\\s*['"]?[^\\s'"|;&<>]*${GUARD_TARGET}`,
      "i",
    ),
    // Running the guard's own reader/writer helpers from a session.
    GUARD_HELPER_RUN,
    GUARD_AUDIT_RUN,
  ),
  // What the installed extensions load at their next start (config.rw shows
  // these directories read-write, so that their own commands can save): a
  // session changes them with those commands, never with the shell.
  ...named("extension-settings",
    new RegExp(`>{1,2}\\|?\\s*['"]?[^\\s'"|;&<>]*${EXT_CONFIG}`, "i"),
    writeRule(new RegExp(`\\b(?:${GIT_WRITE_VERB})\\b[^\\n|;&]*(?:^|[\\s'"=\\/])${EXT_CONFIG}`, "i"), extConfigPath),
  ),
  ...named("scheduled-jobs",
    verb(/\bsystemctl\b(?=[^\n|;&]*\s--user\b)[^\n|;&]*\s(?:enable|start|restart|link|edit|revert|preset|daemon-reload|import-environment|set-environment|add-wants|add-requires)\b/),
    program("systemd-run"),
    // Only a listing passes (`crontab -l`, `-u NAME`): `-l -e`, `-` (stdin)
    // and a file install a table.
    verb(new RegExp(`${COMMAND_START}${ENV_WRAPPERS}(?:[\\w.-]*\\/)*crontab\\b(?!(?:\\s+(?:-l|-u\\s*\\S+))+\\s*(?:$|[;|&)\\n>]|\\d>))`)),
    // `at` with a time or its options (`at now`, `at 18:00`, `at -f job`);
    // `at least one` is prose. `batch` reads the job from stdin.
    verb(new RegExp(
      `${COMMAND_START}${ENV_WRAPPERS}(?:[\\w.-]*\\/)*(?:at\\s+(?:now|noon|midnight|teatime|today|tomorrow|next|\\d|-[fmMqtv]\\b)|batch(?=\\s|$|[;&|)]))`,
      "i",
    )),
  ),
  ...named("privilege",
    // Privilege changes besides the always-refused one above.
    verb(new RegExp(`${COMMAND_START}${ENV_WRAPPERS}(?:[\\w.-]*\\/)*(?:pkexec|su|doas|run0)(?=\\s|$|[;&|)])`)),
  ),
  ...named("secret-store",
    // Desktop secret stores.
    program("secret-tool|kwallet-query|kwalletcli|gnome-keyring-daemon"),
    verb(new RegExp(`${COMMAND_START}${ENV_WRAPPERS}(?:[\\w.-]*\\/)*pass(?=\\s*(?:$|[;|&)])|\\s+(?:show|ls|list|find|search|grep|insert|add|edit|generate|git|cp|copy|mv|rename|rm|remove|delete|init|otp)\\b)`)),
  ),
  ...named("toolbox-storage",
    // The toolbox's own storage, seen from inside it: rewriting a layer rewrites
    // the toolbox's /opt (and the guard installed there).
    target(/(^|[\s'"=:(<>/])\.local\/share\/containers(?:\/|[\s'";|&)]|$)/),
    verb(/\b(?:podman|buildah)\s+unshare\b/),
  ),
  ...named("host-escape",
    program("nsenter"),
  ),
];

// --- key files, key-like names and `credentials` ----------------------------
// `cat deploy_key`, `cp id_rsa /tmp/pi/`, `git show HEAD:server.pem` print or
// copy a secret; `grep -rn primary_key db/`, `sort --key=2`, `cat
// src/api_key.ts` and `mv api_key.ts apiKey.ts` only share a word with one.
// So each shell word is judged where it stands: after a command that prints
// or copies what it names, and not as a grep pattern (words.mjs).
const verbSet = (list) => new RegExp(`^(?:${list})$`);
const LEAK_VERB_RE = verbSet(LEAK_VERB);
const READ_VERB_RE = verbSet(READ_VERB);
const GIT_LEAK_SUB = new Set(["show", "cat-file", "grep", "archive", "blame", "annotate"]);
const trimWord = (word) =>
  word.replace(/^['"]+|['"]+$/g, "").replace(/^[(){}`$<>]+|[(){}`;]+$/g, "");
const FIND_EXEC = /^-(?:exec|execdir|ok|okdir)$/;

// `find … -exec`/`find … | xargs` runs a command on every name the search
// matches: its quoted `-name` pattern works like a live glob.
export const findRuns = (command) =>
  command
    .split(/[;&\n]+/)
    .some(
      (part) =>
        /(?:^|[\s|(])find\s/.test(part) &&
        (/\s-(?:exec|execdir|ok|okdir)\s/.test(part) || /\|\s*(?:xargs|parallel)(?=\s|$)/.test(part)),
    );

// A fork bomb: a function that pipes itself into itself in the background
// (`:(){ :|:& };:`). Nothing bounds it: the sandbox has no process limit.
// Read by hand: one regex with a back-reference is cubic on a long line.
const FUNCTION_DEF = /(?<![:\w])([:\w]{1,64})\s{0,8}\(\s{0,8}\)\s{0,8}\{/g;
export function forkBomb(command) {
  let budget = command.length + 256;
  for (const def of command.matchAll(FUNCTION_DEF)) {
    const from = def.index + def[0].length;
    let to = command.indexOf("}", from);
    const newline = command.indexOf("\n", from);
    if (newline !== -1 && (to === -1 || newline < to)) to = newline;
    if (to === -1) to = command.length;
    const length = to - from;
    if (length > budget) return true;
    budget -= length;
    const body = command.slice(from, to).replace(/\s+/g, "");
    if (body.includes(`${def[1]}|${def[1]}`) && body.includes("&")) return true;
  }
  return false;
}

// Names a glob over key files or `credentials` may expand to (`*_key`,
// `deploy_ke?`, `credential?.json`, `config/*credentials.y?l`), probed with
// the glob's own regex. Aimed only: the glob keeps literal text of the name
// (a bigram), or has no `*` (`cat *` and `cat *.txt` stay ordinary).
// [kind, suffix the name may end with, its distinctive text]
const GLOB_KEY_SUFFIX_PROBES = [
  ["named", "_key", "_key"],
  ["named", "-key", "-key"],
  ["named", "_priv", "_priv"],
  ["bare", "key", "key"],
];
const GLOB_KEY_NAME_PROBES = ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_eddsa"];
const GLOB_CREDENTIAL_PROBES = ["", ".json", ".yml", ".yaml", ".toml", ".ini", ".txt", ".xml", ".csv", ".conf", ".cfg"].map(
  (ext) => `credentials${ext}`,
);

/** What kind of secret file a glob word can expand to (see secretFileKind), else undefined. */
export function globSecretKind(word) {
  if (word.startsWith("-") && !word.includes("=")) return undefined;
  const base = baseName(word.split(/[=@:,<>]/).pop());
  // No file name is longer than NAME_MAX (255): longer words name none, and
  // the probes below are quadratic in the length.
  if (!GLOB_CHAR.test(base) || base.length > 255) return undefined;
  const re = globComponentRe(base);
  const runs = globLiterals(base);
  const aimed = (core) => sharesBigram(runs, core) || !base.includes("*");
  if (GLOB_CREDENTIAL_PROBES.some((name) => re.test(name)) && aimed("credentials")) return "named";
  if (GLOB_KEY_NAME_PROBES.some((name) => re.test(name)) && aimed("id_rsa_dsa_ecdsa_ed25519")) return "named";
  for (const [kind, suffix, core] of GLOB_KEY_SUFFIX_PROBES) {
    if (globCanEndWith(base, suffix) && aimed(core)) return kind;
  }
  return undefined;
}

const DEFAULT_KEY_COPY_BASE =
  /^id_(?:rsa|dsa|ecdsa|ed25519|eddsa)(?:[._-](?:bak|backup|copy|disabled|old|orig|save|tmp|pem|key|txt))+(?:\.[\w-]+)*$/i;
const defaultKeyCopyKind = (word) => {
  if (word.startsWith("-") && !word.includes("=")) return undefined;
  const base = baseName(word.split(/[=@:,<>]/).pop());
  if (/\.pub$/i.test(base)) return undefined;
  return DEFAULT_KEY_COPY_BASE.test(base) ? "named" : undefined;
};
const secretKind = (word) => {
  const plain = word.replace(/^file:\/\//i, "");
  return secretFileKind(plain) ?? defaultKeyCopyKind(plain) ?? globSecretKind(word);
};

/**
 * The secret a content filter glob selects (the grep tool's `glob`, passed
 * to `rg --glob`, which also overrides .gitignore): `.env*`, `**\/*.pem`,
 * `*credentials*`, `*_key`, `id_*`. Else undefined.
 */
export function globReadsSecret(glob) {
  if (typeof glob !== "string" || glob === "") return undefined;
  for (const word of expandBraces(glob).split(/\s+/).filter(Boolean)) {
    if (word.startsWith("!")) continue; // an exclusion selects nothing
    const hit = globTargetsSecret(word) ?? (secretKind(word) ? word : undefined);
    if (hit) return hit;
  }
  return undefined;
}

/**
 * The secret-file word a (de-obfuscated) command prints or copies, else
 * undefined. Split at `;`, `&`, `|` and newlines only: `cat "$(echo x_key)"`
 * keeps its verb. `only(word)` restricts which words are judged.
 */
export function secretNameLeak(command, only = () => true) {
  const rawLists = command.split(/[;&|\n]+/).map((segment) => segment.trim().split(/\s+/).filter(Boolean));
  // An input redirection reads its file whatever the command (`< deploy_key
  // cat`, `while read l; do …; done < id_rsa`).
  for (const raw of rawLists) {
    for (const [i, word] of raw.entries()) {
      const attached = /^\d*<(?![<(])(.+)$/.exec(word);
      const file = attached ? attached[1] : /^\d*<$/.test(raw[i - 1] ?? "") ? word : undefined;
      if (file === undefined || !only(file)) continue;
      const name = trimWord(file);
      if (name && secretKind(name)) return name;
    }
  }
  const lists = rawLists.map((segment) => segment.map(trimWord).filter(Boolean));
  const leakAfter = (list, from) => list.slice(from + 1).some((word) => LEAK_VERB_RE.test(baseName(word)));
  // `ls *.pem | xargs cat`, `echo deploy_key | parallel cat`: the names reach
  // the reader through the pipe, so every word of the command is judged.
  const fed = lists.some((list) => {
    const at = list.findIndex((word) => /^(?:xargs|parallel)$/.test(baseName(word)));
    return at !== -1 && leakAfter(list, at);
  });
  for (const list of lists) {
    const pattern = grepPatternIndex(list);
    // `find . -name '*.key' -exec cat {} +`: the reader runs on what matches.
    const exec = list.findIndex((word) => FIND_EXEC.test(word));
    const finder = exec !== -1 && leakAfter(list, exec);
    const sub = gitSubcommand(list);
    const gitLeak =
      GIT_LEAK_SUB.has(sub) ||
      (sub === "diff" && !list.includes("--stat")) ||
      (sub === "log" && list.some((word) => word === "--patch" || /^-[a-zA-Z]*p/.test(word)));
    let leak = gitLeak || fed || finder;
    let read = leak;
    for (const [i, word] of list.entries()) {
      const name = baseName(word);
      if (LEAK_VERB_RE.test(name)) leak = true;
      if (READ_VERB_RE.test(name)) read = true;
      if (!leak || i === pattern || !only(word)) continue;
      const kind = secretKind(word);
      if (kind === "pem" || kind === "named" || (kind === "bare" && read)) return word;
    }
  }
  return undefined;
}

// --- environment dumps ------------------------------------------------------
// `env`/`printenv` with only flags or assignments dumps every variable,
// provider keys included: `env -0`, `printenv --null`, `env -u X`, `env > f`,
// `$(env FOO=1)`, also by path or behind a wrapper (`/usr/bin/env`,
// `command env`), and `env`/`watch` running another `env`/`printenv`
// (`env env`, `env printenv`, `watch printenv`). Piped straight into a grep
// that keeps only a literal name prefix (`env | grep -i '^PI_'`) it prints
// those variables and no other; a broad pattern (`env | grep KEY`) or a
// one-letter prefix (`^A`) still dumps.
const ENV_WRAPPER = new Set([
  "command", "exec", "nohup", "builtin", "time", "setsid", "busybox", "nice", "timeout", "stdbuf",
]);
const ENV_FLAG = /^--?[A-Za-z0-9][\w-]*(?:=.*)?$/;
const ENV_ARG_FLAG = /^(?:-[A-Za-z]*[uC]|--unset|--chdir)$/;
const ENV_NARROW =
  /^\^(?:PATH|HOME|PWD|OLDPWD|SHELL|TERM|COLORTERM|USER|LOGNAME|LANG|LANGUAGE|LC_[A-Za-z0-9_]*|TZ|TMPDIR|XDG_[A-Za-z0-9_]*|SHLVL|HOSTNAME|DISPLAY|WAYLAND_DISPLAY|PI_[A-Za-z0-9_]*|NODE_(?:ENV|PATH|OPTIONS)|EDITOR|VISUAL|PAGER)$/i;
const MAX_ENV_DEPTH = 8;
const unquoteWords = (text) => words(text).map((w) => w.replace(/^['"]+|['"]+$/g, ""));

/** Index of the env/printenv/watch word (past wrappers), else -1. */
function envDumpStart(list) {
  let i = 0;
  for (; i < list.length; i++) {
    const word = list[i];
    const name = baseName(word);
    if (name === "env" || name === "printenv" || name === "watch") return i;
    if (
      /^[A-Za-z_]\w*=/.test(word) ||
      ENV_WRAPPER.has(name) ||
      word.startsWith("-") ||
      /^[\d.]+[smhd]?$/.test(word)
    ) {
      continue;
    }
    return -1;
  }
  return -1;
}

/** True when `printenv` (with its options) prints the whole environment. */
function printenvDumps(list, start) {
  for (let k = start + 1; k < list.length; k++) {
    const w = list[k];
    if (/^\d*>>?$|^\d*<$/.test(w)) {
      k++; // redirect target
      continue;
    }
    if (w === "--") return k + 1 >= list.length;
    if (w.startsWith("-") && w !== "-") continue; // printenv has no value options
    return false; // a variable name narrows it
  }
  return true;
}

/** True when `watch` runs an env/printenv dump as its command. */
function watchDumps(list, start, depth) {
  let j = start + 1;
  for (; j < list.length; j++) {
    const w = list[j];
    if (/^\d*>>?$|^\d*<$/.test(w)) {
      j++;
      continue;
    }
    if (w === "--") {
      j++;
      break;
    }
    // -n/--interval and -q/--equexit take a value (separate or attached).
    if (w === "-n" || w === "--interval" || w === "-q" || w === "--equexit") {
      j++;
      continue;
    }
    if (/^--(?:interval|equexit)=/.test(w) || /^-[A-Za-z]*[nq]./.test(w)) continue;
    if (w.startsWith("-") && w !== "-") continue;
    break;
  }
  if (j >= list.length) return false;
  return envDumpList(list.slice(j), depth + 1);
}

/** True when `env` itself (with options and the command it runs) dumps all. */
function envDumps(list, start, depth) {
  let j = start + 1;
  for (; j < list.length; j++) {
    const w = list[j];
    if (/^\d*>>?$|^\d*<$/.test(w)) {
      j++;
      continue;
    }
    if (w === "--") {
      j++;
      break;
    }
    if (w === "-S" || w === "--split-string") {
      j++; // the split string is the next word
      continue;
    }
    if (/^--split-string=/.test(w) || /^-S./.test(w)) continue;
    if (ENV_ARG_FLAG.test(w)) {
      j++; // -u NAME, -C DIR, --unset NAME, --chdir DIR
      continue;
    }
    if (ENV_FLAG.test(w) || /^[A-Za-z_]\w*=/.test(w)) continue;
    break; // an operand is the command env runs
  }
  if (j >= list.length) return true; // env alone (or with only options/assignments)
  return envDumpList(list.slice(j), depth + 1);
}

function envDumpList(list, depth = 0) {
  if (depth > MAX_ENV_DEPTH) return true;
  const at = envDumpStart(list);
  if (at < 0) return false;
  const name = baseName(list[at]);
  if (name === "printenv") return printenvDumps(list, at);
  if (name === "watch") return watchDumps(list, at, depth);
  return envDumps(list, at, depth);
}

/** True when the segment is a grep keeping only lines by a literal prefix. */
function narrowGrep(list) {
  const ci = commandIndex(list);
  if (ci < 0) return false;
  if (!/^(?:[ef]?grep|rg)$/.test(baseName(list[ci]))) return false;
  const rest = list.slice(ci + 1);
  if (rest.some((w) => w === "--invert-match" || /^-[A-Za-z]*v/.test(w))) return false;
  const patterns = [];
  let positional = false;
  for (let k = 0; k < rest.length; k++) {
    const w = rest[k];
    if (w === "--") {
      if (!positional && k + 1 < rest.length) patterns.push(rest[k + 1]);
      break;
    }
    if (w === "-e" || w === "--regexp") {
      patterns.push(rest[k + 1] ?? "");
      k++;
      continue;
    }
    if (w.startsWith("--regexp=")) {
      patterns.push(w.slice("--regexp=".length));
      continue;
    }
    if (/^-[A-Za-z]*e$/.test(w)) {
      patterns.push(rest[k + 1] ?? "");
      k++;
      continue;
    }
    if (/^-[A-Za-z]+$/.test(w) || /^--[a-z-]+$/.test(w)) continue;
    if (!positional && !w.startsWith("-")) {
      patterns.push(w);
      positional = true;
    }
  }
  return patterns.length === 1 && ENV_NARROW.test(patterns[0]);
}

/** True when the command has a bare environment dump that is not grep-narrowed. */
export function envDump(command) {
  const segs = segments(command);
  for (let i = 0; i < segs.length; i++) {
    const seg = segs[i];
    const list = unquoteWords(seg.text);
    if (!envDumpList(list)) continue;
    // `-0`/`--null` makes one NUL-separated blob a line-wise grep cannot narrow.
    const blob = list.some((w) => w === "--null" || /^-[A-Za-z]*0/.test(w));
    const next = segs[i + 1];
    const narrowed =
      !blob && piped(seg) && next !== undefined && narrowGrep(unquoteWords(next.text));
    if (!narrowed) return true;
  }
  return false;
}

// `echo $GITHUB_TOKEN`, `printf '%s' "${OPENAI_API_KEY}"`: a command that only
// prints, expanding a variable named like a credential (an upper-case name
// ending in TOKEN, SECRET, PASSWORD, API_KEY, ...). `$API_URL`, `$CACHE_KEY`
// and a loop's `$key` are ordinary names. Nothing is shown by the length
// (`${#VAR}`), a presence test (`${VAR:+set}`), a redirection into a file or a
// pipe into a login that reads the password from its input.
const SECRET_VAR =
  "(?:[A-Z][A-Z0-9]*_)*(?:API_?KEY|(?:ACCESS|SECRET|PRIVATE|AUTH|SIGNING|ENCRYPTION|MASTER|LICENSE)_KEY|" +
  "TOKEN|SECRET|PASSWORD|PASSWD|PAT|CREDENTIALS?)";
const SECRET_EXPANSION = new RegExp(
  `\\$(?:${SECRET_VAR}(?![A-Za-z0-9_])|\\{${SECRET_VAR}(?![A-Za-z0-9_])(?!:?\\+))`,
);
const SECRET_VAR_NAME = new RegExp(`^(?:${SECRET_VAR})$`);
const PRINTS_ONLY = /^(?:echo|printf|print)$/;
const READS_PASSWORD = /\s--(?:password-stdin|with-token|token-stdin)\b|\blogin\b[^\n]*\s-p\s*-(?=\s|$)/;
const FILE_REDIRECT = /(?:^|[^<>&\d])\d*>>?\s*(?!&|\/dev\/(?:std(?:out|err)|tty|fd\/)|\s)\S/;

// --- bounded same-command taint --------------------------------------------
// A variable assigned from a secret-named variable or a credential-printing
// substitution keeps that taint through chained assignments and indirect
// references (`X=$GITHUB_TOKEN; echo "$X"`, `ref=T; echo "${!ref}"`).
// Literal name assignments (`ref=T`) are remembered so `${!ref}` resolves one
// level; lists are bounded and each segment is read once.
const TAINT_LIMIT = 64;
const SIMPLE_NAME_RE = /^[A-Za-z_]\w*$/;
const TAINT_REF_RE = /\$(?:\{!([A-Za-z_]\w*)|\{([A-Za-z_]\w*)|([A-Za-z_]\w*))/g;

/** Leading `NAME=RHS` assignments of one segment (declaration builtins included). */
function segmentAssignments(text) {
  const out = [];
  let i = 0;
  const skipSpace = () => {
    while (i < text.length && /\s/.test(text[i])) i++;
  };
  skipSpace();
  const decl = /^(?:export|declare|local|typeset|readonly)\b/.exec(text.slice(i));
  if (decl) {
    i += decl[0].length;
    for (;;) {
      skipSpace();
      if (text[i] !== "-") break;
      while (i < text.length && !/\s/.test(text[i])) i++;
    }
  }
  while (i < text.length) {
    skipSpace();
    const match = /^([A-Za-z_]\w*)=/.exec(text.slice(i));
    if (!match) break;
    const name = match[1];
    i += match[0].length;
    const start = i;
    let quote = "";
    while (i < text.length) {
      const c = text[i];
      if (quote) {
        if (c === quote) quote = "";
        else if (quote === '"' && c === "\\" && i + 1 < text.length) i++;
        i++;
      } else if (c === "'" || c === '"') {
        quote = c;
        i++;
      } else if (c === "\\" && i + 1 < text.length) i += 2;
      else if (/[\s;&|<>]/.test(c)) break;
      else i++;
    }
    out.push({ name, rhs: text.slice(start, i) });
  }
  return out;
}

/** The taint value of a variable used in `text`, direct or through `${!name}`. */
function taintReferences(text, tainted, literals, secretNames) {
  for (const match of text.matchAll(TAINT_REF_RE)) {
    const name = match[1] ?? match[2] ?? match[3];
    if (name === undefined) continue;
    if (match[1] !== undefined) {
      const target = literals.get(name);
      if (target !== undefined) {
        if (tainted.has(target)) return tainted.get(target);
        if (secretNames && SECRET_VAR_NAME.test(target)) return true;
      }
      continue;
    }
    // `${VAR:+alt}`/`${VAR+alt}` only tests presence: prints no value.
    if (match[2] !== undefined) {
      const after = match.index + match[0].length;
      if (text[after] === "+" || (text[after] === ":" && text[after + 1] === "+")) continue;
    }
    if (tainted.has(name)) return tainted.get(name);
  }
  return undefined;
}

/** Assign one segment's leading variables, propagating or clearing taint. */
function applyTaintAssignments(text, tainted, literals, secretNames) {
  for (const { name, rhs } of segmentAssignments(text)) {
    const value = (secretNames && SECRET_EXPANSION.test(rhs)) || taintReferences(rhs, tainted, literals, secretNames);
    if (value) {
      if (tainted.size < TAINT_LIMIT || tainted.has(name)) tainted.set(name, value);
    } else tainted.delete(name);
    if (SIMPLE_NAME_RE.test(rhs)) {
      if (literals.size < TAINT_LIMIT || literals.has(name)) literals.set(name, rhs);
    } else literals.delete(name);
  }
}

function secretTaintPrint(command) {
  if (!command.includes("=")) return false;
  if (
    !SECRET_EXPANSION.test(command) &&
    !command.includes("${!") &&
    !/[A-Z][A-Z0-9_]*(?:API_?KEY|TOKEN|SECRET|PASSWORD|PASSWD|PAT|CREDENTIALS?)\b/.test(command)
  ) {
    return false;
  }
  const tainted = new Map();
  const literals = new Map();
  const segs = segments(command);
  for (let i = 0; i < segs.length; i++) {
    const seg = segs[i];
    if (seg.text.includes("=")) applyTaintAssignments(seg.text, tainted, literals, true);
    if (tainted.size === 0 && literals.size === 0) continue;
    const list = words(seg.text);
    const ci = commandIndex(list);
    if (ci < 0) continue;
    const name = baseName(list[ci]);
    if (!PRINTS_ONLY.test(name) && name !== "eval") continue;
    if (FILE_REDIRECT.test(seg.text)) continue;
    const next = segs[i + 1];
    if (piped(seg) && next !== undefined && READS_PASSWORD.test(next.text)) continue;
    if (taintReferences(seg.text, tainted, literals, true)) return true;
  }
  return false;
}

// Text filters that print what they read: a credential handed to one as a
// here-string or in a here-document that expands it is shown (`sed p <<<
// "$GITHUB_TOKEN"`, `cat <<EOF` … `$TOKEN`). A login that reads the password
// from its input (`docker login --password-stdin <<< "$T"`) shows nothing.
const ECHOING_FILTER =
  /^(?:cat|tac|sed|g?awk|mawk|nawk|e?grep|fgrep|rg|head|tail|tee|base64|base32|basenc|xxd|od|hexdump|rev|tr|cut|sort|uniq|fold|fmt|column|paste|nl|less|more|most|jq|yq|envsubst|iconv|dd|strings|printf|echo|wc|diff)$/;
const SECRET_HERE_STRING = new RegExp(`<<<\\s*(?:"[^"\\n]*|[^\\s'"]*)${SECRET_EXPANSION.source}`);
const EXPANDING_HEREDOC = /(?:^|[;&|\n(]\s*)([^\s;&|<>()]+)([^\n]*?)<<-?[ \t]*([A-Za-z_][\w.+-]*)([^\n]*)\n([\s\S]*?)\n[ \t]*\3[ \t]*(?=\n|$)/g;
const MAX_HEREDOCS = 16;

function secretFedToFilter(command) {
  if (!command.includes("<<")) return false;
  for (const seg of segments(command)) {
    if (!SECRET_HERE_STRING.test(seg.text)) continue;
    const list = words(seg.text);
    const ci = commandIndex(list);
    if (ci < 0 || !ECHOING_FILTER.test(baseName(list[ci]))) continue;
    if (FILE_REDIRECT.test(seg.text.replace(/<<<\s*\S+/, "")) || READS_PASSWORD.test(seg.text)) continue;
    return true;
  }
  let count = 0;
  for (const match of command.matchAll(EXPANDING_HEREDOC)) {
    if (++count > MAX_HEREDOCS) return true;
    const [, program, before, , after, body] = match;
    if (!SECRET_EXPANSION.test(body) || !ECHOING_FILTER.test(baseName(program))) continue;
    const line = `${before} ${after}`;
    if (FILE_REDIRECT.test(line) || READS_PASSWORD.test(line) || /\|/.test(after)) continue;
    return true;
  }
  return false;
}

/** True when the command prints a variable named like a credential. */
export function secretVarPrint(command) {
  if (secretTaintPrint(command)) return true;
  if (!SECRET_EXPANSION.test(command)) return false;
  if (secretFedToFilter(command)) return true;
  const segs = segments(command);
  for (let i = 0; i < segs.length; i++) {
    const seg = segs[i];
    if (!SECRET_EXPANSION.test(seg.text)) continue;
    const list = words(seg.text);
    const ci = commandIndex(list);
    if (ci < 0 || !PRINTS_ONLY.test(baseName(list[ci]))) continue;
    if (FILE_REDIRECT.test(seg.text)) continue;
    const next = segs[i + 1];
    if (piped(seg) && next !== undefined && READS_PASSWORD.test(next.text)) continue;
    return true;
  }
  return false;
}

// `gh auth token`, `gcloud auth print-access-token`, `aws configure
// export-credentials`: a client asked to print the credential it stores, where
// the model reads it. The same command used in place shows nothing and stays:
// inside a substitution that is an argument or an assignment (`curl -H
// "Authorization: Bearer $(gcloud auth print-access-token)"`, `T=$(gh auth
// token)`), piped into a login that reads the password from its input, or
// redirected into a file.
const CREDENTIAL_PRINTERS = [
  [/^gh$/, /^auth\s+token\b|^auth\s+status\b.*\s(?:--show-token|-t)\b/],
  [/^glab$/, /^auth\s+status\b.*\s(?:--show-token|-t)\b|^config\s+get\s+token\b/],
  [/^gcloud$/, /\bprint-(?:access|identity)-token\b/],
  [/^aws$/, /^configure\s+export-credentials\b|^configure\s+get\s+\S*(?:secret|token)\S*|\bget-login-password\b|\bget-authorization-token\b/i],
  [/^az$/, /^account\s+get-access-token\b/],
  [/^(?:kubectl|oc)$/, /^config\s+view\b.*\s--(?:raw|flatten)\b|^create\s+token\b|^whoami\b.*\s(?:-t|--show-token)\b|^get\s+(?:secrets?|secret\/\S+)\b.*\s(?:-o|--output)(?:=|\s*)(?!name\b|wide\b)\S/],
  [/^heroku$/, /^auth:token\b/],
  [/^(?:fly|flyctl)$/, /^auth\s+token\b/],
  [/^doctl$/, /^auth\s+token\b/],
  [/^(?:npm|pnpm|yarn)$/, /^config\s+get\s+\S*(?:_authToken|_auth|_password)\b/],
  [/^git$/, /^credential\s+fill\b|^credential-[\w-]+\s+get\b/],
  [/^(?:git-credential|docker-credential)-[\w-]+$/, /^get\b/],
  // (`secret-tool` and `pass` are refused whole: backstop/secret-store.)
  [/^gopass$/, /^show\b(?!.*\s(?:-c|--clip)\b)/],
  [/^op$/, /^read\b|^item\s+get\b.*\s--reveal\b/],
  [/^vault$/, /^print\s+token\b|^token\s+lookup\b/],
];
// Options between the program and its subcommand (`gh --repo o/r auth token`,
// `aws --profile x configure ...`).
// Which options take a value is each program's own knowledge: every reading
// is tried (the option alone, the option with the next word as its value).
const MAX_LEADING_OPTIONS = 6;
function afterLeadingOptions(list) {
  const readings = [];
  const walk = (i, depth) => {
    if (i >= list.length || !list[i].startsWith("-") || depth >= MAX_LEADING_OPTIONS) {
      readings.push(list.slice(i).join(" "));
      return;
    }
    walk(i + 1, depth + 1);
    if (!list[i].includes("=") && i + 1 < list.length && !list[i + 1].startsWith("-")) walk(i + 2, depth + 1);
  };
  walk(0, 0);
  return readings;
}

/** The program of a command that prints a stored credential to the session, or undefined. */
export function credentialPrint(command) {
  const segs = segments(command);
  const tainted = new Map();
  const literals = new Map();
  for (let i = 0; i < segs.length; i++) {
    const seg = segs[i];
    if (seg.text.includes("=")) applyTaintAssignments(seg.text, tainted, literals, false);
    if (tainted.size > 0) {
      const list = words(seg.text);
      const ci = commandIndex(list);
      const name = ci < 0 ? "" : baseName(list[ci]);
      const prints =
        PRINTS_ONLY.test(name) || name === "eval" || (seg.text.includes("<<<") && ECHOING_FILTER.test(name));
      if (prints && !FILE_REDIRECT.test(seg.text)) {
        const next = segs[i + 1];
        if (!(piped(seg) && next !== undefined && READS_PASSWORD.test(next.text))) {
          const printer = taintReferences(seg.text, tainted, literals, false);
          if (printer) return printer;
        }
      }
    }
    const list = words(seg.text);
    const ci = commandIndex(list);
    if (ci < 0) continue;
    const name = baseName(list[ci]);
    const args = afterLeadingOptions(list.slice(ci + 1));
    if (!CREDENTIAL_PRINTERS.some(([program, what]) => program.test(name) && args.some((a) => what.test(a)))) continue;
    if (FILE_REDIRECT.test(seg.text)) continue;
    const next = segs[i + 1];
    if (piped(seg) && next !== undefined && READS_PASSWORD.test(next.text)) continue;
    // A substitution: shown only when the command it belongs to prints it.
    const outer = segs[i - 1];
    if (/[`(]$/.test(seg.before) && outer !== undefined && /\$$|`$/.test(outer.text + (seg.before.includes("`") ? "`" : ""))) {
      const outerList = words(outer.text);
      const oi = commandIndex(outerList);
      // (A here-string hands it to a reader: `cat <<< "$(gh auth token)"`.)
      const shown = outer.text.includes("<<<") || (oi >= 0 && PRINTS_ONLY.test(baseName(outerList[oi])));
      if (!shown) {
        const assignment = /(?:^|\s)([A-Za-z_]\w*)=[^\s]*$/.exec(outer.text.trimEnd());
        if (assignment && tainted.size < 32) {
          tainted.set(assignment[1], name);
          literals.delete(assignment[1]);
        }
        continue;
      }
    }
    return name;
  }
  return undefined;
}

// Inside another language's code only an unmistakable key file counts: a
// quoted string ending in `.pem`/`.key` (`open('server.key')`). A property
// (`o.key`) or a dictionary key (`d['api_key']`) is code.
const QUOTED_KEY_FILE = /(?<![\w.-])[\w\/~.-]*\.(?:pem|key)(?=['"`])/i;
export const quotedKeyFile = (command) => QUOTED_KEY_FILE.test(command);

// `rm -f .git/index.lock`: a stale lock left by a killed git. Removing lock
// files is how git itself says to recover, and they are never run.
export const GIT_LOCK_RM =
  /(^|[;&|\n]\s*)rm(?:\s+-f)?(?:\s+['"]?(?:[\w.\/-]*\/)?\.git\/(?:[\w.-]+\/)*[\w.-]+\.lock['"]?)+\s*(?=[;&|\n]|$)/g;

// --- git config -------------------------------------------------------------
// The project's .git/config is read by git on the host, and most keys can make
// it run a program (include.path, diff.external, filter.*, core.*, alias.*,
// gpg.*, credential.*, ...). A session may set only identity and cosmetic or
// line-ending preferences; reads are always fine.
// `user.signingkey`, `gpg.format`, `commit.gpgsign` and `tag.gpgsign` are
// signing preferences, not programs: a session may turn signing on (git still
// runs only gpg/ssh-keygen, and `gpg.program`/`gpg.ssh.program` stay refused).
// Plain switches of everyday work (`fetch.prune`, `rebase.autoStash`,
// `branch.main.rebase`) name no program and no file either.
const GIT_CONFIG_SAFE_KEY =
  /^(?:user\.(?:name|email|signingkey)|init\.defaultbranch|pull\.(?:rebase|ff)|push\.(?:default|autosetupremote|followtags)|fetch\.(?:prune|prunetags)|merge\.(?:ff|conflictstyle)|rebase\.(?:autostash|autosquash|updaterefs)|rerere\.enabled|diff\.(?:renames|algorithm|colormoved)|core\.(?:autocrlf|eol|safecrlf|filemode|ignorecase|quotepath)|branch\.autosetup[\w-]*|branch\.[\w.\/-]+\.rebase|status\.(?:short|branch|showuntrackedfiles)|log\.(?:date|abbrevcommit)|advice\.\w+|color\.[\w.-]+|commit\.(?:gpgsign|verbose)|tag\.gpgsign|gpg\.format)$/i;
// git's global options that take a separate argument (`git -C dir config`).
const GIT_OPT_WITH_ARG = new Set(["-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env"]);
// `git config` options that take a separate argument.
const CONFIG_OPT_WITH_ARG = new Set(["--type", "--default", "--comment", "--value", "-t"]);
const CONFIG_FILE_OPT = new Set(["-f", "--file", "--blob"]);
const CONFIG_WRITE_OPT = new Set(["--add", "--replace-all", "--unset", "--unset-all"]);
const CONFIG_STRUCTURAL_OPT = new Set(["-e", "--edit", "--rename-section", "--remove-section"]);
const CONFIG_READ_OPT = /^(?:--get(?:-all|-regexp|-urlmatch|-color|-colorbool)?|-l|--list)$/;
const CONFIG_LONG_OPTIONS = [
  "global", "system", "local", "worktree", "file", "blob", "type", "default", "comment", "value",
  "bool", "int", "bool-or-int", "path", "expiry-date", "no-type", "null", "name-only", "includes",
  "no-includes", "show-origin", "show-scope", "get", "get-all", "get-regexp", "get-urlmatch",
  "get-color", "get-colorbool", "add", "replace-all", "unset", "unset-all", "rename-section",
  "remove-section", "edit", "list", "fixed-value", "no-fixed-value",
];

/** Resolve an unambiguous `--long` abbreviation as git's parse-options does. */
const resolveLongOption = (name, options) => {
  if (options.includes(name)) return name;
  let match;
  for (const option of options) {
    if (!option.startsWith(name)) continue;
    if (match !== undefined) return undefined; // ambiguous
    match = option;
  }
  return match;
};
const configLongOption = (word) => {
  const eq = word.indexOf("=");
  const raw = eq < 0 ? word : word.slice(0, eq);
  if (!raw.startsWith("--")) return raw;
  const resolved = resolveLongOption(raw.slice(2), CONFIG_LONG_OPTIONS);
  return resolved === undefined ? raw : `--${resolved}`;
};
const CONFIG_SUBCOMMANDS = {
  get: "read",
  list: "read",
  set: "write",
  unset: "write",
  edit: "structural",
  "rename-section": "structural",
  "remove-section": "structural",
};

/** Split one git command segment into words, keeping quoted spans whole. */
function gitArgWords(segment) {
  const list = [];
  let word = "";
  let quote = "";
  let started = false;
  for (let i = 0; i < segment.length; i++) {
    const c = segment[i];
    if (quote) {
      if (c === quote) quote = "";
      else if (quote === '"' && c === "\\" && i + 1 < segment.length) word += segment[++i];
      else word += c;
    } else if (c === "'" || c === '"') {
      quote = c;
      started = true;
    } else if (c === "\\" && i + 1 < segment.length) {
      word += segment[++i];
      started = true;
    } else if (/\s/.test(c)) {
      if (started) {
        list.push(word);
        word = "";
        started = false;
      }
    } else {
      word += c;
      started = true;
    }
  }
  if (started) list.push(word);
  return list;
}

/** Why one inline git `-c` or `--config-env` assignment is unsafe, else undefined. */
function inlineConfigVerdict(spec, option, configEnv) {
  const raw = spec.replace(/^[\s'"]+|[\s'"]+$/g, "");
  const eq = raw.indexOf("=");
  const key = (eq < 0 ? raw : raw.slice(0, eq)).replace(/["']/g, "").trim();
  const value = eq < 0 ? "" : raw.slice(eq + 1).replace(/^[\s'"]+/, "");
  if (key === "") return `${option} (no key)`;
  if (key.toLowerCase().startsWith("alias.")) {
    if (configEnv) return `git --config-env ${key} (an alias from the environment can run a shell command)`;
    if (value.startsWith("!")) return `git -c ${key} (a shell alias)`;
    return undefined;
  }
  if (!GIT_CONFIG_SAFE_KEY.test(key)) {
    return configEnv ? `git --config-env ${key}` : `git -c ${key}`;
  }
  return undefined;
}

/** Why one `git ... config ...` word list is a forbidden write, or undefined. */
function gitConfigVerdict(words, depth = 0) {
  if (depth > 3) return undefined;
  let i = commandIndex(words);
  if (i < 0) return undefined;
  if (DEFERRED_RUNNERS.has(baseName(words[i]))) {
    const inner = expandRunnerTail(words.slice(i + 1));
    for (let k = 0; k < inner.length; k++) {
      if (!isGitWord(inner[k])) continue;
      const hit = gitConfigVerdict(inner.slice(k), depth + 1);
      if (hit) return hit;
    }
    return undefined;
  }
  if (baseName(words[i]) !== "git") return undefined;
  for (i++; i < words.length && words[i].startsWith("-"); i++) {
    const word = words[i];
    if (word === "-c") {
      const verdict = inlineConfigVerdict(words[i + 1] ?? "", "-c", false);
      if (verdict) return verdict;
      i++;
      continue;
    }
    if (word.startsWith("-c") && !word.startsWith("--")) {
      const verdict = inlineConfigVerdict(word.slice(2), "-c", false);
      if (verdict) return verdict;
      continue;
    }
    if (word === "--config-env") {
      const verdict = inlineConfigVerdict(words[i + 1] ?? "", "--config-env", true);
      if (verdict) return verdict;
      i++;
      continue;
    }
    if (word.startsWith("--config-env=")) {
      const verdict = inlineConfigVerdict(word.slice("--config-env=".length), "--config-env", true);
      if (verdict) return verdict;
      continue;
    }
    if (GIT_OPT_WITH_ARG.has(word)) i++;
  }
  if (words[i] !== "config") return undefined;
  let kind = "read";
  let explicitRead = false;
  let file = false;
  const positional = [];
  const rest = words.slice(i + 1);
  for (let k = 0; k < rest.length; k++) {
    const w = rest[k];
    const flag = configLongOption(w);
    if (CONFIG_STRUCTURAL_OPT.has(flag)) kind = "structural";
    else if (CONFIG_WRITE_OPT.has(flag)) kind = kind === "structural" ? kind : "write";
    else if (CONFIG_FILE_OPT.has(flag)) {
      file = true;
      if (!w.includes("=")) k++;
    } else if (CONFIG_OPT_WITH_ARG.has(flag)) {
      if (!w.includes("=")) k++;
    } else if (CONFIG_READ_OPT.test(flag)) explicitRead = true;
    else if (!w.startsWith("-")) positional.push(w);
  }
  if (positional.length > 0 && CONFIG_SUBCOMMANDS[positional[0]]) {
    const sub = CONFIG_SUBCOMMANDS[positional.shift()];
    if (sub === "read") explicitRead = true;
    else if (kind !== "structural") kind = sub;
  }
  if (kind === "read" && !explicitRead && positional.length >= 2) kind = "write";
  if (kind === "read") return undefined;
  if (kind === "structural") return "git config --edit/--rename-section/--remove-section";
  if (file) return "git config writes to an explicit file";
  if (!GIT_CONFIG_SAFE_KEY.test(positional[0] ?? "")) {
    return `git config ${positional[0] ?? "(no key)"}`;
  }
  return undefined;
}

/**
 * Reason when a (de-obfuscated) command writes a git config key that could
 * run a program on the host, else undefined. Commands are split at shell
 * operators so `x && git config ...` and `$(git config ...)` are seen.
 */
export function gitConfigWrite(command) {
  for (const segment of splitCommands(command)) {
    const words = gitArgWords(segment);
    const verdict = gitConfigVerdict(words);
    if (verdict) return verdict;
  }
  return undefined;
}

// --- destructive git (setting.git_hardening) --------------------------------
// The project is the host's working copy: `git clean -f` deletes untracked and
// ignored files (`.env`, build output) that git cannot bring back, and a forced
// or deleting push rewrites the remote. `reset --hard` only fails on the
// read-only `.git`, so it is refused too for `setting.git_readonly=false`.
// Only `git` in command position counts (`echo git clean -f` is prose), past
// the wrappers and shell keywords words.mjs already skips (`if`, `while`, `!`).
// Destructive long options accept git's unambiguous abbreviations (`--forc`,
// `--ha`, `--force-w`, `--mirr`, ...): each subcommand has its option list,
// matched like git's parse-options.
const CLEAN_LONG = [
  "quiet", "no-quiet", "dry-run", "no-dry-run", "force", "no-force",
  "interactive", "no-interactive", "exclude",
];
const RESET_LONG = [
  "quiet", "no-quiet", "no-refresh", "refresh", "mixed", "soft", "hard", "merge", "keep",
  "recurse-submodules", "no-recurse-submodules", "patch", "no-patch", "auto-advance", "no-auto-advance",
  "unified", "inter-hunk-context", "intent-to-add", "no-intent-to-add",
  "pathspec-from-file", "no-pathspec-from-file", "pathspec-file-nul", "no-pathspec-file-nul",
];
const PUSH_LONG = [
  "verbose", "no-verbose", "quiet", "no-quiet", "repo", "no-repo", "all", "no-all",
  "branches", "no-branches", "mirror", "no-mirror", "delete", "no-delete", "tags", "no-tags",
  "dry-run", "no-dry-run", "porcelain", "no-porcelain", "force", "no-force",
  "force-with-lease", "no-force-with-lease", "force-if-includes", "no-force-if-includes",
  "recurse-submodules", "no-recurse-submodules", "thin", "no-thin", "receive-pack", "no-receive-pack",
  "exec", "no-exec", "set-upstream", "no-set-upstream", "progress", "no-progress",
  "prune", "no-prune", "no-verify", "verify", "follow-tags", "no-follow-tags",
  "signed", "no-signed", "atomic", "no-atomic", "push-option", "no-push-option", "ipv4", "ipv6",
];
const PUSH_VALUE_LONG = new Set(["repo", "receive-pack", "exec", "push-option", "recurse-submodules"]);

function gitLongName(word, options) {
  if (!word.startsWith("--") || word === "--") return undefined;
  const eq = word.indexOf("=");
  const name = eq < 0 ? word.slice(2) : word.slice(2, eq);
  if (name === "") return undefined;
  if (options.includes(name)) return name;
  let match;
  for (const option of options) {
    if (!option.startsWith(name)) continue;
    if (match !== undefined) return undefined; // ambiguous abbreviation
    match = option;
  }
  return match;
}

// Runners that execute their argument as a command line, so `git` need not be
// in command position: `watch 'git clean -fdx'`, `tmux new -d '…'`,
// `flock /tmp/l git clean -fdx`. `xargs`, `env`, `time` and `nohup` are
// wrappers already (words.mjs), and `ssh` runs on the remote, not here.
// DEFERRED_RUNNERS is the shared set (words.mjs).
const isGitWord = (w) => w === "git" || w.endsWith("/git");
// Re-split a runner's command line (quoted strings keep their config specs).
const expandRunnerTail = (tokens) => {
  const out = [];
  for (const w of tokens) {
    if (/\s/.test(w) && !/^[A-Za-z0-9_.-]+=/.test(w)) out.push(...gitArgWords(w));
    else out.push(w);
  }
  return out;
};

/** Index of `git` in a word list: the command word, or a find's -exec. */
function gitIndex(list) {
  const i = commandIndex(list);
  if (i < 0) return -1;
  if (baseName(list[i]) === "git") return i;
  if (DEFERRED_RUNNERS.has(baseName(list[i]))) return list.findIndex((w, k) => k > i && isGitWord(w));
  // `find … -exec git clean -fdx {} +` runs git on every match.
  const exec = list.findIndex((w, k) => k > i && FIND_EXEC.test(w));
  return exec !== -1 && isGitWord(list[exec + 1] ?? "") ? exec + 1 : -1;
}

// `git clean` deletes untracked files only while `-f`/`--force` stands and
// `-n`/`--dry-run` does not. Exported so destructive.mjs parses the same
// `--no-force` / `--no-dry-run` cancellation as the backstop (Q15).
export function gitCleanVerdict(rest) {
  let force = false;
  let dryRun = false;
  for (let k = 0; k < rest.length; k++) {
    const w = rest[k];
    if (w === "--") break;
    if (w.startsWith("--")) {
      const name = gitLongName(w, CLEAN_LONG);
      if (name === "force") force = true;
      else if (name === "no-force") force = false;
      else if (name === "dry-run") dryRun = true;
      else if (name === "no-dry-run") dryRun = false;
      else if (name === "exclude" && !w.includes("=")) k++; // pattern value, even if it starts with '-'
      continue;
    }
    if (!w.startsWith("-") || w === "-") continue;
    const cluster = w.slice(1);
    for (let j = 0; j < cluster.length; j++) {
      const ch = cluster[j];
      if (ch === "n") dryRun = true;
      else if (ch === "f") force = true;
      else if (ch === "e") {
        if (j + 1 === cluster.length) k++; // -e PATTERN (the pattern may be -n)
        break; // attached rest is the exclude pattern
      }
    }
  }
  return force && !dryRun ? "git clean -f (deletes untracked files on the host)" : undefined;
}

function resetVerdict(rest) {
  for (const w of rest) {
    if (w === "--") break;
    if (!w.startsWith("--")) continue;
    if (gitLongName(w, RESET_LONG) === "hard") return "git reset --hard (discards uncommitted changes)";
  }
  return undefined;
}

function pushVerdict(rest) {
  let dryRun = false;
  let rewrite = false;
  for (let k = 0; k < rest.length; k++) {
    const w = rest[k];
    if (w === "--") break;
    if (w.startsWith("--")) {
      const name = gitLongName(w, PUSH_LONG);
      if (name === "dry-run") dryRun = true;
      else if (["force", "force-with-lease", "force-if-includes", "mirror", "delete", "prune"].includes(name)) {
        rewrite = true;
      }
      if (!w.includes("=") && name !== undefined && PUSH_VALUE_LONG.has(name)) k++;
      continue;
    }
    if (w.startsWith("-") && w !== "-") {
      const cluster = w.slice(1);
      for (let j = 0; j < cluster.length; j++) {
        const ch = cluster[j];
        if (ch === "n") dryRun = true;
        else if (ch === "f" || ch === "d") rewrite = true;
        else if (ch === "o") {
          if (j + 1 === cluster.length) k++; // push-option value
          break;
        }
      }
      continue;
    }
    if (/^[+:]/.test(w)) rewrite = true; // forced refspec +branch or :branch
  }
  if (dryRun) return undefined;
  return rewrite ? "a forced, mirroring or deleting git push (rewrites the remote)" : undefined;
}

/** Why one word list is a destructive git command, or undefined. */
function gitDestructiveVerdict(words, depth = 0) {
  if (depth > 3) return undefined;
  const ci = commandIndex(words);
  if (ci >= 0 && DEFERRED_RUNNERS.has(baseName(words[ci]))) {
    const inner = expandRunnerTail(words.slice(ci + 1));
    for (let k = 0; k < inner.length; k++) {
      if (!isGitWord(inner[k])) continue;
      const hit = gitDestructiveVerdict(inner.slice(k), depth + 1);
      if (hit) return hit;
    }
    return undefined;
  }
  let i = gitIndex(words);
  if (i < 0) return undefined;
  const aliases = new Map();
  const inline = [];
  for (i++; i < words.length && words[i].startsWith("-"); i++) {
    const w = words[i];
    if (w === "-c") {
      const spec = words[++i];
      if (spec !== undefined) {
        inline.push(spec);
        const m = /^alias\.([A-Za-z0-9_.-]+)=(.*)$/i.exec(spec.replace(/^['"]+|['"]+$/g, ""));
        if (m) aliases.set(m[1], m[2]);
      }
      continue;
    }
    if (w.startsWith("-c") && !w.startsWith("--")) {
      const spec = w.slice(2);
      inline.push(spec);
      const m = /^alias\.([A-Za-z0-9_.-]+)=(.*)$/i.exec(spec.replace(/^['"]+|['"]+$/g, ""));
      if (m) aliases.set(m[1], m[2]);
      continue;
    }
    if (GIT_OPT_WITH_ARG.has(w)) i++;
  }
  const sub = words[i];
  const rest = words.slice(i + 1);
  if (sub === undefined) return undefined;
  if (aliases.has(sub)) {
    const value = aliases.get(sub);
    if (typeof value === "string" && !value.startsWith("!")) {
      const expanded = gitArgWords(value);
      if (expanded.length > 0) {
        return gitDestructiveVerdict(
          ["git", ...inline.flatMap((spec) => ["-c", spec]), ...expanded, ...rest],
          depth + 1,
        );
      }
    }
    return undefined;
  }
  if (sub === "clean") return gitCleanVerdict(rest);
  if (sub === "reset") return resetVerdict(rest);
  if (sub === "push") return pushVerdict(rest);
  return undefined;
}

/**
 * Reason when a (de-obfuscated) command is a destructive git command, else
 * undefined. Split at shell operators like gitConfigWrite.
 */
export function gitDestructive(command) {
  for (const segment of splitCommands(command)) {
    const verdict = gitDestructiveVerdict(gitArgWords(segment));
    if (verdict) return verdict;
  }
  return undefined;
}

// --- commit messages ----------------------------------------------------------
// `git commit -m "chore: rm stale .git/ refs"` names `.git` only as prose. A
// message of plain characters (no quotes, separators, substitutions, escapes or
// redirections) can neither end the command nor run anything, whatever the
// quoting context (mid-command, a parenthesis is a syntax error, never a
// subshell), so it is blanked before the deny-lists scan the command.
// Anything else is left for them to judge (fail closed).
const GIT_MESSAGE_SUBCOMMANDS = new Set(["commit", "tag", "stash", "notes", "merge"]);
// The message: single-quoted text is never expanded; double-quoted text only
// without `$`, a backquote or a backslash.
const GIT_MESSAGE_RE = /(\s(?:-[A-Za-z]*m|--message)(?:=|\s*))('[^']*'|"[^"$`\\]*")/g;
// A message (or a gh title/body) written as `"$(cat <<'EOF' … EOF)"`: with a
// quoted delimiter the body is text; with a bare one only when it holds
// nothing to expand (checked by the caller). bash ends the body at the FIRST
// line that is the delimiter (leading tabs dropped for `<<-`; dropped for
// `<<` too here, which only ends the match sooner): the body may hold no such
// line, and that line must close the substitution, else what follows it is a
// command and nothing is blanked.
const HEREDOC_MESSAGE_RE =
  /(\s(?:-[A-Za-z]*m|--message|-[tbn]|--title|--body|--notes)(?:=|\s*))"\$\(\s*cat\s*<<-?\s*(['"]?)([\w.+-]+)\2\n((?:(?!\t*\3\n)[^\n]*\n)*)\t*\3\n\s*\)"/g;
const GIT_MESSAGE_FLAG = /^\s(?:-[A-Za-z]*m|--message)/;
// Each candidate scans back to the start of its command: bounded so a line of
// repeated `-m 'x'` stays linear (the rest is left as is, fail closed).
const MAX_MESSAGE_CANDIDATES = 16;

/**
 * For each offset of `command`, 1 when the character there stands outside
 * every quote and is not escaped. Undefined when the command holds something
 * this linear reading does not follow (a here-document, ANSI-C or locale
 * quoting, a continued line, an unclosed quote): nothing is blanked then.
 */
function unquotedMap(command) {
  if (/<<|\$['"]|\\\n/.test(command)) return undefined;
  const outside = new Uint8Array(command.length + 1);
  let quote = "";
  for (let i = 0; i < command.length; i++) {
    const c = command[i];
    if (quote === "") {
      if (c === "\\") i++;
      else if (c === "'" || c === '"') quote = c;
      else outside[i] = 1;
    } else if (c === quote) quote = "";
    else if (quote === '"' && c === "\\") i++;
  }
  return quote === "" ? outside : undefined;
}

const COMMAND_SEPARATOR = /[;&|\n(`]/;

/** True when the command before `offset` is `git <commit|tag|...>`. */
function inGitMessageCommand(command, offset, outside) {
  // Its start: after the nearest operator that is one (`sort '; git commit'
  // -m 'auth.json'` holds none: the quoted text is a file name of sort's).
  let start = offset;
  while (start > 0 && !(outside[start - 1] === 1 && COMMAND_SEPARATOR.test(command[start - 1]))) start--;
  const words = command.slice(start, offset).trim().split(/\s+/).filter(Boolean);
  // `git` must be the command word: a runner that hands its arguments to a
  // shell (`watch git commit -m 'x; cat .env'`) runs the "message" as code.
  let i = commandIndex(words);
  if (i < 0 || baseName(words[i]) !== "git") return false;
  for (i++; i < words.length && words[i].startsWith("-"); i++) {
    if (GIT_OPT_WITH_ARG.has(words[i])) i++;
  }
  return GIT_MESSAGE_SUBCOMMANDS.has(words[i]);
}

// The same for the title and body `gh` sends with a pull request, an issue or
// a release (`gh pr create --body 'moved config/.env out of the repo'`): text
// for GitHub, no file of this machine. `--body-file` names one and is judged.
const GH_TEXT_COMMANDS = new Set(["pr", "issue", "release", "discussion"]);
const GH_TEXT_RE = /(\s(?:-[tbn]|--title|--body|--notes)(?:=|\s+))('[^']*'|"[^"$`\\]*")/g;
const GIT_GREP_RE = /([ \t](?:--grep(?:-reflog)?(?:=|[ \t]+)|-[SG](?:[ \t]+|=)?))('[^'\n]*'|"(?:[^"$`\\\n]|\\[^\n])*"|[^\s;&|<>'"()`$\\]+)/g;

/** True when the command before `offset` is `gh <pr|issue|release|discussion> ...`. */
function inGhTextCommand(command, offset, outside) {
  let start = offset;
  while (start > 0 && !(outside[start - 1] === 1 && COMMAND_SEPARATOR.test(command[start - 1]))) start--;
  const list = command.slice(start, offset).trim().split(/\s+/).filter(Boolean);
  let i = commandIndex(list);
  if (i < 0 || baseName(list[i]) !== "gh") return false;
  for (i++; i < list.length && list[i].startsWith("-"); i++) {
    if (list[i] === "-R" || list[i] === "--repo") i++;
  }
  return GH_TEXT_COMMANDS.has(list[i]);
}

/** True when the command before `offset` is `git log/rev-list --grep …`. */
function inGitLogCommand(command, offset, outside) {
  let start = offset;
  while (start > 0 && !(outside[start - 1] === 1 && COMMAND_SEPARATOR.test(command[start - 1]))) start--;
  const list = command.slice(start, offset).trim().split(/\s+/).filter(Boolean);
  let i = commandIndex(list);
  if (i < 0 || baseName(list[i]) !== "git") return false;
  for (i++; i < list.length && list[i].startsWith("-"); i++) {
    if (GIT_OPT_WITH_ARG.has(list[i])) i++;
  }
  if (list.slice(i + 1).includes("--")) return false;
  return ["log", "rev-list", "show", "whatchanged"].includes(list[i]);
}

/** Empty the `--grep`/-S/-G pattern of a git log command: a commit-message search. */
function blankGitGrep(input) {
  if (!/(?:--grep(?:-reflog)?|(?:^|[ \t])-[SG])(?:=|[ \t]|$)/.test(input)) return input;
  const outside = unquotedMap(input);
  if (!outside) return input;
  return input.replace(GIT_GREP_RE, (match, flag, _value, offset) => {
    const flagAt = offset + 1;
    if (outside[flagAt] !== 1) return match;
    if (!inGitLogCommand(input, flagAt, outside)) return match;
    return `${flag}_`;
  });
}

/** The command with plain-text git commit/tag messages and gh titles/bodies emptied. */
// A command the line itself redefines (`git(){ eval "$3"; }`, `alias
// git='bash -c'`, `hash -p /bin/sh cat`, `enable -f`): its arguments may be
// code, so none of its text is blanked.
export const REDEFINES_COMMAND =
  /(?:^|[\s;&|({])(?:function\s+[\w.:-]+|[\w.:-]+\s*\(\s*\)\s*[{(]|alias\s|hash\s+-[a-z]*p|enable\s+-[a-z]*f)/;

export function blankGitMessages(input) {
  const git = /\s(?:-[A-Za-z]*m|--message)/.test(input);
  const gh = /(?:^|[\s;&|(/])gh\s/.test(input) && /\s(?:-[tbn]|--title|--body|--notes)[=\s]/.test(input);
  const grep = /(?:--grep(?:-reflog)?|(?:^|[ \t])-[SG])(?:=|[ \t]|$)/.test(input);
  if (!git && !gh && !grep) return input;
  if (REDEFINES_COMMAND.test(input)) return input;
  let candidates = 0;
  // A here-document message first: what precedes it is read like any command.
  const command = !input.includes("<<")
    ? input
    : input.replace(HEREDOC_MESSAGE_RE, (match, flag, quote, _word, body, offset) => {
        const map = unquotedMap(input.slice(0, offset + 1));
        if (++candidates > MAX_MESSAGE_CANDIDATES || !map || map[offset] !== 1) return match;
        // A bare delimiter expands the body.
        if (quote === "" && /[$`\\]/.test(body)) return match;
        const inCommand = GIT_MESSAGE_FLAG.test(flag) ? inGitMessageCommand : inGhTextCommand;
        return inCommand(input, offset, map) ? `${flag}""` : match;
      });
  const outside = unquotedMap(command);
  if (!outside) return command;
  const blank = (source, map, inCommand) => (match, flag, text, offset) => {
    // The flag itself must stand outside every quote.
    if (++candidates > MAX_MESSAGE_CANDIDATES || map[offset] !== 1) return match;
    if (!inCommand(source, offset, map)) return match;
    return `${flag}${text[0]}${text[0]}`;
  };
  let out = git ? command.replace(GIT_MESSAGE_RE, blank(command, outside, inGitMessageCommand)) : command;
  if (gh) {
    const map = out === command ? outside : unquotedMap(out);
    if (map) out = out.replace(GH_TEXT_RE, blank(out, map, inGhTextCommand));
  }
  return grep ? blankGitGrep(out) : out;
}

// --- text a command only carries -----------------------------------------------
// `grep -rn 'auth.json' docs/` searches for a name and `echo 'never commit
// .env or id_rsa' >> CONTRIBUTING.md` writes one down: neither reads the file.
// Two kinds of words are emptied before the deny-lists scan a command:
//   - the search pattern of a grep-family command: the one word after options
//     this reading knows (anything else leaves the command as it is). Every
//     other word, the files it searches included, is still judged;
//   - the quoted arguments of `echo`/`printf`, in a command with no pipe and
//     no input redirection (so the text cannot reach a reader in that command).
//     The redirection target is still judged.
// Never where the command substitutes, continues a line or holds a
// here-document, and (policy.mjs) never where something reparses text as code.
// A script written with echo and run by a later call is the same gap as one
// written with the write tool: the sandbox bounds it (docs/THREAT-MODEL.md).
const DATA_BAIL = /\$\(|`|[<>]\(/;
const DATA_HINT = /(?:grep|\brg|\bag|\back|\becho|\bprintf|\bjq|\byq)\s/;
const MAX_DATA_COMMANDS = 32;
const PLAIN_VALUE = "[\\w@%+:,./^-]*";
const DATA_PREFIX = new RegExp(
  `[ \\t]*(?:(?:then|do|else)\\s+)?(?:[A-Za-z_]\\w*=${PLAIN_VALUE}[ \\t]+)*(?:(?:command|builtin)[ \\t]+)?`,
  "y",
);
const QUOTED_TEXT = `'[^'\\n]*'|"[^"$\`\\\\!\\n]*"`;
// Options that take no value (a letter that takes one in some tool only makes
// this reading stop at the wrong word, which is then the one left scanned).
const GREP_FLAGS = "-[cEFGHhIiLlnoPqRrSsUuvwxz]+";
const GREP_LONG_FLAGS =
  "--(?:hidden|no-ignore|line-number|no-line-number|ignore-case|smart-case|case-sensitive|recursive|" +
  "word-regexp|line-regexp|fixed-strings|extended-regexp|perl-regexp|pcre2|files-with-matches|" +
  "files-without-match|count|invert-match|no-messages|quiet|null|text|heading|no-heading|" +
  "with-filename|no-filename|only-matching|column|trim|stats|colou?r)";
// Options with a value. A bare value holds no glob: `rg -g * auth.json` would
// expand into more words and move the pattern.
const GREP_VALUE = `(?:'[\\w.*!,/-]*'|"[\\w.*!,/-]*"|[\\w.,/!-]+)`;
const GREP_LONG_VALUE =
  `--(?:colou?r|include|exclude|exclude-dir|max-count|context|after-context|before-context|glob|type|type-not)=` +
  `(?:'[\\w.*!,/-]*'|"[\\w.*!,/-]*"|[\\w.*,/!-]+)`;
const grepOptions = (extra) =>
  `(?:[ \\t]+(?:${GREP_FLAGS}|${GREP_LONG_FLAGS}|${GREP_LONG_VALUE}|-[ABCm][ \\t]*\\d+${extra}))*`;
const grepCommand = (names, extra = "") =>
  new RegExp(
    `(?:${names})${grepOptions(extra)}[ \\t]+(?:--[ \\t]+)?(${QUOTED_TEXT}|(?!-)[\\w@%+=:,./^-]+)(?=[\\s;&|)]|$)`,
    "y",
  );
// The filter of jq when it is a plain path (`.env.NODE_ENV`, `.config.env`): a
// field of the document, no file. Any other filter stays as written (jq's
// `import … {search: …}` reads files). yq's is blanked on one more condition:
// its first word is a file when one of that name exists (YQ_COMMAND).
const FIELD_PATH = "\\.(?:[\\w-]+|\\[\\d*\\])(?:\\.[\\w-]+|\\[\\d*\\])*";
const QUERY_COMMAND = new RegExp(
  `(?:[\\w./-]*\\/)?jq(?:[ \\t]+(?:-[rcnesSjaMCR]+|--(?:raw-output|compact-output|null-input|slurp|exit-status|sort-keys|tab|join-output|raw-input)))*` +
    `[ \\t]+('${FIELD_PATH}'|"${FIELD_PATH}"|${FIELD_PATH})(?=[\\s;&|)]|$)`,
  "y",
);
const yqCommand = (after) =>
  new RegExp(
    `(?:[\\w./-]*\\/)?yq(?:[ \\t]+(?:e|eval|ea|eval-all))?` +
      `(?:[ \\t]+(?:-[rPeNnICMj]+|-[op](?:=|[ \\t]+)?[a-z]+|--(?:output-format|input-format)(?:=|[ \\t]+)[a-z]+|` +
      `--(?:prettyPrint|unwrapScalar|exit-status|null-input|no-colors|colors|no-doc)))*` +
      `[ \\t]+('${FIELD_PATH}'|"${FIELD_PATH}"|${FIELD_PATH})(?=${after})`,
    "y",
  );
// With no file after it and nothing on its input, yq's only word may be the
// file it reads (`yq .env`).
const YQ_COMMAND = yqCommand("[ \\t]+[^\\s;&|<>()-]|[ \\t]*<(?!<)");
const YQ_PIPED = yqCommand("[\\s;&|)]|$");
const GREP_COMMANDS = [
  grepCommand("(?:[\\w./-]*\\/)?(?:[ezf]?grep|ag|ack)|git[ \\t]+grep"),
  grepCommand("(?:[\\w./-]*\\/)?rg", `|-[gtT][ \\t]*${GREP_VALUE}`),
  QUERY_COMMAND,
];
// grep/rg `-e`/`-f`/`--regexp`/`--file` (alone or in a cluster), jq
// `-f`/`--from-file`/`--args`-less program files: the pattern is elsewhere.
const PATTERN_ELSEWHERE = /\s(?:-[A-Za-z]*[ef]|--regexp|--file|--from-file)(?=[\s=]|$)/;
const GREP_PROGRAM = /^(?:[\w./-]*\/)?(?:[ezf]?grep|rg|ag|ack|git[ \t]+grep)(?=[ \t])/;
// `xargs` and its flags in front of the search it runs.
const XARGS_SEARCH =
  /xargs(?:[ \t]+(?:-[0-9A-Za-z]+|--[\w-]+(?:=\S*)?))*[ \t]+(?=(?:[\w./-]*\/)?(?:[ezf]?grep|rg|ag|ack)[ \t])/y;
const GREP_E_VALUE = new RegExp(
  `[ \\t](?:-e|--regexp)(?:[ \\t]+|=)(${QUOTED_TEXT}|(?![-<>|&;])[\\w@%+=:,./^-]+)(?=[\\s;&|)]|$)`,
  "g",
);
// grep/rg/ag/ack options that take the next word as their value.
const GREP_VALUE_OPTION =
  /^(?:-[A-Za-z]*[efgtTmABCdDM]|--(?:file|label|include|exclude[\w-]*|glob|iglob|type[\w-]*|max-count|after-context|before-context|context|devices|directories|colou?r|regexp|binary-files|max-depth|pre|pre-glob|sort|sortr|encoding|engine|threads|path-separator|replace|max-columns|max-filesize|ignore-file|field-[\w-]+))$/;
// `printf -v NAME` stores its text in a variable, read later as a word.
const ECHO_COMMAND = /(?:echo|printf(?![ \t]+(?:--[ \t]+)?-v))(?=[ \t])/y;
const ECHO_QUOTED_TEXT = /'[^'\n]*'|"(?:[^"$`\\!\n]|\\[^\n])*"/.source;
const ECHO_TOKEN = new RegExp(
  `[ \\t]+|(\\d*>&\\d+)|(\\d*>>?)|(${ECHO_QUOTED_TEXT})|([^\\s;&|<>'"()\`$\\\\]+)`,
  "y",
);

// `--` stops option parsing: a `-e`/`--regexp` after it is a file operand.
const grepOptionEnd = (segment) => {
  const match = /[ \t]--(?=[ \t]|$)/.exec(segment);
  return match ? match.index : segment.length;
};
const looksSecretWord = (word) => {
  const plain = word.replace(/^['"]+|['"]+$/g, "").trim();
  return (
    isDotenv(plain) ||
    SECRET_PATH_RE.test(plain) ||
    DENY_SECRET_PATH.some((re) => re.test(plain)) ||
    DENY_READ.test(plain) ||
    secretFileKind(plain) !== undefined
  );
};
// True when a positional argument (the pattern) precedes offset `upto` of a
// grep-family segment. Option values are skipped.
function grepPositionalBefore(segment, upto) {
  const tokens = lexCommand(segment.slice(0, upto))[0] ?? [];
  let k = baseName(tokens[0] ?? "") === "git" && tokens[1] === "grep" ? 2 : 1;
  for (; k < tokens.length; k++) {
    const w = tokens[k];
    if (w === "--") return false;
    if (w.startsWith("-") && w !== "-") {
      if (!w.includes("=") && GREP_VALUE_OPTION.test(w)) k++;
      continue;
    }
    return true;
  }
  return false;
}

// --- GNU sed reads and execution -----------------------------------------------
// GNU sed reads files with `r`/`R` (and runs commands with `e`, `s///e`).
// Quoted scripts are one word; shellVariants' dequoted form splits a script
// with spaces across words, so `r .env` / `1e id` / `s/…/… e` are joined back
// while their command or delimiters are incomplete.
const SED_R_PENDING = /^(?:[0-9$,~!]+|\/(?:[^\/\\]|\\.)*\/)?[rR]$/;
const SED_E_PENDING = /^(?:[0-9$,~!]+|\/(?:[^\/\\]|\\.)*\/)?e$/;
const SED_S_COMMAND = /(?:^|[;{}\n])\s*(?:[0-9$~!,\s]+|\/(?:[^\/\\]|\\.)*\/)?s([^\w\s\\])/;
const SED_PUA = /[\uE100-\uE17F]/g;
const decodeSedWord = (word) => word.replace(SED_PUA, (c) => String.fromCharCode(c.charCodeAt(0) - 0xe100));

function sedDelimiterCount(text, delim) {
  let count = 0;
  for (let i = 0; i < text.length; i++) {
    if (text[i] === "\\") {
      i++;
      continue;
    }
    if (text[i] === delim) count++;
  }
  return count;
}

function extendSedScript(value, tokens, index) {
  let script = value;
  let extra = 0;
  const append = (start, delim) => {
    while (index + extra + 1 < tokens.length) {
      const next = tokens[index + extra + 1];
      if (extra > 0 && (next.startsWith("-") || /^[;&|()]$/.test(next))) break;
      script += ` ${next}`;
      extra++;
      if (delim !== undefined && sedDelimiterCount(script.slice(start), delim) >= 3) break;
    }
  };
  if (SED_R_PENDING.test(script.trim()) || SED_E_PENDING.test(script.trim())) {
    append();
    return { script, extra };
  }
  const s = SED_S_COMMAND.exec(script);
  if (s) {
    const delim = s[1];
    const start = s.index + s[0].length - 1;
    if (sedDelimiterCount(script.slice(start), delim) < 3) append(start, delim);
  }
  return { script, extra };
}

function sedScriptsFromTokens(tokens) {
  const scripts = [];
  let i = 0;
  let hasExpr = false;
  let hasFile = false;
  let gotScript = false;
  let endOptions = false;
  while (i < tokens.length) {
    const w = tokens[i];
    if (!endOptions && w === "--") {
      endOptions = true;
      i++;
      continue;
    }
    if (!endOptions && w.startsWith("--")) {
      if (w === "--expression" || w.startsWith("--expression=")) {
        hasExpr = true;
        gotScript = true;
        const attached = w.startsWith("--expression=");
        const val = attached ? w.slice("--expression=".length) : tokens[i + 1];
        const at = attached ? i : i + 1;
        if (val !== undefined) {
          const { script, extra } = extendSedScript(val, tokens, at);
          scripts.push(script);
          i = at + extra;
        }
        i++;
        continue;
      }
      if (w === "--file" || w.startsWith("--file=")) {
        hasFile = true;
        gotScript = true;
        if (w === "--file") i++;
        i++;
        continue;
      }
      if (w === "--line-length") {
        i += 2;
        continue;
      }
      i++;
      continue;
    }
    if (!endOptions && w.startsWith("-") && w.length > 1 && w !== "-") {
      for (let j = 1; j < w.length; j++) {
        const ch = w[j];
        if (ch === "e") {
          hasExpr = true;
          gotScript = true;
          const rest = w.slice(j + 1);
          const attached = rest !== "";
          const val = attached ? rest : tokens[i + 1];
          const at = attached ? i : i + 1;
          if (val !== undefined) {
            const { script, extra } = extendSedScript(val, tokens, at);
            scripts.push(script);
            i = at + extra;
          }
          break;
        }
        if (ch === "f") {
          hasFile = true;
          gotScript = true;
          if (w.slice(j + 1) === "") i++;
          break;
        }
        if (ch === "l") {
          if (w.slice(j + 1) === "" && /^\d+$/.test(tokens[i + 1] ?? "")) i++;
          break;
        }
        if (ch === "i") break;
      }
      i++;
      continue;
    }
    if (!gotScript && !hasExpr && !hasFile) {
      gotScript = true;
      const { script, extra } = extendSedScript(w, tokens, i);
      scripts.push(script);
      i += extra;
    }
    i++;
  }
  return scripts;
}

/**
 * GNU sed verdict for a command: runs a shell (`e`, `s///e`) or reads a secret
 * file (`r`/`R`). Handles quoted and dequoted script arguments.
 */
export function sedVerdict(command) {
  if (typeof command !== "string" || !/\bsed\b/.test(command)) return undefined;
  const scripts = [];
  for (const raw of lexCommand(command)) {
    if (raw.length === 0) continue;
    const tokens = raw.map(decodeSedWord);
    let ci = commandIndex(tokens);
    if (ci >= 0 && baseName(tokens[ci]) === "busybox" && baseName(tokens[ci + 1] ?? "") === "sed") ci++;
    if (ci < 0 || baseName(tokens[ci]) !== "sed") continue;
    scripts.push(...sedScriptsFromTokens(tokens.slice(ci + 1)));
  }
  if (scripts.some((script) => sedScriptExec(script))) {
    return {
      rule: "backstop/sed-exec",
      reason: "GNU sed executes a command or pattern space (e/s///e) which can run arbitrary commands",
    };
  }
  for (const script of scripts) {
    for (const file of sedScriptReads(script)) {
      if (looksSecretWord(file)) {
        return { rule: "backstop/secret-path", reason: `sed reads a secret file: ${file}` };
      }
    }
  }
  return undefined;
}

/** The command with the words it only carries as text emptied (see above). */
export function blankDataWords(command, isFile, keepSegment = () => false) {
  if (!DATA_HINT.test(command) || DATA_BAIL.test(command) || REDEFINES_COMMAND.test(command)) return command;
  const outside = unquotedMap(command);
  if (!outside) return command;
  // After a `cd` the names are no longer the project's.
  const moves = /(?:^|[\s;&|(])(?:cd|pushd|popd)(?=\s|$)/.test(command);
  const live = (re) => [...command.matchAll(re)].some((m) => outside[m.index] === 1);
  // A pipe or an input redirection can hand echoed text to a reader.
  const echoes = !live(/(?<!\|)\|(?!\|)/g) && !live(/</g);
  const starts = [0];
  for (let i = 0; i < command.length && starts.length <= MAX_DATA_COMMANDS; i++) {
    if (outside[i] === 1 && COMMAND_SEPARATOR.test(command[i])) starts.push(i + 1);
  }
  if (starts.length > MAX_DATA_COMMANDS) return command;
  const edits = [];
  // Names a pattern search hands to `xargs` are read by what xargs runs
  // (`grep -o '\.env' list | xargs cat`): a search before an `xargs`.
  const xargsAt = [...command.matchAll(/(?:^|[\s|;&(])xargs(?=\s|$)/g)]
    .filter((m) => outside[m.index] === 1 || m.index === 0)
    .map((m) => m.index);
  for (const [n, start] of starts.entries()) {
    DATA_PREFIX.lastIndex = start;
    DATA_PREFIX.test(command);
    let at = DATA_PREFIX.lastIndex;
    // A search xargs runs (`git ls-files | xargs grep -n 'id_rsa'`): its
    // pattern is one like any other.
    XARGS_SEARCH.lastIndex = at;
    if (XARGS_SEARCH.test(command)) at = XARGS_SEARCH.lastIndex;
    const feedsXargs = xargsAt.some((index) => index >= at);
    const segment = command.slice(at, starts[n + 1] ?? command.length);
    // A command that runs its quoted text as code keeps all of it.
    if (keepSegment(segment)) continue;
    // A pattern given by an option anywhere (`grep .env -e .`, `jq -n .env
    // -f`) makes the first word a file: nothing is blanked then.
    // Options stop at `--`.
    const optionEnd = grepOptionEnd(segment);
    const patternElsewhere = feedsXargs || PATTERN_ELSEWHERE.test(segment.slice(0, optionEnd));
    // Then the patterns are the values of `-e`/`--regexp` (every positional
    // word is a file, still judged). A `-e` after the positional pattern is a
    // file operand under POSIX parsing: a secret-looking value is not blanked.
    if (patternElsewhere && !feedsXargs && GREP_PROGRAM.test(segment)) {
      for (const m of segment.matchAll(GREP_E_VALUE)) {
        if (m.index >= optionEnd) continue;
        const to = at + m.index + m[0].length;
        // `grep -f -e .env`, `--label -e .env`, `rg -g -e .env`: that `-e` is
        // another option's value and `.env` a file.
        const before = segment.slice(0, m.index).trimEnd();
        const previous = before.slice(before.search(/\S+$/));
        if (GREP_VALUE_OPTION.test(previous)) continue;
        if (grepPositionalBefore(segment, m.index) && looksSecretWord(m[1])) continue;
        if (outside[at + m.index] === 1) edits.push([to - m[1].length, to, "_"]);
      }
    }
    for (const re of patternElsewhere ? [] : GREP_COMMANDS) {
      if (moves && re === QUERY_COMMAND) continue;
      re.lastIndex = at;
      const match = re.exec(command);
      if (!match) continue;
      const end = re.lastIndex;
      edits.push([end - match[1].length, end, "_"]);
      break;
    }
    // yq reads its first word as a file when one of that name exists: its
    // filter is text only where the caller can tell that none does.
    const piped = start > 1 && command[start - 1] === "|" && command[start - 2] !== "|";
    const yqRe = piped ? YQ_PIPED : YQ_COMMAND;
    yqRe.lastIndex = at;
    const yq = isFile && !moves && !patternElsewhere ? yqRe.exec(command) : null;
    if (yq && !isFile(yq[1].replace(/^['"]|['"]$/g, ""))) {
      edits.push([yqRe.lastIndex - yq[1].length, yqRe.lastIndex, "_"]);
    }
    ECHO_COMMAND.lastIndex = at;
    if (!echoes || !ECHO_COMMAND.test(command)) continue;
    let target = false;
    for (let i = ECHO_COMMAND.lastIndex; i < command.length; ) {
      ECHO_TOKEN.lastIndex = i;
      const token = ECHO_TOKEN.exec(command);
      if (!token) break;
      // What follows a redirection is where the text goes: it stays.
      if (token[3] !== undefined && !target) edits.push([i, ECHO_TOKEN.lastIndex, "''"]);
      if (token[2] !== undefined) target = true;
      else if (token[0].trim() !== "") target = false;
      i = ECHO_TOKEN.lastIndex;
    }
  }
  if (edits.length === 0) return command;
  let out = "";
  let last = 0;
  for (const [from, to, text] of edits.sort((a, b) => a[0] - b[0])) {
    if (from < last) continue;
    out += command.slice(last, from) + text;
    last = to;
  }
  return out + command.slice(last);
}

// --- globs aimed at secrets -------------------------------------------------
// `cat .en[v]` or `cat auth.jso?` expand to a secret name at run time, so the
// literal-name regexes never see it. A glob word counts when it can match a
// secret name AND is aimed at it: it keeps literal text from that name's
// distinctive part, or it has no `*` (a fixed-length `.??v` or `.???` can only
// hit a handful of names). `*.json` matches auth.json but is not aimed at it.
const GLOB_SECRETS = [
  [".env", ".env"],
  ["auth.json", "auth"],
  ["mcp-auth.json", "mcp-auth"],
  ["trust.json", "trust"],
  [".npmrc", ".npmrc"],
  [".netrc", ".netrc"],
  [".git-credentials", ".git-credentials"],
  ["credentials", "credentials"],
  ["id_rsa", "id_rsa"],
  ["id_dsa", "id_dsa"],
  ["id_ecdsa", "id_ecdsa"],
  ["id_ed25519", "id_ed25519"],
];
// Directories that hold keys and tokens, for the same globs.
const GLOB_SECRET_DIRS = [
  [".ssh", "ssh"],
  [".gnupg", "gnupg"],
  [".aws", "aws"],
  [".kube", "kube"],
  [".password-store", "password"],
  [".docker", "docker"],
  [".mozilla", "mozilla"],
];
const GLOB_CHAR = /[*?[]/;

const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");

const GLOB_STAR = 0;
const GLOB_ANY = 1;
const GLOB_LITERAL = 2;
const GLOB_CLASS = 3;

/** Parse one glob path component into bounded tokens (or a literal fallback). */
function parseGlob(component) {
  const tokens = [];
  const lastClose = component.lastIndexOf("]");
  for (let i = 0; i < component.length; i++) {
    const c = component[i];
    if (c === "*") {
      if (tokens.length === 0 || tokens[tokens.length - 1].k !== GLOB_STAR) tokens.push({ k: GLOB_STAR });
    } else if (c === "?") {
      tokens.push({ k: GLOB_ANY });
    } else if (c === "[") {
      if (lastClose < i + 2) {
        tokens.push({ k: GLOB_LITERAL, c: "[" });
        continue;
      }
      const end = component.indexOf("]", i + 2);
      if (end < 0) {
        tokens.push({ k: GLOB_LITERAL, c: "[" });
        continue;
      }
      let body = component.slice(i + 1, end);
      const neg = body[0] === "!" || body[0] === "^";
      if (neg) body = body.slice(1);
      body = body.toLowerCase();
      // A reversed range made new RegExp throw: fall back to a literal word
      // (`par[:70]`, slices), which expands to no secret name.
      for (let j = 0; j + 2 < body.length; j++) {
        if (body[j + 1] === "-") {
          if (body.charCodeAt(j) > body.charCodeAt(j + 2)) return { literal: component.toLowerCase() };
          j += 2;
        }
      }
      tokens.push({ k: GLOB_CLASS, neg, body });
      i = end;
    } else {
      tokens.push({ k: GLOB_LITERAL, c: c.toLowerCase() });
    }
  }
  return { tokens };
}

function globClassMatches(token, ch) {
  const { neg, body } = token;
  const code = ch.charCodeAt(0);
  let hit = false;
  for (let j = 0; j < body.length; j++) {
    if (j + 2 < body.length && body[j + 1] === "-") {
      if (code >= body.charCodeAt(j) && code <= body.charCodeAt(j + 2)) hit = true;
      j += 2;
    } else if (body[j] === ch) hit = true;
  }
  return neg ? !hit : hit;
}

function globTokenMatches(token, ch) {
  if (token.k === GLOB_ANY) return true;
  if (token.k === GLOB_LITERAL) return token.c === ch;
  if (token.k === GLOB_CLASS) return globClassMatches(token, ch);
  return false;
}

/** Linear, bounded glob matcher for one path component (case-insensitive). */
function globComponentMatcher(component) {
  const parsed = parseGlob(component);
  if (parsed.literal !== undefined) {
    const literal = parsed.literal;
    return (name) => name.toLowerCase() === literal;
  }
  const tokens = parsed.tokens;
  let minLen = 0;
  let hasStar = false;
  for (const token of tokens) {
    if (token.k === GLOB_STAR) hasStar = true;
    else minLen++;
  }
  return (name) => {
    const lower = name.toLowerCase();
    if (lower.length < minLen) return false;
    if (!hasStar && lower.length !== tokens.length) return false;
    let ti = 0;
    let ni = 0;
    let star = -1;
    let mark = 0;
    while (ni < lower.length) {
      const token = tokens[ti];
      if (token && token.k === GLOB_STAR) {
        star = ti;
        mark = ni;
        ti++;
      } else if (token && globTokenMatches(token, lower[ni])) {
        ti++;
        ni++;
      } else if (star !== -1) {
        ti = star + 1;
        mark++;
        ni = mark;
      } else return false;
    }
    while (tokens[ti] && tokens[ti].k === GLOB_STAR) ti++;
    return ti === tokens.length;
  };
}

/** Matcher object for one glob path component (API like a RegExp). */
function globComponentRe(component) {
  const match = globComponentMatcher(component);
  return { test: (name) => match(name) };
}

// Literal characters of a glob component (bracket expressions removed).
const globLiterals = (component) =>
  component.replace(/\[[^\]]*\]?/g, "\0").split(/[*?\0]/).filter((run) => run.length > 0);

const sharesBigram = (runs, core) =>
  runs.some((run) => {
    const lower = run.toLowerCase();
    for (let i = 0; i + 2 <= lower.length; i++) {
      if (core.includes(lower.slice(i, i + 2))) return true;
    }
    return false;
  });

// Key-file suffixes a glob may complete (`server.k?y`, `*.pe?`).
const GLOB_KEY_SUFFIXES = [
  [".key", ".key"],
  [".pem", ".pem"],
];

/** True when some name ending in `suffix` matches the glob component. */
function globCanEndWith(component, suffix) {
  const parsed = parseGlob(component);
  const lowSuffix = suffix.toLowerCase();
  if (parsed.literal !== undefined) return parsed.literal.endsWith(lowSuffix);
  const tokens = parsed.tokens;
  const n = tokens.length;
  const close = (active) => {
    for (let i = 0; i < n; i++) if (active[i] && tokens[i].k === GLOB_STAR) active[i + 1] = 1;
  };
  // Any pattern prefix may have matched an arbitrary stem.
  const active = new Uint8Array(n + 1).fill(1);
  for (const ch of lowSuffix) {
    const next = new Uint8Array(n + 1);
    for (let i = 0; i < n; i++) {
      if (!active[i]) continue;
      const token = tokens[i];
      if (token.k === GLOB_STAR) next[i] = 1;
      else if (globTokenMatches(token, ch)) next[i + 1] = 1;
    }
    close(next);
    active.set(next);
  }
  return active[n] === 1;
}

// Agent-dir entries that hold credentials or host state (AGENT_DIR_RE refuses
// every unlisted entry; a glob is checked against these names).
const AGENT_PRIVATE_ENTRIES = [
  "auth.json",
  "mcp-auth.json",
  "models.json",
  "models-store.json",
  "trust.json",
  "mcp.json",
  "mcp.log",
];
const HOME_WORD = /^(?:~|\$HOME|\$\{HOME\})$/;

/**
 * True when the glob word's components can reach the agent dir (`~/.p?/agent`,
 * `/home/*\/.pi/agen?/a*.json`) or a private entry of it. A relative `.p?`
 * with no `agent/` after it is a project's own `.pi`.
 */
function globReachesAgentDir(components, dotglob = false) {
  const matches = (component, name) =>
    GLOB_CHAR.test(component) ? globComponentRe(component).test(name) : component === name;
  for (let k = 0; k < components.length; k++) {
    const pi = components[k];
    // With `dotglob` (or a GLOBIGNORE) `*` matches the leading dot too.
    if ((!dotglob && !pi.startsWith(".")) || !matches(pi, ".pi")) continue;
    const rest = components.slice(k + 1).filter((c) => c !== "" && c !== ".");
    if (!GLOB_CHAR.test(components.slice(0, k + 1 + Math.min(rest.length, 2)).join("/"))) continue;
    if (rest.length === 0) {
      // `~/.p?` itself: only from a home or an absolute path.
      if (k > 0 && (HOME_WORD.test(components[0]) || components[0] === "")) return true;
      continue;
    }
    if (!matches(rest[0], "agent")) continue;
    const entry = rest[1];
    if (entry === undefined || entry === "..") return true;
    if (rest[2] === "..") return true;
    if (!GLOB_CHAR.test(entry)) {
      if (!AGENT_SAFE_ENTRIES.includes(entry)) return true;
      continue;
    }
    if (AGENT_PRIVATE_ENTRIES.some((name) => globComponentRe(entry).test(name))) return true;
  }
  return false;
}

// `shopt -s dotglob`, or a GLOBIGNORE (which turns it on): a leading
// wildcard matches a leading dot.
export const DOTGLOB = /\bdotglob\b|\bGLOBIGNORE\b/;

/** The secret name a glob word in `command` is aimed at, else undefined. */
export function globTargetsSecret(command, dotglob = DOTGLOB.test(command)) {
  for (const word of command.split(/[\s;&|<>()`=,{}]+/)) {
    if (!GLOB_CHAR.test(word)) continue;
    const components = word.split("/");
    if (globReachesAgentDir(components, dotglob)) return "~/.pi/agent/";
    // /proc/<pid>/environ (also `/pro?/self/env*`): any process environment.
    const procWord = components[0] === "" && components.length > 2 && globComponentRe(components[1]).test("proc");
    for (const [i, component] of components.entries()) {
      if (procWord && i === components.length - 1 && globComponentRe(component).test("environ")) {
        return "environ";
      }
      if (!GLOB_CHAR.test(component)) continue;
      const re = globComponentRe(component);
      const runs = globLiterals(component);
      const aimed = (core) => sharesBigram(runs, core) || !component.includes("*");
      for (const [name, core] of GLOB_SECRETS) {
        // Like the shell, a leading wildcard never matches a leading dot.
        if (name.startsWith(".") && !component.startsWith(".") && !dotglob) continue;
        if (re.test(name) && aimed(core)) return name;
      }
      // A key store's directory spelled as a glob (`~/.gn*/p*/*`, `~/.s?h`).
      if (component.startsWith(".") || dotglob) {
        for (const [name, core] of GLOB_SECRET_DIRS) {
          if (re.test(name) && aimed(core)) return `${name}/`;
        }
      }
      // A literal `.pem`/`.key` tail is the verb-aware leak rules' business
      // (`ls *.pem` lists names, `cat *.pem` is refused there).
      for (const [suffix, core] of GLOB_KEY_SUFFIXES) {
        if (component.toLowerCase().endsWith(suffix)) continue;
        if (sharesBigram(runs, core) && globCanEndWith(component, suffix)) return `*${suffix}`;
      }
    }
  }
  return undefined;
}

// --- globs aimed at the git dir --------------------------------------------
// `cp hook .gi?/hooks/` or `mv x .g[i]t/hooks/` reach the git dir without
// naming it. A glob component that can match `.git`/`.gitmodules` counts in a
// segment that writes, links, enters or redirects. Without `dotglob` a leading
// wildcard never matches the leading dot, so `cp -r src/* dist/` is fine.
const GIT_NAMES = [".git", ".gitmodules"];
const GIT_GLOB_VERB = new RegExp(`^(?:[\\w.-]*\\/)*(?:${GIT_WRITE_VERB}|cd|pushd)$`, "i");

/** The git name a glob word in a writing segment can expand to, else undefined. */
export function globTargetsGit(command) {
  const dotglob = DOTGLOB.test(command);
  for (const segment of splitCommands(command)) {
    const words = segment.trim().split(/\s+/).filter(Boolean);
    const writes =
      segment.includes(">") || words.includes("-C") || words.some((w) => GIT_GLOB_VERB.test(w));
    if (!writes) continue;
    for (const word of words) {
      if (!GLOB_CHAR.test(word)) continue;
      for (const component of word.replace(/^[<>|&\d]+/, "").split(/[\/=]/)) {
        if (!GLOB_CHAR.test(component)) continue;
        if (!dotglob && !component.startsWith(".")) continue;
        const re = globComponentRe(component);
        const hit = GIT_NAMES.find((name) => re.test(name));
        if (hit) return hit;
      }
    }
  }
  return undefined;
}

// --- the agent dir ------------------------------------------------------------
// ~/.pi/agent holds the session's credentials and host-owned state (auth.json,
// mcp-auth.json, models.json with provider keys, trust.json, logs). Only the
// listed entries may be named; the directory itself, `~/.pi`, any other entry
// and `..` out of a listed one are refused, so `grep -r . ~/.pi/agent` or
// `jq . ~/.pi/agent/a*.json` cannot sweep it. `npm/` and `git/` hold the
// installed Pi packages (code, skills, prompts, themes; read-only in the
// sandbox): Pi points the model at the SKILL.md files inside them.
// The home comes from site.mjs: the host's, plus its symlinked spellings
// (e.g. /home -> /var/home).
export const AGENT_HOME = SITE.agentHome;
export const AGENT_HOMES = [AGENT_HOME, ...SITE.agentHomeAliases];
export const AGENT_DIR = `${AGENT_HOME}/.pi/agent`;
// What later sessions load: named for reading only. Outside the sandbox (a
// plain `pi`) nothing else keeps the shell from rewriting them; inside, they
// are read-only binds. `agents/` and `workflows/` are pi-subagents' own
// definitions and saved workflows.
export const AGENT_LOADED_ENTRIES = [
  "skills",
  "prompts",
  "themes",
  "npm",
  "git",
  "AGENTS.md",
  "settings.json",
  "mcp.json",
  "agents",
  "workflows",
];
// Notes the memory tools keep, which the packages tell the model to read and
// edit as files (pi-memory's `memory/`, pi-subagents' `agent-memory/<agent>/`):
// the file tools may write them too (AGENT_DATA_DIRS).
export const AGENT_DATA_ENTRIES = ["memory", "agent-memory"];
// mcp.json is loaded but not read: a server's headers and environment may hold
// a token written in place (models.json, never listed, likewise its apiKey).
export const AGENT_SAFE_ENTRIES = [
  "sessions",
  ...AGENT_DATA_ENTRIES,
  ...AGENT_LOADED_ENTRIES.filter((entry) => entry !== "mcp.json"),
];
const HOME_REF = `(?:~|\\$HOME|\\$\\{HOME\\}|${AGENT_HOMES.map(escapeRe).join("|")})`;
const SEP = "\\/+(?:\\.\\/+)*";
const WORD_END = "(?=[\\s'\"|;&)<>`]|$)";
// A safe entry may also be followed by a delimiter a pattern uses (`#` in a
// sed expression, `:`/`,` in a list); the full path is still what is read.
const ENTRY_END = "(?=[\\s'\"|;&)<>`:,?#]|$)";
const SAFE_ENTRY = `(?:${AGENT_SAFE_ENTRIES.map(escapeRe).join("|")})(?:\\/|${ENTRY_END})`;
// A project's own `.pi/` has no `agent/`: a relative `.pi/agent` is the home
// one reached after `cd ~`.
const AGENT_REF = `(?:${HOME_REF}${SEP}|(?<![^\\s'"=(])(?:\\.${SEP})?)\\.pi${SEP}agent`;
export const AGENT_DIR_RE = new RegExp(
  `${HOME_REF}${SEP}\\.pi(?:${SEP}agent)?(?:${SEP})?${WORD_END}|` +
    `${AGENT_REF}(?:${SEP})?${WORD_END}|` +
    `${AGENT_REF}${SEP}(?!${SAFE_ENTRY})|` +
    `${AGENT_REF}${SEP}[^\\s'"|;&<>]*\\/\\.\\.(?:\\/|${WORD_END})`,
);

// In every spelling of the home (`/home/me` and `/var/home/me`).
export const AGENT_DATA_DIRS = AGENT_HOMES.flatMap((home) =>
  AGENT_DATA_ENTRIES.map((entry) => `${home}/.pi/agent/${entry}`),
);

// A shell command that writes what later sessions load (AGENT_LOADED_ENTRIES):
// a redirection into it, or a command that changes the file it names. `cp` and
// its kind write their last operand (or `-t DIR`), so copying a skill out of
// the agent dir stays a read; `sed`/`perl` write only in place (`-i`).
const LOADED_WORD = new RegExp(
  `${AGENT_REF}${SEP}(?:${AGENT_LOADED_ENTRIES.map(escapeRe).join("|")})(?:\\/|${ENTRY_END})`,
);
const AGENT_ENTRY_WORD = new RegExp(`${AGENT_REF}${SEP}[^\\s'"|;&<>]`);

/** The loaded agent-dir entry a (de-obfuscated) command writes, else undefined. */
export const agentDirWrite = (command) => namedWrite(command, LOADED_WORD, AGENT_ENTRY_WORD);

// A word inside an installed guard or its records (GUARD_TARGET).
// From word starts only (`X=/opt/pi-guard/…` is one word): a start after
// every `=` made `a=a=a=…` quadratic.
const GUARD_WORD = new RegExp(`(?:^|[\\s'"])(?:[^\\s'"|;&<>]*)${GUARD_TARGET}`, "i");
/** The guard file a (de-obfuscated) command writes, links or removes, else undefined. */
export const guardWrite = (command) => namedWrite(command, GUARD_WORD, GUARD_WORD);

// What a command writes among the paths `target` matches (writtenTargets:
// a redirection, `cp`'s last operand or `-t DIR`, `sed -i`, `tar x -C`, `dd
// of=`, `sort -o`, …; copying out, `tar c` of it and `dd if=` read), or a
// link made where `linked` matches.
function namedWrite(command, target, linked) {
  if (!linked.test(command)) return undefined;
  for (const segment of segments(command)) {
    const list = words(segment.text);
    const ci = commandIndex(list);
    const name = ci < 0 ? "" : baseName(list[ci]);
    // A link made anywhere in the agent dir (its data entries too) can point
    // back at what the directory keeps from being named.
    if (/^(?:ln|link)$/.test(name)) {
      const inside = list.slice(ci + 1).find((word) => linked.test(word));
      if (inside) return inside;
    }
    const written = writtenTargets(list, ci);
    if (name === "sed") written.push(...sedWriteFiles(segment.text.replace(/['"]/g, "\n")));
    const hit = written.find((path) => target.test(path));
    if (hit) return hit;
  }
  return undefined;
}

// Path words as the kernel reads them, for the agent-dir rules: `//` is `/`,
// `/./` and a trailing `/.` vanish, `x/..` goes back up, and the home
// spellings the regexes do not list become `~`/`$HOME` (`~coder`,
// `${HOME:-x}`, `${HOME%/}`). `grep -r sk- ~/.`, `cat /home//coder/...` and
// `cat /home/x/../coder/...` then read like the plain forms.
const PATH_END = "(?=\\/|[\\s'\"|;&)<>`]|$)";
const DOT_SEGMENT = new RegExp(`\\/\\.${PATH_END}`, "g");
const PARENT_SEGMENT = new RegExp(`\\/(?!\\.\\.${PATH_END})[^\\/\\s'"|;&<>()\`]+\\/\\.\\.${PATH_END}`, "g");
// `~/../<home base name>` resolves back to the home itself (e.g. `/home` +
// `/<user>`); any other `..` right after the home goes to its parent.
const HOME_BASENAMES = AGENT_HOMES.map((home) => baseName(home)).filter((name) => name !== "");
const HOME_PARENT_DIR = AGENT_HOME.replace(/\/[^/]*$/, "");
const HOME_RETURN_SEGMENT = new RegExp(
  `(^|[\\s'"=(])(~|\\$HOME)\\/\\.\\.\\/(?:${HOME_BASENAMES.map(escapeRe).join("|")})(?=\\/|[\\s'"|;&)<>\`]|$)`,
  "g",
);
const HOME_UP_SEGMENT = /(^|[\s'"=(])(~|\$HOME)\/\.\.(?=\/|[\s'"|;&)<>`]|$)/g;
const MAX_PATH_PASSES = 8;
export function normalizePathWords(form) {
  let out = form
    .replace(/\$\{HOME[^}]*\}/g, "$HOME")
    .replace(/(^|[\s'"=(])~[a-z_][\w.-]*(?=\/|[\s'"|;&)<>`]|$)/g, "$1~")
    .replace(/\/{2,}/g, "/");
  // Each removed segment leaves its `/` (so `/.` stays the root), and the
  // doubled slashes that makes are collapsed again.
  for (let pass = 0; pass < MAX_PATH_PASSES; pass++) {
    let next = out.replace(DOT_SEGMENT, "/");
    if (HOME_BASENAMES.length > 0) next = next.replace(HOME_RETURN_SEGMENT, "$1$2");
    next = next
      .replace(HOME_UP_SEGMENT, (_match, lead) => `${lead}${HOME_PARENT_DIR}`)
      .replace(PARENT_SEGMENT, "/")
      .replace(/\/{2,}/g, "/");
    if (next === out) break;
    out = next;
  }
  return out;
}

// Recursive readers aimed at the home or root directory reach the agent dir
// too (`grep -r sk- ~`, `rg token /`, `cp -r ~ /tmp/pi/x`, `find ~ -exec`).
// Every proper ancestor of each home spelling (`/home`, `/var/home/me`, ...).
const homeAncestors = () => {
  const out = new Set();
  for (const home of AGENT_HOMES) {
    const parts = home.split("/").filter(Boolean);
    for (let i = 1; i < parts.length; i++) out.add("/" + parts.slice(0, i).join("/"));
  }
  return [...out].map((p) => p.split("/").map(escapeRe).join("\\/+"));
};
// Also the kernel's and the runtime's trees, and a hidden directory of the
// home other than Pi's own (`grep -r token ~/.local/share`).
// Device files a command names on its own (`2> /dev/null`, `cp x /dev/shm/`)
// are no walk of /dev; a start-up file right in the home (`~/.bashrc`,
// `~/.tmux.conf`) is one file, not a hidden tree (the secret rules still
// judge it).
const DEV_FILE = `null|zero|full|u?random|stdin|stdout|stderr|tty|fd\\/\\d+|shm`;
const HOME_DOTFILE = `[\\w.-]*rc|[\\w.-]+\\.(?:conf|toml|ya?ml|json|ini|cfg|lua|vim)|[\\w-]*(?:profile|login|logout|aliases)`;
const ANCESTOR =
  `[\\s'"=](?:${HOME_REF}\\/*|${homeAncestors().map((a) => `${a}\\/*|`).join("")}\\/\\*[^\\s'"|;&<>]*|\\/+` +
  `|\\/(?:proc|sys|dev(?!\\/+(?:${DEV_FILE})(?:\\/|${WORD_END}))|run(?:\\/+(?:host|user))?)(?:\\/[^\\s'"|;&<>]*)?` +
  `|${HOME_REF}\\/+\\.(?!pi(?:\\/|${WORD_END}))(?!(?:${HOME_DOTFILE})${WORD_END})[\\w.-]+(?:\\/[^\\s'"|;&<>]*)?)${WORD_END}`;
export const ANCESTOR_SWEEP = [
  new RegExp(
    `\\b(?:grep|egrep|fgrep|zgrep)\\b${allOf("\\s-(?:[a-zA-Z]*[rR][a-zA-Z]*|-recursive|-dereference-recursive)\\b", ANCESTOR)}`,
  ),
  new RegExp(`\\b(?:rg|ag|ack|7z)\\b${allOf(ANCESTOR)}`),
  // Copies and archives walk a directory only when asked to: `cp -r`, `rsync
  // -a`, `scp -r`, `zip -r` (long options abbreviated too: `--recu`), and tar
  // when it writes an archive (`c`, `r`, `u`, `A`; `tar xzf ~/.cache/x.tgz`
  // reads one file). A glob right in a hidden directory of the home copies
  // its entries all the same (`cp ~/.config/* x/`; not `~/.cache/pip/*.whl`).
  new RegExp(
    `\\b(?:cp|rsync|scp|zip)\\b${allOf("\\s-(?:[a-zA-Z]*[rRa][a-zA-Z]*|-rec[\\w-]*|-arc[\\w-]*|-dirs)\\b", ANCESTOR)}`,
  ),
  new RegExp(
    `\\btar\\b${allOf("\\s(?:-?[a-zA-Z]*[cruA][a-zA-Z]*|--(?:cr|app|upd|conc|cat)[\\w-]*)(?=[\\s=])", ANCESTOR)}`,
  ),
  new RegExp(`\\b(?:cp|rsync|scp|zip|tar|7z)\\b[^\\n;|&]*[\\s'"=]${HOME_REF}\\/+\\.(?!pi\\/)[\\w.-]+\\/+[^\\s'"|;&<>/]*[*?[]`),
  // A walk of the home lists what it holds, the agent dir and the key stores
  // included (`find ~ -name '*.pem'`, `ls -R ~ | grep secret`). A find that
  // deletes is a destructive action (destructive.mjs asks about it).
  // find's roots come before its first expression (`find . -newer ~/.bashrc`
  // walks the project).
  new RegExp(`(?:^|[\\s;|&(\`{])find(?![^\\n|;&]*\\s-delete\\b)(?:\\s+-[HLP])*(?:\\s+[^\\s\\-(!;|&<>][^\\s;|&<>]*)*?${ANCESTOR}`),
  new RegExp(`(?:^|[\\s;|&(\`{])(?:fd|fdfind|tree)\\b${allOf(ANCESTOR)}`),
  new RegExp(`(?:^|[\\s;|&(\`{])ls\\b${allOf("\\s-(?:[a-zA-Z]*R[a-zA-Z]*|-recursive)\\b", ANCESTOR)}`),
];

// Denied read paths: secrets, keys, host credential/config files, process
// environments. Case-insensitive: host bind mounts can be (macOS), so
// `.ENV` may well open `.env`. The bare `*key` tail is composed in so it can
// exempt the SAFE_KEY_WORDS (a path component that IS exactly such a word);
// `monkey.key` or `hotkey_key` still match through the other branches.
// A project's own `.npmrc` is configuration: NPMRC_READ is refused only
// outside the project (policy.mjs, which knows the working directory).
export const NPMRC_READ = /(^|\/)\.npmrc$/i;
const DENY_READ_BASE =
  /^\/proc\/(?:[^/]+\/)+environ$|\.pem$|\.key$|(^|\/)auth\.json$|(^|\/)mcp-auth\.json$|(^|\/)trust\.json$|(^|\/)id_(rsa|dsa|ecdsa|ed25519|ed25519_sk|ecdsa_sk|eddsa)(?:[._-](?:bak|backup|copy|disabled|old|orig|save|tmp|pem|key|txt))*(?:\/|$)|(^|\/)\.ssh(?:\.(?:bak|backup|copy|disabled|old|orig|save|tmp))?(?:$|\/(?!(?:known_hosts2?|authorized_keys2?|allowed_signers|[^/]*\.pub)$))|(^|\/)\.mcp-auth(\/|$)|(^|\/)private-keys-v1\.d(\/|$)|(^|\/)\.gitconfig$|(^|\/)\.composio(\/|$)|(^|\/)\.(?:git-credentials|netrc|pypirc)(?:\.(?:bak|backup|copy|disabled|old|orig|save|tmp))?(?:\/|$)|(^|\/)\.(?:aws|kube|gcp)(?:\/|$)|(^|\/)\.docker\/config\.json(?:\.(?:bak|backup|copy|disabled|old|orig|save|tmp))?$|(^|\/)\.m2\/settings\.xml(?:\.(?:bak|backup|copy|disabled|old|orig|save|tmp))?$|(^|\/)\.gradle\/(?:gradle\.properties|init(?:\.d\/[^/]+)?\.gradle)(?:\.(?:bak|backup|copy|disabled|old|orig|save|tmp))?$|(^|\/)\.nuget\/(?:[^/]+\/)*nuget\.config(?:\.(?:bak|backup|copy|disabled|old|orig|save|tmp))?$|(^|\/)[\w.-]*(?:_key|-key|_priv)$|(^|\/)\.(?:config\/(?:gh|gcloud|google-chrome[^/]*|chromium|BraveSoftware|microsoft-edge[^/]*|vivaldi|opera|pi-guard|claude-guard|rpiv-web-tools)|local\/share\/(?:keyrings|containers)|local\/state\/(?:pi|claude)-guard|password-store|mozilla|librewolf|waterfox|thunderbird|keychain)(\/|$)|(^|\/)\.gnupg(?:$|\/(?!public-keys\.d(?:\/|$)))|(^|\/)\.var\/app\/[^/]+\/config\/(?:google-chrome[^/]*|chromium|BraveSoftware|microsoft-edge[^/]*|vivaldi|opera)(\/|$)|(^|\/)\.claude(?:\.json|\/\.credentials\.json)$|(^|\/)\.(?:(?:bash|zsh|python|psql|mysql|sqlite|node_repl)_history|pgpass|my\.cnf|vault-token)$|(^|\/)fish_history$|\.(?:p12|pfx|jks|keystore)$|^\/run\/host(\/|$)|^\/run\/user\/\d+(\/|$)|^\/run\/(?:dbus|systemd|pcscd|avahi-daemon|\.heim_org[\w.-]*)(\/|$)|^\/var\/log\/journal(\/|$)|^\/var\/lib\/systemd\/coredump(\/|$)/i;
// What the `ls` tool may not list: the stores and key files of the base list,
// not the composed name rules below (a project's `src/credentials/`).
export const DENY_LIST = DENY_READ_BASE;
// A path the read tools may not read because of its name, as the shell
// rules read it (secretFileKind): a key's copy (`deploy_key_prod.json`), a
// key name with a data extension (`service-account-key.json`), a secrets
// store (`config/secrets.yml`, `secrets/db_password`, `client_secret.json`).
// Not a Helm template, a translation, a data model's key (`primary_key.csv`).
export function secretNamed(path) {
  const kind = secretFileKind(path);
  return kind === "named" || kind === "pem";
}
// Composed in as well: dotenv files except their templates (and `.envrc`),
// and `credentials` unless it is a source or doc file (`credentials.ts`).
export const DENY_READ = new RegExp(
  `${DENY_READ_BASE.source}|(^|\\/)(?!(?:${SAFE_KEY_WORDS})$)[\\w.-]*key$` +
    `|(^|\\/)\\.env${DOTENV_TAIL}[^/]*$` +
    `|(^|\\/)${ENV_FILE_NAME}$` +
    `|(^|\\/)credentials(?!(?:\\.[\\w-]+)*\\.(?:${CODE_EXTENSIONS})$)` +
    `(?!(?:\\.[\\w-]+)*\\.(?:${DOTENV_TEMPLATES})(?:\\.[\\w-]+)*$)(\\.|$)`,
  "i",
);
