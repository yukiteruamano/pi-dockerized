// pi-dockerized security guard — built-in backstops.
//
// Regex deny-lists that stay active in every policy mode (including "off"):
// secret paths, destructive commands, Git host-execution vectors and Pi
// self-management. They back up the vendored pattern sets, which are
// replaceable data. Plus two parsers a regex cannot express (`git config`
// writes, globs aimed at secret names). Pure, no I/O (site.mjs reads the
// optional site.json once, at load).

import { SITE } from "./site.mjs";

// Secret file names/paths referenced from a shell command (any tool).
export const SECRET_PATH_RE =
  /(^|[\/\s'"=:(])[\w.-]*auth\.json([\s'"\/):;,]|$)|(^|[\/\s'"=:(])trust\.json([\s'"\/):;,]|$)|(^|[\/\s'"=:(])credentials([\s'"\/.=:;,]|$)|(^|[\/\s'"=:(])\.npmrc([\s'"\/):;,]|$)|(^|[\/\s'"=:(])\.mcp-auth([\/\s'"=:;,]|$)|(^|[\/\s'"=:(])\.gitconfig([\s'"\/):;,]|$)|(^|[\/\s'"=:(])\.composio([\/\s'"=:;,]|$)|(^|[\/\s'"=:(])\.(?:git-credentials|netrc|aws|kube)([\s'"\/):;,]|$)|(^|[\/\s'"=:(])\.docker\/config\.json([\s'"):;,]|$)|(^|[\/\s'"=:(])id_(rsa|dsa|ecdsa|ed25519|ed25519_sk|ecdsa_sk|eddsa)([\s'"\/):;,]|$)|(^|[\/\s'"=:(])\.(?:config\/(?:gh|gcloud|google-chrome|chromium|BraveSoftware|pi-guard)|local\/share\/keyrings|password-store|mozilla|gnupg|keychain)([\/\s'"):;,]|$)|(^|[\/\s'"=:(])\.claude(?:\.json|\/\.credentials\.json)([\s'"):;,]|$)|(^|[\/\s'"=:(])\.(?:bash|zsh)_history([\s'"):;,]|$)/i;

const LEAK_VERB =
  "cat|tac|less|more|head|tail|grep|egrep|fgrep|rg|sed|awk|cut|strings|xxd|od|" +
  "hexdump|base64|base32|cp|mv|install|scp|rsync|tar|zip|gzip|bzip2|xz|curl|wget|" +
  "nc|ncat|socat|telnet|python[0-9.]*|node|deno|bun|perl|ruby|php|" +
  "sort|nl|rev|tr|split|comm|join|paste|pr|fmt|expand|unexpand|fold|csplit|" +
  "diff|cmp|xargs|dd";

const leakOf = (token) =>
  new RegExp(`\\b(?:${LEAK_VERB})\\b[^\\n|;&]*${token}`, "i");

const READ_VERB =
  "cat|tac|less|more|head|tail|cp|mv|install|scp|rsync|tar|zip|gzip|bzip2|xz|" +
  "base64|base32|xxd|od|hexdump|strings|dd|python[0-9.]*|node|deno|bun|perl|ruby|php";

const leakReadOf = (token) =>
  new RegExp(`\\b(?:${READ_VERB})\\b[^\\n|;&]*${token}`, "i");

export const DENY_SECRET_PATH = [/(^|[\s'"=:(/@,<>\-])\.env(?!\.example\b)/i];

// The lookbehind anchors each name scan to a token start: unanchored, the
// `[\w.-]*` is retried at every offset and long tokens make it quadratic.
const KEY_FILE =
  "(?<![\\w.-])(?:[\\w.-]*(?:_key|-key|_priv)|id_(?:rsa|dsa|ecdsa|ed25519|eddsa))(?![A-Za-z0-9])(?!\\.pub\\b)";
// Ordinary English words ending in "key" are not key material: `cat monkey.py`
// and reading `hotkey` must pass, while `apikey`, `sshkey`, `server.key` and
// `deploy_key` stay blocked. Only the exact word is exempt (`prodmonkey` or
// `monkey_key` still match through the other branches).
const SAFE_KEY_WORDS =
  "monkey|donkey|turkey|hockey|jockey|whiskey|lackey|hotkey|turnkey|lowkey|smokey|pokey|hokey|mickey|malarkey";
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

// Files the host runs later (shell start-up, autostart, user units, SSH
// logins) and the PATH directory in front of the system: writing them turns
// one session into code that runs outside the sandbox, at the next login.
const PERSIST_TARGET =
  "(?:\\.(?:bashrc|bash_profile|bash_login|bash_logout|profile|zshrc|zshenv|zprofile|zlogin|zlogout|xprofile|xinitrc|xsessionrc|pam_environment)(?![\\w.-])" +
  "|\\.config\\/(?:autostart|systemd\\/user|environment\\.d|fish\\/config\\.fish|plasma-workspace\\/env)(?![\\w.-])" +
  "|\\.local\\/share\\/(?:systemd\\/user|applications)(?![\\w.-])|\\.local\\/bin\\/|authorized_keys2?(?![\\w.-]))";

const KEY_TOKEN = `(?:\\.pem\\b(?!\\.pub\\b)|\\.key\\b(?!\\.pub\\b)|${KEY_FILE}|${BARE_KEY})`;

// DENY_BASH rules about running a program (`su`, `env`, `journalctl`, `pi
// install`): only a command the shell actually starts counts, so they are
// tested on literalForm (shell.mjs), where quoted phrases (`grep -E
// '(su|doas)'`, `-m "a; su b"`) and quoted here-doc bodies are gone, unless
// the command reparses text as code (REPARSER), when every form is tested.
// Rules that need only a name (secret paths, the agent dir, `.git`, mounts,
// key files) are never tagged: quoting cannot make a named path harmless.
export const VERB_RULES = new Set();
const verb = (re) => (VERB_RULES.add(re), re);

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
const REPARSER_WORDS =
  "(?:r?ba|da|z|k|mk|tc|c)?sh|fish|nu|pwsh|xonsh|tclsh|eval|source|watch|ssh|" +
  "xargs|parallel|tmux|screen|script|flock|su|runuser|sudo|doas|busybox|expect|" +
  "python[0-9.]*|perl|ruby|node|nodejs|deno|bunx?|php|lua|luajit|[gmn]?awk|" +
  "vim?|nvim|ex|view|emacs|gdb|sqlite3|psql|mysql|osascript";
export const REPARSER = new RegExp(
  `(?:^|[\\s;|&(\`{=!\\x02])(?:[\\w.-]*\\/)*(?:${REPARSER_WORDS})(?=[\\s;|&)<>\\x02]|$)` +
    `|\\benv\\b[^\\n|;&]*\\s(?:-S|--split-string)\\b` +
    `|\\bgit\\b[^\\n|;&]*\\s-c\\s` +
    `|${COMMAND_START}${ENV_WRAPPERS}\\$` +
    `|\\$\\{?[\\w@*#?$!-][^\\s;|&]*\\s+-[a-zA-Z]*[ce]\\b`,
);

export const DENY_BASH = [
  verb(/\bsudo\b/),
  /\brm\s+(-[a-zA-Z]+\s+)*-[a-zA-Z]*[rf][a-zA-Z]*\s+\/(\s|$)/,
  /\brm\s+.*\s+\/\s*$/,
  /\brm\s+[^\n|;&]*\s\/\*([\s;|&]|$)/,
  /\brm\s+[^\n|;&]*\/\.\.(\/|$)/,
  verb(/\bmkfs(\.\w+)?\b/),
  /\bdd\b[^|;&]*\bof=\/(dev\/)?[a-z]/,
  verb(/\b(shutdown|reboot|halt|poweroff)\b/),
  /\bchmod\s+(-[a-zA-Z]+\s+)*0?777\s+\/(\s|$)/,
  /\bchmod\s+[^\n|;&]*\s\/\*([\s;|&]|$)/,
  /\bchmod\s+[^\n|;&]*\/\.\.(\/|$)/,
  /\bchown\s+[^\n|;&]*\s\/([\s;|&*]|$)/,
  /\bchown\s+[^\n|;&]*\/\.\.(\/|$)/,
  />\s*\/dev\/(sd|nvme|hd)/,
  // Any process environment, including /proc/<pid>/task/<tid>/environ.
  target(/\/proc\/\S*environ/),
  target(/169\.254\.169\.254/),
  target(/\b2852039166\b|\b0x[aA]9[fF][eE][aA]9[fF][eE]\b|0x[aA]9\s*\.\s*0x[fF][eE]\s*\.\s*0x[aA]9\s*\.\s*0x[fF][eE]\b|\b0251\.0376\.0251\.0376\b|::ffff:(a9fe:a9fe|169\.254\.169\.254)/i),
  /\bdocker\b[^\n|;&]*-v\s+\/:/,
  /\bdocker\b[^\n|;&]*--privileged\b/,
  /\bdocker\b[^\n|;&]*--volume\s+\/:\//,
  /\bdocker\b[^\n|;&]*--mount\b[^\n|;&]*\bsource\s*=\s*\/([\s,]|$)/,
  target(SECRET_PATH_RE),
  leakOf("\\.pem\\b(?!\\.pub\\b)"),
  leakOf("\\.key\\b(?!\\.pub\\b)"),
  // Key-like names, except an all-caps identifier: `grep -rn API_KEY src`
  // searches for a variable, `OPENAI_API_KEY` is no key file. Case-sensitive
  // so that exemption stays exact (the verbs are lowercase commands).
  new RegExp(
    `\\b(?:${LEAK_VERB})\\b[^\\n|;&]*(?<![\\w.-])(?![A-Z0-9_]+(?![\\w.-]))` +
      `(?:[\\w.-]*(?:_[kK][eE][yY]|-[kK][eE][yY]|_[pP][rR][iI][vV])|id_(?:rsa|dsa|ecdsa|ed25519|eddsa))` +
      `(?![A-Za-z0-9])(?!\\.pub\\b)`,
  ),
  leakReadOf(BARE_KEY),
  /(^|[;&|]\s*)(?:source|\.)\s+[^\s'"|;&<>]*\.(?:pem|key)\b(?!\.pub\b)/i,
  /<\s*[^\s'"|;&]*\.(?:pem|key)\b(?!\.pub\b)/i,
  /\bopenssl\s+(?:rsa|pkey|ec|dsa|pkcs8|pkcs12|asn1parse)\b[^\n|;&]*(?:-inkey\b|-in\b|-text\b)/i,
  new RegExp(`\\bssh-keygen\\b${allOf("-y\\b", "-f\\b")}`),
  new RegExp(`\\bgit\\b\\s+(?:show|cat-file)\\b[^\\n|;&]*:[^\\s;|&]*${KEY_TOKEN}`),
  new RegExp(`\\bgit\\b\\s+grep\\b[^\\n|;&]*${KEY_TOKEN}`),
  new RegExp(`\\bgit\\b\\s+archive\\b[^\\n|;&]*${KEY_TOKEN}`),
  new RegExp(`\\bgit\\b\\s+log\\b${allOf("(?:-p\\b|--patch\\b)", KEY_TOKEN)}`),
  new RegExp(`\\bgit\\b\\s+diff\\b(?![^\\n|;&]*--stat\\b)[^\\n|;&]*${KEY_TOKEN}`),
  // Renamed binaries (`./k -y -f key`), in command position (optionally after
  // a wrapper such as `env X=1` or `bash -c`): checking every path-like word
  // made long argument lists quadratic. `(?=(x))\1` makes the path match
  // atomic, so it does not backtrack over every `/` of a long word.
  new RegExp(
    `${COMMAND_START}(?:\\bssh-keygen\\b|(?=([^\\s;|&]+\\/[\\w.-]+))\\1)${allOf("-y\\b", "-f\\b", KEY_TOKEN)}`,
  ),
  new RegExp(
    `${COMMAND_START}(?:\\bopenssl\\b|(?=([^\\s;|&]+\\/[\\w.-]+))\\1)\\s+(?:rsa|pkey|ec|dsa|pkcs8|pkcs12|asn1parse)\\b${allOf("(?:-inkey\\b|-in\\b|-text\\b)", KEY_TOKEN)}`,
    "i",
  ),
  target(/\bprivate-keys-v1\.d\b/),
  verb(/\bgpg\b[^\n|;&]*--export-secret(-keys|-subkeys)?\b/i),
  verb(/(^|[;|&(`\n])\s*\b(env|printenv|set|export|declare|typeset)\b\s*([;|&\n)`]|$)/i),
  // env/printenv with only flags or assignments and no command still dumps
  // the environment: `env -0`, `printenv --null`, `env -u X`, `$(env FOO=1)`,
  // also by path or behind a wrapper (`/usr/bin/env`, `command env`).
  verb(new RegExp(
    `(^|[;|&(\`\\n{])\\s*${ENV_WRAPPERS}(?:[\\w.-]*\\/)*(?:env|printenv)\\b(?:\\s+(?:-u\\s*\\S+|--unset[= ]\\S+|-[-\\w]+|[A-Za-z_]\\w*=\\S*))*\\s*(?:[;|&\\n)\`}]|$)`,
  )),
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
  verb(/\bdeclare\s+-x\b/i),
  verb(/\btypeset\s+-x\b/i),
  verb(/\bprintenv\b\s+[^\n|;&]*(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL|AUTH|API[_-]?KEY)\b/i),
  /\bconsole\s*\.\s*(?:log|dir|debug|info)\s*\(\s*process\s*\.\s*env\s*\)/,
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
  verb(/\bssh-add\b[^\n|;&]*-[DdxXe]\b/),
  verb(/\bgpgconf\b[^\n|;&]*--(?:kill|reload)\b/i),
  // Git runs files from the shared project's git dir on the host (hooks,
  // config, commondir, modules/*/config, config.worktree, gitfiles), so no
  // shell write may name a `.git` path component. Git's own porcelain
  // (commit, add, ...) names no .git path and is unaffected. `git config`
  // writes are checked separately (gitConfigWrite).
  />{1,2}\|?\s*['"]?(?:[^\s'"|;&<>]*\/)?\.git(?:\/|['"\s;|&)]|$)/i,
  // `--exclude=.git` (tar, rsync) names it only to leave it out.
  new RegExp(
    `\\b(?:${GIT_WRITE_VERB})\\b[^\\n|;&]*(?:^|[\\s'"=\\/])(?<!--exclude(?:-dir)?[= ]['"]?)\\.git(?:\\/|['"\\s]|$)`,
    "i",
  ),
  /\b(?:python[0-9.]*|node|deno|bun|ruby|php)\b[^\n|;&]*(?:^|[\s'"=(\/])\.git\//i,
  // Entering the git dir would let relative paths (`hooks/x`) reach it.
  /\b(?:cd|pushd)\s+['"]?(?:[^\s'"|;&]*\/)?\.git(?:[\/\s'";&|)]|$)/i,
  /\bgit\b[^\n|;&]*\s-C\s*['"]?(?:[^\s'"|;&]*\/)?\.git(?:[\/\s'";&|)]|$)/i,
  /(?:>|>>)\s*['"]?[^\s'"|;&]*\.gitmodules\b/i,
  new RegExp(`\\b(?:${GIT_WRITE_VERB})\\b[^\\n|;&]*\\.gitmodules\\b`, "i"),
  // Config-defined programs, also through `git -c` (inline config).
  // init.templateDir copies hooks into the git dir on `git init`. A plain
  // `git config` read (`--get`, `--list`) only prints the value.
  /\bgit\b(?!\s+config\s+(?:--(?:show-origin|show-scope|null|includes|no-includes|global|system|local|worktree)\s+)*(?:--get(?:-all|-regexp|-urlmatch)?|-l|--list|get|list)\s)[^\n|;&]*\b(?:core\.(?:hookspath|fsmonitor|sshcommand|editor|pager|askpass)|credential\.helper|gpg\.(?:ssh\.)?program|include(?:if)?\.|diff\.external|filter\.[^\s=]*\.(?:clean|smudge|process)|init\.templatedir)/i,
  // `git init/clone --template` copies a session-written hooks dir into the
  // git dir (also when re-initializing the project's repository), and
  // `--separate-git-dir` moves the git dir where the write tool may reach it.
  new RegExp(
    `\\bgit\\b(?=[^\\n|;&]*\\b(?:init|clone)\\b)${allOf("\\s--(?:template|separate-git-dir)\\b")}`,
    "i",
  ),
  // The same through the environment, plus whole config injection
  // (GIT_CONFIG_COUNT/KEY_n/VALUE_n, GIT_CONFIG_GLOBAL, GIT_CONFIG_PARAMETERS).
  /\bGIT_(?:TEMPLATE_DIR|DIR|WORK_TREE|COMMON_DIR|CONFIG_\w+|CONFIG)\s*=/,
  // Pi self-management: extensions, MCP servers and Pi itself are fixed at
  // image build time and must not be changed from inside a session.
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
  // Native installs (toolbox/distrobox under pi-guarded): commands that run on
  // the host outside the container, the host's root filesystem and the
  // session D-Bus (which reaches the host through flatpak-spawn and portals).
  verb(/\b(?:flatpak-spawn|host-spawn|distrobox-host-exec)\b/),
  target(/(^|[\s'"=:(<>])\/run\/host(?:\/|[\s'";|&)]|$)/),
  target(/(^|[\s'"=:(<>])\/run\/user\/\d+\/(?:bus|gnupg|keyring|podman|systemd)\b/),
  verb(/\b(?:dbus-send|dbus-monitor|gdbus|qdbus|busctl)\b/),
  // The host's logs, core dumps and system sockets a toolbox shares
  // (journald, resolved, the system bus, Kerberos KCM, smart cards).
  verb(/\b(?:journalctl|coredumpctl)\b/),
  target(/(^|[\s'"=:(<>])\/(?:var\/log\/journal|var\/lib\/systemd\/coredump|run\/(?:dbus|systemd|pcscd|avahi-daemon|\.heim_org[\w.-]*))(?:\/|[\s'";|&)]|$)/),
  /\bDBUS_(?:SESSION|SYSTEM)_BUS_ADDRESS\s*=/,
  // Persistence: start-up files, autostart, user units, authorized_keys and
  // ~/.local/bin, by redirect or by a command that writes what it names.
  new RegExp(`>{1,2}\\|?\\s*['"]?[^\\s'"|;&<>]*${PERSIST_TARGET}`, "i"),
  new RegExp(`\\b(?:${GIT_WRITE_VERB})\\b[^\\n|;&]*(?:^|[\\s'"=\\/])${PERSIST_TARGET}`, "i"),
  verb(/\bsystemctl\b(?=[^\n|;&]*\s--user\b)[^\n|;&]*\s(?:enable|start|restart|link|edit|revert|preset|daemon-reload|import-environment|set-environment|add-wants|add-requires)\b/),
  verb(/\bsystemd-run\b/),
  verb(new RegExp(`${COMMAND_START}${ENV_WRAPPERS}(?:[\\w.-]*\\/)*crontab\\b(?![^\\n|;&]*\\s-l\\b)`)),
  // `at` with a time or its options (`at now`, `at 18:00`, `at -f job`);
  // `at least one` is prose. `batch` reads the job from stdin.
  verb(new RegExp(
    `${COMMAND_START}${ENV_WRAPPERS}(?:[\\w.-]*\\/)*(?:at\\s+(?:now|noon|midnight|teatime|today|tomorrow|next|\\d|-[fmMqtv]\\b)|batch(?=\\s|$|[;&|)]))`,
    "i",
  )),
  // Privilege changes besides the always-refused one above.
  verb(new RegExp(`${COMMAND_START}${ENV_WRAPPERS}(?:[\\w.-]*\\/)*(?:pkexec|su|doas|run0)(?=\\s|$|[;&|)])`)),
  // Desktop secret stores.
  verb(/\b(?:secret-tool|kwallet-query|kwalletcli|gnome-keyring-daemon)\b/),
  verb(new RegExp(`${COMMAND_START}${ENV_WRAPPERS}(?:[\\w.-]*\\/)*pass(?=\\s*(?:$|[;|&)])|\\s+(?:show|ls|list|find|search|grep|insert|add|edit|generate|git|cp|copy|mv|rename|rm|remove|delete|init|otp)\\b)`)),
  // The toolbox's own storage, seen from inside it: rewriting a layer rewrites
  // the toolbox's /opt (and the guard installed there).
  target(/(^|[\s'"=:(<>/])\.local\/share\/containers(?:\/|[\s'";|&)]|$)/),
  verb(/\b(?:podman|buildah)\s+unshare\b/),
  verb(/\bnsenter\b/),
];

// --- git config -------------------------------------------------------------
// The project's .git/config is read by git on the host, and most keys can make
// it run a program (include.path, diff.external, filter.*, core.*, alias.*,
// gpg.*, credential.*, ...). A session may set only identity and cosmetic or
// line-ending preferences; reads are always fine.
const GIT_CONFIG_SAFE_KEY =
  /^(?:user\.(?:name|email)|init\.defaultbranch|pull\.(?:rebase|ff)|push\.(?:default|autosetupremote)|core\.(?:autocrlf|eol)|color\.[\w.-]+)$/i;
// git's global options that take a separate argument (`git -C dir config`).
const GIT_OPT_WITH_ARG = new Set(["-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env"]);
// `git config` options that take a separate argument.
const CONFIG_OPT_WITH_ARG = new Set(["--type", "--default", "--comment", "--value", "-t"]);
const CONFIG_FILE_OPT = new Set(["-f", "--file", "--blob"]);
const CONFIG_WRITE_OPT = new Set(["--add", "--replace-all", "--unset", "--unset-all"]);
const CONFIG_STRUCTURAL_OPT = new Set(["-e", "--edit", "--rename-section", "--remove-section"]);
const CONFIG_READ_OPT = /^(?:--get(?:-all|-regexp|-urlmatch|-color|-colorbool)?|-l|--list)$/;
const CONFIG_SUBCOMMANDS = {
  get: "read",
  list: "read",
  set: "write",
  unset: "write",
  edit: "structural",
  "rename-section": "structural",
  "remove-section": "structural",
};

/** Why one `git ... config ...` word list is a forbidden write, or undefined. */
function gitConfigVerdict(words) {
  let i = words.findIndex((w) => w === "git" || w.endsWith("/git"));
  if (i < 0) return undefined;
  for (i++; i < words.length && words[i].startsWith("-"); i++) {
    if (GIT_OPT_WITH_ARG.has(words[i])) i++;
  }
  if (words[i] !== "config") return undefined;
  let kind = "read";
  let explicitRead = false;
  let file = false;
  const positional = [];
  const rest = words.slice(i + 1);
  for (let k = 0; k < rest.length; k++) {
    const w = rest[k];
    const flag = w.replace(/=.*/, "");
    if (CONFIG_STRUCTURAL_OPT.has(flag)) kind = "structural";
    else if (CONFIG_WRITE_OPT.has(flag)) kind = kind === "structural" ? kind : "write";
    else if (CONFIG_FILE_OPT.has(flag)) {
      file = true;
      if (!w.includes("=")) k++;
    } else if (CONFIG_OPT_WITH_ARG.has(w)) k++;
    else if (CONFIG_READ_OPT.test(flag)) explicitRead = true;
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
  for (const segment of command.split(/[;&|\n`(){}]+/)) {
    const words = segment.trim().split(/\s+/).filter(Boolean);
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
// Only `git` in command position counts (`echo git clean -f` is prose).
const COMMAND_WRAPPERS = new Set([
  "env", "command", "exec", "nohup", "time", "timeout", "xargs", "builtin", "nice", "setsid", "stdbuf",
]);
const PUSH_REWRITE_FLAG =
  /^(?:--force(?:-with-lease(?:=.*)?|-if-includes)?|--mirror|--delete|--prune|-[A-Za-z]*[fd][A-Za-z]*)$/;

/** Index of `git` when it is the command of this word list, else -1. */
function gitCommandIndex(words) {
  for (let i = 0; i < words.length; i++) {
    const w = words[i];
    if (w === "git" || w.endsWith("/git")) return i;
    const prev = words[i - 1];
    const prefix =
      /^[A-Za-z_]\w*=/.test(w) ||
      COMMAND_WRAPPERS.has(w) ||
      (COMMAND_WRAPPERS.has(prev) && w.startsWith("-")) ||
      (prev === "timeout" && /^[\d.]+[smhd]?$/.test(w));
    if (!prefix) return -1;
  }
  return -1;
}

/** Why one word list is a destructive git command, or undefined. */
function gitDestructiveVerdict(words) {
  let i = gitCommandIndex(words);
  if (i < 0) return undefined;
  for (i++; i < words.length && words[i].startsWith("-"); i++) {
    if (GIT_OPT_WITH_ARG.has(words[i])) i++;
  }
  const sub = words[i];
  const rest = words.slice(i + 1);
  const short = (letter) => rest.some((w) => new RegExp(`^-[A-Za-z]*${letter}`).test(w));
  if (sub === "clean") {
    const force = rest.includes("--force") || short("f");
    const dryRun = rest.includes("--dry-run") || short("n");
    return force && !dryRun ? "git clean -f (deletes untracked files on the host)" : undefined;
  }
  if (sub === "reset" && rest.includes("--hard")) {
    return "git reset --hard (discards uncommitted changes)";
  }
  if (sub === "push") {
    if (rest.includes("--dry-run") || rest.includes("-n")) return undefined;
    if (rest.some((w) => PUSH_REWRITE_FLAG.test(w) || /^[+:]/.test(w))) {
      return "a forced, mirroring or deleting git push (rewrites the remote)";
    }
  }
  return undefined;
}

/**
 * Reason when a (de-obfuscated) command is a destructive git command, else
 * undefined. Split at shell operators like gitConfigWrite.
 */
export function gitDestructive(command) {
  for (const segment of command.split(/[;&|\n`(){}]+/)) {
    const words = segment
      .trim()
      .split(/\s+/)
      .filter(Boolean)
      .map((w) => w.replace(/^['"]+|['"]+$/g, ""));
    const verdict = gitDestructiveVerdict(words);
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
const GIT_MESSAGE_RE =
  /(\s(?:-[A-Za-z]*m|--message)(?:=|\s*))(['"])([\p{L}\p{N}\p{M} \t.,:/_+=@%#!?*~^\[\]{}()-]+)\2/gu;
// Each candidate scans back to the start of its command: bounded so a line of
// repeated `-m 'x'` stays linear (the rest is left as is, fail closed).
const MAX_MESSAGE_CANDIDATES = 16;

/** True when the command before `offset` is `git <commit|tag|...>`. */
function inGitMessageCommand(command, offset) {
  const start = Math.max(...[";", "&", "|", "\n", "(", "`"].map((c) => command.lastIndexOf(c, offset))) + 1;
  const words = command.slice(start, offset).trim().split(/\s+/).filter(Boolean);
  let i = gitCommandIndex(words);
  if (i < 0) return false;
  for (i++; i < words.length && words[i].startsWith("-"); i++) {
    if (GIT_OPT_WITH_ARG.has(words[i])) i++;
  }
  return GIT_MESSAGE_SUBCOMMANDS.has(words[i]);
}

/** The command with plain-text git commit/tag messages emptied. */
export function blankGitMessages(command) {
  let candidates = 0;
  return command.replace(GIT_MESSAGE_RE, (match, flag, quote, _text, offset) => {
    if (++candidates > MAX_MESSAGE_CANDIDATES || !inGitMessageCommand(command, offset)) return match;
    return `${flag}${quote}${quote}`;
  });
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
const GLOB_CHAR = /[*?[]/;

const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");

/** Regex for one glob path component, or undefined if it is not a glob. */
function globComponentRe(component) {
  let re = "";
  for (let i = 0; i < component.length; i++) {
    const c = component[i];
    if (c === "*") re += ".*";
    else if (c === "?") re += ".";
    else if (c === "[") {
      const end = component.indexOf("]", i + 2);
      if (end < 0) {
        re += "\\[";
        continue;
      }
      let body = component.slice(i + 1, end);
      const negate = body[0] === "!" || body[0] === "^";
      if (negate) body = body.slice(1);
      re += `[${negate ? "^" : ""}${body.replace(/[\\\]^]/g, "\\$&")}]`;
      i = end;
    } else re += escapeRe(c);
  }
  try {
    return new RegExp(`^${re}$`, "i");
  } catch {
    return /^/; // unparsable glob: assume it can match (fail closed)
  }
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

// Glob tokens: a bracket expression, a wildcard or one literal character.
const globTokens = (component) => component.match(/\[[^\]]+\]|[*?]|[^*?[]|\[/g) ?? [];

// A concrete name built from the first `count` tokens, for a regex probe.
const materialize = (tokens, count) =>
  tokens
    .slice(0, count)
    .map((t) => (t === "*" ? "" : t === "?" ? "a" : t.length > 1 ? t[1] === "!" || t[1] === "^" ? "\0" : t[1] : t))
    .join("");

/** True when a glob component can match some name ending in `suffix`. */
function globCanEndWith(component, re, suffix) {
  const tokens = globTokens(component);
  for (let count = 0; count <= tokens.length; count++) {
    const stem = materialize(tokens, count) || (component.startsWith(".") ? "" : "x");
    if (re.test(stem + suffix)) return true;
  }
  return false;
}

/** The secret name a glob word in `command` is aimed at, else undefined. */
export function globTargetsSecret(command) {
  for (const word of command.split(/[\s;&|<>()`=,{}]+/)) {
    if (!GLOB_CHAR.test(word)) continue;
    const components = word.split("/");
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
        if (name.startsWith(".") && !component.startsWith(".")) continue;
        if (re.test(name) && aimed(core)) return name;
      }
      // A literal `.pem`/`.key` tail is the verb-aware leak rules' business
      // (`ls *.pem` lists names, `cat *.pem` is refused there).
      for (const [suffix, core] of GLOB_KEY_SUFFIXES) {
        if (component.toLowerCase().endsWith(suffix)) continue;
        if (sharesBigram(runs, core) && globCanEndWith(component, re, suffix)) return `*${suffix}`;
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
  const dotglob = /\bdotglob\b|\bGLOBIGNORE\b/.test(command);
  for (const segment of command.split(/[;&|\n`(){}]+/)) {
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
// `jq . ~/.pi/agent/a*.json` cannot sweep it.
// The home comes from site.mjs: /home/coder in the image, the host's (plus
// its symlinked spellings, e.g. /home -> /var/home) in a native install.
export const AGENT_HOME = SITE.agentHome;
export const AGENT_HOMES = [AGENT_HOME, ...SITE.agentHomeAliases];
export const AGENT_DIR = `${AGENT_HOME}/.pi/agent`;
export const AGENT_SAFE_ENTRIES = ["sessions", "skills", "prompts", "themes", "AGENTS.md", "settings.json", "mcp.json"];
const HOME_REF = `(?:~|\\$HOME|\\$\\{HOME\\}|${AGENT_HOMES.map(escapeRe).join("|")})`;
const SEP = "\\/+(?:\\.\\/+)*";
const WORD_END = "(?=[\\s'\"|;&)<>`]|$)";
const SAFE_ENTRY = `(?:${AGENT_SAFE_ENTRIES.map(escapeRe).join("|")})(?:\\/|${WORD_END})`;
// A project's own `.pi/` has no `agent/`: a relative `.pi/agent` is the home
// one reached after `cd ~`.
const AGENT_REF = `(?:${HOME_REF}${SEP}|(?<![^\\s'"=(])(?:\\.${SEP})?)\\.pi${SEP}agent`;
export const AGENT_DIR_RE = new RegExp(
  `${HOME_REF}${SEP}\\.pi(?:${SEP}agent)?(?:${SEP})?${WORD_END}|` +
    `${AGENT_REF}(?:${SEP})?${WORD_END}|` +
    `${AGENT_REF}${SEP}(?!${SAFE_ENTRY})|` +
    `${AGENT_REF}${SEP}[^\\s'"|;&<>]*\\/\\.\\.(?:\\/|${WORD_END})`,
);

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
const ANCESTOR = `[\\s'"=](?:${HOME_REF}\\/*|${homeAncestors().map((a) => `${a}\\/*|`).join("")}\\/+)${WORD_END}`;
export const ANCESTOR_SWEEP = [
  new RegExp(
    `\\b(?:grep|egrep|fgrep|zgrep)\\b${allOf("\\s-(?:[a-zA-Z]*[rR][a-zA-Z]*|-recursive|-dereference-recursive)\\b", ANCESTOR)}`,
  ),
  new RegExp(`\\b(?:rg|ag|ack|tar|zip|7z|cp|rsync|scp)\\b${allOf(ANCESTOR)}`),
  new RegExp(`\\bfind\\b${allOf(ANCESTOR, "\\s-(?:exec|execdir|ok|okdir)\\b")}`),
];

// Denied read paths: secrets, keys, host credential/config files, process
// environments. Case-insensitive: host bind mounts can be (macOS), so
// `.ENV` may well open `.env`. The bare `*key` tail is composed in so it can
// exempt the SAFE_KEY_WORDS (a path component that IS exactly such a word);
// `monkey.key` or `hotkey_key` still match through the other branches.
const DENY_READ_BASE =
  /^\/proc\/(?:[^/]+\/)+environ$|(^|\/)\.env(\.(?!example$)|$)|\.pem$|\.key$|(^|\/)auth\.json$|(^|\/)mcp-auth\.json$|(^|\/)trust\.json$|(^|\/)id_(rsa|dsa|ecdsa|ed25519|ed25519_sk|ecdsa_sk|eddsa)$|(^|\/)\.ssh(\/|$)|(^|\/)\.npmrc$|(^|\/)\.mcp-auth(\/|$)|(^|\/)credentials(\.|$)|(^|\/)private-keys-v1\.d(\/|$)|(^|\/)\.gitconfig$|(^|\/)\.composio(\/|$)|(^|\/)\.(?:git-credentials|netrc)$|(^|\/)\.(?:aws|kube)(\/|$)|(^|\/)\.docker\/config\.json$|(^|\/)[\w.-]*(?:_key|-key|_priv)$|(^|\/)\.(?:config\/(?:gh|gcloud|google-chrome|chromium|BraveSoftware|pi-guard)|local\/share\/(?:keyrings|containers)|password-store|mozilla|gnupg|keychain)(\/|$)|(^|\/)\.claude(?:\.json|\/\.credentials\.json)$|(^|\/)\.(?:bash|zsh)_history$|^\/run\/host(\/|$)|^\/run\/user\/\d+(\/|$)|^\/run\/(?:dbus|systemd|pcscd|avahi-daemon|\.heim_org[\w.-]*)(\/|$)|^\/var\/log\/journal(\/|$)|^\/var\/lib\/systemd\/coredump(\/|$)/i;
export const DENY_READ = new RegExp(
  `${DENY_READ_BASE.source}|(^|\\/)(?!(?:${SAFE_KEY_WORDS})$)[\\w.-]*key$`,
  "i",
);
