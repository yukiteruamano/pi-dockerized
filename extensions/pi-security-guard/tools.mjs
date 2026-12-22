// pi-security-guard — the tools the policy models beyond Pi's file and shell
// tools, and the local paths any other tool names.
//
// A tool the policy does not model is read as a possible shell (EXEC_KEYS,
// EXEC_TOOL_RE in policy.mjs): right for an MCP server nobody has read, wrong
// for a question shown to the user or a todo item, whose text would be judged
// as a command line. The tools of Pi itself and of the extensions people
// install with it are listed here with what they do with their input, so the
// guard checks what can do harm and leaves the prose alone.
//
// kind:
//   "data"     every value is text the tool shows, stores in its own state or
//              sends to a model: nothing runs it, no value names a file.
//   "sandbox"  code for a sandbox whose only way out is other tool calls,
//              each judged on its own (Pi's codemode: QuickJS without Node
//              APIs, file system or network).
//   "agent"    starts or drives a subagent session; its tool calls are
//              judged one by one (process.mjs).
//   "network"  sends its values to a service on the network: the strict
//              policy asks first.
// paths: the fields that name a local file (judged by the local-path rules).
// urls:  the fields that hold a URL (the target rules: metadata addresses,
//        `file://` paths).
//
// A tool added here needs a corpus entry in each mode (tests/corpus/tools.json)
// and its source read: a field that reaches a shell or a file is not "data".
// Another extension can register a tool under one of these names; extensions
// are code the user installed and run in the Pi process either way.

import { tmpdir } from "node:os";
import { join } from "node:path";

export const TOOL_MODELS = new Map([
  // Pi built-ins (docs/codemode.md, docs/mcp.md).
  ["codemode", { kind: "sandbox" }],
  ["tool_search", { kind: "data" }],
  // @juicesharp/rpiv-ask-user-question
  ["ask_user_question", { kind: "data" }],
  // @juicesharp/rpiv-todo
  ["todo", { kind: "data" }],
  // @juicesharp/rpiv-advisor (no parameters: it sends the conversation to the advisor model)
  ["advisor", { kind: "data" }],
  // @juicesharp/rpiv-web-tools
  ["web_search", { kind: "network" }],
  ["web_fetch", { kind: "network", urls: ["url"] }],
  // pi-memory (its files live in the memory directory, named by the tool, never by the input)
  ["memory_read", { kind: "data" }],
  ["memory_search", { kind: "data" }],
  ["memory_status", { kind: "data" }],
  ["memory_write", { kind: "data" }],
  ["memory_forget", { kind: "data" }],
  ["memory_restore", { kind: "data" }],
  ["scratchpad", { kind: "data" }],
  // @tintinweb/pi-subagents
  ["Agent", { kind: "agent" }],
  ["SubagentWorkflow", { kind: "agent", paths: ["scriptPath"] }],
  ["get_subagent_result", { kind: "data" }],
  ["steer_subagent", { kind: "agent" }],
  // What a subagent started with a schema reports its result through.
  ["StructuredOutput", { kind: "data" }],
]);

// Tools of MCP servers, which Pi names `mcp__<server>__<tool>` (pi-mcp,
// naming.js): modelled by the conventional server name.
// GitHub's server (github/github-mcp-server, pkg/github/search.go; and the
// archived @modelcontextprotocol/server-github, operations/search.ts): each
// search tool hands its `query`/`q` to GitHub's search API and nothing else,
// so `filename:.env` there is a search qualifier, not a local file.
export const TOOL_PATTERNS = [
  [/^mcp__github__search_(?:code|repositories|users|orgs|commits|issues|pull_requests)$/, { kind: "network" }],
];

/** The model of a tool, by name or by pattern; undefined for a tool the policy does not know. */
export const toolModel = (name) =>
  TOOL_MODELS.get(name) ?? TOOL_PATTERNS.find(([pattern]) => pattern.test(name))?.[1];

/**
 * Tools that start or drive a session of their own, derived from the
 * `kind: "agent"` models above (refused where the guard cannot follow it).
 */
export const SPAWN_TOOLS = new Set(
  [...TOOL_MODELS].filter(([, model]) => model?.kind === "agent").map(([name]) => name),
);

// Where a package keeps files it tells the model to edit and hand back:
// pi-subagents saves each workflow script under the temp dir ("edit the
// script file and call SubagentWorkflow again with scriptPath"; its
// output-file.ts, sessionTaskDir). A 0700 directory of this user; the write
// rules still follow links out of it.
export const TOOL_SCRATCH_DIRS = [join(tmpdir(), `pi-subagents-${process.getuid?.() ?? 0}`)];

// --- local paths in the input of any other tool ------------------------------
// An MCP or extension tool has no known fields: every string of its input
// that is shaped like a local path is one, wherever it sits (`filePath`,
// `files[].path`, `uri`, nested objects). A value is a path when it starts
// like one (`/`, `~/`, `./`, `../`, `file://`, `$HOME`) or when its key says
// so (it ends in path, file, filename, uri, dir, directory, folder or cwd)
// and the value is no other kind of URL. Text with control characters and
// values over MAX_PATH_VALUE are content (blanks and line ends around a value
// are dropped first: a server would trim them).
// Also, whatever the key, what the host or the next session runs from the
// project (`.git/hooks/x`, `.gitmodules`, `.pi/extensions/x.ts`).
const PATH_PREFIX = /^(?:\/|~\/|~$|\.\/|\.\.\/|file:\/\/|\$HOME|\$\{HOME\}|\.git(?:\/|modules$)|\.pi\/|\.agents\/)/;
// A key that names a path: the word alone or after a separator (`path`,
// `file_path`), after a word that qualifies it (`filepath`, `workdir`), or in
// camelCase (`sourceFile`). Not a word that only ends in those letters
// (`profile`).
const PATH_WORD = "(?:path|file|filename|uri|dir|directory|folder|cwd)s?";
const PATH_KEY = new RegExp(
  `(?:^|[_.-]|file|dir|folder|work|working|root|base|src|source|target|dest|output|input|out|in|local|abs|rel|config|log)${PATH_WORD}$`,
);
const PATH_KEY_CAMEL = /[a-z0-9](?:Path|File|FileName|Uri|URI|Dir|Directory|Folder|Cwd)s?$/;
const OTHER_URL = /^[A-Za-z][A-Za-z0-9+.-]*:\/\//;
const MAX_PATH_VALUE = 4096;
/** More distinct paths than this in one call are refused: nothing is waved through unjudged. */
export const MAX_TOOL_PATHS = 64;
/** Bounds for localPathsBounded: nested or huge inputs are refused, never read partially. */
const MAX_PATH_DEPTH = 512;
const MAX_PATH_NODES = 100000;

function recordPathValue(value, key, only, found) {
  if (typeof value !== "string") return;
  let text = value;
  if (text.length <= MAX_PATH_VALUE + 256) text = text.replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, "");
  if (text.length === 0 || text.length > MAX_PATH_VALUE || /[\0-\x1f]/.test(text)) return;
  // A JSONPath (`$.data.key`, `$[0]`) selects in a document, not a file.
  if (/^\$[.[]/.test(text)) return;
  const keyed = (PATH_KEY.test(key.toLowerCase()) || PATH_KEY_CAMEL.test(key)) && !OTHER_URL.test(text);
  if (only || PATH_PREFIX.test(text) || keyed) found.add(text);
}

/**
 * The distinct local paths a tool input names, sorted. `knownPaths` restricts
 * the walk to the listed top-level fields (a modelled tool's `paths`);
 * `truncated` says the walk stopped before reading everything, which the
 * caller refuses. Generous depth/node caps and cycle safety: never read
 * partially.
 * @param {unknown} input
 * @param {string[]} [knownPaths] top-level fields to walk (a modelled tool's `paths`)
 * @returns {{ paths: string[], truncated: boolean }}
 */
export function localPathsBounded(input, knownPaths) {
  const found = new Set();
  let truncated = false;
  let visitedNodes = 0;
  const visited = new WeakSet();
  const walk = (root, rootKey, rootDepth) => {
    const stack = [{ value: root, key: rootKey, depth: rootDepth }];
    while (stack.length > 0 && !truncated) {
      const { value, key, depth } = stack.pop();
      if (typeof value === "string") {
        recordPathValue(value, key, Boolean(knownPaths), found);
        continue;
      }
      if (Array.isArray(value)) {
        if (value.length === 0) continue;
        if (depth >= MAX_PATH_DEPTH) {
          truncated = true;
          return;
        }
        if (visited.has(value)) continue;
        visited.add(value);
        if (visitedNodes + value.length > MAX_PATH_NODES) {
          truncated = true;
          return;
        }
        visitedNodes += value.length;
        for (let i = value.length - 1; i >= 0; i--) {
          stack.push({ value: value[i], key, depth: depth + 1 });
        }
        continue;
      }
      if (value && typeof value === "object") {
        const entries = Object.entries(value);
        if (entries.length === 0) continue;
        if (depth >= MAX_PATH_DEPTH) {
          truncated = true;
          return;
        }
        if (visited.has(value)) continue;
        visited.add(value);
        if (visitedNodes + entries.length > MAX_PATH_NODES) {
          truncated = true;
          return;
        }
        visitedNodes += entries.length;
        for (let i = entries.length - 1; i >= 0; i--) {
          stack.push({ value: entries[i][1], key: entries[i][0], depth: depth + 1 });
        }
        continue;
      }
    }
  };
  if (knownPaths) {
    for (const field of knownPaths) walk(input?.[field], field, 0);
  } else {
    walk(input, "", 0);
  }
  return { paths: [...found].sort(), truncated };
}
