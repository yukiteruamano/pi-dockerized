// pi-security-guard — xargs / GNU parallel child command analyzer.
//
// Finds the command xargs or GNU parallel runs on its input, reconstructs
// its words as a command line and reports recursive deletes / dynamic shell
// runs (the strict fail-closed layer uses `dynamic`). The caller decides what
// a static child command means (backstops, destructive actions).
//
// Pure, no I/O.

import { joinWords, lexCommand } from "./lex.mjs";
import { MAX_DYNAMIC, MULTICALL, SHELL_NAME, baseName, blankCommand } from "./words.mjs";
import { POSITIONAL_PAYLOAD } from "./dynamic.mjs";

const MAX_COMMANDS = 256;
// MAX_DYNAMIC is the shared cap from words.mjs (the local 32-entry cap is
// deleted).
// Wrappers that run their child command. Option names that take a separate
// value (or a glued one) are skipped so the child is found, not an operand.
const WRAPPER_SPECS = {
  env: { short: new Set(["u", "C", "S"]), long: new Set(["unset", "chdir", "split-string", "argv0"]) },
  command: { short: new Set(), long: new Set() },
  exec: { short: new Set(["a"]), long: new Set() },
  nohup: { short: new Set(), long: new Set() },
  time: { short: new Set(["o", "f"]), long: new Set(["output", "format"]) },
  timeout: { short: new Set(["s", "k"]), long: new Set(["signal", "kill-after"]), operand: "duration" },
  nice: { short: new Set(["n"]), long: new Set(["adjustment"]) },
  stdbuf: { short: new Set(["i", "o", "e"]), long: new Set(["input", "output", "error"]) },
  setsid: { short: new Set(), long: new Set() },
  ionice: { short: new Set(["c", "n", "p"]), long: new Set(["class", "classdata", "pid"]) },
  chrt: { short: new Set(), long: new Set(), operand: "priority" },
  taskset: { short: new Set(["c"]), long: new Set(["cpu-list"]), operand: "mask" },
};

// GNU xargs: required options take a separate value; optional ones (`-l`,
// `-i`, `-e`, `--max-lines`, `--replace`, `--eof`) only accept an attached
// value (`-l5`, `-i@`, `--replace=@`) and never consume the next token.
const XARGS_OPTIONS = {
  requiredShort: new Set("adEILnPs".split("")),
  optionalShort: new Set(["l", "i", "e"]),
  requiredLong: new Set([
    "arg-file",
    "delimiter",
    "max-args",
    "max-procs",
    "max-chars",
    "process-slot-var",
  ]),
  optionalLong: new Set(["eof", "replace", "max-lines"]),
  replacementShort: new Set(["I", "i"]),
  replacementLong: new Set(["replace"]),
  defaultReplacement: "{}",
  consumeOptionalNext: false,
};

// GNU parallel options that take a value (`-a`, `--arg-file`, `--colsep`,
// `--halt`, ...). `--plus` and `--controlmaster` are flags and must not eat
// the child command. Optional values in parallel (Getopt::Long) consume a
// following non-option word when present.
const PARALLEL_OPTIONS = {
  requiredShort: new Set("aCdEIJjLnNPsS".split("")),
  optionalShort: new Set(["e", "i", "l"]),
  requiredLong: new Set([
    "arg-file",
    "arg-file-sep",
    "arg-sep",
    "basefile",
    "bf",
    "basenamereplace",
    "bnr",
    "basenameextensionreplace",
    "bner",
    "bin",
    "block",
    "block-size",
    "block-timeout",
    "bt",
    "colsep",
    "combineexec",
    "combine-executable",
    "compress-program",
    "ctagstring",
    "decompress-program",
    "delay",
    "delimiter",
    "dirnamereplace",
    "dnr",
    "env",
    "extensionreplace",
    "er",
    "filter",
    "group-by",
    "halt",
    "halt-on-error",
    "header",
    "joblog",
    "jl",
    "jobs",
    "max-procs",
    "limit",
    "load",
    "match",
    "memfree",
    "memsuspend",
    "milestone",
    "minversion",
    "max-args",
    "max-replace-args",
    "max-chars",
    "nice",
    "parens",
    "profile",
    "process-slot-var",
    "recstart",
    "recend",
    "results",
    "res",
    "retries",
    "return",
    "rpl",
    "rsync-opts",
    "semaphore-name",
    "id",
    "semaphore-timeout",
    "st",
    "seqreplace",
    "shard",
    "shell-completion",
    "sql",
    "sql-master",
    "sqlmaster",
    "sql-and-worker",
    "sql-worker",
    "sqlworker",
    "ssh",
    "ssh-delay",
    "sshlogin",
    "sshloginfile",
    "slf",
    "slotreplace",
    "tagstring",
    "template",
    "tmpl",
    "term-seq",
    "total-jobs",
    "total",
    "tmpdir",
    "timeout",
    "transferfile",
    "tf",
    "trc",
    "trim",
    "workdir",
    "wd",
  ]),
  optionalLong: new Set(["eof", "replace", "max-lines"]),
  replacementShort: new Set(["I", "i"]),
  replacementLong: new Set(["replace"]),
  defaultReplacement: "{}",
  consumeOptionalNext: true,
};

function isWrapperOperand(kind, token) {
  if (kind === "duration") return /^(?:[\d.]+[smhd]?|inf)$/i.test(token);
  if (kind === "priority") return /^-?\d+$/.test(token);
  if (kind === "mask") return /^[0-9a-fA-Fx,]+$/.test(token);
  return false;
}

// Skip one wrapper option at `i`, returning the index after it (and after its
// value when the option takes a separate word).
function skipOneOption(tokens, i, spec) {
  const token = tokens[i];
  if (token.startsWith("--")) {
    const name = token.slice(2).split("=")[0];
    if (!token.includes("=") && spec.long.has(name)) return i + 2;
    return i + 1;
  }
  for (let j = 1; j < token.length; j++) {
    if (spec.short.has(token[j])) {
      return j === token.length - 1 ? i + 2 : i + 1;
    }
  }
  return i + 1;
}

// Index of the command word after wrapper `at`: its options, option values,
// NAME=VAL assignments and own operand (timeout duration, chrt priority,
// taskset mask) are skipped.
function wrapperNext(tokens, at, spec) {
  let i = at + 1;
  let sawOperand = false;
  while (i < tokens.length) {
    const token = tokens[i];
    if (token === "--") return i + 1;
    if (/^[A-Za-z_]\w*=/.test(token)) {
      i++;
      continue;
    }
    if (token.startsWith("-") && token.length > 1) {
      i = skipOneOption(tokens, i, spec);
      continue;
    }
    if (spec.operand && !sawOperand && isWrapperOperand(spec.operand, token)) {
      sawOperand = true;
      i++;
      continue;
    }
    break;
  }
  return i;
}

function pipelineIndex(tokens) {
  let i = 0;
  while (i < tokens.length) {
    const word = tokens[i];
    if (/^[A-Za-z_]\w*=/.test(word)) {
      i++;
      continue;
    }
    const name = baseName(word);
    if (name === "xargs" || name === "parallel") return { index: i, name };
    if (MULTICALL.has(name)) {
      let j = i + 1;
      while (j < tokens.length && tokens[j].startsWith("-")) {
        if (tokens[j] === "--") {
          j++;
          break;
        }
        j++;
      }
      if (j < tokens.length) {
        const applet = baseName(tokens[j]);
        if (applet === "xargs" || applet === "parallel") return { index: j, name: applet };
      }
      return undefined;
    }
    const spec = WRAPPER_SPECS[name];
    if (!spec) return undefined;
    i = wrapperNext(tokens, i, spec);
  }
  return undefined;
}

// Scan the options after xargs/parallel, returning the index of the child
// command and the active replacement string (if the tool substitutes one).
function scanOptions(tokens, start, spec) {
  let i = start;
  let replacement;
  const setReplacement = (value) => {
    if (typeof value === "string" && value !== "") replacement = value;
  };
  while (i < tokens.length) {
    const token = tokens[i];
    if (token === "--") return { index: i + 1, replacement };
    if (token.startsWith("--")) {
      const eq = token.indexOf("=");
      const name = eq >= 0 ? token.slice(2, eq) : token.slice(2);
      const attached = eq >= 0 ? token.slice(eq + 1) : undefined;
      if (spec.replacementLong?.has(name)) {
        if (attached !== undefined) setReplacement(attached);
        else setReplacement(spec.defaultReplacement);
      }
      if (attached === undefined) {
        if (spec.requiredLong?.has(name)) {
          i++;
        } else if (spec.consumeOptionalNext && spec.optionalLong?.has(name)) {
          const next = tokens[i + 1];
          if (next !== undefined && !next.startsWith("-") && next !== "--") {
            if (spec.replacementLong?.has(name)) setReplacement(next);
            i++;
          }
        }
      }
      i++;
      continue;
    }
    if (token.startsWith("-") && token.length > 1) {
      let skipNext = false;
      for (let j = 1; j < token.length; j++) {
        const ch = token[j];
        const attached = token.slice(j + 1);
        if (spec.optionalShort?.has(ch)) {
          if (attached !== "") {
            if (spec.replacementShort?.has(ch)) setReplacement(attached);
          } else {
            const next = tokens[i + 1];
            const canTakeNext =
              spec.consumeOptionalNext && next !== undefined && !next.startsWith("-") && next !== "--";
            if (canTakeNext) {
              if (spec.replacementShort?.has(ch)) setReplacement(next);
              skipNext = true;
            } else if (spec.replacementShort?.has(ch)) {
              setReplacement(spec.defaultReplacement);
            }
          }
          break;
        }
        if (spec.requiredShort?.has(ch)) {
          if (attached !== "") {
            if (spec.replacementShort?.has(ch)) setReplacement(attached);
          } else {
            if (spec.replacementShort?.has(ch)) setReplacement(tokens[i + 1]);
            skipNext = true;
          }
          break;
        }
      }
      i += skipNext ? 2 : 1;
      continue;
    }
    break;
  }
  return { index: i, replacement };
}

function childOf(tokens, at, name) {
  const spec = name === "xargs" ? XARGS_OPTIONS : PARALLEL_OPTIONS;
  const scanned = scanOptions(tokens, at + 1, spec);
  const start = scanned.index;
  let end = tokens.length;
  if (name === "parallel") {
    for (let i = start; i < tokens.length; i++) {
      if (tokens[i].startsWith(":::")) {
        end = i;
        break;
      }
    }
  }
  const child = tokens.slice(start, end);
  return child.length > 0 ? { child, replacement: scanned.replacement } : undefined;
}

// Expand `env -S STRING` (and `--split-string[=]STRING`) into the words the
// string splits into, followed by any remaining arguments. Returns null when
// the env invocation has no split-string option.
function envSplitCommand(tokens) {
  const spec = WRAPPER_SPECS.env;
  let i = 1;
  let split;
  while (i < tokens.length) {
    const token = tokens[i];
    if (token === "--") {
      i++;
      break;
    }
    if (/^[A-Za-z_]\w*=/.test(token)) {
      i++;
      continue;
    }
    if (token.startsWith("-") && token.length > 1) {
      if (token.startsWith("--")) {
        const eq = token.indexOf("=");
        const name = eq >= 0 ? token.slice(2, eq) : token.slice(2);
        const attached = eq >= 0 ? token.slice(eq + 1) : undefined;
        if (name === "split-string") {
          if (attached !== undefined) split = attached;
          else {
            split = tokens[i + 1];
            i++;
          }
        } else if (attached === undefined && spec.long.has(name)) {
          i++;
        }
        i++;
        continue;
      }
      let consumedNext = false;
      for (let j = 1; j < token.length; j++) {
        const ch = token[j];
        if (spec.short.has(ch)) {
          const attached = token.slice(j + 1);
          if (ch === "S") {
            if (attached !== "") split = attached;
            else {
              split = tokens[i + 1];
              consumedNext = true;
            }
          } else if (attached === "") {
            consumedNext = true;
          }
          break;
        }
      }
      i += consumedNext ? 2 : 1;
      continue;
    }
    break;
  }
  if (split === undefined) return null;
  const words = lexCommand(split)[0] ?? [];
  if (words.length === 0) return null;
  return [...words, ...tokens.slice(i)];
}

// Peel wrappers (env, command, exec, busybox, toybox, timeout, nice, ...)
// from the child so the real command is analyzed: `xargs env rm -rf` is rm.
function peelChild(tokens) {
  let child = tokens;
  for (let round = 0; round < 8 && child.length > 0; round++) {
    const name = baseName(child[0]);
    if (name === "env") {
      const split = envSplitCommand(child);
      if (split && split.length > 0) {
        child = split;
        continue;
      }
    }
    if (MULTICALL.has(name)) {
      let j = 1;
      while (j < child.length && child[j].startsWith("-")) {
        if (child[j] === "--") {
          j++;
          break;
        }
        j++;
      }
      if (j < child.length) {
        child = child.slice(j);
        continue;
      }
      break;
    }
    const spec = WRAPPER_SPECS[name];
    if (!spec) break;
    const next = wrapperNext(child, 0, spec);
    if (next <= 0 || next >= child.length) break;
    child = child.slice(next);
  }
  return child;
}

function recursiveDelete(child) {
  const command = baseName(child[0] ?? "");
  if (command !== "rm") return false;
  return child.slice(1).some((word) => word === "--recursive" || /^-[A-Za-z]*[rR]/.test(word));
}

function dynamicShell(child, kind, replacement) {
  const command = baseName(child[0] ?? "");
  if (!SHELL_NAME.test(command)) return undefined;
  const flag = child.findIndex((word, i) => i > 0 && /^-[A-Za-z]*c[A-Za-z]*$/.test(word));
  if (flag < 0) return undefined;
  let payloadIndex = flag + 1;
  if (child[payloadIndex] === "--") payloadIndex++;
  const payload = child[payloadIndex];
  if (payload === undefined) return "the shell script is supplied on stdin";
  // `sh -c "$@"` passes its arguments through: not a script built at run time.
  if (/[$`]/.test(payload) && !POSITIONAL_PAYLOAD.test(payload)) return "the shell runs a script built at run time";
  if (kind === "parallel") {
    if (/\{[^{}]*\}/.test(payload)) return "the shell runs a script built at run time";
  } else if (payload.includes("{}")) {
    return "the shell runs a script built at run time";
  }
  if (replacement && replacement !== "{}" && payload.includes(replacement)) {
    return "the shell runs a script built at run time";
  }
  return undefined;
}

/**
 * @param {string} command
 * @returns {{ commands: string[], dynamic: { kind: string, reason: string }[], truncated?: true }}
 */
export function extractPipelines(command) {
  const commands = [];
  const commandSet = new Set();
  const dynamic = [];
  const dynamicSet = new Set();
  let truncated = false;
  const addCommand = (value) => {
    if (blankCommand(value) || commandSet.has(value)) return;
    if (commands.length >= MAX_COMMANDS) {
      truncated = true;
      return;
    }
    commandSet.add(value);
    commands.push(value);
  };
  const addDynamic = (kind, reason) => {
    const key = `${kind}\0${reason}`;
    if (dynamicSet.has(key)) return;
    if (dynamic.length >= MAX_DYNAMIC) {
      truncated = true;
      return;
    }
    dynamicSet.add(key);
    dynamic.push({ kind, reason });
  };
  for (const tokens of lexCommand(command)) {
    const found = pipelineIndex(tokens);
    if (!found) continue;
    const parsed = childOf(tokens, found.index, found.name);
    if (!parsed) continue;
    const child = peelChild(parsed.child);
    addCommand(joinWords(child));
    if (recursiveDelete(child)) {
      addDynamic(`${found.name}-delete`, `${found.name} feeds recursive delete targets from its input`);
    }
    const dynamicReason = dynamicShell(child, found.name, parsed.replacement);
    if (dynamicReason) addDynamic(`${found.name}-shell`, dynamicReason);
  }
  const out = { commands, dynamic };
  if (truncated) out.truncated = true;
  return out;
}
