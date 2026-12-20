// pi-security-guard — derived commands from a raw shell command.
//
// Collects the commands hidden inside other programs: awk's system()/pipes,
// xargs/parallel child commands, and interpreter inline code handed to an
// execution API. Policy scans these through the same backstops and the
// destructive catalog; budget.derivedCommands bounds their count.

import { extractAwk } from "./awk.mjs";
import { extractInterpreters } from "./interpreters.mjs";
import { joinWords, lexCommand } from "./lex.mjs";
import { extractPipelines } from "./pipelines.mjs";
import { baseName, commandIndex } from "./words.mjs";

const MAX_WRAPPER_CANDIDATES = 16;

function wrapperChildren(command, wrappers) {
  if (!Array.isArray(wrappers) || wrappers.length === 0) return [];
  const names = new Set(wrappers);
  const out = [];
  const seen = new Set();
  const add = (tokens, start) => {
    if (out.length >= MAX_WRAPPER_CANDIDATES) return;
    const candidate = joinWords(tokens.slice(start));
    if (candidate === "" || seen.has(candidate)) return;
    seen.add(candidate);
    out.push(candidate);
  };
  for (const tokens of lexCommand(command)) {
    const at = commandIndex(tokens);
    if (at < 0 || !names.has(baseName(tokens[at]))) continue;
    let emitted = 0;
    for (let j = at + 1; j < tokens.length && emitted < MAX_WRAPPER_CANDIDATES; j++) {
      const token = tokens[j];
      if (token === "" || token.startsWith("-") || /^[A-Za-z_]\w*=/.test(token)) continue;
      add(tokens, j);
      emitted++;
    }
  }
  return out;
}

/**
 * @param {string} command
 * @param {{ budget?: { charge: (kind: string, units?: number) => boolean, exceeded?: unknown } }} [options]
 * @returns {{ commands: string[], dynamic: { kind: string, reason: string }[] }}
 */
export function deriveCommands(command, { budget, wrappers } = {}) {
  const commands = [];
  const dynamic = [];
  if (typeof command !== "string" || command === "") return { commands, dynamic };
  const seen = new Set();
  const collect = (result) => {
    for (const item of result.commands ?? []) {
      if (typeof item !== "string" || item === "" || seen.has(item)) continue;
      if (budget && !budget.charge("derivedCommands")) return false;
      seen.add(item);
      commands.push(item);
    }
    for (const entry of result.dynamic ?? []) {
      if (dynamic.length < 32) dynamic.push(entry);
    }
    return true;
  };
  if (!collect({ commands: wrapperChildren(command, wrappers), dynamic: [] })) return { commands, dynamic };
  if (!collect(extractAwk(command))) return { commands, dynamic };
  if (!collect(extractPipelines(command))) return { commands, dynamic };
  collect(extractInterpreters(command));
  return { commands, dynamic };
}
