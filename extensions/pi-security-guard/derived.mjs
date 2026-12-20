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
import { baseName } from "./words.mjs";

function wrapperChildren(command, wrappers) {
  if (!Array.isArray(wrappers) || wrappers.length === 0) return [];
  const names = new Set(wrappers);
  const out = [];
  for (const tokens of lexCommand(command)) {
    let i = 0;
    while (i < tokens.length && /^[A-Za-z_]\w*=/.test(tokens[i])) i++;
    if (i >= tokens.length) continue;
    if (!names.has(baseName(tokens[i]))) continue;
    i++;
    while (i < tokens.length && tokens[i].startsWith("-")) i++;
    if (i < tokens.length) out.push(joinWords(tokens.slice(i)));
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
