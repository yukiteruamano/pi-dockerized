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
import { MAX_DYNAMIC, baseName, blankCommand, commandIndex } from "./words.mjs";

const MAX_WRAPPER_CANDIDATES = 16;

function wrapperChildren(command, wrappers) {
  if (!Array.isArray(wrappers) || wrappers.length === 0) return [];
  const names = new Set(wrappers);
  const out = [];
  const seen = new Set();
  const add = (tokens, start) => {
    if (out.length >= MAX_WRAPPER_CANDIDATES) return;
    const candidate = joinWords(tokens.slice(start));
    if (blankCommand(candidate) || seen.has(candidate)) return;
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

// MAX_DYNAMIC is the shared cap from words.mjs (the local 32-entry cap is
// deleted).

/**
 * @param {string} command
 * @param {{ budget?: { charge: (kind: string, units?: number) => boolean, exceeded?: unknown } }} [options]
 * @returns {{ commands: string[], dynamic: { kind: string, reason: string }[], truncated?: true }}
 */
export function deriveCommands(command, { budget, wrappers } = {}) {
  const commands = [];
  const dynamic = [];
  const dynamicSeen = new Set();
  if (typeof command !== "string" || command === "") return { commands, dynamic };
  const seen = new Set();
  let truncated = false;
  const failClosed = () => {
    // An extractor hit its safety cap and stopped early: fail closed. The
    // result carries `truncated` (the policy refuses it on that alone), and a
    // budget is charged past its cap so it records the overrun too. A limit
    // that is not a finite non-negative number cannot be exceeded by charging
    // against it, so charge the largest safe amount instead of an inert
    // `NaN + 1`.
    if (budget && typeof budget.charge === "function") {
      const limit = budget.limits?.derivedCommands;
      const over = Number.isFinite(limit) && limit >= 0 ? limit + 1 : Number.MAX_SAFE_INTEGER;
      budget.charge("derivedCommands", over);
    }
    return false;
  };
  const collect = (result) => {
    if (result?.truncated === true) truncated = true;
    for (const item of result?.commands ?? []) {
      if (blankCommand(item) || seen.has(item)) continue;
      if (budget && !budget.charge("derivedCommands")) return false;
      seen.add(item);
      commands.push(item);
    }
    for (const entry of result?.dynamic ?? []) {
      const key = `${entry?.kind ?? ""}\u0000${entry?.reason ?? ""}`;
      if (dynamicSeen.has(key)) continue;
      if (dynamic.length >= MAX_DYNAMIC) {
        truncated = true;
        continue;
      }
      dynamicSeen.add(key);
      dynamic.push(entry);
    }
    if (truncated) return failClosed();
    return true;
  };
  const out = () => (truncated ? { commands, dynamic, truncated: true } : { commands, dynamic });
  if (!collect({ commands: wrapperChildren(command, wrappers), dynamic: [] })) return out();
  if (!collect(extractAwk(command))) return out();
  if (!collect(extractPipelines(command))) return out();
  collect(extractInterpreters(command));
  return out();
}
