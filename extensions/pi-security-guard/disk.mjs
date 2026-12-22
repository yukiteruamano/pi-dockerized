// pi-security-guard — disk and partition destruction backstop.
//
// Commands that erase disk signatures, rewrite partition tables or
// repartition/erase a disk are refused in every mode (backstop/disk-destroy).
// The safe read-only neighbours (`wipefs -n`, `sgdisk -p`, `parted print`,
// `diskutil list`) pass. `mkfs`/`mke2fs`/`newfs`, `dd of=/dev/...` and
// redirects onto a disk device stay in `backstop/system-destroy`.
//
// Reads the literal form of a command (words.mjs `segments`/`words`, past
// wrappers and assignments): pure, no I/O.

import { baseName, runnerCommandIndex, segments, words } from "./words.mjs";

// wipefs: any erase option (-a/--all writes every signature, -o/--offset
// erases at an offset). GNU long options may be abbreviated to any
// unambiguous prefix (`--al` is `--all`, `--off` is `--offset`; `--o` is
// ambiguous with --output). `-n`/`--no-act` and a bare listing stay allowed.
const WIPEFS_ERASE_LONG = /^--(?:a(?:l{0,2})?|of(?:f(?:s(?:e(?:t)?)?)?)?)(?:=|$)/;

// sgdisk: only these read-only options pass; everything else (or a bare
// device invocation) can rewrite the table (`-Z`, `--zap-all`, `-o`, `-n`,
// `-d`, `-t`, ...).
const SGDISK_READ_SHORT = new Set("pviOvEFfDLPbV?h".split(""));
const SGDISK_READ_LONG = new Set([
  "print",
  "info",
  "verify",
  "print-mbr",
  "end-of-largest",
  "first-in-largest",
  "first-aligned-in-largest",
  "display-alignment",
  "list-types",
  "pretend",
  "backup",
  "version",
  "help",
  "usage",
]);
const SGDISK_READ_LONG_VALUE = new Set(["info", "backup"]);

// parted: table or partition mutations; `print`, `-l`, `unit` stay allowed.
const PARTED_VERBS = new Set([
  "mklabel",
  "mktable",
  "mkpart",
  "mkpartfs",
  "mkfs",
  "rm",
  "resizepart",
  "set",
  "toggle",
  "name",
  "rescue",
  "disk_set",
  "disk_toggle",
  "cp",
  "move",
]);

// diskutil verbs that erase or repartition a disk.
const DISKUTIL_ERASE = new Set([
  "erasedisk",
  "erasevolume",
  "reformat",
  "partitiondisk",
  "zerodisk",
  "randomdisk",
  "secureerase",
]);
const DISKUTIL_APFS_ERASE = new Set([
  "deletevolume",
  "erasevolume",
  "deletecontainer",
  "erasecontainer",
  "delete",
  "erase",
  "reformat",
]);

function wipefsDestroys(rest) {
  let erase = false;
  let dryRun = false;
  for (let i = 0; i < rest.length; i++) {
    const word = rest[i];
    if (word === "--") break;
    if (word.startsWith("--")) {
      const eq = word.indexOf("=");
      const name = eq >= 0 ? word.slice(2, eq) : word.slice(2);
      if (name === "no-act") dryRun = true;
      if (WIPEFS_ERASE_LONG.test(word)) erase = true;
      if (eq < 0 && (name === "types" || name === "offset" || name === "output")) i++;
      continue;
    }
    if (word.startsWith("-") && word.length > 1) {
      for (let j = 1; j < word.length; j++) {
        const ch = word[j];
        if (ch === "n") dryRun = true;
        else if (ch === "a" || ch === "o") erase = true;
        // `-t TYPES`, `-o OFFSET`, `-O LIST` consume the rest of the cluster
        // (`-tvfat` is `-t vfat`, not `-t -v -f -a -t`).
        if (ch === "t" || ch === "o" || ch === "O") {
          if (j === word.length - 1) i++;
          break;
        }
      }
    }
  }
  return erase && !dryRun;
}

function sgdiskDestroys(rest) {
  let readOnly = false;
  for (let i = 0; i < rest.length; i++) {
    const word = rest[i];
    if (word === "--") return !readOnly;
    if (word.startsWith("--")) {
      const eq = word.indexOf("=");
      const name = eq >= 0 ? word.slice(2, eq) : word.slice(2);
      if (!SGDISK_READ_LONG.has(name)) return true;
      readOnly = true;
      if (SGDISK_READ_LONG_VALUE.has(name) && eq < 0 && i + 1 < rest.length) i++;
      continue;
    }
    if (word.length > 1 && word.startsWith("-")) {
      for (let j = 1; j < word.length; j++) {
        const ch = word[j];
        if (!SGDISK_READ_SHORT.has(ch)) return true;
        readOnly = true;
        if (SGDISK_READ_LONG_VALUE.has(ch === "i" ? "info" : ch === "b" ? "backup" : "")) {
          if (j === word.length - 1 && i + 1 < rest.length) i++;
          break;
        }
      }
      continue;
    }
    // A plain operand is the device; with no read-only option a bare
    // invocation is not taken as safe.
  }
  return !readOnly;
}

function partedDestroys(rest) {
  for (const word of rest) {
    const lower = word.toLowerCase();
    if (PARTED_VERBS.has(lower)) return true;
    // A quoted command string (`parted /dev/sda 'mklabel gpt'`) may arrive as
    // one word: check the command word of each command it holds.
    if (/[\s;\n]/.test(word)) {
      for (const command of lower.split(/[;\n]+/)) {
        const first = command.trim().split(/\s+/)[0];
        if (PARTED_VERBS.has(first)) return true;
      }
    }
  }
  return false;
}

// A single `|` in an operator run feeds the segment's stdin (`||` does not).
function pipedInto(before) {
  for (let i = 0; i < before.length; i++) {
    if (before[i] === "|" && before[i - 1] !== "|" && before[i + 1] !== "|") return true;
  }
  return false;
}

// parted reads commands from stdin when given no command operand (a pipe,
// here-document/string or input redirect); the literal form masks quoted
// command text, so any stdin-fed parted fails closed.
function partedReadsStdin(segment, list) {
  return pipedInto(segment.before) || list.some((word) => /^\d*<+$/.test(word));
}

function diskutilDestroys(rest) {
  const verbs = rest.filter((word) => !word.startsWith("-"));
  const verb = verbs[0]?.toLowerCase();
  if (verb === undefined) return false;
  if (DISKUTIL_ERASE.has(verb)) return true;
  const sub = verbs[1]?.toLowerCase();
  if (verb === "apfs") return sub !== undefined && DISKUTIL_APFS_ERASE.has(sub);
  if (verb === "cs") return sub === "delete" || sub === "deletevolume" || sub === "erasevolume";
  return false;
}

/**
 * Why a command destroys disk geometry, or undefined when it does not.
 * @param {string} command literal form of a shell command
 */
export function diskDestroy(command) {
  for (const segment of segments(command)) {
    const list = words(segment.text);
    const index = runnerCommandIndex(list);
    if (index < 0) continue;
    const name = baseName(list[index]);
    const rest = list.slice(index + 1);
    if (name === "wipefs" && wipefsDestroys(rest)) {
      return "wipefs erases filesystem signatures from a disk device";
    }
    if (name === "sgdisk" && sgdiskDestroys(rest)) {
      return "sgdisk modifies a partition table on a disk device";
    }
    if (name === "parted") {
      if (partedDestroys(rest) || partedReadsStdin(segment, list)) {
        return "parted repartitions or erases a disk device";
      }
    }
    if (name === "diskutil" && diskutilDestroys(rest)) {
      return "diskutil erases or repartitions a disk device";
    }
  }
  return undefined;
}
