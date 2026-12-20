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

import { baseName, commandIndex, segments, words } from "./words.mjs";

// wipefs: any erase option (-a/--all writes every signature, -o/--offset
// erases at an offset). `-n`/`--no-act` and a bare listing stay allowed.
const WIPEFS_ERASE = /^(?:-[^-]*[ao]|--all$|--offset(?:=|$))/;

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
const PARTED_VERBS = new Set(["mklabel", "mktable", "mkpart", "rm", "resizepart"]);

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

function wipefsDestroys(rest) {
  return rest.some((word) => WIPEFS_ERASE.test(word));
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
  return rest.some((word) => PARTED_VERBS.has(word.toLowerCase()));
}

function diskutilDestroys(rest) {
  const verb = rest.find((word) => !word.startsWith("-"));
  return verb !== undefined && DISKUTIL_ERASE.has(verb.toLowerCase());
}

/**
 * Why a command destroys disk geometry, or undefined when it does not.
 * @param {string} command literal form of a shell command
 */
export function diskDestroy(command) {
  for (const segment of segments(command)) {
    const list = words(segment.text);
    const index = commandIndex(list);
    if (index < 0) continue;
    const name = baseName(list[index]);
    const rest = list.slice(index + 1);
    if (name === "wipefs" && wipefsDestroys(rest)) {
      return "wipefs erases filesystem signatures from a disk device";
    }
    if (name === "sgdisk" && sgdiskDestroys(rest)) {
      return "sgdisk modifies a partition table on a disk device";
    }
    if (name === "parted" && partedDestroys(rest)) {
      return "parted repartitions or erases a disk device";
    }
    if (name === "diskutil" && diskutilDestroys(rest)) {
      return "diskutil erases or repartitions a disk device";
    }
  }
  return undefined;
}
