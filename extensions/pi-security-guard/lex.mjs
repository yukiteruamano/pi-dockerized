// pi-security-guard — a small, quote-aware shell word lexer for the semantic
// analyzers (awk programs, xargs/parallel child commands, interpreter -c/-e
// code). It is deliberately narrower than a parser: no expansion, no
// heredoc parsing, no redirection operands in the words list. Quoted strings
// stay one word with the outer quotes removed; operators split commands.
//
// Pure, no I/O.

const SPACE = /[ \t\r]/;
const OPERATOR = /[;&|\n()]/;
const REDIRECT = /[<>]/;

/**
 * Split a command line into simple command word lists.
 * @param {string} command
 * @returns {string[][]}
 */
export function lexCommand(command) {
  const segments = [];
  let words = [];
  let value = "";
  let started = false;
  let quote = "";
  let redirect = false;
  let redirectStarted = false;
  const pendingHeredocs = [];

  const pushWord = () => {
    if (started) words.push(value);
    value = "";
    started = false;
  };
  const pushSegment = () => {
    pushWord();
    if (words.length > 0) segments.push(words);
    words = [];
  };

  for (let i = 0; i < command.length; i++) {
    const c = command[i];
    // Redirection target: skip one shell word (quotes included), keep words clean.
    if (redirect) {
      if (quote) {
        if (c === quote) quote = "";
        else if (quote === '"' && c === "\\" && i + 1 < command.length) i++;
        continue;
      }
      if (!redirectStarted) {
        if (SPACE.test(c) || c === "\n") continue;
        if (OPERATOR.test(c)) {
          redirect = false;
          i--;
          continue;
        }
        redirectStarted = true;
      }
      if (c === "'" || c === '"') {
        quote = c;
        continue;
      }
      if (c === "\\" && i + 1 < command.length) {
        i++;
        continue;
      }
      if (SPACE.test(c) || OPERATOR.test(c)) {
        redirect = false;
        redirectStarted = false;
        quote = "";
        i--;
        continue;
      }
      continue;
    }
    if (quote) {
      if (c === quote) {
        quote = "";
        continue;
      }
      if (quote === '"' && c === "\\" && i + 1 < command.length) {
        value += command[++i];
        continue;
      }
      value += c;
      continue;
    }
    if (c === "\\" && i + 1 < command.length) {
      started = true;
      value += command[++i];
      continue;
    }
    if (c === "'" || c === '"') {
      started = true;
      quote = c;
      continue;
    }
    if (c === "#" && !started) {
      while (i + 1 < command.length && command[i + 1] !== "\n") i++;
      continue;
    }
    if (SPACE.test(c)) {
      pushWord();
      continue;
    }
    if (c === "<" && command[i + 1] === "<" && command[i + 2] !== "<") {
      // Here-document: consume delimiter now, skip its body after the newline.
      if (started && /^\d+$/.test(value)) {
        value = "";
        started = false;
      } else {
        pushWord();
      }
      let j = i + 2;
      const strip = command[j] === "-";
      if (strip) j++;
      while (j < command.length && (command[j] === " " || command[j] === "\t")) j++;
      let delimiter = "";
      let delimiterQuote = "";
      while (j < command.length) {
        const ch = command[j];
        if (delimiterQuote) {
          if (ch === delimiterQuote) {
            delimiterQuote = "";
            j++;
            continue;
          }
          if (delimiterQuote === '"' && ch === "\\" && j + 1 < command.length) {
            delimiter += command[++j];
            j++;
            continue;
          }
          delimiter += ch;
          j++;
          continue;
        }
        if (ch === "'" || ch === '"') {
          delimiterQuote = ch;
          j++;
          continue;
        }
        if (ch === "\\" && j + 1 < command.length) {
          delimiter += command[++j];
          j++;
          continue;
        }
        if (SPACE.test(ch) || ch === "\n" || OPERATOR.test(ch) || REDIRECT.test(ch)) break;
        delimiter += ch;
        j++;
      }
      if (delimiter !== "") pendingHeredocs.push({ strip, word: delimiter });
      i = j - 1;
      continue;
    }
    if (REDIRECT.test(c)) {
      // `2>file`: an fd digit before the operator is not a word.
      if (started && /^\d+$/.test(value)) {
        value = "";
        started = false;
      } else {
        pushWord();
      }
      // Consume a run of redirection characters (`>>`, `>|`, `>&`, `<<<`).
      let opEnd = i;
      while (opEnd + 1 < command.length && (REDIRECT.test(command[opEnd + 1]) || command[opEnd + 1] === "&" || command[opEnd + 1] === "|")) {
        opEnd++;
      }
      // `>&1` / `2>&-` duplicate a fd: no file target follows.
      const next = command[opEnd + 1] ?? "";
      if (command[opEnd] === "&" && /[\d-]/.test(next)) {
        let j = opEnd + 1;
        while (j < command.length && /[\d-]/.test(command[j])) j++;
        i = j - 1;
        continue;
      }
      i = opEnd;
      redirect = true;
      redirectStarted = false;
      quote = "";
      continue;
    }
    if (OPERATOR.test(c)) {
      pushSegment();
      if (c === "\n" && pendingHeredocs.length > 0) {
        let pos = i + 1;
        for (const heredoc of pendingHeredocs.splice(0)) {
          while (pos <= command.length) {
            const nl = command.indexOf("\n", pos);
            const end = nl < 0 ? command.length : nl;
            const line = command.slice(pos, end);
            pos = nl < 0 ? command.length + 1 : nl + 1;
            if ((heredoc.strip ? line.replace(/^\t+/, "") : line) === heredoc.word) break;
            if (nl < 0) break;
          }
        }
        i = pos - 1;
      } else {
        while (i + 1 < command.length && /[;&|]/.test(command[i + 1])) i++;
      }
      continue;
    }
    started = true;
    value += c;
  }
  pushSegment();
  return segments;
}

/** Single-quote one argument so joining child words keeps it one word. */
export function quoteWord(word) {
  const text = String(word);
  if (/^[A-Za-z0-9_./:@%+,=-]+$/.test(text)) return text;
  return `'${text.replace(/'/g, `'\\''`)}'`;
}

/** Join a child command's words back into a command line. */
export function joinWords(words) {
  return words.map(quoteWord).join(" ");
}
