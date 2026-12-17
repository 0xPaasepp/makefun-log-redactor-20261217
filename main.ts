// Fastest Log Secret Redactor: Mask PII & Keys
//
// Applies the brief's three replacements in order -- API keys, emails,
// 16-digit cards -- leaving every other byte untouched. The text is a
// latin1 (byte-per-character) string: every character the patterns
// name is ASCII and non-ASCII bytes are never in a match or a word
// character, so byte-wise work matches decoded-text work exactly and
// preserves CR LF ends, a missing final line end and multi-byte
// characters byte for byte.
//
// Keys and cards use expressions equivalent to the brief's
// ([\w-] is [A-Za-z0-9_-], twelve explicit classes plus [\w-]* is
// {12,}, \d\d\d\d is \d{4} with the optional gaps unrolled).
// Emails are scanned by hand instead of with
// /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, which backtracks
// over every local-part run not followed by an address. The scan finds
// each '@' directly and derives the same match: local part = the
// [A-Za-z0-9._%+-] run ending at the '@', capped where the previous
// match ended (where replace resumes its search); domain = the
// [A-Za-z0-9.-] run after it, split at its rightmost dot with at
// least one domain character before it and two letters after it, the
// split the greedy domain part backtracks to.

import { readdirSync, readFileSync, writeFileSync } from 'node:fs';

function redactEmails(s: string): string {
  const parts: string[] = [];
  const n = s.length;
  let pos = 0; // where the search resumes
  let copied = 0; // s[0..copied] is already in parts
  for (;;) {
    const a = s.indexOf('@', pos);
    if (a < 0) break;
    // Local part: run of [A-Za-z0-9._%+-] ending just before the '@'.
    let start = a;
    while (start > pos) {
      const c = s.charCodeAt(start - 1);
      if (
        (c >= 97 && c <= 122) || // a-z
        (c >= 65 && c <= 90) || // A-Z
        (c >= 48 && c <= 57) || // 0-9
        c === 95 || // _
        c === 46 || // .
        c === 37 || // %
        c === 43 || // +
        c === 45 // -
      ) {
        start--;
      } else {
        break;
      }
    }
    if (start === a) {
      // No local part before this '@'.
      pos = a + 1;
      continue;
    }
    // Domain run: [A-Za-z0-9.-] starting just after the '@'.
    let dEnd = a + 1;
    while (dEnd < n) {
      const c = s.charCodeAt(dEnd);
      if (
        (c >= 97 && c <= 122) ||
        (c >= 65 && c <= 90) ||
        (c >= 48 && c <= 57) ||
        c === 46 || // .
        c === 45 // -
      ) {
        dEnd++;
      } else {
        break;
      }
    }
    // Rightmost dot with >= 1 domain character before it (p >= a + 2)
    // and >= 2 letters after it; the match ends after those letters.
    let end = -1;
    for (let p = dEnd - 1; p >= a + 2; p--) {
      if (s.charCodeAt(p) === 46) {
        let t = p + 1;
        while (t < dEnd) {
          const c = s.charCodeAt(t);
          if ((c >= 97 && c <= 122) || (c >= 65 && c <= 90)) {
            t++;
          } else {
            break;
          }
        }
        if (t - p >= 3) {
          end = t;
          break;
        }
      }
    }
    if (end < 0) {
      pos = a + 1;
      continue;
    }
    parts.push(s.slice(copied, start), '[EMAIL]');
    copied = end;
    pos = end;
  }
  if (copied === 0) return s;
  parts.push(s.slice(copied));
  return parts.join('');
}

const inDir = process.env.MAKEFUN_INPUT_DIR || '/input';
const outDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';
const name = readdirSync(inDir)[0];

let text = readFileSync(inDir + '/' + name).toString('latin1');
text = text.replace(
  /(?:sk|pk|mfk)_[\w-][\w-][\w-][\w-][\w-][\w-][\w-][\w-][\w-][\w-][\w-][\w-][\w-]*/g,
  '[KEY]',
);
text = redactEmails(text);
text = text.replace(
  /\b\d\d\d\d[- ]?\d\d\d\d[- ]?\d\d\d\d[- ]?\d\d\d\d\b/g,
  '[CARD]',
);
writeFileSync(outDir + '/' + name.slice(0, -3) + '.out', text, 'latin1');
