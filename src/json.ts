const QUOTE = 0x22;
const BACKSLASH = 0x5c;
const COLON = 0x3a;
const isWhitespace = (code: number) => code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d;

/**
 * Throws when an object in `source` names a key twice. `source` must be
 * valid JSON already: the scan only tells strings, braces and brackets
 * apart.
 */
const assertNoDuplicateKeys = (source: string): void => {
  // One set of keys per open object; null for an open array.
  const open: Array<Set<string> | null> = [];
  for (let index = 0; index < source.length; index += 1) {
    const code = source.charCodeAt(index);
    if (code === 0x7b) open.push(new Set());
    else if (code === 0x5b) open.push(null);
    else if (code === 0x7d || code === 0x5d) open.pop();
    else if (code === QUOTE) {
      const start = index;
      let escaped = false;
      for (index += 1; source.charCodeAt(index) !== QUOTE; index += 1) {
        if (source.charCodeAt(index) === BACKSLASH) {
          escaped = true;
          index += 1;
        }
      }
      let next = index + 1;
      while (isWhitespace(source.charCodeAt(next))) next += 1;
      // A string followed by a colon is a key.
      if (source.charCodeAt(next) !== COLON) continue;
      const keys = open[open.length - 1];
      // Compared as the text they stand for: "a" and "\u0061" are one key.
      const key = escaped ? (JSON.parse(source.slice(start, index + 1)) as string) : source.slice(start + 1, index);
      if (!keys || keys.has(key)) throw new SyntaxError("The JSON text has a duplicate key.");
      keys.add(key);
    }
  }
};

/**
 * `JSON.parse` that refuses an object with the same key twice. `JSON.parse`
 * keeps the last value and says nothing, so a file edited by hand into two
 * entries for one name would lose the earlier one on the next write. A BOM
 * added by a text editor is not part of the data.
 */
export const parseJsonStrict = (text: string): unknown => {
  const source = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
  const parsed: unknown = JSON.parse(source);
  assertNoDuplicateKeys(source);
  return parsed;
};
