export interface InvisibleChar {
  /** Offset in the string (UTF-16), usable with `text.slice`. */
  index: number;
  kind: "tag" | "bidi" | "zero-width";
  /** For example `U+200B`. */
  codePoint: string;
}

const kindOf = (cp: number): InvisibleChar["kind"] | undefined => {
  if (cp >= 0xe0000 && cp <= 0xe007f) return "tag";
  if ((cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069)) return "bidi";
  if (cp === 0x200b || cp === 0x200c || cp === 0x200d || cp === 0x2060 || cp === 0xfeff) return "zero-width";
  return undefined;
};

const EMOJI = /\p{Extended_Pictographic}/u;
// Scripts where zero-width joiners and non-joiners are part of normal writing (Hindi, Bengali, Tamil, Persian, Arabic...).
const JOINING_SCRIPT =
  /[\p{Script=Arabic}\p{Script=Syriac}\p{Script=Devanagari}\p{Script=Bengali}\p{Script=Gurmukhi}\p{Script=Gujarati}\p{Script=Oriya}\p{Script=Tamil}\p{Script=Telugu}\p{Script=Kannada}\p{Script=Malayalam}\p{Script=Sinhala}\p{Script=Khmer}\p{Script=Myanmar}\p{Script=Mongolian}\p{Script=Tibetan}]/u;
const LETTER_OR_MARK = /[\p{L}\p{M}]/u;

/** Zero-width joiners inside emoji (👨\u200D👩\u200D👧) and joiners in Indic and Arabic-script text are legitimate. */
function isLegitimateJoiner(cp: number, prev: string | undefined, next: string | undefined): boolean {
  if (cp !== 0x200c && cp !== 0x200d) return false;
  if (!prev || !next) return false;
  if (cp === 0x200d && (EMOJI.test(prev) || prev === "\uFE0F" || /[\u{1f3fb}-\u{1f3ff}]/u.test(prev)) && EMOJI.test(next)) return true;
  return JOINING_SCRIPT.test(prev) && LETTER_OR_MARK.test(next);
}

// England, Scotland and Wales flags are a black flag followed by tag characters: legitimate.
const FLAG_TAGS = /\u{1f3f4}[\u{e0030}-\u{e0039}\u{e0061}-\u{e007a}]{2,8}\u{e007f}/gu;

// Fast pre-check: most text has none of these, so skip the per-character walk.
const ANY_INVISIBLE = /[\u200B-\u200D\u2060\uFEFF\u202A-\u202E\u2066-\u2069]|\udb40[\udc00-\udc7f]/;

function scanInvisible(text: string): Array<InvisibleChar & { length: number }> {
  if (!ANY_INVISIBLE.test(text)) return [];
  const allowed = new Set<number>();
  for (const m of text.matchAll(FLAG_TAGS)) {
    for (let i = m.index + 2; i < m.index + m[0].length; i++) allowed.add(i);
  }
  const chars = Array.from(text);
  const found: Array<InvisibleChar & { length: number }> = [];
  let index = 0;
  for (let k = 0; k < chars.length; k++) {
    const ch = chars[k]!;
    const cp = ch.codePointAt(0)!;
    const kind = kindOf(cp);
    if (kind && !allowed.has(index) && !isLegitimateJoiner(cp, chars[k - 1], chars[k + 1]) && !(cp === 0xfeff && index === 0)) {
      found.push({ index, kind, codePoint: `U+${cp.toString(16).toUpperCase().padStart(4, "0")}`, length: ch.length });
    }
    index += ch.length;
  }
  return found;
}

/**
 * Finds invisible tag characters (used to hide instructions from people but not from LLMs), bidirectional controls
 * (Trojan Source) and zero-width characters. Joiners inside emoji and Indic or Arabic-script words, flag emoji and a
 * leading byte-order mark are not reported.
 */
export function findInvisible(text: string): InvisibleChar[] {
  if (typeof text !== "string") return [];
  return scanInvisible(text).map(({ index, kind, codePoint }) => ({ index, kind, codePoint }));
}

/** True when the text contains invisible tag, bidi or zero-width characters. */
export function hasInvisible(text: string): boolean {
  return findInvisible(text).length > 0;
}

/** Removes what `findInvisible` reports, keeping emoji, flags and Indic or Arabic-script text intact. */
export function removeInvisible(text: string): string {
  if (typeof text !== "string") return text;
  const found = scanInvisible(text);
  if (!found.length) return text;
  let out = "";
  let last = 0;
  for (const f of found) {
    out += text.slice(last, f.index);
    last = f.index + f.length;
  }
  return out + text.slice(last);
}
