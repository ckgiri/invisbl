import { DETECTORS } from "./detectors";
import { removeInvisible } from "./invisible";
import { isPlaceholder, isSensitiveKey } from "./keys";
import type { Confidence, Detector, Finding, Options } from "./types";
import { shortHash } from "./validators";

const RANK: Record<Confidence, number> = { low: 0, medium: 1, high: 2 };
const MAX_DEPTH = 64;

interface Compiled {
  detectors: Detector[];
  minRank: number;
  allow: Array<string | RegExp>;
  mask: NonNullable<Options["mask"]>;
  hashSalt: string;
  stripInvisible: boolean;
  keys: boolean;
  /** Detector id → position, for breaking ties between overlapping matches. */
  order: Map<string, number>;
}

function prepare(detector: Detector): Detector {
  const flags = new Set(detector.pattern.flags);
  flags.add("g");
  if (detector.valueGroup) flags.add("d");
  const pattern = flags.size === detector.pattern.flags.length ? detector.pattern : new RegExp(detector.pattern.source, [...flags].join(""));
  return { ...detector, pattern };
}

const BUILT_IN = DETECTORS.map(prepare);

function compile(options: Options = {}): Compiled {
  const matches = (d: Detector, list: string[]) => list.includes(d.id) || list.includes(d.group);
  let detectors = [...BUILT_IN, ...(options.detectors ?? []).map(prepare)];
  if (options.only?.length) detectors = detectors.filter((d) => matches(d, options.only!));
  if (options.skip?.length) detectors = detectors.filter((d) => !matches(d, options.skip!));
  return {
    detectors,
    minRank: RANK[options.minConfidence ?? "medium"] ?? 1,
    allow: options.allow ?? [],
    mask: options.mask ?? "label",
    hashSalt: options.hashSalt ?? "",
    stripInvisible: options.stripInvisible ?? true,
    keys: options.keys ?? true,
    order: new Map(detectors.map((d, i) => [d.id, i])),
  };
}

function isAllowed(value: string, allow: Compiled["allow"]): boolean {
  return allow.some((a) => (typeof a === "string" ? a === value : (a.lastIndex = 0, a.test(value))));
}

function run(detector: Detector, text: string, c: Compiled, out: Finding[]): void {
  const hint = detector.hint;
  if (hint && !(typeof hint === "string" ? text.includes(hint) : hint.test(text))) return;
  const push = (start: number, end: number, value: string, confidence: Confidence) => {
    if (RANK[confidence] < c.minRank || !value || (c.allow.length && isAllowed(value, c.allow))) return;
    out.push({ id: detector.id, label: detector.label, group: detector.group, confidence, start, end, value });
  };
  if (detector.find) {
    for (const f of detector.find(text)) push(f.start, f.end, f.value, f.confidence);
    return;
  }
  const re = detector.pattern;
  re.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text))) {
    if (m[0] === "") {
      re.lastIndex++;
      continue;
    }
    const range: [number, number] | undefined = detector.valueGroup ? m.indices?.[detector.valueGroup] : [m.index, m.index + m[0].length];
    if (!range) continue;
    const value = text.slice(range[0], range[1]);
    if (detector.validate && !detector.validate(value, m)) continue;
    const confidence = typeof detector.confidence === "function" ? detector.confidence(value, m) : (detector.confidence ?? "high");
    if (confidence) push(range[0], range[1], value, confidence);
  }
}

function scanWith(text: string, c: Compiled): Finding[] {
  const all: Finding[] = [];
  for (const d of c.detectors) run(d, text, c, all);
  if (all.length < 2) return all;
  const order = c.order;
  all.sort((a, b) => a.start - b.start || b.end - b.start - (a.end - a.start) || order.get(a.id)! - order.get(b.id)!);
  // Keep the longest match where two overlap; on a tie, the more specific (earlier) detector.
  const kept: Finding[] = [];
  let lastEnd = -1;
  for (const f of all) {
    if (f.start < lastEnd) continue;
    kept.push(f);
    lastEnd = f.end;
  }
  return kept;
}

function partial(f: Finding): string {
  const v = f.value;
  if (f.id === "email") {
    const at = v.lastIndexOf("@");
    return `${v[0]}***${v.slice(at)}`;
  }
  if (f.group !== "secret" && /\d{4}$/.test(v.replace(/\D/g, ""))) return `****${v.replace(/\D/g, "").slice(-4)}`;
  if (v.length >= 16) return `${v.slice(0, 4)}****${v.slice(-4)}`;
  return "****";
}

function maskOf(f: Finding, c: Compiled): string {
  if (typeof c.mask === "function") return c.mask(f);
  switch (c.mask) {
    case "stars":
      return "****";
    case "partial":
      return partial(f);
    case "hash":
      return `[${f.label}:${shortHash(f.value, c.hashSalt)}]`;
    default:
      return `[${f.label}]`;
  }
}

function replace(text: string, findings: Finding[], replacement: (f: Finding) => string): string {
  let out = "";
  let last = 0;
  for (const f of findings) {
    out += text.slice(last, f.start) + replacement(f);
    last = f.end;
  }
  return out + text.slice(last);
}

function redactText(text: string, c: Compiled): string {
  const input = c.stripInvisible ? removeInvisible(text) : text;
  const findings = scanWith(input, c);
  return findings.length ? replace(input, findings, (f) => maskOf(f, c)) : input;
}

const keyFinding = (value: string): Finding => ({
  id: "key-value",
  label: "SECRET",
  group: "secret",
  confidence: "high",
  start: 0,
  end: value.length,
  value,
});

const isPlainObject = (v: object) => {
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
};

function redactValue(value: unknown, c: Compiled, seen: WeakMap<object, unknown>, depth: number, key?: string): unknown {
  if (key !== undefined && c.keys && isSensitiveKey(key)) {
    if (typeof value === "string") return isPlaceholder(value) ? value : maskOf(keyFinding(value), c);
    if (typeof value === "number" || typeof value === "bigint") return maskOf(keyFinding(String(value)), c);
  }
  if (typeof value === "string") return redactText(value, c);
  if (typeof value === "number") {
    // Card or Aadhaar numbers stored as numbers.
    if (!Number.isSafeInteger(value) || Math.abs(value) < 1e11) return value;
    const s = String(value);
    const redacted = redactText(s, c);
    return redacted === s ? value : redacted;
  }
  if (typeof value !== "object" || value === null) return value;
  if (seen.has(value)) return seen.get(value);
  if (depth >= MAX_DEPTH) return "[TRUNCATED]";

  if (ArrayBuffer.isView(value) || value instanceof ArrayBuffer) return value;
  if (value instanceof Date) return new Date(value.getTime());
  if (value instanceof RegExp) return value;
  if (typeof URL !== "undefined" && value instanceof URL) return redactText(value.href, c);

  if (Array.isArray(value)) {
    const copy: unknown[] = [];
    seen.set(value, copy);
    for (const item of value) copy.push(redactValue(item, c, seen, depth + 1));
    return copy;
  }
  if (value instanceof Map) {
    const copy = new Map();
    seen.set(value, copy);
    for (const [k, v] of value) copy.set(k, redactValue(v, c, seen, depth + 1, typeof k === "string" ? k : undefined));
    return copy;
  }
  if (value instanceof Set) {
    const copy = new Set();
    seen.set(value, copy);
    for (const v of value) copy.add(redactValue(v, c, seen, depth + 1));
    return copy;
  }

  const copy: Record<string, unknown> = isPlainObject(value) ? {} : Object.create(Object.getPrototypeOf(value));
  seen.set(value, copy);
  if (value instanceof Error) {
    // message and stack aren't enumerable, so copy them explicitly.
    for (const k of ["name", "message", "stack"] as const) {
      if (typeof value[k] === "string") {
        Object.defineProperty(copy, k, { value: redactText(value[k], c), writable: true, configurable: true, enumerable: false });
      }
    }
    if (value.cause !== undefined) {
      Object.defineProperty(copy, "cause", { value: redactValue(value.cause, c, seen, depth + 1), writable: true, configurable: true, enumerable: false });
    }
  }
  for (const [k, v] of Object.entries(value)) copy[k] = redactValue(v, c, seen, depth + 1, k);
  return copy;
}

/** Strings skip the object walk (and its cycle-tracking map), which matters in logging hot paths. */
function redactInput(input: unknown, c: Compiled): unknown {
  return typeof input === "string" ? redactText(input, c) : redactValue(input, c, new WeakMap(), 0);
}

const DEFAULTS = compile();
const compileCached = (options?: Options) => (options ? compile(options) : DEFAULTS);

// ---------------------------------------------------------------- public API

/** Lists what's sensitive in a string. Each finding includes the matched value, so don't log the result. */
export function scan(text: string, options?: Options): Finding[] {
  if (typeof text !== "string" || !text) return [];
  try {
    return scanWith(text, compileCached(options));
  } catch {
    return [];
  }
}

/**
 * Returns a copy of the input with secrets and personal data masked. Works on strings and on any object, array,
 * Map, Set or Error, deeply. Never throws and never changes the input.
 */
export function redact<T>(input: T, options?: Options): T {
  try {
    return redactInput(input, compileCached(options)) as T;
  } catch {
    // Something unexpected: fail closed rather than leak.
    return (typeof input === "string" ? "[REDACTED]" : input) as T;
  }
}

/** True when the input (string or object) contains anything `redact` would mask. */
export function hasSecrets(input: unknown, options?: Options): boolean {
  if (typeof input === "string") return scan(input, options).length > 0;
  try {
    const c = compile({ ...options, mask: () => "\u0000" });
    return JSON.stringify(redactValue(input, c, new WeakMap(), 0), replacerForMaps)?.includes("\\u0000") ?? false;
  } catch {
    return false;
  }
}

function replacerForMaps(_key: string, value: unknown) {
  if (value instanceof Map) return Object.fromEntries(value);
  if (value instanceof Set) return [...value];
  if (value instanceof Error) return { name: value.name, message: value.message, stack: value.stack };
  return value;
}

export interface Protected {
  /** The text with each sensitive value swapped for a placeholder like `[EMAIL_1]`. Safe to send to an LLM. */
  text: string;
  /** Puts the original values back into a string, e.g. the LLM's reply. */
  restore: (output: string) => string;
  /** How many values were swapped out. */
  count: number;
}

/**
 * Swaps secrets and personal data for numbered placeholders before text goes to an LLM or another service, and
 * gives you `restore` to put them back in the reply. The same value always gets the same placeholder.
 */
export function protect(text: string, options?: Options): Protected {
  if (typeof text !== "string" || !text) return { text: typeof text === "string" ? text : "", restore: (s) => s, count: 0 };
  const c = compile(options);
  const input = c.stripInvisible ? removeInvisible(text) : text;
  const findings = scanWith(input, c);
  const byValue = new Map<string, string>();
  const counters = new Map<string, number>();
  const placeholderOf = (f: Finding) => {
    let p = byValue.get(f.value);
    if (!p) {
      const n = (counters.get(f.label) ?? 0) + 1;
      counters.set(f.label, n);
      p = `[${f.label}_${n}]`;
      byValue.set(f.value, p);
    }
    return p;
  };
  const out = findings.length ? replace(input, findings, placeholderOf) : input;
  const pairs = [...byValue].map(([value, placeholder]) => [placeholder, value] as const);
  return {
    text: out,
    count: pairs.length,
    restore: (output: string) => (typeof output === "string" ? pairs.reduce((s, [p, v]) => s.split(p).join(v), output) : output),
  };
}

export interface Redactor {
  redact: <T>(input: T) => T;
  scan: (text: string) => Finding[];
  hasSecrets: (input: unknown) => boolean;
  protect: (text: string) => Protected;
}

/** A redactor with fixed options, compiled once. Use it in hot paths such as logging. */
export function createRedactor(options: Options = {}): Redactor {
  const c = compile(options);
  return {
    redact: <T>(input: T): T => {
      try {
        return redactInput(input, c) as T;
      } catch {
        return (typeof input === "string" ? "[REDACTED]" : input) as T;
      }
    },
    scan: (text) => (typeof text === "string" && text ? scanWith(text, c) : []),
    hasSecrets: (input) => hasSecrets(input, options),
    protect: (text) => protect(text, options),
  };
}

/** The built-in detectors, for reference or to build on. */
export const detectors: readonly Detector[] = BUILT_IN;
