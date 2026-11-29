export type Confidence = "low" | "medium" | "high";

/** `secret`: keys, tokens, passwords. `pii`: personal data. `india`: Indian identifiers. Custom detectors may use any group name. */
export type Group = "secret" | "pii" | "india" | (string & {});

export interface Finding {
  /** Detector id, e.g. `aws-access-key`, `email`, `aadhaar`. */
  id: string;
  /** Upper-case label used in masks, e.g. `AWS_ACCESS_KEY`. */
  label: string;
  group: Group;
  confidence: Confidence;
  /** Start offset in the text (UTF-16), usable with `text.slice(start, end)`. */
  start: number;
  end: number;
  /** The matched value. Don't log findings: this is the sensitive part. */
  value: string;
}

export interface Detector {
  id: string;
  label: string;
  group: Group;
  /** Must be global. The `d` flag is added automatically when `valueGroup` is set. */
  pattern: RegExp;
  /** Which capture group is the sensitive part (default: the whole match). */
  valueGroup?: number;
  /** Fixed confidence, or a function of the value. Return `undefined` from the function to drop the match. */
  confidence?: Confidence | ((value: string, match: RegExpExecArray) => Confidence | undefined);
  /** Extra check on the value, e.g. a checksum. */
  validate?: (value: string, match: RegExpExecArray) => boolean;
  /**
   * A cheap check run first: a substring the text must contain, or a non-global regex. The detector is skipped
   * when it doesn't match, which keeps clean text fast.
   */
  hint?: string | RegExp;
  /** Replaces the regex loop entirely. Used by detectors that need custom parsing. */
  find?: (text: string) => Array<Pick<Finding, "start" | "end" | "value" | "confidence">>;
}

export type MaskStyle = "label" | "stars" | "partial" | "hash";

export interface Options {
  /** Only run these detector ids or groups, e.g. `["email", "secret"]`. */
  only?: string[];
  /** Skip these detector ids or groups, e.g. `["ip-address"]` or `["india"]`. */
  skip?: string[];
  /** Drop findings below this confidence. Default `"medium"`. */
  minConfidence?: Confidence;
  /** Values to leave alone: exact strings or patterns, e.g. test keys or your support email. */
  allow?: Array<string | RegExp>;
  /** How to replace what's found. Default `"label"`, giving `[EMAIL]`. */
  mask?: MaskStyle | ((finding: Finding) => string);
  /** Salt for `mask: "hash"`, so hashes differ between apps. */
  hashSalt?: string;
  /** Extra detectors, run after the built-in ones. */
  detectors?: Detector[];
  /**
   * `redact` and `protect` remove invisible characters (zero-width, bidi controls, tag characters) first, so they
   * can't be used to split a secret and slip past detection. Default `true`. Emoji and Indic joiners are kept.
   */
  stripInvisible?: boolean;
  /** In objects, mask every value under a sensitive key (`password`, `apiKey`, `authorization`...). Default `true`. */
  keys?: boolean;
}
