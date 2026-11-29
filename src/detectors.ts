import { isPlaceholder, isSensitiveKey } from "./keys";
import type { Confidence, Detector, Finding } from "./types";
import { decodeBase64, entropy, gstinChecksum, ibanChecksum, luhn, verhoeff } from "./validators";

// Every quantifier is bounded so no input can make a pattern backtrack for long (no ReDoS).

const digitsOf = (value: string) => value.replace(/\D/g, "");

/** Mixed letters and digits with enough randomness: tells real tokens from words and identifiers. */
const looksRandom = (value: string, minBits = 3) => /\d/.test(value) && /[A-Za-z]/.test(value) && entropy(value) >= minBits;

// ---------------------------------------------------------------- key = value

const KEY_VALUE =
  /(?<![A-Za-z0-9_.$-])(\\?["'`]?)([A-Za-z_$][A-Za-z0-9_.$-]{0,63})\\?["'`]?[ \t]{0,10}(?:=>|:|=(?!=))[ \t]{0,10}(?:\\"((?:[^"\\\r\n]|\\(?!")){0,2000})\\"|"((?:[^"\\\r\n]|\\.){0,2000})"|'([^'\r\n]{0,2000})'|((?:Bearer|Basic|Token|Digest)[ \t]+[^\s"'&,;]{1,4096}|\$\{[^}\s]{1,100}\}|\{\{[^}\r\n]{1,100}\}\}|\[[^\]\s]{1,60}\]|[^\s"'&,;}\])<>]{1,2000}))/dgi;

const AUTH_SCHEME = /^(?:Bearer|Basic|Token|Digest)[ \t]+/i;

/** `password=...`, `"apiKey": "..."`, `Authorization: Bearer ...`, `client_secret: ...` in JSON, env files, headers, query strings, YAML. */
function findKeyValues(text: string): Array<Pick<Finding, "start" | "end" | "value" | "confidence">> {
  const found: Array<Pick<Finding, "start" | "end" | "value" | "confidence">> = [];
  KEY_VALUE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = KEY_VALUE.exec(text))) {
    const group = [3, 4, 5, 6].find((g) => m![g] !== undefined);
    const range = group === undefined ? undefined : m.indices?.[group];
    if (!range) continue;
    let [start, end] = range;
    let value = text.slice(start, end);
    const scheme = AUTH_SCHEME.exec(value);
    if (scheme) {
      start += scheme[0].length;
      value = value.slice(scheme[0].length);
    }
    if (isSensitiveKey(m[2]!) && !isPlaceholder(value)) {
      found.push({ start, end, value, confidence: "high" });
    } else {
      // Not a secret key: rescan from the value, which may itself hold `key=value` pairs.
      KEY_VALUE.lastIndex = range[0] > m.index ? range[0] : m.index + 1;
    }
  }
  return found;
}

// ---------------------------------------------------------------- private keys

const KEY_BEGIN = /-----BEGIN[A-Z ]{0,30} PRIVATE KEY(?: BLOCK)?-----/g;
const KEY_END = /-----END[A-Z ]{0,30} PRIVATE KEY(?: BLOCK)?-----/g;

/**
 * `-----BEGIN … PRIVATE KEY-----` through the next `-----END … PRIVATE KEY-----`. Each header looks for the next
 * footer once and the search moves forward only, so time grows linearly even with thousands of unclosed headers.
 */
function findPrivateKeys(text: string): Array<Pick<Finding, "start" | "end" | "value" | "confidence">> {
  const found: Array<Pick<Finding, "start" | "end" | "value" | "confidence">> = [];
  KEY_BEGIN.lastIndex = 0;
  let begin: RegExpExecArray | null;
  while ((begin = KEY_BEGIN.exec(text))) {
    KEY_END.lastIndex = begin.index + begin[0].length;
    const end = KEY_END.exec(text);
    if (!end) break; // no footer anywhere after this header, so none after later headers either
    const stop = end.index + end[0].length;
    found.push({ start: begin.index, end: stop, value: text.slice(begin.index, stop), confidence: "high" });
    KEY_BEGIN.lastIndex = stop;
  }
  return found;
}

// ---------------------------------------------------------------- UPI

const UPI_HANDLES = [
  "abfspay", "airtel", "apl", "aubank", "axisb", "axisbank", "axl", "barodampay", "boi", "cnrb", "csbpay", "dbs", "dlb",
  "equitas", "fam", "fbl", "federal", "freecharge", "hdfcbank", "hsbc", "ibl", "icici", "idbi", "idfcbank", "idfcfirst",
  "ikwik", "indus", "jio", "jupiteraxis", "kbl", "kmbl", "kotak", "kvb", "mahb", "mobikwik", "naviaxis", "okaxis",
  "okhdfcbank", "okicici", "oksbi", "paytm", "pingpay", "pnb", "ptaxis", "pthdfc", "ptsbi", "ptyes", "rapl", "rbl", "sbi",
  "sc", "slice", "superyes", "tapicici", "timecosmos", "tmb", "ubi", "uboi", "unionbank", "upi", "waaxis", "wahdfcbank",
  "waicici", "wasbi", "yapl", "ybl", "yesbank", "yesbankltd", "yesfam",
];

// ---------------------------------------------------------------- IP

function ipConfidence(ip: string): Confidence {
  const [a, b] = ip.split(".").map(Number) as [number, number];
  const internal = a === 10 || a === 127 || a === 0 || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31) || (a === 169 && b === 254);
  return internal ? "low" : "medium";
}

// ---------------------------------------------------------------- the list

/** Built-in detectors, most specific first. When two overlap, the longer match wins; on a tie, the earlier detector. */
export const DETECTORS: Detector[] = [
  // Secrets
  {
    id: "private-key", hint: "PRIVATE KEY",
    label: "PRIVATE_KEY",
    group: "secret",
    pattern: /$^/g,
    find: findPrivateKeys,
  },
  { id: "aws-access-key", hint: /A[KS]IA|ABIA|ACCA/, label: "AWS_ACCESS_KEY", group: "secret", pattern: /(?<![A-Z0-9])(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}(?![A-Z0-9])/g },
  {
    id: "aws-secret-key", hint: /aws/i,
    label: "AWS_SECRET_KEY",
    group: "secret",
    pattern: /aws[A-Za-z0-9_.-]{0,20}(?:secret|private)[A-Za-z0-9_.-]{0,20}["']?[ \t]{0,5}[:=][ \t]{0,5}["']?([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+])/gi,
    valueGroup: 1,
  },
  {
    id: "github-token", hint: /gh[pousr]_|github_pat_/,
    label: "GITHUB_TOKEN",
    group: "secret",
    pattern: /(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{36,251}|github_pat_[A-Za-z0-9_]{22,255})(?![A-Za-z0-9_])/g,
  },
  { id: "gitlab-token", hint: "glpat-", label: "GITLAB_TOKEN", group: "secret", pattern: /(?<![A-Za-z0-9_-])glpat-[A-Za-z0-9_-]{20,64}(?![A-Za-z0-9_-])/g },
  { id: "slack-token", hint: "xox", label: "SLACK_TOKEN", group: "secret", pattern: /(?<![A-Za-z0-9-])xox[abposr]-[A-Za-z0-9-]{10,250}/g },
  {
    id: "slack-webhook", hint: "hooks.slack.com",
    label: "SLACK_WEBHOOK",
    group: "secret",
    pattern: /https:\/\/hooks\.slack\.com\/(?:services|workflows|triggers)\/[A-Za-z0-9_/-]{20,200}/g,
  },
  {
    id: "discord-webhook", hint: "discord",
    label: "DISCORD_WEBHOOK",
    group: "secret",
    pattern: /https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d{5,30}\/[A-Za-z0-9_-]{20,100}/g,
  },
  {
    id: "stripe-key", hint: /[sr]k_|whsec_/,
    label: "STRIPE_KEY",
    group: "secret",
    pattern: /(?<![A-Za-z0-9_])(?:(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,247}|whsec_[A-Za-z0-9+/=]{24,100})(?![A-Za-z0-9_])/g,
    confidence: (v) => (v.includes("_test_") ? "medium" : "high"),
  },
  { id: "anthropic-key", hint: "sk-ant-", label: "ANTHROPIC_KEY", group: "secret", pattern: /(?<![A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]{20,200}(?![A-Za-z0-9_-])/g },
  {
    id: "openai-key", hint: "sk-",
    label: "OPENAI_KEY",
    group: "secret",
    pattern: /(?<![A-Za-z0-9_-])sk-(?!ant-)(?:proj-|svcacct-|admin-|None-)?[A-Za-z0-9_-]{20,200}(?![A-Za-z0-9_-])/g,
    validate: (v) => looksRandom(v, 3.5),
  },
  { id: "google-api-key", hint: "AIza", label: "GOOGLE_API_KEY", group: "secret", pattern: /(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])/g },
  {
    id: "huggingface-token", hint: "hf_",
    label: "HUGGINGFACE_TOKEN",
    group: "secret",
    pattern: /(?<![A-Za-z0-9_])hf_[A-Za-z0-9]{30,40}(?![A-Za-z0-9_])/g,
    validate: (v) => looksRandom(v),
  },
  { id: "npm-token", hint: "npm_", label: "NPM_TOKEN", group: "secret", pattern: /(?<![A-Za-z0-9_])npm_[A-Za-z0-9]{36}(?![A-Za-z0-9_])/g },
  { id: "sendgrid-key", hint: "SG.", label: "SENDGRID_KEY", group: "secret", pattern: /SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])/g },
  { id: "twilio-key", hint: /SK[0-9a-f]/, label: "TWILIO_KEY", group: "secret", pattern: /(?<![A-Za-z0-9])SK[0-9a-f]{32}(?![A-Za-z0-9])/g, confidence: "medium" },
  { id: "shopify-token", hint: "shp", label: "SHOPIFY_TOKEN", group: "secret", pattern: /(?<![A-Za-z0-9_])shp(?:at|ss|ca|pa)_[a-fA-F0-9]{32}(?![A-Za-z0-9_])/g },
  { id: "telegram-token", hint: ":AA", label: "TELEGRAM_TOKEN", group: "secret", pattern: /(?<![A-Za-z0-9_:])\d{8,10}:AA[A-Za-z0-9_-]{33}(?![A-Za-z0-9_-])/g },
  { id: "mailgun-key", hint: "key-", label: "MAILGUN_KEY", group: "secret", pattern: /(?<![A-Za-z0-9_-])key-[0-9a-f]{32}(?![A-Za-z0-9])/g, confidence: "medium" },
  {
    id: "razorpay-key", hint: "rzp_",
    label: "RAZORPAY_KEY",
    group: "secret",
    pattern: /(?<![A-Za-z0-9_])rzp_(?:live|test)_[A-Za-z0-9]{14,40}(?![A-Za-z0-9])/g,
    confidence: (v) => (v.includes("_test_") ? "medium" : "high"),
  },
  { id: "azure-storage-key", hint: "AccountKey=", label: "AZURE_STORAGE_KEY", group: "secret", pattern: /AccountKey=([A-Za-z0-9+/]{86}==)/g, valueGroup: 1 },
  {
    id: "jwt", hint: "eyJ",
    label: "JWT",
    group: "secret",
    pattern: /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,2000}\.eyJ[A-Za-z0-9_-]{10,8000}\.[A-Za-z0-9_-]{10,2000}(?![A-Za-z0-9_-])/g,
  },
  {
    id: "url-password", hint: "://",
    label: "PASSWORD",
    group: "secret",
    pattern: /(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]{1,20}:\/\/[^\s:/?#@"'<>]{1,256}:([^\s@/?#"'<>]{1,256})@/g,
    valueGroup: 1,
    validate: (v) => !isPlaceholder(v),
  },
  {
    id: "bearer-token", hint: /bearer|token/i,
    label: "TOKEN",
    group: "secret",
    pattern: /(?<![A-Za-z0-9])(?:Bearer|Token)[ \t]+([A-Za-z0-9\-._~+/]{12,4096}=*)/gi,
    valueGroup: 1,
    validate: (v) => /\d/.test(v) || (/[A-Z]/.test(v) && /[a-z]/.test(v) && v.length >= 20),
  },
  {
    id: "basic-auth", hint: /basic/i,
    label: "BASIC_AUTH",
    group: "secret",
    pattern: /(?<![A-Za-z0-9])Basic[ \t]+([A-Za-z0-9+/]{8,1000}={0,2})(?![A-Za-z0-9+/=])/gi,
    valueGroup: 1,
    validate: (v) => /^[\x20-\x7e]+:[\x20-\x7e]*$/.test(decodeBase64(v) ?? ""),
  },
  {
    id: "key-value",
    // Skip the parser unless a sensitive-looking word appears at all.
    hint: /pass|pwd|secret|token|key|auth|cookie|otp|pin|cvv|cvc|sig|credential|session|dsn|connection|database/i,
    label: "SECRET", group: "secret", pattern: /$^/g, find: findKeyValues },

  // India
  {
    id: "gstin", hint: /\d{2}[A-Z]{5}/,
    label: "GSTIN",
    group: "india",
    pattern: /(?<![A-Z0-9])\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z](?![A-Z0-9])/g,
    validate: gstinChecksum,
  },
  { id: "pan", hint: /[A-Z]{5}\d/, label: "PAN", group: "india", pattern: /(?<![A-Z0-9])[A-Z]{3}[PCHFATBLJG][A-Z]\d{4}[A-Z](?![A-Z0-9])/g },
  {
    id: "aadhaar", hint: /\d{4}/,
    label: "AADHAAR",
    group: "india",
    pattern: /(?<![0-9])[2-9]\d{3}([ -]?)\d{4}\1\d{4}(?![0-9])/g,
    validate: (v) => verhoeff(digitsOf(v)),
    // Written in 4-4-4 groups it's almost certainly an Aadhaar; 12 bare digits that pass the checksum, probably.
    confidence: (v) => (/\D/.test(v) ? "high" : "medium"),
  },
  {
    id: "upi-id",
    hint: new RegExp(`@(?:${UPI_HANDLES.join("|")})(?![A-Za-z0-9-])`, "i"),
    label: "UPI_ID",
    group: "india",
    pattern: new RegExp(`(?<![A-Za-z0-9._-])[A-Za-z0-9._-]{2,256}@(?:${UPI_HANDLES.join("|")})(?![A-Za-z0-9-])(?!\\.[A-Za-z])`, "gi"),
  },
  {
    id: "indian-phone", hint: /[6-9]\d{4}/,
    label: "PHONE",
    group: "india",
    pattern: /(?<![\w+])(?:(?:\+91|91|0)[ -]?)?[6-9]\d{4}[ -]?\d{5}(?!\w)/g,
    // With a +91, 91 or 0 prefix it's a phone number; ten bare digits could be anything.
    confidence: (v) => (/^(?:\+91|91|0)/.test(v) && digitsOf(v).length > 10 ? "high" : "low"),
  },

  // Personal data
  {
    id: "email", hint: "@",
    label: "EMAIL",
    group: "pii",
    // Not the `pass@host` part of `scheme://user:pass@host`, which the url-password detector handles.
    pattern: /(?<![A-Za-z0-9._%+-])(?<!:\/\/[^\s/@:]{1,256}:)[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,8}\.[A-Za-z]{2,24}(?![A-Za-z0-9-])/g,
  },
  {
    id: "credit-card", hint: /\d{4}/,
    label: "CARD",
    group: "pii",
    pattern: /(?<![0-9])(?:\d[ -]?){12,18}\d(?![0-9])/g,
    validate: (v) => {
      const d = digitsOf(v);
      return d.length >= 13 && d.length <= 19 && /^(?:4|5[1-5]|2[2-7]|3[47]|3[0689]|6|35|81)/.test(d) && !/^(\d)\1+$/.test(d) && luhn(d);
    },
  },
  {
    id: "iban", hint: /[A-Z]{2}\d{2}/,
    label: "IBAN",
    group: "pii",
    pattern: /(?<![A-Z0-9])[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?(?![A-Z0-9])/g,
    validate: ibanChecksum,
  },
  {
    id: "phone", hint: /\+\d/,
    label: "PHONE",
    group: "pii",
    pattern: /(?<![\w+])\+[1-9]\d{0,2}[ .-]?(?:\(\d{1,4}\)[ .-]?)?\d{1,5}(?:[ .-]?\d{1,5}){1,4}(?!\w)/g,
    confidence: (v) => {
      const n = digitsOf(v).length;
      return n < 8 || n > 15 ? undefined : n >= 10 ? "high" : "medium";
    },
  },
  {
    id: "ip-address", hint: /\d\.\d/,
    label: "IP_ADDRESS",
    group: "pii",
    pattern: /(?<![0-9.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![0-9.])/g,
    confidence: ipConfidence,
  },
];
