// Which key names hold secrets. Shared by the text detector (`password=...`) and object redaction.

const SENSITIVE =
  /password|passwd|passphrase|(?:^|[_.-])pass$|(?:^|[_.-])pwd$|secret|token|api[_.-]?key|access[_.-]?key|private[_.-]?key|signing[_.-]?key|encryption[_.-]?key|credentials?$|session[_.-]?(?:id|key|token|secret)|(?:^|[_.-])cookie$|(?:^|[_.-])auth$|authorization|(?:^|[_.-])otp$|(?:^|[_.-])pin$|(?:^|[_.-])cvv$|(?:^|[_.-])cvc$|signature$|(?:^|[_.-])sig$|connection[_.-]?string|database[_.-]?url|(?:^|[_.-])dsn$/i;

// Names that contain a sensitive word but hold harmless values: LLM token counts, expiry times, flags, URLs.
const HARMLESS =
  /(?:^|[_.-])(?:max|min|total|prompt|completion|input|output|cached|reasoning|num|count|used|remaining)[_.-]?tokens?$|tokens?[_.-]?(?:count|type|usage|limit|length|ttl|expiry|expires?(?:[_.-]?(?:in|at))?|endpoint|url|uri)$|tokeniz|password[_.-]?(?:reset|policy|length|strength|changed|updated|expires?|hint|rules?|min|max|required|url|uri)|secret[_.-]?(?:name|arn|id|version|ref)$|(?:enabled|required|length|type)$/i;

const FLAG_PREFIX = /^(?:has|is|show|use|require|requires|allow|enable|disable|min|max)(?:[A-Z_.-])/;

/** True for keys like `password`, `apiKey`, `client_secret`, `Authorization`, `x-api-key`. */
export function isSensitiveKey(key: string): boolean {
  if (!key || key.length > 80) return false;
  if (FLAG_PREFIX.test(key)) return false;
  return SENSITIVE.test(key) && !HARMLESS.test(key);
}

// Values that are clearly not real secrets: placeholders, template variables, our own masks.
const PLACEHOLDER =
  /^(?:\*+|x{3,}|•+|\.{3,}|-+|_+|null|nil|none|undefined|true|false|string|number|boolean|redacted|filtered|masked|hidden|changeme_?please|<[^>]{0,100}>|\$\{[^}]{0,100}\}|\{\{[^}]{0,100}\}\}|%[A-Za-z_]+%|process\.env\.[A-Za-z_]+|env\([^)]{0,100}\)|\[[A-Z0-9_]+(?::[0-9a-f]{8})?\])$/i;

export function isPlaceholder(value: string): boolean {
  const v = value.trim();
  return v === "" || PLACEHOLDER.test(v) || v.includes("****");
}
