<div align="center">

<a href="https://github.com/ckgiri/invisbl">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/ckgiri/invisbl/main/docs/invisbl-logo-dark.png">
    <img src="https://raw.githubusercontent.com/ckgiri/invisbl/main/docs/invisbl-logo.png" alt="invisbl" width="300">
  </picture>
</a>

<h3>Find and mask secrets and personal data in logs, errors and AI prompts.</h3>

<p>
  <a href="https://www.npmjs.com/package/invisbl"><img src="https://img.shields.io/npm/v/invisbl?color=blue" alt="npm version"></a>
  <a href="https://github.com/ckgiri/invisbl/actions/workflows/ci.yml"><img src="https://github.com/ckgiri/invisbl/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://www.npmjs.com/package/invisbl?activeTab=dependencies"><img src="https://img.shields.io/badge/dependencies-0-brightgreen" alt="zero dependencies"></a>
  <a href="https://www.npmjs.com/package/invisbl"><img src="https://img.shields.io/npm/types/invisbl" alt="TypeScript types included"></a>
  <a href="LICENSE"><img src="https://img.shields.io/npm/l/invisbl" alt="MIT license"></a>
  <a href="CONTRIBUTING.md"><img src="https://img.shields.io/badge/contributions-welcome-brightgreen" alt="contributions welcome"></a>
</p>

<p>
  <a href="#installation">Installation</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#what-it-finds">What it finds</a> ·
  <a href="#api">API</a> ·
  <a href="#recipes">Recipes</a> ·
  <a href="#accuracy-and-speed">Benchmarks</a> ·
  <a href="#contributing">Contributing</a> ·
  <a href="#sponsors">Sponsors</a>
</p>

</div>

<br>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/ckgiri/invisbl/main/docs/before-after-dark.png">
    <img src="https://raw.githubusercontent.com/ckgiri/invisbl/main/docs/before-after.png" alt="Seven log lines before and after redact(): a Stripe key, an email, a password, a database password, a card number, a PAN, a UPI ID, a phone number and a GitHub token are highlighted in red before, and replaced by labels such as [STRIPE_KEY], [EMAIL] and [CARD] after. A line with max_tokens and total_tokens is left unchanged." width="100%">
  </picture>
</p>

**invisbl** is a lightweight, zero-dependency utility for finding and masking sensitive data in strings and objects. Perfect for logging, error reporting and AI prompts, without exposing API keys, tokens, passwords, card numbers, emails or personal IDs.

```js
redact("Stripe failed for sk_live_51Hx… user ravi@acme.in")
// → "Stripe failed for [STRIPE_KEY] user [EMAIL]"
```

## ✨ Features

- 🎯 **Smart detection**: finds API keys, tokens, passwords, cards and emails by how they look, not by key names
- 🆔 **India pack**: detects Aadhaar, PAN, GSTIN, UPI IDs and Indian phone numbers
- ✅ **Few false alarms**: checksums and smart rules leave harmless values like `max_tokens` untouched
- 🧩 **Strings and objects**: deep redaction of objects, arrays, Maps, Sets and Errors
- 🤖 **AI-ready**: `protect()` hides values before a prompt is sent, `restore()` brings them back
- ⚡ **High performance**: handles about 80,000 log lines per second on one core
- 🔧 **Customizable**: mask styles, allowlists and your own detectors
- 🛡️ **Type-safe**: full TypeScript types, and it never throws
- 📦 **Zero dependencies**: lightweight, with nothing else to install
- 🌐 **Universal**: works in Node.js, browsers, Deno, Bun and edge runtimes, as ES modules or CommonJS

## Installation

```bash
npm install invisbl
```

## Quick start

### ES modules (recommended)

```js
import { redact } from "invisbl";

const stripeKey = process.env.STRIPE_SECRET_KEY; // e.g. "sk_live_…"
redact(`Stripe rejected ${stripeKey} for ravi@acme.in, card 4242 4242 4242 4242`);
// "Stripe rejected [STRIPE_KEY] for [EMAIL], card [CARD]"

redact('{"user":"ravi","password":"hunter2"}');
// '{"user":"ravi","password":"[SECRET]"}'
```

### CommonJS

```js
const { redact } = require("invisbl");

redact({
  user: { email: "ravi@acme.in", password: "hunter2" },
  headers: { authorization: "Bearer abc123def456ghi789" },
  usage: { total_tokens: 1200 },
});
// {
//   user: { email: "[EMAIL]", password: "[SECRET]" },
//   headers: { authorization: "[SECRET]" },
//   usage: { total_tokens: 1200 }
// }
```

### Before sending text to an LLM

```js
import { protect } from "invisbl";

const { text, restore } = protect("Refund ravi@acme.in, card 4242 4242 4242 4242");
// text: "Refund [EMAIL_1], card [CARD_1]"

restore("Refund issued to [EMAIL_1]."); // "Refund issued to ravi@acme.in."
```

## Why

Secrets rarely sit neatly under a key called `"password"`. Real leaks are a token pasted into an error message, a card number in a support note, a password inside a connection string:

```text
Error: Stripe auth failed for key sk_live_51HxQ2…
connect postgres://admin:s3cr3t@db.internal:5432/app failed
Customer ravi.kumar@acme.in paid with 4111 1111 1111 1111
```

invisbl catches all three, and leaves harmless lookalikes alone (`max_tokens`, "Bearer authentication", order numbers that fail a card checksum).

## Examples

Each output below is what `redact()` returns, with default options. Long keys are shortened with `…` to fit; the full-length keys are what's matched.

| Input | Output |
|---|---|
| `POST /api/auth {"Authorization": "Bearer abc123def456ghi789"} {"username": "user", "password": "secret123"}` | `POST /api/auth {"Authorization": "Bearer [TOKEN]"} {"username": "user", "password": "[SECRET]"}` |
| `Error: Stripe auth failed for key sk_live_51HxQ2…` | `Error: Stripe auth failed for key [STRIPE_KEY]` |
| `connect postgres://admin:s3cr3t@db.internal:5432/app` | `connect postgres://admin:[PASSWORD]@db.internal:5432/app` |
| `DATABASE_URL=postgres://admin:s3cr3t@db.internal:5432/app` | `DATABASE_URL=[SECRET]` |
| `GET /oauth/callback?code=abc&access_token=ya29.a0Af_x&state=1` | `GET /oauth/callback?code=abc&access_token=[SECRET]&state=1` |
| `aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCY…` | `aws_secret_access_key = [AWS_SECRET_KEY]` |
| `x-api-key: 9f8e7d6c5b4a` | `x-api-key: [SECRET]` |
| `Customer ravi.kumar@acme.in paid with 4111 1111 1111 1111` | `Customer [EMAIL] paid with [CARD]` |
| `KYC ok: PAN ABCPE1234F, UPI ravi@okaxis, phone +91 98765 43210` | `KYC ok: PAN [PAN], UPI [UPI_ID], phone [PHONE]` |
| `{"max_tokens":1000,"token_type":"bearer","author":"CK"}` | unchanged |
| `Bearer authentication is described in RFC 6750` | unchanged |
| `order 4242 4242 4242 4241 shipped` (fails the card checksum) | unchanged |

Objects come back as a redacted copy; the original isn't touched:

```js
redact({
  server: { port: 3000, host: "localhost" },
  auth: { "client-secret": "oauth_client_secret_xyz", "api-key": "prod_api_key_abc123" },
  database: { url: "postgres://app:db_pass_456@localhost:5432/myapp", password: "db_password_456" },
});
// {
//   server: { port: 3000, host: "localhost" },
//   auth: { "client-secret": "[SECRET]", "api-key": "[SECRET]" },
//   database: { url: "postgres://app:[PASSWORD]@localhost:5432/myapp", password: "[SECRET]" }
// }
```

## What it finds

### Secrets

| Detector | What it catches | Masked as |
|---|---|---|
| `aws-access-key` | `AKIA…`, `ASIA…` access key IDs | `[AWS_ACCESS_KEY]` |
| `aws-secret-key` | 40-character secret keys next to an `aws…secret` name | `[AWS_SECRET_KEY]` |
| `github-token` | `ghp_…`, `gho_…`, `ghu_…`, `ghs_…`, `ghr_…`, `github_pat_…` | `[GITHUB_TOKEN]` |
| `gitlab-token` | `glpat-…` | `[GITLAB_TOKEN]` |
| `slack-token` | `xoxb-…`, `xoxp-…` and other Slack tokens | `[SLACK_TOKEN]` |
| `slack-webhook` | `https://hooks.slack.com/services/…` | `[SLACK_WEBHOOK]` |
| `discord-webhook` | `https://discord.com/api/webhooks/…` | `[DISCORD_WEBHOOK]` |
| `stripe-key` | `sk_live_…`, `rk_live_…`, `whsec_…` (test keys at medium confidence) | `[STRIPE_KEY]` |
| `razorpay-key` | `rzp_live_…` (test keys at medium confidence) | `[RAZORPAY_KEY]` |
| `openai-key` | `sk-proj-…`, `sk-…` | `[OPENAI_KEY]` |
| `anthropic-key` | `sk-ant-…` | `[ANTHROPIC_KEY]` |
| `google-api-key` | `AIza…` | `[GOOGLE_API_KEY]` |
| `huggingface-token` | `hf_…` | `[HUGGINGFACE_TOKEN]` |
| `azure-storage-key` | `AccountKey=…` in connection strings (only the key is masked) | `[AZURE_STORAGE_KEY]` |
| `npm-token` | `npm_…` | `[NPM_TOKEN]` |
| `sendgrid-key` | `SG.….…` | `[SENDGRID_KEY]` |
| `twilio-key` | `SK` + 32 hex characters | `[TWILIO_KEY]` |
| `shopify-token` | `shpat_…`, `shpss_…`, `shpca_…`, `shppa_…` | `[SHOPIFY_TOKEN]` |
| `telegram-token` | Bot tokens (`123456789:AA…`) | `[TELEGRAM_TOKEN]` |
| `mailgun-key` | `key-` + 32 hex characters | `[MAILGUN_KEY]` |
| `jwt` | `eyJ….eyJ….…` | `[JWT]` |
| `private-key` | `-----BEGIN … PRIVATE KEY-----` blocks | `[PRIVATE_KEY]` |
| `url-password` | The password in `scheme://user:password@host` | `[PASSWORD]` |
| `bearer-token` | `Bearer …` and `Token …` credentials | `[TOKEN]` |
| `basic-auth` | `Basic …` credentials that decode to `user:password` | `[BASIC_AUTH]` |
| `key-value` | Any value under a sensitive name (`password`, `secret`, `token`, `apiKey`, `client_secret`, `Authorization`, `Cookie`, `DATABASE_URL`, `otp`, `pin`, `cvv`…) in JSON, escaped JSON, `.env` files, YAML, headers, query strings and code | `[SECRET]` |

### Personal data

| Detector | Notes | Masked as |
|---|---|---|
| `email` | | `[EMAIL]` |
| `credit-card` | 13 to 19 digits, with or without spaces or dashes, that pass the Luhn checksum and start like a real card | `[CARD]` |
| `iban` | Checked with the IBAN mod-97 checksum | `[IBAN]` |
| `phone` | International format with a `+` country code | `[PHONE]` |
| `ip-address` | IPv4. Public addresses at medium confidence; private and loopback (`127.0.0.1`, `10.x`, `192.168.x`) at low, so they're kept by default | `[IP_ADDRESS]` |

### India pack

| Detector | Notes | Masked as |
|---|---|---|
| `aadhaar` | 12 digits that pass the Verhoeff checksum. Written as `1234 5678 9012`: high confidence; 12 bare digits: medium | `[AADHAAR]` |
| `pan` | `ABCPE1234F`, with a valid holder-type letter | `[PAN]` |
| `gstin` | 15 characters, checked with the GSTIN checksum | `[GSTIN]` |
| `upi-id` | `name@okaxis`, `98765@ybl` and 70+ other bank handles. Emails aren't mistaken for UPI IDs | `[UPI_ID]` |
| `indian-phone` | `+91 98765 43210`, `098765-43210`. Ten bare digits are only low confidence, since they could be anything | `[PHONE]` |

Turn the pack off with `skip: ["india"]`, or use only it with `only: ["india"]`.

## API

| Function | Returns | What it does |
|---|---|---|
| `redact(input, options?)` | same type as `input` | Masks secrets and personal data in a string, or deeply in any object, array, Map, Set or Error. Returns a copy. Never throws. |
| `scan(text, options?)` | `Finding[]` | Lists what's sensitive in a string, with positions. Each finding includes the matched value, so don't log the result. |
| `hasSecrets(input, options?)` | `boolean` | True when a string or object contains anything `redact` would mask. |
| `protect(text, options?)` | `{ text, restore, count }` | Swaps sensitive values for numbered placeholders; `restore(output)` puts them back. See [LLM prompts](#send-text-to-an-llm-without-leaking-secrets). |
| `createRedactor(options?)` | `{ redact, scan, hasSecrets, protect }` | The same functions with options compiled once, for hot paths such as logging. |
| `isSensitiveKey(name)` | `boolean` | Whether a key name such as `apiKey` or `x-api-key` is treated as sensitive. |
| `findInvisible(text)`, `hasInvisible(text)`, `removeInvisible(text)` | | Hidden characters. See [Invisible characters](#invisible-characters). |
| `detectors` | `Detector[]` | The built-in detectors, for reference or to build on. |

### Finding

```ts
interface Finding {
  id: string;          // "email", "aws-access-key", "aadhaar"…
  label: string;       // "EMAIL", "AWS_ACCESS_KEY"…, used in masks
  group: string;       // "secret" | "pii" | "india", or your own
  confidence: "low" | "medium" | "high";
  start: number;       // offsets in the text, for text.slice(start, end)
  end: number;
  value: string;       // the sensitive value itself
}
```

### Options

Every function takes the same options.

| Option | Default | What it does |
|---|---|---|
| `only` | all | Run only these detector ids or groups, e.g. `["secret", "email"]` |
| `skip` | none | Skip these detector ids or groups, e.g. `["ip-address"]` or `["india"]` |
| `minConfidence` | `"medium"` | Drop findings below `"low"`, `"medium"` or `"high"` |
| `allow` | `[]` | Values to leave alone: exact strings or patterns, e.g. `["support@acme.in", /^sk_test_/]` |
| `mask` | `"label"` | How to replace what's found. See [Mask styles](#mask-styles) |
| `hashSalt` | `""` | Salt for `mask: "hash"`, so hashes differ between apps |
| `keys` | `true` | In objects, mask every value under a sensitive key, even if it doesn't look like a secret |
| `stripInvisible` | `true` | Remove zero-width and other invisible characters first, so they can't split a secret to slip past detection |
| `detectors` | `[]` | Your own detectors, run after the built-in ones |

### Mask styles

| `mask` | Output for `ravi@acme.in` and `4242 4242 4242 4242` |
|---|---|
| `"label"` | `[EMAIL]`, `[CARD]` |
| `"stars"` | `****`, `****` |
| `"partial"` | `r***@acme.in`, `****4242`. Secrets keep their first and last 4 characters: `sk_l****9z12` |
| `"hash"` | `[EMAIL:5e9f58a2]`. The same value always gives the same hash, so you can follow one customer through your logs without seeing their email. It's a short hash for telling values apart, not for anonymizing data |
| a function | `(finding) => string`, for anything else |

### Your own detectors

```js
redact("approved by EMP-004211", {
  detectors: [{ id: "employee-id", label: "EMPLOYEE_ID", group: "custom", pattern: /\bEMP-\d{6}\b/g }],
});
// "approved by [EMPLOYEE_ID]"
```

| Field | Required | What it does |
|---|---|---|
| `id`, `label`, `group` | yes | Names used in findings, masks and `only`/`skip` |
| `pattern` | yes | A regular expression. The `g` flag is added if missing |
| `valueGroup` | | Mask only this capture group, e.g. the token after a prefix |
| `validate(value)` | | Return `false` to drop a match (a checksum, a length rule) |
| `confidence` | | `"low"`, `"medium"` or `"high"` (default), or a function of the value |
| `hint` | | A substring the text must contain before the pattern runs. Keeps clean text fast |

## Recipes

### Send text to an LLM without leaking secrets

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/ckgiri/invisbl/main/docs/llm-dark.png">
    <img src="https://raw.githubusercontent.com/ckgiri/invisbl/main/docs/llm.png" alt="A prompt containing two emails and a card number; protect() replaces them with [EMAIL_1], [CARD_1] and [EMAIL_2] before it goes to the LLM; the LLM replies using the placeholders; restore() puts the real emails back." width="100%">
  </picture>
</p>

```js
import { protect } from "invisbl";

const { text, restore } = protect(
  "Refund ravi@acme.in for order 1182, card 4242 4242 4242 4242. CC priya@acme.in.",
);
// text: "Refund [EMAIL_1] for order 1182, card [CARD_1]. CC [EMAIL_2]."

const reply = await llm(text); // "Refund issued to [EMAIL_1]; [EMAIL_2] notified."
restore(reply);                // "Refund issued to ravi@acme.in; priya@acme.in notified."
```

The model never sees the real values. The same value always gets the same placeholder, so it can still tell two customers apart.

### Log HTTP requests (Express)

```js
import { createRedactor } from "invisbl";

const { redact } = createRedactor();

app.use((req, res, next) => {
  const start = Date.now();
  res.on("finish", () => {
    console.log(JSON.stringify(redact({
      method: req.method,
      url: req.originalUrl,
      headers: req.headers,
      body: req.body,
      status: res.statusCode,
      ms: Date.now() - start,
    })));
  });
  next();
});
// {"method":"POST","url":"/login","headers":{"host":"api.acme.in","authorization":"[SECRET]","cookie":"[SECRET]"},
//  "body":{"email":"[EMAIL]","password":"[SECRET]"},"status":401,"ms":12}
```

### pino

```js
import pino from "pino";
import { createRedactor } from "invisbl";

const { redact } = createRedactor();
const logger = pino({
  hooks: {
    logMethod(args, method) {
      method.apply(this, args.map((arg) => redact(arg)));
    },
  },
});
```

### winston

```js
import winston from "winston";
import { createRedactor } from "invisbl";

const { redact } = createRedactor();
const scrub = winston.format((info) => redact(info));
const logger = winston.createLogger({ format: winston.format.combine(scrub(), winston.format.json()) });
```

### Errors

`redact` returns a copy of an Error with its message, stack and cause redacted, so it still prints and reports like an Error:

```js
try {
  await chargeCard();
} catch (err) {
  console.error(redact(err)); // Error: Payment failed for [EMAIL] with key [STRIPE_KEY]
}

// Before reports leave for an error tracker
Sentry.init({ beforeSend: (event) => redact(event) });
```

### Check before you write

```js
import { hasSecrets } from "invisbl";

if (hasSecrets(config)) throw new Error("config contains secrets; don't write it to disk");
```

## Invisible characters

Zero-width characters can split a secret so pattern matching misses it (`sk_live_\u200B…`). `redact` and `protect` remove them first, while keeping emoji (👨‍👩‍👧), flag emoji and the joiners Hindi, Bengali, Persian and other scripts rely on.

The same checks are available on their own, for scanning user input or prompts for hidden text:

```js
import { findInvisible, hasInvisible, removeInvisible } from "invisbl";

findInvisible("if (isAdmin\u202E) {");
// [{ index: 11, kind: "bidi", codePoint: "U+202E" }]

removeInvisible("pass\u200Bword"); // "password"
```

They report invisible tag characters (used to hide instructions from people but not from LLMs), bidirectional controls ([Trojan Source](https://trojansource.codes)) and zero-width characters.

## Accuracy and speed

`npm run bench` runs invisbl over realistic log lines: 17 sensitive values (keys in JSON, tokens in plain error messages, URLs with passwords, emails, cards, Indian IDs) and 10 harmless lines that look a bit like secrets (`max_tokens`, "Bearer authentication", a card number that fails its checksum, `127.0.0.1`).

| Sensitive values caught | Harmless lines changed | Clean lines per second | Lines with secrets per second |
|---|---|---|---|
| **17 / 17** | **0 / 10** | ~80,000 | ~50,000 |

Time per call, by input size:

| Input | Time |
|---|---|
| 1 KB of log lines | ~0.2 ms |
| 100 KB | ~14 ms |
| 1 MB | ~155 ms |
| A typical request object (headers, body, 20 items) | ~0.16 ms |

Time grows linearly with input. Every pattern has bounded repetition, and the test suite runs adversarial inputs (200,000 characters) to check nothing backtracks for long. Measured on Node 22, one laptop core; your numbers will differ.

## Security notes

- **Detection lowers risk; it isn't a guarantee.** invisbl finds what it has patterns and rules for. A password in a sentence ("my password is hunter2") isn't caught unless it follows a sensitive name with `:` or `=`. Don't log secrets in the first place where you can avoid it.
- **`scan` returns the sensitive values.** Use it to decide what to do, not to log.
- **`mask: "hash"` is not anonymization.** Low-variety values such as phone numbers can be guessed from a short hash.
- **It fails closed.** If something unexpected goes wrong while redacting a string, the whole string becomes `[REDACTED]` rather than passing through.
- **Your input is never changed.** `redact` always returns a copy.
- **Positions:** `scan` reports offsets in the text as given. `redact` removes invisible characters first, so its output can be slightly shorter.
- **Phone numbers** are only matched with a `+` country code (or a `+91`/`0` prefix for India), to avoid masking order numbers and IDs.

Found a secret format it misses, or a false alarm? [Open an issue](https://github.com/ckgiri/invisbl/issues/new/choose) with an example (use a fake value). Found a vulnerability? Report it privately: see [SECURITY.md](SECURITY.md).

## Contributing

**invisbl is open source and contributions are welcome.** You don't need to be a security expert: adding a secret format is usually a regex, two tests and a row in this README, and every one makes the library safer for everyone using it.

Good places to start:

- **[Good first issues](https://github.com/ckgiri/invisbl/labels/good%20first%20issue)**: small, well-described tasks, mostly new detectors.
- **A secret format you use that isn't covered**: Vercel, Supabase, Datadog, your payment provider…
- **A country pack**: India is done; EU, UK, US, Brazil and others are wanted.
- **Integrations and recipes**: frameworks, loggers, error trackers, AI SDKs.
- **Missed secrets and false alarms**: report them with the [issue templates](https://github.com/ckgiri/invisbl/issues/new/choose), using fake values.

```bash
git clone https://github.com/ckgiri/invisbl.git
cd invisbl
npm install
npm test
```

[CONTRIBUTING.md](CONTRIBUTING.md) walks through setup, the project layout and adding a detector step by step. Questions and ideas are welcome in [Discussions](https://github.com/ckgiri/invisbl/discussions). Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md), and security problems go through [SECURITY.md](SECURITY.md), not public issues.

## Sponsors

**Free and open source, MIT-licensed.** If this project saves you or your team time, sponsoring is the best way to give back. It funds maintenance, security fixes and new features across all my open-source packages, so they stay reliable, independent and free for everyone.

<p>
  <a href="https://github.com/sponsors/ckgiri"><img src="https://img.shields.io/badge/Sponsor-ckgiri-ea4aaa?logo=githubsponsors&logoColor=white" alt="Sponsor ckgiri on GitHub"></a>
</p>

| Sponsor as | You get |
|---|---|
| **A company** | Your logo here, with a link to your site, and early answers on issues that affect you |
| **An individual** | Your name here, and my thanks |

Thank you to everyone who supports this work. Your logo or name could be the first one here: [become a sponsor](https://github.com/sponsors/ckgiri).

## Changelog

See [CHANGELOG.md](CHANGELOG.md).

## License

[MIT](LICENSE) © CK Giri
