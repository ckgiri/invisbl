# Changelog

## 1.1.0

No changes to how the library behaves; upgrading is safe.

- New npm description and keywords (`ai`, `nextjs`, `react`), so invisbl is easier to find.
- README: clearer intro, feature list and examples, with a new logo and screenshots.
- Releases are now published automatically from GitHub Actions, with npm provenance.

## 1.0.0

First stable release. invisbl finds secrets and personal data by what they look like and masks them in strings and objects.

- `redact(input, options)`: masks secrets and personal data in a string or, deeply, in any object, array, Map, Set or Error. Returns a copy and never throws.
- `scan(text)`, `hasSecrets(input)`, `createRedactor(options)`.
- `protect(text)`: swaps sensitive values for numbered placeholders before text goes to an LLM; `restore()` puts them back in the reply.
- 36 detectors: AWS, GitHub, GitLab, Slack, Discord, Stripe, OpenAI, Anthropic, Google, Hugging Face, npm, SendGrid, Twilio, Shopify, Telegram, Mailgun, Razorpay and Azure keys; JWTs; private keys; passwords in URLs; Bearer and Basic credentials; values under sensitive names in JSON, env files, YAML, headers and query strings; emails, cards (Luhn), IBANs, phone numbers and IP addresses.
- India pack: Aadhaar (Verhoeff checksum), PAN, GSTIN (checksum), UPI IDs and Indian phone numbers.
- Options: `only`, `skip`, `minConfidence`, `allow`, mask styles (`label`, `stars`, `partial`, `hash` or a function), custom detectors.
- `findInvisible` and `hasInvisible` from 0.0.1 still work, and no longer report joiners inside emoji or Indic and Arabic-script words, flag emoji, or a leading byte-order mark. New: `removeInvisible`.

## 0.0.1

- First release: `findInvisible` and `hasInvisible` for invisible tag, bidi and zero-width characters.
