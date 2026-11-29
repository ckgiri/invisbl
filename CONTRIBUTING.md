# Contributing to invisbl

Thanks for helping! invisbl gets better every time someone adds a secret format, reports a false alarm, or improves the docs. You don't need to be a security expert: most contributions are a regex, two tests and a README row.

New here? Look for issues labelled [`good first issue`](https://github.com/ckgiri/invisbl/labels/good%20first%20issue). Have a question or an idea? Start a [discussion](https://github.com/ckgiri/invisbl/discussions).

## Ways to contribute

| You can… | How |
|---|---|
| Report something that wasn't redacted | [Open a "Missed a secret" issue](https://github.com/ckgiri/invisbl/issues/new?template=missed-secret.yml). Use a **fake** value with the right shape, never a real one |
| Report something masked that shouldn't be | [Open a "False alarm" issue](https://github.com/ckgiri/invisbl/issues/new?template=false-positive.yml) |
| Add a detector | Pick an issue labelled [`detector`](https://github.com/ckgiri/invisbl/labels/detector), or propose a new one. See [Adding a detector](#adding-a-detector) |
| Add a country pack | India is done; EU, UK, US, Brazil and others are welcome. Open an issue first so we can agree on scope |
| Add an integration or recipe | pino, winston, Sentry, the Vercel AI SDK, frameworks. Recipes go in the README |
| Improve the docs | Typos, clearer wording, better examples. Small PRs are welcome without an issue |
| Report a vulnerability | **Not in a public issue.** See [SECURITY.md](SECURITY.md) |

## Set up

You need Node.js 18 or later.

```bash
git clone https://github.com/ckgiri/invisbl.git
cd invisbl
npm install
npm test           # all tests
npm run typecheck  # TypeScript
npm run build      # builds dist/
npm run bench      # accuracy and speed on realistic log lines
```

## Project layout

| Path | What's in it |
|---|---|
| [src/detectors.ts](src/detectors.ts) | Every built-in detector. Most contributions happen here |
| [src/keys.ts](src/keys.ts) | Which key names are sensitive (`password`, `apiKey`…) and which are harmless (`max_tokens`…) |
| [src/redact.ts](src/redact.ts) | The engine: scanning, overlap handling, masking, objects, `protect` |
| [src/validators.ts](src/validators.ts) | Checksums (Luhn, Verhoeff, GSTIN, IBAN) and entropy |
| [src/invisible.ts](src/invisible.ts) | Invisible-character detection and removal |
| [test/redact.test.ts](test/redact.test.ts) | Tests |
| [test/fixtures.ts](test/fixtures.ts) | Fake credentials, built from parts |
| [scripts/benchmark.mjs](scripts/benchmark.mjs) | The accuracy and speed benchmark |

## Adding a detector

1. **Check the format** against the provider's documentation: prefix, length, character set. Link the docs in your PR.
2. **Add it to [src/detectors.ts](src/detectors.ts)**, placing more specific detectors before generic ones. A detector looks like this:

   ```ts
   {
     id: "linear-key",            // kebab-case, unique
     label: "LINEAR_KEY",         // used in masks: [LINEAR_KEY]
     group: "secret",             // "secret", "pii", or a country pack such as "india"
     hint: "lin_api_",            // a substring the text must contain; skips the regex on clean text
     pattern: /(?<![A-Za-z0-9_])lin_api_[A-Za-z0-9]{40}(?![A-Za-z0-9_])/g,
   },
   ```

3. **Keep it safe and fast:**
   - Give every quantifier an upper bound (`{20,64}`, not `+` or `*` over open text), so no input can make it backtrack for long.
   - Use boundaries like `(?<![A-Za-z0-9_])` and `(?![A-Za-z0-9_])`, so it doesn't match inside longer strings.
   - Add a `hint`.
   - If the format has a checksum, add a `validate` function. If it's easy to confuse with ordinary data, set `confidence: "medium"` or `"low"`.
4. **Add tests** in [test/redact.test.ts](test/redact.test.ts):
   - at least one value that must be found,
   - at least one near miss that must **not** be found (wrong length, wrong prefix, an ordinary word).
5. **Build fake credentials from parts** in [test/fixtures.ts](test/fixtures.ts), e.g. `j("lin_api_", "Ab1Cd2…")`. A complete fake key written out in one piece can be flagged by GitHub's secret scanning and block pushes.
6. **Add a row** to the detector table in the [README](README.md).
7. Run `npm test`, `npm run typecheck` and `npm run bench` (the benchmark must still show no false alarms).

## Pull requests

- Keep each PR focused on one thing; several small PRs beat one large one.
- Describe what changed and why. For detectors, link the format documentation.
- All checks must pass: CI runs the type check, tests and build on Node 18, 20, 22 and 24.
- Don't bump the version or edit the changelog; that happens at release time.
- Never include real secrets or real personal data, in code, tests, issues or screenshots.

## Releases

Releases are automatic. When a push to `main` carries a version that isn't on npm yet, GitHub Actions runs the checks, publishes to npm with provenance, tags the commit and creates a GitHub release.

To release, a maintainer:

1. Adds a section for the new version at the top of [CHANGELOG.md](CHANGELOG.md), e.g. `## 1.0.1`. It becomes the release notes.
2. Runs `npm run release` (patch), `npm run release:minor` or `npm run release:major`, which bumps the version and pushes.

## Code of conduct

Be kind and assume good intent. Everyone taking part agrees to the [Code of Conduct](CODE_OF_CONDUCT.md).
