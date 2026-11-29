## What this changes

<!-- One or two sentences. Link the issue it fixes, e.g. "Fixes #12". -->

## Checklist

- [ ] `npm test`, `npm run typecheck` and `npm run build` pass
- [ ] No real secrets or personal data anywhere (code, tests, screenshots)

For a new detector:

- [ ] Link to the provider's documentation of the format:
- [ ] Every quantifier has an upper bound, and the detector has a `hint`
- [ ] Tests for at least one match and one near miss
- [ ] Fake credentials are built from parts in `test/fixtures.ts`
- [ ] A row added to the README's detector table
- [ ] `npm run bench` still shows 0 false alarms
