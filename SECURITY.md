# Security policy

## Supported versions

Security fixes go into the latest release. Please upgrade to the newest version before reporting.

## Report a vulnerability privately

Please **don't open a public issue** for a vulnerability. Report it privately through [GitHub's private vulnerability reporting](https://github.com/ckgiri/invisbl/security/advisories/new), or email **ckgdev@gmail.com**.

Include what you can: the version, a minimal input that shows the problem (with fake values), and what you expected. You'll get an acknowledgement, a fix as soon as possible, and credit in the release notes if you'd like.

## What counts as a vulnerability

| Report privately | Open a normal issue |
|---|---|
| An input that makes `redact` run for a long time (catastrophic regex backtracking, ReDoS) | A secret format invisbl doesn't recognize yet |
| An input that makes `redact` return sensitive data it did recognize, or crash in a way that leaks the original | Something masked that shouldn't be (false alarm) |
| Anything that makes invisbl execute code, read files or make network requests | Docs or examples that could be clearer |

A missing secret format is a feature request rather than a vulnerability: invisbl reduces risk but can't recognize every possible secret. Use the ["Missed a secret"](https://github.com/ckgiri/invisbl/issues/new?template=missed-secret.yml) template, with a fake value.
