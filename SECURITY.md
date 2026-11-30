# Security policy

## Reporting a vulnerability

Please report security problems privately, through GitHub: open this
repository's **Security** tab and choose **Report a vulnerability**. That
creates a private advisory that only the maintainers can see. Please do not
open a public issue, pull request or discussion about a vulnerability.

This covers a listed ember that is malicious, deceptive or broken in a way
that puts its users at risk, this registry's tooling (`hlreg`), its
workflows, and the published site. A problem in Hearthloom itself goes to
the [Hearthloom repository](https://github.com/metavert-io/hearthloom)'s
Security tab.

A useful report says what you found, how to reproduce it, which ember and
version (or which commit of this repository) it concerns, and what an
attacker could do with it.

## What happens to a harmful ember

The registry may remove any ember at any time. A version is either
**withdrawn** (`yanked`: nodes no longer install it or update to it; a copy
already installed keeps running and its owner is told) or **blocked**
(`blocked`: as withdrawn, and an installed copy is switched off, its key
revoked and its recipes and skills stop reaching agents; its data is kept).
Removals are listed publicly, with a reason, in `removed.json` and on the
site's removals page, and nodes read them from the signed
`registry/v1/revocations.json`. Older nodes don't read that file.

## How the registry protects nodes

- Each release is signed by its publisher; the signature covers the
  package's sha256, name, version, protocol and scopes.
- `hlreg check` reads every new package without running it (archive safety,
  manifest against the signed release, scopes, the full text of its recipes
  and skills) and checks that only the GitHub accounts a publisher's record
  names change that publisher's files.
- A maintainer reads the review and approves that exact version with the
  approval key, which stays on the maintainer's machine. CI never holds it.
- `registry/keys.json` lists the approval and snapshot keys and is signed by
  an offline root key whose fingerprint nodes pin. CI holds only the
  snapshot key, which re-signs `snapshot.json` (the hash of every file
  nodes read) every day and can approve nothing.
