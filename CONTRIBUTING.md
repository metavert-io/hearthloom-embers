# Contributing to the public ember registry

Most contributions here are embers: a pull request that adds a publisher
record, an ember, or a new version of one. The steps are in the
[README](README.md#publishing-an-ember). These are the rules the checks and
the reviewer apply.

## Who may publish

- **Text embers** — recipes and skills only, with no program, no dashboard
  pages, no public files, no tools and no skill that carries scripts — may
  be published by anyone with a GitHub account **at least 14 days old**, by
  pull request.
- **Code embers** — anything else — are open to **invited publishers** for
  now (`codePublishers` in `registry.json`). A code ember's release must
  name its public source repository and the full commit id the package was
  built from (`source.repository` and `source.commit`).

We'll revisit this as the registry grows.

## Every version is reviewed by a person

Automated checks run on every pull request. Then a maintainer reads the
check's summary — the manifest, the scopes, what changed since the last
approved version, and the full text of every recipe and skill with a diff —
and, for code embers, the source changes at the named commit. Only then is
the version approved and merged. Scanner results are advisory; the person's
review is the gate.

Approvals are signed with the registry's approval key on the maintainer's
machine. A pull request can't approve itself: CI has no approval key, and an
approval by any other key fails the checks.

## Licences

- **Code embers**: an OSI-approved licence (as an SPDX id, e.g. `MIT`,
  `Apache-2.0`, `GPL-3.0-only`) with public source.
- **Text embers**: a licence that allows redistribution — any of the above,
  or `CC-BY-4.0`, `CC-BY-SA-4.0`, `CC0-1.0`. Ask in your pull request if
  yours isn't on the list.

By submitting, you confirm you may distribute the ember under its licence
and grant the rights in the registry's terms (the site's `/terms/` page).

## Names

- Ember names and publisher handles are flat: 1–40 characters of `a-z`,
  `0-9` and `-`, not starting or ending with `-` and without `--`. A name
  is the node's storage namespace and part of its URLs.
- First come, first served.
- Reserved: `hearthloom`, `hearthlaunch` and names starting with them,
  `official`, `verified` (anywhere in a name), and words the node and this
  site use for themselves (`admin`, `self`, `ui`, `registry`, `publish`, …).
- A name within two edits of an existing one, or of a first-party name, is
  flagged for the reviewer, who may decline it.

## What an ember may ask for

- Scopes: only `read`, `ingest` and `notify`, and the least it needs. A text
  ember asks for none.
- A program it starts lives under `bin/` in the package.
- Recipes and skills must read whole as a node reads them, stay within a
  node's limits (50 items, 64 KB per file, 200 files and 16 MB per skill),
  and be plain readable UTF-8: no invisible, private-use or
  direction-changing characters (an emoji's own selector and joiner are
  fine), and no carriage return except before a line feed. A skill may
  carry a binary file such as an image; it is listed with its size and
  sha256. A file with a text name (`.md`, `.txt`, `.json` and the like,
  or no extension) must be text.
- The package is a plain zip: no links, no paths that leave the package,
  no duplicate names.

## Publisher identity

Your `publishers/<handle>.json` names your GitHub account by its numeric
id. From then on, only the accounts it names (`identity.github.id`, and
any `identity.github.members`) may change your publisher record and your
embers; CI checks every pull request's author against the record as it is
on `main`. Keep your private key off GitHub. To retire a key, move it to
`retiredKeys` with a `retiredAt` time (it keeps verifying what it signed
before then); if a key is compromised, move it to `revokedKeys` with a
reason and tell the maintainers privately (see [SECURITY.md](SECURITY.md)).

## Releases are permanent

A merged `release.json` never changes and a version's bytes are never
replaced. Publish a new version instead. A maintainer may withdraw or block
a version (`removed.json`); removals are public, with a reason.

## Changes to the tooling and the site

Changes outside `publishers/` and `embers/` — `hlreg`, the workflows, the
templates, `registry.json` — are made by maintainers. Suggestions and bug
reports are welcome as issues. Run `go vet ./...` and `go test ./...`
before sending a change.
