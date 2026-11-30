# Hearthloom embers — the public ember registry

This repository is the public registry of **embers** (plugins) for
[Hearthloom](https://github.com/metavert-io/hearthloom), the open-source
personal agent that keeps your memory in one file on your own machine.

It is the registry's source of truth. Every change is a pull request; on
merge, GitHub Actions checks everything again and publishes a static site
at the address in [`registry.json`](registry.json) (`url` — the one place
the site's address is written; the workflows and pages read it from
there):

- the gallery people browse: `/embers/`, `/embers/<name>/`, plus
  `/publish/`, `/terms/`, `/security/` and `/removed/`;
- the files nodes read: `/.well-known/hearth-registry`, the read API under
  `/registry/v1/`, and the packages under `/packages/<sha256>.zip`.

Every version listed is signed by its publisher and read by a person
before it is listed.

## Using it from a node

A registry is always optional: a node with none configured works fully,
and installing an ember from a folder or a zip stays supported. Hearthloom
calls this registry `public`:

```sh
hearthloom ember search --registry public
hearthloom ember info hpresence --registry public
hearthloom ember install hpresence --registry public
```

(or set `HEARTHLOOM_EMBER_REGISTRY=public`). Older nodes take the address
itself — the `url` in `registry.json` — in place of `public`.

Before installing, the node fetches the package, checks its sha256, the
publisher's Ed25519 signature over the release, the registry's approval,
and that the package's manifest asks for exactly what was signed; then it
shows you what the ember asks for. Nothing is granted until you say so.

Newer nodes also check `registry/v1/keys.json` (the registry's keys, signed
by a root key whose fingerprint they pin), `snapshot.json` (a daily signed
hash of every file they read) and `revocations.json` (withdrawn and blocked
versions). The protocol is described in the Hearthloom repository's
[`docs/registry-protocol.md`](https://github.com/metavert-io/hearthloom/blob/main/docs/registry-protocol.md).

A version is **published when it is approved**: every version record the
site serves carries the time of its approval as `publishedAt` (the v2
approval's `approvedAt`), and a publisher's retired key counts only for
versions approved before it was retired. `release.json` has no
`publishedAt` of its own.

## Repository layout

```
registry.json                          the registry's name and address, pinned root keys, maintainers,
                                       publishers invited to list code embers
publishers/<handle>.json               a publisher: display name, public keys (active, retired, revoked),
                                       and the GitHub account (numeric id) allowed to change its files
embers/<name>/ember.json               what the gallery shows: display name, description, licence, links, tags
embers/<name>/<version>/release.json   the release record the publisher signed, and where its zip lives
embers/<name>/<version>/approval.json  the registry's approvals, made by a maintainer with `hlreg approve`
removed.json                           the public list of removals, with reasons
registry/keys.json                     the registry's keys, signed by the root key
registry/revocations.json              removed.json and revoked publisher keys, signed by the approval key
cmd/hlreg, internal/                   the tool that checks, builds and signs
web/                                   the site's page templates (web/templates) and stylesheet (web/static)
testdata/vectors/                      fixed test vectors for every signed format
```

## Publishing an ember

Text embers (recipes and skills only) may be published by anyone with a
GitHub account at least 14 days old. Code embers are open to invited
publishers for now. The rules are in [CONTRIBUTING.md](CONTRIBUTING.md).

1. **Make a publisher key once**, and keep it on your own machine:

   ```sh
   hearthloom ember keygen --out ember.key
   ```

   It prints your public key, key id and fingerprint.

2. **Pack and sign** each version:

   ```sh
   hearthloom ember pack ./my-ember
   hearthloom ember sign --key ember.key --package my-ember-0.1.0.zip --publisher yourhandle --json
   ```

   `sign --json` prints the release record — name, version, protocol,
   scopes, publisher, `artifactSha256`, `artifactSize` and `signature` —
   which is the start of your `release.json`.

3. **Put the zip somewhere public** over https, for example as a release
   asset of your ember's own repository.

4. **Add your files** in a fork of this repository:

   `publishers/yourhandle.json` (first time only):

   ```json
   {
     "handle": "yourhandle",
     "displayName": "Your Name",
     "keys": [{ "keyId": "ed25519:…", "alg": "ed25519", "publicKey": "<base64>" }],
     "identity": { "github": { "id": 123456, "login": "your-github-login" } }
   }
   ```

   The `id` is your GitHub account's numeric id
   (`gh api users/your-github-login --jq .id`). Only the accounts named
   here may change your publisher record and your embers.

   `embers/my-ember/ember.json`:

   ```json
   {
     "name": "my-ember",
     "displayName": "My Ember",
     "description": "One honest sentence about what it does and reads.",
     "publisher": "yourhandle",
     "homepage": "https://…",
     "sourceUrl": "https://…",
     "tags": ["notes"],
     "license": "MIT"
   }
   ```

   `embers/my-ember/0.1.0/release.json`: the output of `sign --json`, plus
   a `source` block:

   ```json
   "source": {
     "repository": "https://github.com/you/my-ember",
     "commit": "<the full commit id the zip was built from>",
     "url": "https://github.com/you/my-ember/releases/download/v0.1.0/my-ember-0.1.0.zip"
   }
   ```

   `source.url` is where the checks fetch your zip; `repository` and
   `commit` are required for code embers.

5. **Open a pull request.** The checks fetch the zip, verify its hash and
   your signature, and read the package without running it. Their job
   summary shows exactly what the reviewer reads: the manifest, the scopes,
   what changed since your last approved version, and the full text of
   every recipe and skill with a diff.

6. A maintainer **reviews and approves** the version (adding
   `approval.json` to your pull request) and merges it. The site updates a
   few minutes later; your zip is copied to `/packages/<sha256>.zip`, so
   nodes never depend on where you host it.

A merged release record never changes. To fix something, publish a new
version.

## For maintainers

`hlreg` is a Go program with no dependencies outside the standard library.

```sh
go build -o hlreg ./cmd/hlreg
./hlreg -h                                   # every command; each takes -h
./hlreg check                                # what CI runs on a pull request (fetches new packages)
./hlreg fetch --packages .cache/packages     # download every package into the local cache
./hlreg build --out _site --packages .cache/packages
```

**Approving.** Check out the pull request, then run `approve` with the
approval key in the environment (from your secret store; it is never read
from a file argument or printed):

```sh
APPROVAL_KEY=… ./hlreg approve my-ember 0.1.0      # through your secret store's exec wrapper
```

It prints the same review as the pull request's summary, asks you to type
the ember's name at the terminal (it reads `/dev/tty` and refuses without
one), and writes `approval.json` with the v1 countersign (for older nodes)
and the v2 approval (`reviewed=human`). Commit it to the pull request; the
"approvals present" check turns green.

**Removing.** `./hlreg revoke <name> <version|*> --action yanked|blocked
--reason "…"` adds an entry to `removed.json`; then sign the list with
`APPROVAL_KEY=… ./hlreg revocations sign` and open a pull request.

**Keys.** Three kinds, made once in a key ceremony:

- the **root** key (`hlreg keys root-init --out <path>`), kept offline in
  two places; it signs `registry/keys.json`, and nodes pin its fingerprint;
- the **approval** key (`hlreg keys new --role approval | <secret store>`),
  kept on the maintainer's machine; it signs every approval and the
  revocations list;
- the **snapshot** key (`hlreg keys new --role snapshot | gh secret set
  SNAPSHOT_KEY`), held by GitHub Actions; it signs `snapshot.json` daily and
  can approve nothing.

`hlreg keys sign --root <path> --approval <pubkey> --snapshot <pubkey>`
writes `registry/keys.json` and pins the root in `registry.json`. Signing it
again (a new snapshot key, before it expires) raises its version.

The first `keys.json` goes onto `main` directly, before branch protection
is switched on: a pull request is checked against the root pinned on
`main`, and before the ceremony there is none, so a pull request carrying
the first keys can never pass. Anyone setting up a registry from this one
does the same.

To **rotate the root**, make the new one with `keys root-init`, then sign
with both key files and name the outgoing one:

```sh
./hlreg keys sign --root old-root.key --root new-root.key --retired-root <old root's public key> \
  --approval <pubkey> --snapshot <pubkey>
```

The new list names only the new root under `root` and the old one under
`retiredRoot`, and carries both signatures: a node that trusted the old
root verifies it and from then on trusts only the new one. The pull
request is checked against the old pin on `main`, and also against the
new pin it writes to `registry.json`, which is what deploy uses once it
merges; `registry.json` pins exactly the roots `keys.json` lists.

**Workflows.** `pr.yml` checks pull requests (built from the base branch's
code, never the pull request's, with no secrets), and reports "approvals
present" separately. `publish.yml` (on push to `main`) and `snapshot.yml`
(daily) both run `deploy.yml`: check with approvals required, copy new
packages to the `packages` release, build, sign the snapshot and deploy to
GitHub Pages. A package that can't be fetched leaves its version out of
the site with a warning in the run's summary (`--unlist-missing`) rather
than stopping the deploy; it is listed again once it can be fetched. GitHub switches off scheduled workflows in a public
repository after 60 days without activity, which would let the snapshot
expire; so `snapshot.yml` also re-enables itself through the API each day
(a job holding only `actions: write`). `ci.yml` runs `gofmt`, `go vet` and
`go test`.

**Before every push**, run `bash scripts/check-public.sh` and check its
exit status (it is 1 when anything is found). It scans tracked files and
history for personal details, using `local/publish-denylist.txt` (kept out
of git) and the shared list in `~/.config/open-source-prep/`.

## Licence

The registry's code and documents are under the [MIT licence](LICENSE).
Each ember is under its own licence, named in its `ember.json`.
