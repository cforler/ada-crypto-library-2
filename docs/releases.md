# Releases

How a release of the libadacrypt is made, what it contains,
and how to check that what you downloaded is what was released.

<!-- toc -->
**Contents**

- [What a release contains](#what-a-release-contains)
- [Checking a download](#checking-a-download)
- [The SBOM](#the-sbom)
- [Making a release (maintainer)](#making-a-release-maintainer)
  - [Checklist](#checklist)

<!-- /toc -->

## What a release contains

Every release `vX.Y.Z` on the GitHub release page has these files (the
provenance bundle from the release after 2.0.0-alpha.1 on):

| File | What it is |
|---|---|
| `adacrypt-X.Y.Z.tar.gz` | The library as source code: `src/`, the project files (`adacrypt.gpr`, `restrictions.adc`, `high_integrity.adc`), `alire.toml`, licence, notice and documentation. No tests, tools or CI files; no executable file. |
| `adacrypt-X.Y.Z.cdx.json` | The SBOM (software bill of materials) of the archive, after [BSI TR-03183-2](https://www.bsi.bund.de/dok/TR-03183-en) v2.1.0 in CycloneDX 1.6 (see below). |
| `SHA256SUMS`, `SHA512SUMS` | Checksums of the archive and the SBOM. |
| `adacrypt-X.Y.Z.intoto.jsonl` | The signed build provenance of archive and SBOM (below) as a file: a Sigstore bundle, for checking without GitHub's API (`gh attestation verify FILE --bundle adacrypt-X.Y.Z.intoto.jsonl ...`). |

Besides, GitHub stores a signed **build provenance attestation** for the
archive and the SBOM: it records that they were built by the release
workflow of this repository from the tagged commit (Sigstore; [GitHub
artifact attestations](https://docs.github.com/actions/security-for-github-actions/using-artifact-attestations)).

**SLSA Build Level 3** (from 2.0.0-alpha.4 on). [SLSA](https://slsa.dev/spec/v1.0/levels)
Build Level 3 asks two things of the build platform beyond signed
provenance: runs cannot influence one another, and the material that
signs the provenance is out of reach of the build steps. The release
workflow meets them with three jobs on separate, fresh GitHub-hosted
runners:

| Job | May | Runs |
|---|---|---|
| `build` (release.yml) | read the repository | the build steps: archive, SBOM, checksums, the SBOM checker from PyPI |
| `attest` (release-attest.yml) | sign the provenance (`id-token: write`) | no code of the repository: downloads the files of `build`, calls GitHub's attest action |
| `publish` (release.yml) | create the release | checks the provenance of the files, then publishes them |

A build step, or a compromised tool it uses, thus cannot sign anything:
the permission to sign is not in its job. The provenance names
`release-attest.yml` as its signer, a reusable workflow as GitHub
describes for Level 3 ([artifact attestations and reusable workflows](https://docs.github.com/actions/security-for-github-actions/using-artifact-attestations/using-artifact-attestations-and-reusable-workflows-to-achieve-slsa-v1-build-level-3)).
The releases up to 2.0.0-alpha.3 were built and signed in one job by
`release.yml` (Level 2); `acl-check.sh` checks each release against the
signer of its time.

Published releases are never deleted, and their files are never replaced.

## Checking a download

**In one go:** in a clone of the repository,

```sh
./acl-check.sh 2.0.0-alpha.1      # or without a version: the newest release
```

downloads the release into a temporary directory (`-k DIR` keeps it) and
makes all the checks below: checksums, SBOM, provenance of archive and
SBOM, the signed tag and that it is on `main`, that tag, SBOM and
provenance name the same commit, and the reproduction of the archive. It
needs `curl`, `python3`, `git`, `ssh-keygen` (or `gpg` for a GPG-signed
tag) and the [GitHub CLI](https://cli.github.com) `gh`. **No GitHub
account is needed:** the files come from the release page, the
attestations and the maintainer's keys from GitHub's public API, and `gh`
verifies the attestations without logging in. It prints OK, FAIL or SKIP
(a tool is missing) per check; exit status 0 means every check passed.
CI shows that it can fail (`tools/test_acl_check.sh`: a damaged archive
must be rejected).

The script comes from the repository it checks; take it from a clone
whose tag you checked, or read it (it is short). The steps below do the
same by hand.

1. **Download** the files of the release into an empty directory, from
   the release page in the browser or with the GitHub CLI:

   ```sh
   mkdir adacrypt-X.Y.Z && cd adacrypt-X.Y.Z
   gh release download vX.Y.Z --repo cforler/libadacrypt
   ```

   The following commands run in that directory.

2. **Checksums**:

   ```sh
   sha512sum -c SHA512SUMS
   ```

   This shows that the files were not damaged in transit. It does not
   show who made them: someone who can replace the archive can replace
   the checksums too.

3. **Provenance** (needs the GitHub CLI):

   ```sh
   gh attestation verify adacrypt-X.Y.Z.tar.gz --repo cforler/libadacrypt \
     --signer-workflow cforler/libadacrypt/.github/workflows/release-attest.yml \
     --source-ref refs/tags/vX.Y.Z
   gh attestation verify adacrypt-X.Y.Z.cdx.json --repo cforler/libadacrypt \
     --signer-workflow cforler/libadacrypt/.github/workflows/release-attest.yml \
     --source-ref refs/tags/vX.Y.Z
   ```

   For 2.0.0-alpha.1 to 2.0.0-alpha.3 the signer is
   `.github/workflows/release.yml` instead (see SLSA above), and the
   repository is named as it was then, `cforler/ada-crypto-library-2`
   (in `--repo` and `--signer-workflow`): it was renamed to
   `cforler/libadacrypt` on 2027-01-01, and GitHub redirects the old
   name. `acl-check.sh` knows both.

   This shows that the file was built by the release workflow of this
   repository, for the tag `vX.Y.Z`, and that its provenance was signed
   by `.github/workflows/release-attest.yml`. It fails for a file built anywhere else or changed
   afterwards. How it works: the workflow signs a statement "the file with
   this SHA-256 hash was built by this workflow from this commit" (SLSA
   provenance) with a short-lived Sigstore certificate that GitHub issues
   for this very workflow run; the signature is recorded in the public
   Sigstore transparency log. `gh attestation verify` hashes the file,
   fetches the statements for that hash, and checks certificate,
   signature, log entry and the workflow identity. It does not show that
   the code is correct: that is what review, tests and the signed tag are
   for.

4. **The signed tag** (in a clone of the repository):

   ```sh
   git fetch --tags
   git tag -v vX.Y.Z
   ```

   This shows that the maintainer signed the release. The maintainer's
   signing keys are those registered in the GitHub account `cforler`
   (GPG: `https://github.com/cforler.gpg`; SSH signing keys: the API
   below, not `https://github.com/cforler.keys`, which lists only keys for
   logging in); GitHub marks the tag "Verified". For a tag signed with
   SSH, git needs a list of allowed signers first:

   ```sh
   gh api users/cforler/ssh_signing_keys --jq '.[] | "cforler " + .key' > allowed_signers
   git -c gpg.ssh.allowedSignersFile=allowed_signers tag -v vX.Y.Z
   ```

5. **Reproduction** (optional): the archive is built reproducibly from
   the tag (`tools/release_archive.sh`). Its contents are exactly the
   files of the tag:

   ```sh
   tools/release_archive.sh vX.Y.Z X.Y.Z /tmp/check
   sha512sum /tmp/check/adacrypt-X.Y.Z.tar.gz      # the same hash with the same git and gzip
   ```

   With other versions of git or gzip the compressed bytes can differ;
   compare the unpacked trees then (`diff -r`).

## The SBOM

The SBOM follows BSI TR-03183-2 v2.1.0, the requirements of the BSI for
SBOMs ahead of the EU Cyber Resilience Act, in CycloneDX 1.6 (JSON) with
the BSI property taxonomy:

- **Primary component:** the release archive itself, fully described:
  creator, name, version, file name, SHA-512, licence (Apache-2.0),
  properties executable (no), archive (yes), structured (yes), the URL of
  the source code at the tagged commit and the download URL.
- **Dependencies:** none inside the archive. The first components outside
  it are identified, as the guideline requires: the GNAT Ada runtime
  (libgnat, GNAT 14 or later), which every program that uses the library
  links, and the C library, only for the variants that use it
  (`getrandom` for `ADACRYPT_RANDOM=linux`, `mkstemps` for the file
  interfaces of the profile `full`).
- **Completeness:** the dependencies of the library are stated complete;
  those of the runtime and C library are outside the scope of delivery
  ("unknown").
- **SBOM-URI:** the `serialNumber`, a UUID derived from the release.
- No vulnerability information: the guideline keeps it out of SBOMs.
  Fixed vulnerabilities are named in the release notes; publishing them
  as GitHub security advisories is planned (SECURITY.md).

`tools/sbom.py` writes the SBOM, `tools/check_sbom.py` checks it against
the CycloneDX 1.6 schema and the fields of the guideline. CI builds and
checks all release files for every change (`make release-check`), so a
release cannot fail on them.

Programs that use the library ship their own SBOM; they can reference
this one or copy its components.

## Making a release (maintainer)

Releases are made from `main` only, from reviewed and tested commits.

1. Set the version in `alire.toml` (Semantic Versioning: `X.Y.Z`, or
   `X.Y.Z-alpha.N` and the like for pre-releases) in a pull request, and
   merge it after CI has passed. In the same pull request, rename the
   section "Unreleased" of CHANGELOG.md to `## [X.Y.Z] - date` (with a new,
   empty "Unreleased" above it): the release workflow puts that section
   into the release notes and refuses a release without one. Set the same
   version in `docs/oscal/acl2-component-definition.json` (metadata and
   component); CI checks that it matches. Only the library crate gets the release
   version; the test crates (`tests/`, `embedded_check/`, `tests/ct_arm/`)
   are not released.
2. On the merged commit of `main`, create the **signed, annotated tag**
   with `make release-tag`, and push it:

   ```sh
   git switch main && git pull --ff-only
   make release-tag             # creates v<version in alire.toml>
   git push origin vX.Y.Z       # the command is printed by make release-tag
   ```

   Never type the tag name by hand: `make release-tag`
   (`tools/release_tag.sh`) takes it from `alire.toml`, and first checks
   what the release workflow checks: clean working tree, HEAD equals
   `origin/main`, no `-dev` version, valid Semantic Versioning, no tag of
   that version yet, a section in CHANGELOG.md, `make release-check`
   passes. The signing key (GPG or
   SSH) must be registered in the GitHub account as a signing key, so that
   GitHub shows the tag as "Verified".
3. The workflow `.github/workflows/release.yml` then:
   - refuses tags that do not match the version in `alire.toml`, are not
     annotated, carry no signature, or do not point to a commit on `main`;
   - builds the archive, the SBOM and the checksums, and checks the SBOM
     (job `build`, without permission to sign or write);
   - has GitHub attest the provenance of archive and SBOM (job `attest`,
     `.github/workflows/release-attest.yml`, which runs no code of the
     repository);
   - checks that provenance as `acl-check.sh` will, and publishes the
     GitHub release; versions with a suffix (`-alpha.1`) as pre-releases
     (job `publish`).
4. Publish the release in the Alire community index, from a clean
   clone at the tag, with a GitHub token (classic, scope `public_repo`
   only) in `GH_TOKEN`:

   ```sh
   git switch --detach vX.Y.Z
   alr publish                  # checks and builds, then opens the index PR
   ```

   The crate is `libadacrypt` (`alire.toml`); its manifest names the
   maintainer and limits it to Linux (`available`). The index stores the
   commit, so the release cannot change afterwards; the index maintainers
   review the first release by hand. `alr publish --skip-submit` does all
   checks without opening the pull request.
5. If a security vulnerability was fixed, name it in the release notes
   (`gh release edit vX.Y.Z --notes-file ...`). Once security advisories
   are in force (SECURITY.md), publish the advisory with the fixed
   version as well.

If the workflow refuses a tag anyway, nothing has been published: delete
the tag (`git push origin :refs/tags/vX.Y.Z` and `git tag -d vX.Y.Z`;
the tag ruleset lets the maintainer do so), fix the cause, and tag again.
Then record what happened in [lessons-learned.md](lessons-learned.md).

### Checklist

- [ ] Version PR merged; `alire.toml` on `main` has the release version,
      CHANGELOG.md its section.
- [ ] CI on `main` green for that commit.
- [ ] `make release-tag` on `main`, then `git push origin vX.Y.Z`.
- [ ] Release workflow green; the release shows archive, SBOM,
      `SHA256SUMS`, `SHA512SUMS`.
- [ ] Release checked with `./acl-check.sh X.Y.Z`: all checks passed.
- [ ] `alr publish` at the tag; the index pull request merged.
- [ ] Fixed vulnerabilities named in the release notes.

The release itself is the documented approval: the signed tag records
who released which commit and when; the commit records the changes and
their review.

Recommended settings of the repository (done by the owner on GitHub): a
tag ruleset that lets only the maintainer create `v*` tags and forbids
deleting or moving them; immutable releases, where GitHub offers them,
so that published release files cannot be changed.
