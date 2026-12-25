# Governance

## Roles and responsibilities

**Maintainer**: Christian Forler (GitHub account `cforler`), the owner of
the repository and its only maintainer. The maintainer

- decides what goes into the library, reviews and merges every pull
  request (nothing reaches `main` otherwise, see below);
- makes releases: sets the version, creates and signs the release tag
  (docs/releases.md);
- is the security contact: receives private vulnerability reports,
  answers and discloses them as SECURITY.md describes, and publishes the
  security advisories;
- keeps the repository settings, the branch and tag rulesets, the CI and
  the OpenSSF assessments (docs/openssf.md) up to date.

**Contributors**: anyone who opens an issue or a pull request. They follow
CONTRIBUTING.md (requirements for a change, DCO sign-off, the security
checklist); they have no write access to the repository.

**AI assistant**: some changes are prepared by an AI assistant (Claude, by
Anthropic) at the maintainer's request and committed under its own name
(CONTRIBUTING.md, "AI-generated contributions"). It pushes branches and
opens pull requests through the Claude GitHub App, which the maintainer
installed for this repository. It does not merge, does not create release
tags, and has no access to the maintainer's signing key, the repository
settings or private vulnerability reports.

## Members with access to sensitive resources

| Who | Access |
|---|---|
| Christian Forler (`cforler`) | owner and admin of the repository: settings, rulesets, merging, release tags (only admins may create `v*` tags), security advisories and private vulnerability reports; the private key that signs release tags |
| Claude GitHub App (AI assistant) | write access to the repository contents, used to push branches for pull requests; `main` and release tags are protected by rulesets it cannot bypass |
| GitHub Actions | the release workflow signs the build provenance (Sigstore, keyless) with a short-lived token of the workflow run; it runs only for signed tags on `main` |

There are no other collaborators. Changes to this list are made in a pull
request.

## How changes are made

Every change reaches `main` through a pull request: the branch ruleset
requires it, together with the CI job that collects all checks and a
linear history; it has no bypass, also not for the owner. Releases are
made from signed tags on `main` only. Mistakes in these processes lead to
a change of the process (docs/lessons-learned.md).
