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
settings or private vulnerability reports. The maintainer also assigns
background tasks to GitHub's Copilot coding agent, which works on a
`copilot/` branch and opens a pull request under the same rules: it does
not merge and cannot bypass the rulesets, and (GitHub's default, which
stays on) its workflow runs wait for the maintainer's approval.

## Members with access to sensitive resources

| Who | Access |
|---|---|
| Christian Forler (`cforler`) | owner and admin of the repository: settings, rulesets, merging, release tags (only admins may create `v*` tags), security advisories and private vulnerability reports; the private key that signs release tags |
| Claude GitHub App (AI assistant) | write access to the repository contents, used to push branches for pull requests; `main` and release tags are protected by rulesets it cannot bypass |
| Copilot coding agent (AI agent) | pushes to the branch of the pull request it works on; `main` and release tags are protected by rulesets it cannot bypass; its workflow runs wait for the maintainer's approval (GitHub's default, kept on) |
| GitHub Actions | the release workflow signs the build provenance (Sigstore, keyless) with a short-lived token of the workflow run; it runs only for signed tags on `main` |

There are no other collaborators. Changes to this list are made in a pull
request.

## Granting access

Write access, admin rights, a role in a ruleset's bypass list or access to
private vulnerability reports are granted only to a person the maintainer
has reviewed first: someone known to the maintainer, with a record of
reviewed contributions to this project, who has two-factor
authentication on their GitHub account and has read CONTRIBUTING.md,
SECURITY.md and this document. The grant is the smallest that does the
job (in an organization: a role below admin), recorded in the table
above in the same pull request, and withdrawn when it is no longer
needed. A GitHub App gets access only with a stated purpose, recorded in
the table above.

## Secrets and credentials

| Secret | Kept | Used for | Rotation |
|---|---|---|---|
| The maintainer's signing key (SSH or GPG) | on the maintainer's computer, protected by a passphrase (or a hardware key), never in the repository or in CI | signing release tags | replaced when compromise is suspected or the device is lost: the old key is removed from the GitHub account (signatures made before stay checkable in the history of the release notes and the transparency log of the provenance), the new key added, and the change named in CHANGELOG.md |
| The maintainer's GitHub account | password manager, two-factor authentication | everything the owner does | password and recovery codes renewed when compromise is suspected |
| `GITHUB_TOKEN` of workflow runs | created by GitHub for each run, expires with it | read access, and in the release and Scorecard jobs the permissions they declare | automatic |
| Sigstore certificates of the release workflow | created per run (keyless), valid for minutes | signing the build provenance | automatic |

The repository uses no stored secrets (no `secrets.*` in any workflow);
a new one needs a pull request that states why, where it is stored
(GitHub encrypted secrets, scoped to the job that needs it) and how it
is rotated, and adds it to this table. Secret scanning with push
protection is on: a credential pushed by mistake is blocked, and one
that got through is revoked first and removed second. Credentials are
never printed in logs, written to files in the repository, or passed to
steps that do not need them.

## How changes are made

Every change reaches `main` through a pull request: the branch ruleset
requires it, together with the CI job that collects all checks and a
linear history; it has no bypass, also not for the owner. Releases are
made from signed tags on `main` only. Mistakes in these processes lead to
a change of the process (docs/lessons-learned.md).
