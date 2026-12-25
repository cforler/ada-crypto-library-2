# OpenSSF: Scorecard and Best Practices badge

Two public assessments of the Open Source Security Foundation make the
security practices of a project visible to its users:

- **[OpenSSF Scorecard](https://scorecard.dev)** checks the repository
  automatically. `.github/workflows/scorecard.yml` runs it weekly, on
  every push to `main` and when the branch rules change; the results are
  published (badge in the README) and appear under Security > Code
  scanning.
- **[OpenSSF Best Practices badge](https://www.bestpractices.dev)** is a
  questionnaire the maintainer fills in once and keeps current; it links
  every answer to evidence. ACL 2.0 holds the OSPS Baseline level 2
  ([project 18698](https://www.bestpractices.dev/projects/18698)); the
  answers for it and for the level "passing" are below.

Neither is a certification or an audit. They show that the practices
around the code are in place; they say nothing about whether the
cryptography is right (that is what test vectors, proofs and reviews are
for, see [security-checklist.md](security-checklist.md)).

## Scorecard: what to expect

| Check | Expected | Why |
|---|---|---|
| Binary-Artifacts | 10 | no binaries in the repository |
| Branch-Protection | high | ruleset on `main`: pull requests, required CI job, linear history, no force pushes; the score depends on the ruleset settings (review count) |
| CI-Tests | 10 | every pull request runs CI |
| CII-Best-Practices | 0 until the badge exists | see below |
| Code-Review | low | one maintainer: changes come as pull requests, but nobody else approves them |
| Contributors | low | one maintainer |
| Dangerous-Workflow | 10 | no `pull_request_target`, no untrusted input in `run:` |
| Dependency-Update-Tool | 10 | Dependabot for GitHub Actions |
| Fuzzing | 0 | AFL++ with the GCC plugin ([fuzzing.md](fuzzing.md)) is not among the setups Scorecard detects (OSS-Fuzz, ClusterFuzzLite, the native fuzzing of some languages) |
| License | 10 | Apache 2.0 in `LICENSE` |
| Maintained | 10 | regular commits |
| Packaging | ? | releases are published by a workflow; Scorecard looks for package registries |
| Pinned-Dependencies | 10 | every action pinned to a commit hash (checked in CI), tool versions fixed |
| SAST | low | CodeQL and the like do not analyse Ada; GNATprove and the compiler's checks run on every change, but Scorecard does not recognize them |
| Security-Policy | 10 | `SECURITY.md` with private reporting |
| Signed-Releases | 10 from the next release | the release has its signed provenance as a file (`adacrypt-X.Y.Z.intoto.jsonl`) from the release after 2.0.0-alpha.1 on |
| Token-Permissions | 10 | `contents: read` by default; write permissions only in the jobs that need them |
| Vulnerabilities | 10 | no known vulnerabilities (OSV) |

A low score in Code-Review and Contributors follows from a project with
one maintainer; it changes only with more people. SAST and Fuzzing are
covered by tools Scorecard does not know; this page and the linked
documents are the evidence.

## Best Practices badge, level "passing": prepared answers

The project is registered as [18698](https://www.bestpractices.dev/projects/18698);
to apply for "passing", answer as below there (each answer with the given
evidence as URL). After
that, the README gets the badge, and Scorecard's check
CII-Best-Practices rises.

### Basics

| Criterion | Answer | Evidence |
|---|---|---|
| description_good (MUST) | Met | README, first paragraph |
| interact (MUST) | Met | README; issues and pull requests on GitHub; CONTRIBUTING.md |
| contribution (MUST) | Met | CONTRIBUTING.md |
| contribution_requirements (SHOULD) | Met | CONTRIBUTING.md (style, tests, checklist, English) |
| floss_license (MUST) | Met | Apache-2.0 |
| floss_license_osi (SUGGESTED) | Met | Apache-2.0 is OSI-approved |
| license_location (MUST) | Met | `LICENSE` in the root |
| documentation_basics (MUST) | Met | README, docs/getting-started.md |
| documentation_interface (MUST) | Met | the package specifications (`src/*.ads`), docs/ |
| sites_https (MUST) | Met | GitHub only |
| discussion (MUST) | Met | GitHub issues and pull requests |
| english (SHOULD) | Met | all documentation is in English |
| maintained (MUST) | Met | commit history |

### Change control

| Criterion | Answer | Evidence |
|---|---|---|
| repo_public (MUST) | Met | GitHub |
| repo_track (MUST) | Met | git |
| repo_interim (MUST) | Met | every change is a commit on `main` via pull request, between releases too |
| repo_distributed (SUGGESTED) | Met | git |
| version_unique (MUST) | Met | `alire.toml`, tags `vX.Y.Z` |
| version_semver (SUGGESTED) | Met | Semantic Versioning (docs/releases.md; `make release-tag` refuses others) |
| version_tags (SUGGESTED) | Met | signed tags `vX.Y.Z` |
| release_notes (MUST) | Met | GitHub release notes (written by the release workflow) |
| release_notes_vulns (MUST) | Met | docs/releases.md, step 4: fixed vulnerabilities are named in the release notes (SECURITY.md) |

### Reporting

| Criterion | Answer | Evidence |
|---|---|---|
| report_process (MUST) | Met | GitHub issues of the repository |
| report_tracker (SHOULD) | Met | GitHub issues |
| report_responses (MUST) | Met | to be kept: acknowledge most bug reports of the last 2 to 12 months |
| enhancement_responses (SHOULD) | Met | as above |
| report_archive (MUST) | Met | GitHub issues are public and kept |
| vulnerability_report_process (MUST) | Met | SECURITY.md |
| vulnerability_report_private (MUST) | Met | private vulnerability reporting on GitHub (SECURITY.md) |
| vulnerability_report_response (MUST) | Met | no reports so far; the criterion asks for a first response within 14 days to every report of the last 6 months. SECURITY.md promises 30 days (OSPS Baseline); for this badge the actual responses must stay within 14 days |

### Quality

| Criterion | Answer | Evidence |
|---|---|---|
| build (MUST) | Met | Alire, gprbuild, `make build` |
| build_common_tools (SUGGESTED) | Met | Alire, gprbuild, make |
| build_floss_tools (SHOULD) | Met | GNAT (GPL with runtime exception), gprbuild, Alire |
| test (MUST) | Met | `make test`; tests/ |
| test_invocation (SHOULD) | Met | `make test` |
| test_most (SUGGESTED) | Met | `make coverage`: statement, decision and MC/DC coverage, no uncovered code outside justified exemptions |
| test_continuous_integration (SUGGESTED) | Met | `.github/workflows/ci.yml` on every pull request |
| test_policy (MUST) | Met | CONTRIBUTING.md; checklist T1, T3 |
| tests_are_added (MUST) | Met | every primitive came with test vectors (pull request history) |
| tests_documented_added (SUGGESTED) | Met | CONTRIBUTING.md (test vectors for new primitives), pull request template |
| warnings (MUST) | Met | `-gnatwa` and style checks |
| warnings_fixed (MUST) | Met | warnings are errors in dev builds and CI (`-gnatwe`) |
| warnings_strict (SUGGESTED) | Met | all warnings, validity checks (`-gnatVa`), GNAT style checks |

### Security

| Criterion | Answer | Evidence |
|---|---|---|
| know_secure_design (MUST) | Met | the maintainer is a professor of IT security; docs/security-checklist.md |
| know_common_errors (MUST) | Met | docs/security-checklist.md (constant time, zeroization, misuse, nonces, faults) |
| crypto_published (MUST) | Met | only published standards: FIPS 197, SP 800-38B/D, SP 800-108, SP 800-90A, RFC 5297, RFC 8452 |
| crypto_call (SHOULD) | N/A | the project is a cryptographic library; it does not re-implement another library's functions |
| crypto_floss (MUST) | Met | every algorithm is implemented in the library itself, Apache-2.0 |
| crypto_keylength (MUST) | Met | AES with 128, 192, 256-bit keys; no shorter keys possible |
| crypto_working (MUST) | Met | no broken algorithms (no MD5, SHA-1, DES, RC4, ECB for messages) |
| crypto_weaknesses (SHOULD) | Met | no algorithm with known serious weaknesses; GCM's nonce limits documented and enforced |
| crypto_pfs (SHOULD) | N/A | no key agreement protocol |
| crypto_password_storage (MUST) | N/A | stores no passwords |
| crypto_random (MUST) | Met | `Random.Entropy` (getrandom, SP 800-90B health tests), CTR_DRBG (SP 800-90A) |
| delivery_mitm (MUST) | Met | GitHub over HTTPS; signed tags, checksums, provenance (docs/releases.md) |
| delivery_unsigned (MUST) | Met | checksums are fetched over HTTPS and accompanied by signed provenance; `acl-check.sh` checks all |
| vulnerabilities_fixed_60_days (MUST) | Met | no known vulnerabilities; SECURITY.md: the newest release is fixed as soon as possible |
| vulnerabilities_critical_fixed (SHOULD) | Met | as above |
| no_leaked_credentials (MUST) | Met | no credentials in the repository; releases are signed by keyless Sigstore and the maintainer's key, kept outside |

### Analysis

| Criterion | Answer | Evidence |
|---|---|---|
| static_analysis (MUST) | Met | GNATprove (SPARK): absence of runtime errors and functional contracts, every change, every variant (`make prove`) |
| static_analysis_common_vulnerabilities (SUGGESTED) | Met | SPARK proves absence of buffer overflows, integer overflows, uninitialized reads; `make stack-check` bounds the stack |
| static_analysis_fixed (MUST) | Met | proof failures block a merge (required CI job) |
| static_analysis_often (SUGGESTED) | Met | every pull request |
| dynamic_analysis (SUGGESTED) | Met | AFL++ fuzzing in CI and weekly (docs/fuzzing.md), Valgrind constant-time check (`make ct-check`), fault-injection campaign |
| dynamic_analysis_unsafe (SUGGESTED) | Met | Ada runtime checks (index, range, overflow) on in tests and fuzzing; Valgrind |
| dynamic_analysis_enable_assertions (SUGGESTED) | Met | dev builds with `-gnata` (contracts and assertions) in tests and fuzzing |
| dynamic_analysis_fixed (MUST) | Met | test, check and fuzzing failures block a merge; none open |

## OSPS Baseline, level 1 (baseline-1)

The Best Practices site also assesses the
[OSPS Baseline](https://baseline.openssf.org). ACL 2.0 holds level 1
and level 2 since 2026-12-25 ([project 18698](https://www.bestpractices.dev/projects/18698),
badge in the README). The answers the site did not fill in by itself, to
be kept true:

| Criterion | Answer | Justification |
|---|---|---|
| OSPS-AC-02.01 | Met | personal repository: nobody gets access automatically; a collaborator must be invited by the owner and accept, so every permission is assigned by hand; no collaborators besides the maintainer |
| OSPS-AC-03.01 | Met | branch ruleset on the default branch: changes only by pull request with the required CI job and linear history; force pushes blocked; no bypass, not even for the owner |
| OSPS-AC-03.02 | Met | the same ruleset restricts deletion of the default branch, without bypass |
| OSPS-BR-01.01 | Met | workflows put no untrusted metadata (titles, branch names, comments) into `run:`; the tag name in the release workflow and the inputs of the manual fuzzing run go through `env` and are validated (tag = version in `alire.toml`, signed, on `main`; `tools/fuzz.sh` accepts only a number of seconds and known targets) |
| OSPS-BR-01.03 | Met | pull requests run with `pull_request` (not `pull_request_target`): no secrets, a read-only token; write permissions only in the release (signed tags on `main`) and Scorecard jobs, which never run on pull requests |
| OSPS-BR-07.01 | Met | GitHub secret scanning with push protection is on; `.gitignore` keeps build output out; releases are signed keylessly (Sigstore) and with the maintainer's key, kept outside the repository |
| OSPS-QA-02.01 | Met | `alire.toml` lists the dependencies: only the GNAT toolchain (`gnat >= 14`), no libraries |
| OSPS-QA-04.01 | N/A | one repository |
| OSPS-QA-05.01 | Met | no generated executables in the repository (`.gitignore` for build output; checked: no binary file is tracked) |
| OSPS-QA-05.02 | Met | no binary files at all; test vectors are hex text |
| OSPS-VM-02.01 | Met | SECURITY.md: private reporting through GitHub, the maintainer named |

## OSPS Baseline, level 2 (baseline-2)

Achieved on 2026-12-25. The answers, to be kept true:

| Criterion | Answer | Justification |
|---|---|---|
| OSPS-AC-04.01 | Met | the repository setting "Workflow permissions" is "Read repository contents and packages permissions", so a job without permissions gets read only; besides, every workflow declares its permissions at the top (`contents: read` or `read-all`), and CI rejects a workflow that does not (step "Every workflow declares its permissions") |
| OSPS-BR-02.01 | Met | every release has a unique Semantic Versioning identifier: version in `alire.toml`, signed tag `vX.Y.Z`; `make release-tag` refuses an existing tag, and the tag ruleset forbids moving or deleting tags |
| OSPS-BR-04.01 | Met | CHANGELOG.md with the functional and security changes of each release; the release workflow puts the section of the version into the release notes and refuses a release without one |
| OSPS-BR-05.01 | Met | dependencies come through standard tooling: Alire for the Ada toolchain, pip with exact versions for the SBOM checker, Ubuntu packages, GitHub Actions pinned to commit hashes (docs/dependencies.md) |
| OSPS-BR-06.01 | Met | every release asset is accounted for in signed build provenance with its SHA-256 (Sigstore, GitHub artifact attestations; from the next release on also as a file `adacrypt-X.Y.Z.intoto.jsonl`); `SHA256SUMS`/`SHA512SUMS`; the source is a signed tag |
| OSPS-DO-06.01 | Met | docs/dependencies.md: what the library and its tools depend on, how they are selected, obtained, fixed and updated |
| OSPS-DO-07.01 | Met | README, "Building": Alire, GNAT 14 or later, `make build`; docs/getting-started.md; docs/build-options.md |
| OSPS-GV-01.01 | Met | GOVERNANCE.md, "Members with access to sensitive resources" |
| OSPS-GV-01.02 | Met | GOVERNANCE.md, "Roles and responsibilities" |
| OSPS-GV-03.02 | Met | CONTRIBUTING.md, "Requirements for a change", design principles and API conventions |
| OSPS-LE-01.01 | Met | CONTRIBUTING.md requires a DCO sign-off on every commit; CI job "DCO sign-off" rejects pull requests with commits that lack it. The only exception, commits of the AI assistant, is documented: the maintainer takes on the statement by merging (CONTRIBUTING.md) |
| OSPS-QA-03.01 | Met | the branch ruleset requires the CI job that collects all checks before a change reaches `main`; no bypass |
| OSPS-QA-06.01 | Met | every pull request runs the test suite (dev and release builds, every variant), proofs, constant-time checks and fuzzing before it can be merged |
| OSPS-SA-01.01 | Met | docs/design.md: components, actors, actions and main flows |
| OSPS-SA-02.01 | Met | the public package specifications (`src/*.ads`, listed in the README), platform and build interfaces in docs/design.md, "External interfaces" |
| OSPS-SA-03.01 | Met | docs/design.md, "Security assessment" (threats, guards, what remains), with docs/security-checklist.md and docs/high-integrity.md |
| OSPS-VM-01.01 | Met | SECURITY.md, "Coordinated vulnerability disclosure": acknowledgement within 30 days, disclosure at the latest 90 days after a report |
| OSPS-VM-03.01 | Met | SECURITY.md: GitHub private vulnerability reporting to the maintainer |
| OSPS-VM-04.01 | Met | SECURITY.md: every fixed vulnerability is published as a GitHub security advisory and named in the release notes and CHANGELOG.md; findings of the project's own checks are public in docs/security-checklist.md |

## OSPS Baseline, level 3 (baseline-3)

20 of 21 criteria are met. **OSPS-QA-07.01** (an approval by a human who
is not the author before every merge, enforced by GitHub) cannot be met
with one maintainer: every pull request is opened under the maintainer's
account, and GitHub does not let anyone approve their own pull request.
It becomes possible with a second person with review rights
(GOVERNANCE.md, "Granting access"); the branch ruleset then gets "1
required approval".

| Criterion | Answer | Justification |
|---|---|---|
| OSPS-AC-04.02 | Met | every workflow grants `contents: read` (Scorecard: `read-all`) at the top; write permissions only in the jobs that need them, each with its reason in a comment (release: `contents`, `id-token`, `attestations`; Scorecard and CodeQL: `security-events`; changes: `pull-requests: read`) |
| OSPS-BR-01.04 | Met | the only collaborator input is the duration of a manual fuzzing run and the tag name of a release; both go through `env` and are validated (`tools/fuzz.sh`: number of seconds, known targets; release workflow: tag = version in `alire.toml`, signed, on `main`) |
| OSPS-BR-02.02 | Met | every release file carries the version in its name (`adacrypt-X.Y.Z.tar.gz`, `.cdx.json`, `.intoto.jsonl`) and is attached to the release `vX.Y.Z`; `SHA256SUMS`/`SHA512SUMS` list them by these names |
| OSPS-BR-07.02 | Met | GOVERNANCE.md, "Secrets and credentials": every secret, where it is kept, what it is used for, how it is rotated; no stored secrets in CI |
| OSPS-DO-03.01 | Met | docs/releases.md, "Checking a download", and `acl-check.sh`: checksums, SBOM, provenance, reproduction |
| OSPS-DO-03.02 | Met | docs/releases.md: the tag is signed by a signing key of the GitHub account `cforler` (how to check), the provenance names the release workflow of this repository (`gh attestation verify --signer-workflow ... --source-ref ...`); `acl-check.sh` checks both |
| OSPS-DO-04.01 | Met | SECURITY.md, "Supported versions": only the newest release receives security updates, as soon as possible |
| OSPS-DO-05.01 | Met | SECURITY.md: a release stops receiving security updates on the day the next release is published |
| OSPS-GV-04.01 | Met | GOVERNANCE.md, "Granting access": who may get escalated permissions, after which review, and how it is recorded |
| OSPS-QA-02.02 | Met | every release has an SBOM after BSI TR-03183-2 (CycloneDX 1.6); the released asset is source code, the SBOM describes it and its dependencies |
| OSPS-QA-04.02 | N/A | one repository |
| OSPS-QA-06.02 | Met | CONTRIBUTING.md, "Tests: when and how they run" |
| OSPS-QA-06.03 | Met | CONTRIBUTING.md, "Requirements for a change": every major change adds or updates tests; fixed bugs get a test that fails without the fix |
| OSPS-QA-07.01 | Unmet | single maintainer, see above |
| OSPS-SA-03.02 | Met | docs/design.md, "Attack surface" (entry points, critical paths, protection) and "Threat model and security assessment" |
| OSPS-VM-04.02 | N/A | no known vulnerability in a component of ACL 2.0; docs/analysis-policy.md says that one that does not affect the library gets a VEX statement (OpenVEX) |
| OSPS-VM-05.01 | Met | docs/analysis-policy.md, "Software composition analysis": thresholds by severity and for licences |
| OSPS-VM-05.02 | Met | docs/analysis-policy.md: no open SCA finding above the thresholds before a release |
| OSPS-VM-05.03 | Met | CI job "Dependency review" blocks pull requests that add dependencies with known vulnerabilities (any severity) or malware advisories; exceptions only as declared non-exploitable (docs/analysis-policy.md) |
| OSPS-VM-06.01 | Met | docs/analysis-policy.md, "Static analysis": every finding fixed before merge; suppressions only with justification |
| OSPS-VM-06.02 | Met | GNATprove, compiler checks (warnings as errors) and CodeQL (workflows, Python tools) run on every pull request and block it on a finding; suppressions are declared at the place with a reason |

