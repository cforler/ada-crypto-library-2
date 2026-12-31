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
  every answer to evidence. ACL 2.0 holds the level "passing" and the
  OSPS Baseline level 2 ([project 18698](https://www.bestpractices.dev/projects/18698),
  both badges in the README); the answers are below.

Neither is a certification or an audit. They show that the practices
around the code are in place; they say nothing about whether the
cryptography is right (that is what test vectors, proofs and reviews are
for, see [security-checklist.md](security-checklist.md)).

<!-- toc -->
**Contents**

- [Scorecard: what to expect](#scorecard-what-to-expect)
- [The answers: kept in the repository](#the-answers-kept-in-the-repository)
- [Best Practices badge, level "passing"](#best-practices-badge-level-passing)
- [OSPS Baseline, level 1 (baseline-1)](#osps-baseline-level-1-baseline-1)
- [OSPS Baseline, level 2 (baseline-2)](#osps-baseline-level-2-baseline-2)
- [OSPS Baseline, level 3 (baseline-3)](#osps-baseline-level-3-baseline-3)

<!-- /toc -->

## Scorecard: what to expect

Scores of Scorecard v5.7.0 for `main` (the published results:
<https://api.securityscorecards.dev/projects/github.com/cforler/ada-crypto-library-2>),
as of 2026-12-31 and with the changes of #115.

| Check | Score | Why |
|---|---|---|
| Binary-Artifacts | 10 | no binaries in the repository |
| Branch-Protection | 4 | ruleset on `main`: pull requests, required CI jobs on an up-to-date branch, linear history, no force pushes or deletion, for admins too; no required approvals, which would block every merge of a project with one maintainer, so the higher tiers stay out of reach |
| CI-Tests | 10 | every pull request runs CI |
| CII-Best-Practices | 5 | level "passing" since 2026-12-25 (silver: 7, gold: 10) |
| Code-Review | 0 | one maintainer: changes come as pull requests, but nobody else approves them |
| Contributors | 3 | one maintainer, one organization |
| Dangerous-Workflow | 10 | no `pull_request_target`, no untrusted input in `run:` |
| Dependency-Update-Tool | 10 | Dependabot for GitHub Actions and the Python packages |
| Fuzzing | 0 | AFL++ with the GCC plugin ([fuzzing.md](fuzzing.md)) is not among the setups Scorecard detects (OSS-Fuzz, ClusterFuzzLite, the native fuzzing of some languages) |
| License | 10 | Apache 2.0 in `LICENSE` |
| Maintained | 0 until 2027-03-16 | Scorecard rates no repository younger than 90 days (created 2026-12-16); then regular commits |
| Packaging | -1 (not applicable) | Scorecard looks for workflows that publish to package registries; releases are published as GitHub releases, and Alire's index is updated by pull request |
| Pinned-Dependencies | 10 | every action pinned to a commit hash (checked in CI); the Python packages pinned with hashes (`tools/requirements.txt`, `pip install --require-hashes`); tool versions fixed |
| SAST | 10 | CodeQL analyses the workflows, the Python tools and the C helpers of the tests; it does not analyse Ada: the library is checked by GNATprove and the compiler's checks, which Scorecard does not recognize |
| Security-Policy | 10 | `SECURITY.md` with private reporting and its link, the process and its time limits |
| Signed-Releases | 10 | every release has its signed provenance as a file (`adacrypt-X.Y.Z.intoto.jsonl`); releases are immutable |
| Token-Permissions | 10 | `contents: read` by default; write permissions only in the jobs that need them |
| Vulnerabilities | 10 | no known vulnerabilities (OSV) |

Low scores in Code-Review, Contributors and Branch-Protection follow from
a project with one maintainer; they change only with more people.
Fuzzing is covered by a tool Scorecard does not know, and the 10 of SAST
does not cover the Ada code; this page and the linked documents are the
evidence.

## The answers: kept in the repository

The answers to every criterion of the levels "passing" and "baseline-1"
to "baseline-3" live in [`.bestpractices.json`](../.bestpractices.json) at
the top of the repository, each with a justification that links its
evidence. bestpractices.dev reads that file when a level is edited and
proposes its answers; nothing is changed there until the maintainer
saves. The tables below are generated from that file
(`tools/openssf_answers.py render`), and CI checks that file and tables
agree, that every criterion is answered, and that every link into the
repository points to a file and heading that exist
(`tools/openssf_answers.py check`, job "Changes").

To change an answer: edit `.bestpractices.json`, run
`tools/openssf_answers.py render`, commit both. To bring the answers of
one level onto the site, open the URL that
`tools/openssf_answers.py url LEVEL` prints (with `--force` it also
replaces answers already there) and save the form; a level too long for
one URL comes in parts, opened and saved in turn.
`tools/openssf_answers.py diff` lists where the site differs from the
file.

## Best Practices badge, level "passing"

Achieved on 2026-12-25 ([project 18698](https://www.bestpractices.dev/projects/18698),
badge in the README). Two answers depend on keeping something up:
`report_responses` (most bug reports of the last 2 to 12 months
acknowledged) and `vulnerability_report_response` (vulnerability reports
of the last 6 months answered within 14 days).

<!-- answers:passing -->
<!-- generated by tools/openssf_answers.py from .bestpractices.json; do not edit -->

**Basics**

| Criterion | Answer | Justification |
|---|---|---|
| description_good (MUST) | Met | The first paragraph of the README says what the library is and does: [README.md](../README.md) |
| interact (MUST) | Met | How to obtain the library (Alire, releases), give feedback (GitHub issues) and contribute (pull requests): [README.md#building](../README.md#building), [CONTRIBUTING.md](../CONTRIBUTING.md) |
| contribution (MUST) | Met | The contribution process (pull requests, requirements, review against the security checklist): [CONTRIBUTING.md](../CONTRIBUTING.md) |
| contribution_requirements (SHOULD) | Met | Requirements for acceptable contributions (tests, proofs, constant time, style, DCO, English): [CONTRIBUTING.md#requirements-for-a-change](../CONTRIBUTING.md#requirements-for-a-change) |
| floss_license (MUST) | Met | Apache License 2.0: [LICENSE](../LICENSE) |
| floss_license_osi (SUGGESTED) | Met | The Apache License 2.0 is approved by the OSI: [LICENSE](../LICENSE) |
| license_location (MUST) | Met | The licence is in the file LICENSE at the top of the repository: [LICENSE](../LICENSE) |
| documentation_basics (MUST) | Met | Getting started (setup, a first program, common mistakes) and every primitive with an example: [docs/getting-started.md](../docs/getting-started.md), [README.md](../README.md) |
| documentation_interface (MUST) | Met | The interface is documented in the package specifications ([src/](../src/)), each with its contracts and what is proved; overview in the README: [README.md#status](../README.md#status) |
| sites_https (MUST) | Met | The project site is the GitHub repository, served over HTTPS only: https://github.com/cforler/ada-crypto-library-2 |
| discussion (MUST) | Met | Discussion in GitHub issues and pull requests, public and searchable: https://github.com/cforler/ada-crypto-library-2/issues, https://github.com/cforler/ada-crypto-library-2/pulls |
| english (SHOULD) | Met | All documentation, code and comments are in English, and contributions are accepted in English: [CONTRIBUTING.md#requirements-for-a-change](../CONTRIBUTING.md#requirements-for-a-change) |
| maintained (MUST) | Met | Actively maintained: regular commits and releases: https://github.com/cforler/ada-crypto-library-2/commits/main |

**Change Control**

| Criterion | Answer | Justification |
|---|---|---|
| repo_public (MUST) | Met | Public Git repository on GitHub: https://github.com/cforler/ada-crypto-library-2 |
| repo_track (MUST) | Met | Git records every change, its author and date: https://github.com/cforler/ada-crypto-library-2/commits/main |
| repo_interim (MUST) | Met | Every change between releases is a commit on main, made through a pull request: https://github.com/cforler/ada-crypto-library-2/pulls?q=is%3Apr+is%3Amerged |
| repo_distributed (SUGGESTED) | Met | Git, a distributed version control system: https://github.com/cforler/ada-crypto-library-2 |
| version_unique (MUST) | Met | Every release has a unique version in alire.toml and a tag vX.Y.Z; make release-tag refuses an existing one: [docs/releases.md#making-a-release-maintainer](../docs/releases.md#making-a-release-maintainer) |
| version_semver (SUGGESTED) | Met | Semantic Versioning, enforced by tools/release_tag.sh: [docs/releases.md#making-a-release-maintainer](../docs/releases.md#making-a-release-maintainer) |
| version_tags (SUGGESTED) | Met | Every release is a signed, annotated tag vX.Y.Z: https://github.com/cforler/ada-crypto-library-2/tags |
| release_notes (MUST) | Met | Release notes from the changelog, written into every GitHub release by the release workflow: [CHANGELOG.md](../CHANGELOG.md), https://github.com/cforler/ada-crypto-library-2/releases |
| release_notes_vulns (MUST) | Met | Every fixed vulnerability is named in the release notes and the changelog and published as a GitHub security advisory: [SECURITY.md#supported-versions](../SECURITY.md#supported-versions) |

**Reporting**

| Criterion | Answer | Justification |
|---|---|---|
| report_process (MUST) | Met | Bugs are reported as GitHub issues; vulnerabilities privately as described in SECURITY.md: https://github.com/cforler/ada-crypto-library-2/issues, [SECURITY.md#reporting-a-vulnerability](../SECURITY.md#reporting-a-vulnerability) |
| report_tracker (SHOULD) | Met | GitHub issues: https://github.com/cforler/ada-crypto-library-2/issues |
| report_responses (MUST) | Met | Bug reports are acknowledged in the issue tracker: https://github.com/cforler/ada-crypto-library-2/issues?q=is%3Aissue |
| enhancement_responses (SHOULD) | Met | Enhancement requests are answered in the issue tracker: https://github.com/cforler/ada-crypto-library-2/issues?q=is%3Aissue |
| report_archive (MUST) | Met | The GitHub issue tracker is public and keeps every report and answer: https://github.com/cforler/ada-crypto-library-2/issues?q=is%3Aissue |
| vulnerability_report_process (MUST) | Met | How to report a vulnerability: [SECURITY.md#reporting-a-vulnerability](../SECURITY.md#reporting-a-vulnerability) |
| vulnerability_report_private (MUST) | Met | Private reports through GitHub private vulnerability reporting: [SECURITY.md#reporting-a-vulnerability](../SECURITY.md#reporting-a-vulnerability) |
| vulnerability_report_response (MUST) | Met | No vulnerability reports so far; reports are acknowledged as the disclosure policy says: [SECURITY.md#coordinated-vulnerability-disclosure](../SECURITY.md#coordinated-vulnerability-disclosure) |

**Quality**

| Criterion | Answer | Justification |
|---|---|---|
| build (MUST) | Met | Alire and gprbuild; make build builds the library: [README.md#building](../README.md#building) |
| build_common_tools (SUGGESTED) | Met | Alire (the Ada package manager), gprbuild and make: [README.md#building](../README.md#building), [Makefile](../Makefile) |
| build_floss_tools (SHOULD) | Met | GNAT (GPL with runtime exception), gprbuild and Alire are free software: [docs/dependencies.md](../docs/dependencies.md) |
| test (MUST) | Met | Automated test suite with test vectors from the standards and Project Wycheproof: [tests/](../tests/) |
| test_invocation (SHOULD) | Met | make test runs the suite in dev and release builds: [README.md#building](../README.md#building) |
| test_most (SUGGESTED) | Met | make coverage measures statement, decision and MC/DC coverage; no uncovered code outside justified exemptions: [docs/high-integrity.md#coverage](../docs/high-integrity.md#coverage) |
| test_continuous_integration (SUGGESTED) | Met | CI runs all tests and checks on every pull request and push to main: [.github/workflows/ci.yml](../.github/workflows/ci.yml) |
| test_policy (MUST) | Met | Every major change adds or updates tests; new primitives come with test vectors: [CONTRIBUTING.md#requirements-for-a-change](../CONTRIBUTING.md#requirements-for-a-change) |
| tests_are_added (MUST) | Met | Every primitive came with its test vectors in the same pull request, e.g. AES-SIV with 442 Wycheproof vectors: https://github.com/cforler/ada-crypto-library-2/pull/63 |
| tests_documented_added (SUGGESTED) | Met | The policy for tests is documented for contributors: [CONTRIBUTING.md#requirements-for-a-change](../CONTRIBUTING.md#requirements-for-a-change), [.github/pull_request_template.md](../.github/pull_request_template.md) |
| warnings (MUST) | Met | All warnings (-gnatwa), validity checks (-gnatVa) and GNAT style checks: [adacrypt.gpr](../adacrypt.gpr) |
| warnings_fixed (MUST) | Met | Warnings are errors in dev builds (-gnatwe), which CI uses; no warnings: [adacrypt.gpr](../adacrypt.gpr), [.github/workflows/ci.yml](../.github/workflows/ci.yml) |
| warnings_strict (SUGGESTED) | Met | All warnings, validity checks and style checks, as errors: [adacrypt.gpr](../adacrypt.gpr) |

**Security**

| Criterion | Answer | Justification |
|---|---|---|
| know_secure_design (MUST) | Met | The maintainer is a professor of IT security; the design principles and the security checklist show the knowledge applied: [CONTRIBUTING.md#design-principles](../CONTRIBUTING.md#design-principles), [docs/security-checklist.md](../docs/security-checklist.md) |
| know_common_errors (MUST) | Met | The common errors of cryptographic libraries (timing, zeroization, misuse, nonces, randomness, faults) and how each is guarded: [docs/security-checklist.md](../docs/security-checklist.md) |
| crypto_published (MUST) | Met | Only published standards: FIPS 197, NIST SP 800-38B and 38D, SP 800-108r1, SP 800-90A and 90B, RFC 5297, RFC 8452: [README.md#status](../README.md#status) |
| crypto_call (SHOULD) | N/A | The project is a cryptographic library; it implements the primitives itself: [README.md](../README.md) |
| crypto_floss (MUST) | Met | Every algorithm is implemented in the library under the Apache License 2.0: [src/](../src/) |
| crypto_keylength (MUST) | Met | AES with 128, 192 and 256-bit keys only; distinct key types make shorter keys impossible: [README.md#status](../README.md#status) |
| crypto_working (MUST) | Met | No broken algorithms (no MD5, SHA-1, DES, RC4, no ECB for messages): [README.md#scope](../README.md#scope) |
| crypto_weaknesses (SHOULD) | Met | No algorithm with known serious weaknesses; the nonce limits of AES-GCM are documented and enforced: [docs/getting-started.md#choosing-nonces-yourself](../docs/getting-started.md#choosing-nonces-yourself) |
| crypto_pfs (SHOULD) | N/A | The library offers no key agreement protocol: [README.md#scope](../README.md#scope) |
| crypto_password_storage (MUST) | N/A | The library stores no passwords: [README.md#scope](../README.md#scope) |
| crypto_random (MUST) | Met | Random.Entropy (getrandom with SP 800-90B health tests), CTR_DRBG after SP 800-90A, fast-key-erasure generators: [README.md#random-numbers](../README.md#random-numbers) |
| delivery_mitm (MUST) | Met | Releases over HTTPS from GitHub, with checksums, signed provenance and signed tags: [docs/releases.md#checking-a-download](../docs/releases.md#checking-a-download) |
| delivery_unsigned (MUST) | Met | Checksums are fetched over HTTPS and backed by signed provenance and signed tags; acl-check.sh checks all: [acl-check.sh](../acl-check.sh) |
| vulnerabilities_fixed_60_days (MUST) | Met | No publicly known vulnerabilities; the newest release is fixed as soon as possible: [SECURITY.md#supported-versions](../SECURITY.md#supported-versions) |
| vulnerabilities_critical_fixed (SHOULD) | Met | No critical vulnerabilities known; disclosure at the latest 90 days after a report: [SECURITY.md#coordinated-vulnerability-disclosure](../SECURITY.md#coordinated-vulnerability-disclosure) |
| no_leaked_credentials (MUST) | Met | No credentials in the repository; secret scanning with push protection is on; the policy for secrets: [GOVERNANCE.md#secrets-and-credentials](../GOVERNANCE.md#secrets-and-credentials) |

**Analysis**

| Criterion | Answer | Justification |
|---|---|---|
| static_analysis (MUST) | Met | GNATprove (SPARK) proves absence of runtime errors and functional contracts on every change and variant; CodeQL for workflows and tools: [docs/analysis-policy.md#static-analysis](../docs/analysis-policy.md#static-analysis) |
| static_analysis_common_vulnerabilities (SUGGESTED) | Met | SPARK proves the absence of buffer overflows, integer overflows and uninitialized reads; make stack-check bounds the stack: [docs/high-integrity.md#stack-use](../docs/high-integrity.md#stack-use) |
| static_analysis_fixed (MUST) | Met | Every finding is fixed before merge; proof failures block the required CI job: [docs/analysis-policy.md#static-analysis](../docs/analysis-policy.md#static-analysis) |
| static_analysis_often (SUGGESTED) | Met | On every pull request and push to main: [.github/workflows/ci.yml](../.github/workflows/ci.yml) |
| dynamic_analysis (SUGGESTED) | Met | Fuzzing with AFL++ in CI and weekly, constant-time check with Valgrind, fault-injection campaign: [docs/fuzzing.md](../docs/fuzzing.md), [docs/high-integrity.md#constant-time-in-the-compiled-code](../docs/high-integrity.md#constant-time-in-the-compiled-code) |
| dynamic_analysis_unsafe (SUGGESTED) | Met | Ada runtime checks (index, range, overflow) are on in tests and fuzzing; Valgrind runs the constant-time check: [docs/fuzzing.md](../docs/fuzzing.md) |
| dynamic_analysis_enable_assertions (SUGGESTED) | Met | Tests and fuzzing use dev builds with contracts and assertions checked (-gnata): [docs/fuzzing.md#the-targets](../docs/fuzzing.md#the-targets) |
| dynamic_analysis_fixed (MUST) | Met | Findings of tests, checks and fuzzing block a merge and are fixed; none open: [docs/security-checklist.md#findings](../docs/security-checklist.md#findings) |
<!-- /answers:passing -->

## OSPS Baseline, level 1 (baseline-1)

The Best Practices site also assesses the
[OSPS Baseline](https://baseline.openssf.org). ACL 2.0 holds level 1
and level 2 since 2026-12-25 ([project 18698](https://www.bestpractices.dev/projects/18698),
badge in the README). The answers, to be kept true:

<!-- answers:baseline-1 -->
<!-- generated by tools/openssf_answers.py from .bestpractices.json; do not edit -->

| Criterion | Answer | Justification |
|---|---|---|
| OSPS-AC-01.01 | Met | GitHub requires two-factor authentication for accounts that contribute code; the only account with access uses it: [GOVERNANCE.md#members-with-access-to-sensitive-resources](../GOVERNANCE.md#members-with-access-to-sensitive-resources) |
| OSPS-AC-02.01 | Met | Personal repository: nobody gets access automatically; a collaborator must be invited by the owner and accept, so every permission is assigned by hand. There are no collaborators besides the maintainer: [GOVERNANCE.md#members-with-access-to-sensitive-resources](../GOVERNANCE.md#members-with-access-to-sensitive-resources) |
| OSPS-AC-03.01 | Met | A branch ruleset on the default branch allows changes only through pull requests with the required CI job and linear history; force pushes are blocked; no bypass, not even for the owner: [GOVERNANCE.md#how-changes-are-made](../GOVERNANCE.md#how-changes-are-made) |
| OSPS-AC-03.02 | Met | The same branch ruleset restricts deletion of the default branch, without bypass: [GOVERNANCE.md#how-changes-are-made](../GOVERNANCE.md#how-changes-are-made) |
| OSPS-BR-01.01 | Met | No workflow puts untrusted metadata into run: steps; the tag name and the inputs of manual runs go through env and are validated: [.github/workflows/release.yml](../.github/workflows/release.yml), [tools/fuzz.sh](../tools/fuzz.sh) |
| OSPS-BR-01.03 | Met | Pull requests run with the pull_request trigger: no secrets, a read-only token; write permissions only in the release and Scorecard jobs, which never run on pull requests: [.github/workflows/ci.yml](../.github/workflows/ci.yml) |
| OSPS-BR-03.01 | Met | All official channels (repository, releases, bestpractices.dev, scorecard.dev) are served over HTTPS only: [README.md](../README.md) |
| OSPS-BR-03.02 | Met | Releases are distributed only through GitHub releases over HTTPS and are authenticated by checksums, signed provenance and signed tags: [docs/releases.md](../docs/releases.md) |
| OSPS-BR-07.01 | Met | Secret scanning with push protection is on; .gitignore keeps build output out; signing keys are kept outside the repository: [GOVERNANCE.md#secrets-and-credentials](../GOVERNANCE.md#secrets-and-credentials) |
| OSPS-DO-01.01 | Met | User guides for all basic functionality: every primitive with an example in the README, a getting-started guide, complete example programs: [README.md](../README.md), [docs/getting-started.md](../docs/getting-started.md), [examples/](../examples/) |
| OSPS-DO-02.01 | Met | Defects are reported as GitHub issues, vulnerabilities privately: https://github.com/cforler/ada-crypto-library-2/issues, [SECURITY.md#reporting-a-vulnerability](../SECURITY.md#reporting-a-vulnerability) |
| OSPS-GV-02.01 | Met | Public discussion of proposed changes in pull requests and of usage obstacles in issues: https://github.com/cforler/ada-crypto-library-2/pulls, https://github.com/cforler/ada-crypto-library-2/issues |
| OSPS-GV-03.01 | Met | The contribution process: [CONTRIBUTING.md](../CONTRIBUTING.md) |
| OSPS-LE-02.01 | Met | The source code is under the Apache License 2.0, approved by the OSI: [LICENSE](../LICENSE) |
| OSPS-LE-02.02 | Met | The released source archive is under the Apache License 2.0, approved by the OSI: [LICENSE](../LICENSE) |
| OSPS-LE-03.01 | Met | The licence is in the LICENSE file of the repository: [LICENSE](../LICENSE) |
| OSPS-LE-03.02 | Met | The release archive contains LICENSE and NOTICE: [tools/release_archive.sh](../tools/release_archive.sh) |
| OSPS-QA-01.01 | Met | The repository is public at a static URL: https://github.com/cforler/ada-crypto-library-2 |
| OSPS-QA-01.02 | Met | Git records every change with author and date, publicly: https://github.com/cforler/ada-crypto-library-2/commits/main |
| OSPS-QA-02.01 | Met | alire.toml (Alire, the Ada package manager) lists the dependencies: only the GNAT toolchain, no libraries: [alire.toml](../alire.toml) |
| OSPS-QA-04.01 | N/A | The project has a single repository: https://github.com/cforler/ada-crypto-library-2 |
| OSPS-QA-05.01 | Met | The repository contains no generated executables; .gitignore excludes build output: [.gitignore](../.gitignore) |
| OSPS-QA-05.02 | Met | The repository contains no binary files; test vectors are stored as hex text: [tests/](../tests/) |
| OSPS-VM-02.01 | Met | SECURITY.md names the security contact (the maintainer) and the private reporting channel: [SECURITY.md#reporting-a-vulnerability](../SECURITY.md#reporting-a-vulnerability) |
<!-- /answers:baseline-1 -->

## OSPS Baseline, level 2 (baseline-2)

Achieved on 2026-12-25. The answers, to be kept true:

<!-- answers:baseline-2 -->
<!-- generated by tools/openssf_answers.py from .bestpractices.json; do not edit -->

| Criterion | Answer | Justification |
|---|---|---|
| OSPS-AC-04.01 | Met | The default workflow permissions are read-only, and every workflow declares its permissions at the top; CI rejects a workflow that does not: [.github/workflows/ci.yml](../.github/workflows/ci.yml) |
| OSPS-BR-02.01 | Met | Every release has a unique Semantic Versioning identifier (alire.toml, signed tag vX.Y.Z); make release-tag refuses existing tags; the tag ruleset forbids moving or deleting them: [docs/releases.md#making-a-release-maintainer](../docs/releases.md#making-a-release-maintainer) |
| OSPS-BR-04.01 | Met | CHANGELOG.md lists the functional and security changes of each release; the release workflow puts the section into the release notes and refuses a release without one: [CHANGELOG.md](../CHANGELOG.md), [.github/workflows/release.yml](../.github/workflows/release.yml) |
| OSPS-BR-05.01 | Met | Dependencies come through standard tooling: Alire, pip with exact versions and hashes (tools/requirements.txt), Ubuntu packages, GitHub Actions pinned to commit hashes: [docs/dependencies.md](../docs/dependencies.md) |
| OSPS-BR-06.01 | Met | Every release asset is accounted for in signed build provenance with its SHA-256 (Sigstore), with checksums and a signed tag: [docs/releases.md#what-a-release-contains](../docs/releases.md#what-a-release-contains) |
| OSPS-DO-06.01 | Met | How dependencies are selected, obtained and tracked: [docs/dependencies.md](../docs/dependencies.md) |
| OSPS-DO-07.01 | Met | How to build, with the required toolchain and tools: [README.md#building](../README.md#building), [docs/getting-started.md](../docs/getting-started.md), [docs/build-options.md](../docs/build-options.md) |
| OSPS-GV-01.01 | Met | Members with access to sensitive resources: [GOVERNANCE.md#members-with-access-to-sensitive-resources](../GOVERNANCE.md#members-with-access-to-sensitive-resources) |
| OSPS-GV-01.02 | Met | Roles and responsibilities: [GOVERNANCE.md#roles-and-responsibilities](../GOVERNANCE.md#roles-and-responsibilities) |
| OSPS-GV-03.02 | Met | Requirements for acceptable contributions, design principles and API conventions: [CONTRIBUTING.md#requirements-for-a-change](../CONTRIBUTING.md#requirements-for-a-change) |
| OSPS-LE-01.01 | Met | Every commit needs a DCO sign-off, checked by the CI job DCO sign-off; commits of the AI assistant are exempt as documented, the maintainer takes on the statement by merging: [CONTRIBUTING.md#licence-of-contributions](../CONTRIBUTING.md#licence-of-contributions), [tools/check_dco.sh](../tools/check_dco.sh) |
| OSPS-QA-03.01 | Met | The branch ruleset requires the CI job that collects all checks; no bypass: [GOVERNANCE.md#how-changes-are-made](../GOVERNANCE.md#how-changes-are-made) |
| OSPS-QA-06.01 | Met | Every pull request runs the test suite, proofs, constant-time checks and fuzzing before it can be merged: [CONTRIBUTING.md#tests-when-and-how-they-run](../CONTRIBUTING.md#tests-when-and-how-they-run) |
| OSPS-SA-01.01 | Met | Design documentation with components, actors, actions and main flows: [docs/design.md#actors-and-actions](../docs/design.md#actors-and-actions) |
| OSPS-SA-02.01 | Met | The public interfaces are the package specifications in src/, listed in the README; platform and build interfaces: [docs/design.md#external-interfaces](../docs/design.md#external-interfaces) |
| OSPS-SA-03.01 | Met | Security assessment of the most likely and impactful problems: [docs/design.md#threat-model-and-security-assessment](../docs/design.md#threat-model-and-security-assessment) |
| OSPS-VM-01.01 | Met | Coordinated vulnerability disclosure: acknowledgement within 30 days, disclosure at the latest 90 days after a report: [SECURITY.md#coordinated-vulnerability-disclosure](../SECURITY.md#coordinated-vulnerability-disclosure) |
| OSPS-VM-03.01 | Met | Private vulnerability reporting through GitHub, to the maintainer: [SECURITY.md#reporting-a-vulnerability](../SECURITY.md#reporting-a-vulnerability) |
| OSPS-VM-04.01 | Met | Every fixed vulnerability is published as a GitHub security advisory and named in the release notes and the changelog; findings of the project's own checks are public: [SECURITY.md#supported-versions](../SECURITY.md#supported-versions), [docs/security-checklist.md#findings](../docs/security-checklist.md#findings) |
<!-- /answers:baseline-2 -->

## OSPS Baseline, level 3 (baseline-3)

20 of 21 criteria are met. **OSPS-QA-07.01** (an approval by a human who
is not the author before every merge, enforced by GitHub) cannot be met
with one maintainer: every pull request is opened under the maintainer's
account, and GitHub does not let anyone approve their own pull request.
It becomes possible with a second person with review rights
(GOVERNANCE.md, "Granting access"); the branch ruleset then gets "1
required approval".

<!-- answers:baseline-3 -->
<!-- generated by tools/openssf_answers.py from .bestpractices.json; do not edit -->

| Criterion | Answer | Justification |
|---|---|---|
| OSPS-AC-04.02 | Met | Every workflow grants only read permissions at the top; write permissions exist only in the jobs that need them, each with its reason in a comment: [.github/workflows/release.yml](../.github/workflows/release.yml), [.github/workflows/scorecard.yml](../.github/workflows/scorecard.yml), [.github/workflows/ci.yml](../.github/workflows/ci.yml) |
| OSPS-BR-01.04 | Met | The only collaborator inputs (duration of a manual fuzzing run, tag name of a release) go through env and are validated: [tools/fuzz.sh](../tools/fuzz.sh), [.github/workflows/release.yml](../.github/workflows/release.yml) |
| OSPS-BR-02.02 | Met | Every release file carries the version in its name and is attached to the release vX.Y.Z: [docs/releases.md#what-a-release-contains](../docs/releases.md#what-a-release-contains) |
| OSPS-BR-07.02 | Met | Policy for secrets and credentials (kept, used, rotated; no stored secrets in CI): [GOVERNANCE.md#secrets-and-credentials](../GOVERNANCE.md#secrets-and-credentials) |
| OSPS-DO-03.01 | Met | Instructions to verify integrity and authenticity of release assets, and a script that does it: [docs/releases.md#checking-a-download](../docs/releases.md#checking-a-download), [acl-check.sh](../acl-check.sh) |
| OSPS-DO-03.02 | Met | How to verify that the maintainer signed the tag and that the release workflow of this repository built the assets: [docs/releases.md#checking-a-download](../docs/releases.md#checking-a-download) |
| OSPS-DO-04.01 | Met | Only the newest release receives security updates, as soon as possible: [SECURITY.md#supported-versions](../SECURITY.md#supported-versions) |
| OSPS-DO-05.01 | Met | A release stops receiving security updates on the day the next release is published: [SECURITY.md#supported-versions](../SECURITY.md#supported-versions) |
| OSPS-GV-04.01 | Met | Collaborators are reviewed before they get escalated permissions: [GOVERNANCE.md#granting-access](../GOVERNANCE.md#granting-access) |
| OSPS-QA-02.02 | Met | Every release has an SBOM after BSI TR-03183-2 in CycloneDX 1.6: [docs/releases.md#the-sbom](../docs/releases.md#the-sbom) |
| OSPS-QA-04.02 | N/A | The project has a single repository: https://github.com/cforler/ada-crypto-library-2 |
| OSPS-QA-06.02 | Met | When and how tests run: [CONTRIBUTING.md#tests-when-and-how-they-run](../CONTRIBUTING.md#tests-when-and-how-they-run) |
| OSPS-QA-06.03 | Met | Every major change adds or updates tests; a fixed bug gets a test that fails without the fix: [CONTRIBUTING.md#requirements-for-a-change](../CONTRIBUTING.md#requirements-for-a-change) |
| OSPS-QA-07.01 | Unmet | Single maintainer: every pull request is opened under the maintainer's account, and GitHub does not allow approving one's own pull request; planned once a second reviewer exists: [docs/openssf.md#osps-baseline-level-3-baseline-3](../docs/openssf.md#osps-baseline-level-3-baseline-3) |
| OSPS-SA-03.02 | Met | Attack surface (entry points, critical paths, protection) and threat model: [docs/design.md#attack-surface](../docs/design.md#attack-surface) |
| OSPS-VM-04.02 | N/A | No known vulnerability in a component of ACL 2.0; a non-exploitable one would get a VEX statement: [docs/analysis-policy.md#software-composition-analysis](../docs/analysis-policy.md#software-composition-analysis) |
| OSPS-VM-05.01 | Met | Thresholds for remediation of SCA findings by severity and for licences: [docs/analysis-policy.md#software-composition-analysis](../docs/analysis-policy.md#software-composition-analysis) |
| OSPS-VM-05.02 | Met | No open SCA finding above the thresholds before a release: [docs/analysis-policy.md#software-composition-analysis](../docs/analysis-policy.md#software-composition-analysis) |
| OSPS-VM-05.03 | Met | The CI job Dependency review blocks pull requests that add dependencies with known vulnerabilities or malware advisories: [.github/workflows/ci.yml](../.github/workflows/ci.yml), [docs/analysis-policy.md#software-composition-analysis](../docs/analysis-policy.md#software-composition-analysis) |
| OSPS-VM-06.01 | Met | Every SAST finding is fixed before merge; suppressions only with a justification: [docs/analysis-policy.md#static-analysis](../docs/analysis-policy.md#static-analysis) |
| OSPS-VM-06.02 | Met | GNATprove, compiler checks and CodeQL run on every pull request and block it on a finding: [docs/analysis-policy.md#static-analysis](../docs/analysis-policy.md#static-analysis), [.github/workflows/ci.yml](../.github/workflows/ci.yml) |
<!-- /answers:baseline-3 -->

