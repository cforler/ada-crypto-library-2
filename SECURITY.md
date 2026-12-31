# Security policy

## Status

The Ada Crypto Library 2.0 is **pre-release software**. It has not been
audited. Do not rely on it to protect real data yet.

## What is and is not guaranteed

The documentation of each package states exactly what has been proved
with SPARK and what has not. In particular:

- A SPARK proof covers the properties written in the contracts (for
  example absence of runtime errors, or functional correctness against a
  specification). It does not cover side channels unless a package says
  so explicitly.
- "Constant-time" means that the source code contains no branches, memory
  accesses or divisions that depend on secret data. A compiler or CPU may
  still introduce timing differences.
- `Wipe` erases the secrets in an object. Copies in the library's own
  stack frames and in registers are cleared by every public operation
  when it ends (8 KiB of stack, call-used registers), except by the
  block primitives `AES.Encrypt_Block` and `Encrypt_Blocks`. The tests
  check this in every variant and at every optimization level, but it is
  not guaranteed by the language; `ADACRYPT_STRUB=all` makes the
  compiler guarantee it (see docs/high-integrity.md, Zeroization).
  Copies the operating system makes (swap, core dumps) are not covered.
- `Random.Entropy` applies the health tests of SP 800-90B to every
  request, and `Self_Test.Run` checks all primitives against test
  vectors; both detect faults, not weaknesses by design. The application
  must call `Self_Test.Run` at start; the library does not.
- Fault injection (glitches, laser) on devices an attacker holds:
  `ADACRYPT_FAULT=detect` (default in the profile `high_integrity`)
  computes AES twice, checks the key expansion, nonce counters and
  `Wipe`, and checks tags before it decrypts; a mismatch stops with
  `Program_Error` after clearing the outputs. Tag comparisons are
  hardened in every configuration. Tested by simulated faults (`make
  fault-check`), not on real hardware; faults that strike both
  computations alike are not detected (docs/high-integrity.md, "Fault
  injection").
- Copies of a process by `fork` are detected on Linux: generators and
  AES-GCM encryption contexts set up before the fork refuse to work in
  the child until they are set up again (see the README, "Fork"). Not
  detected are snapshots of a virtual machine and states saved and loaded
  again: generators and contexts restored that way repeat their output
  and nonces. `Random.Entropy` keeps no state and is safe from such
  copies. The fallback for kernels before Linux 4.14 (comparing process
  IDs) misses a grandchild that gets the process ID of its grandparent.

## Supported versions

Only the **newest release** receives security updates. A vulnerability is
fixed in a new release as soon as possible. A release stops receiving
security updates on the day the next release is published; the release
notes of every release repeat that only the newest release receives
them.

Older releases and minor versions receive no updates; users of an
affected version update to the newest release. Within a major version
the interface stays compatible, so that updating is a small step. Fixes
for older versions may be provided at the maintainer's discretion,
without any commitment.

Published releases are never deleted, and their files (archive, SBOM,
checksums, provenance) are never replaced; see docs/releases.md for how
to check them.

Every fixed vulnerability is published as a **GitHub security advisory**
of this repository, with the affected and the fixed versions, and named
in the release notes and the changelog (CHANGELOG.md). Where it
qualifies, the advisory gets a CVE identifier through GitHub. Findings
made in the library's own reviews and checks are listed in the findings
table of docs/security-checklist.md.

Companies that seek a cooperation, please contact the maintainer,
Christian Forler (GitHub account `cforler`).

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub:
**Security → Report a vulnerability** in this repository
(GitHub private vulnerability reporting), directly at
<https://github.com/cforler/ada-crypto-library-2/security/advisories/new>.
Do not open a public issue.
The security contact is the maintainer, Christian Forler (GitHub account
`cforler`).

## Coordinated vulnerability disclosure

- **Acknowledgement within 30 days** of a report, with a first
  assessment or the questions needed for one.
- The reporter is kept informed: whether the report is accepted as a
  vulnerability, and when a fix is expected.
- **Disclosure at the latest 90 days after the report**, as a security
  advisory and a release with the fix, as soon as the fix is out. If a
  fix needs longer, the date is agreed with the reporter; if the
  vulnerability is already exploited or public, it is disclosed earlier.
- Reporters are credited in the advisory unless they prefer otherwise.

The project has a single volunteer maintainer; these are the times the
project keeps, not a service level for users.

## No warranty

This software is provided "AS IS", without warranties or conditions of any
kind, and without liability, to the extent permitted by applicable law.
See sections 7 and 8 of the Apache License, Version 2.0.
