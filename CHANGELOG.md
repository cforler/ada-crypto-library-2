# Changelog

Functional and security changes of every release. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/). Every pull request with a
change users notice adds a line under "Unreleased"; the version pull
request of a release turns that section into the release's section, and
the release workflow puts it into the release notes (docs/releases.md).

<!-- toc -->
**Contents**

- [\[Unreleased\]](#unreleased)
- [\[2.0.0-alpha.4\] - 2027-01-02](#200-alpha4---2027-01-02)
  - [Changed](#changed)
  - [Security](#security)
  - [Added](#added)
- [\[2.0.0-alpha.3\] - 2026-12-29](#200-alpha3---2026-12-29)
  - [Security](#security-1)
  - [Added](#added-1)
  - [Changed](#changed-1)
  - [Fixed](#fixed)
- [\[2.0.0-alpha.2\] - 2026-12-25](#200-alpha2---2026-12-25)
  - [Security](#security-2)
  - [Fixed](#fixed-1)
  - [Added](#added-2)
- [\[2.0.0-alpha.1\] - 2026-12-25](#200-alpha1---2026-12-25)
  - [Added](#added-3)
  - [Security](#security-3)

<!-- /toc -->

## [Unreleased]

## [2.0.0-alpha.4] - 2027-01-02

### Changed

- The library is called libadacrypt everywhere (was "Ada Crypto Library
  2.0", "ACL 2.0"): README, documentation, the header of every file, SBOM
  and OSCAL data, the OpenSSF answers. The names of files (`acl-check.sh`,
  the release archives `adacrypt-X.Y.Z`), the project file, the package
  `Adacrypt` and the scenario variables stay.
- The Alire crate is called `libadacrypt`, like the library, ready for
  the Alire community index: `alr with libadacrypt`. Its manifest names
  the maintainer and limits the crate to Linux, where it is tested.
- The repository is now `cforler/libadacrypt` (was
  `cforler/ada-crypto-library-2`; GitHub redirects the old name). Links,
  SBOM and OSCAL data, the OpenSSF answers and the guides use the new
  name; `acl-check.sh` checks the releases up to 2.0.0-alpha.3 against
  the name their provenance carries.

### Security

- Releases are built at SLSA Build Level 3: the build steps run in a job
  without permission to sign, and the provenance is signed by
  `.github/workflows/release-attest.yml`, which runs no code of the
  repository (docs/releases.md). Verify new releases with
  `--signer-workflow .../release-attest.yml`; `acl-check.sh` knows which
  workflow signed which release.
- The Python packages of CI and the release build (SBOM and OSCAL
  checkers) are pinned with hashes, the packages they need included
  (`tools/requirements.txt`, `pip install --require-hashes`); before, only
  the direct packages had fixed versions.

### Added

- Client projects may compile in Ada 2012: the specifications and the
  bodies of generics (what a client's compiler reads) no longer use Ada
  2022 syntax; the library itself still builds in Ada 2022. `make
  ada2012-check` (part of `make checks`) compiles them with `-gnat2012`;
  the first program of getting-started builds without a language switch.
- Text and hex conversions: `To_Bytes`, `To_String`, `To_Hex`,
  `From_Hex` and `Is_Hex` in the root package `Adacrypt` (procedures, for
  secrets and the profile `high_integrity`) and as functions in
  `Adacrypt.Text` (profile `full`). Hex runs in constant time (no table
  lookup, no branch on a digit; `make ct-check`), accepts upper and lower
  case, and gives zeros for a string that is not hex. Byte results start
  at index 0. Every test vector of the suite is now decoded with
  `From_Hex`; the examples use `Adacrypt.Text` instead of helpers of
  their own.
- `HMAC.Files` (profile `full`): HMAC tags of files of any size, read in
  pieces, for all four hash functions, with a key (`HMAC.Files.SHA256
  (Key, Path)`, `Verify_SHA256`) or a context (`Generate`, `Verify`; the
  context stays as it is). The tags are those of `openssl dgst -hmac`.
- `PBKDF2` (RFC 8018, NIST SP 800-132) with HMAC over SHA-256, SHA-384,
  SHA-512 and SHA-512/256: a context type per hash with the iteration
  count (`Initialize`), `Derive` and `Verify`. The API enforces the
  minimums of SP 800-132 (1000 iterations, salt and key of at least 16
  bytes); `OWASP_2026_SHA256` and `OWASP_2026_SHA512` are the iteration
  counts of the OWASP Password Storage Cheat Sheet. For protocols that
  prescribe PBKDF2; for new designs `Argon2` is recommended (BSI
  TR-02102-1).

- `HMAC` (FIPS 198-1, RFC 2104): HMAC-SHA-256, HMAC-SHA-384,
  HMAC-SHA-512 and HMAC-SHA-512/256, in the form of `SHA2`: for each hash
  a function (`HMAC.SHA256 (Key, Message)`), a procedure, `Verify_SHA256`
  and a context type for many messages under one key or data in pieces,
  with tag types of fixed length. Keys of any length; truncated tags of
  16 bytes or more; constant-time comparison. Tested with RFC 4231,
  Project Wycheproof and Python's `hmac`; in the self-test (RFC 4231,
  test case 2).
- `SHA2` (FIPS 180-4): SHA-256, SHA-384, SHA-512 and SHA-512/256, each
  as a function (`SHA2.SHA256 (Message)`), a procedure and a context type
  for data in pieces (`SHA2.SHA256_Context`), with digests of fixed types;
  `SHA2.Files` (profile `full`): digests of files of any size
  (`SHA2.Files.SHA256 (Path)`), as sha256sum. Tested
  against the NIST CAVP vectors (ShortMsg, LongMsg, Monte Carlo); SHA-256
  and SHA-512 are in the self-tests.

- `Adacrypt.Bytes_4`, `Bytes_8`, `Bytes_16`, `Bytes_32`, `Bytes_64`:
  byte strings of the sizes that recur across the library. The named
  subtypes and key types of the packages (`AES.Block`, `AES_GCM.Tag`,
  `AES.Key_128`, ...) are now declared from them; they stay compatible as
  before (keys remain types of their own). `make bench-build` builds the
  benchmark, also in CI.

- `Argon2` (Argon2id, RFC 9106): password hashing and key derivation
  from passwords, with a secret (pepper) and associated data, `Verify`
  of stored tags in constant time. The work memory lives in the context
  (its size a discriminant) and is erased after every call. `Argon2`
  computes the lanes one after the other; `Argon2.Parallel` (profile
  `full`) computes them in tasks, with the same contexts and tags. See
  docs/argon2.md for the speed and how to choose the parameters. Not in
  the self-tests.

- The library is compiled with `-fno-ipa-modref`: with link-time
  optimization, GCC (12, 13, 15 and 16) removed SHA-2 computations of the
  self-test (L-18). Projects that compile the sources themselves should
  add it. `make gcc-modref-check` runs a reproducer of the bug (GCC PR
  130243).

- `make stack-check` and every other target now fail when a command
  inside a pipe fails (bash with `pipefail`); before, a stack bound above
  the limit could pass (L-15).

- `BLAKE2b.Files` (profile `full`): digests and keyed tags of files of
  any size, read to their end (pipes and devices too), as `b2sum`
  prints them; `File_Verify` in constant time.

- `BLAKE2b` (RFC 7693): digests of 1 to 64 bytes, keyed (MAC) with
  `Verify` in constant time, in one piece or in pieces; part of the
  self-tests. The hash function for Argon2id, which follows.

- AES-CCM (NIST SP 800-38C, RFC 3610) in `Adacrypt.AES_CCM`: the
  authenticated encryption of Bluetooth LE, IEEE 802.15.4 (Zigbee,
  Thread), Wi-Fi (CCMP), TLS and DTLS CCM suites, IPsec and OSCORE. AES-128,
  -192 and -256; nonces of 7 to 13 bytes and tags of 4 to 16 bytes, chosen
  per call. Decryption releases the message only after the tag check and
  returns only zeros on failure (proved); a ciphertext too long for its
  nonce fails like a forgery. Tested with RFC 3610, Project Wycheproof,
  NIST ACVP and an independent implementation; in the self-test (new
  outcome `CCM_Failed`), the constant-time checks, the fault campaign,
  the stack tests, `make dudect`, fuzz target `fuzz_ccm` and `make bench`.
- `AES_CMAC.SecOC`: authenticators and Secured I-PDUs of AUTOSAR SecOC
  (profiles 1 to 3): AES-CMAC truncated to 24 to 128 bits, truncated
  freshness values, the optional length header.

## [2.0.0-alpha.3] - 2026-12-29

Third pre-release: the findings of an external source audit are fixed
(below, "Fixed"), and the interface changed in two places ("Changed").
Release 2.0.0-alpha.2 receives no more security updates.

### Security

Two vulnerabilities of 2.0.0-alpha.1 and 2.0.0-alpha.2, found by an
external source audit, are fixed; each has a GitHub security advisory.

- **Entropy source failures went unnoticed** (finding F2,
  [GHSA-r7gw-73xj-4xgm](https://github.com/cforler/libadacrypt/security/advisories/GHSA-r7gw-73xj-4xgm)):
  the health tests of `Random.Entropy` started anew with every request, so a source
  that returned the same bytes on every call passed them, and keys,
  seeds and nonces came from it without an error. Now the tests run
  continuously over all requests, every request draws 16 bytes more that
  must differ from those of the request before, and a failure stays
  until the program starts again (see "Fixed").
- **Misuse was not refused in release builds** (findings F4, F7, F8,
  [GHSA-f7cg-p7fh-x9wr](https://github.com/cforler/libadacrypt/security/advisories/GHSA-f7cg-p7fh-x9wr)):
  without assertions, the preconditions were not checked, against what
  docs/build-options.md promised. `Nonce_Counters.Next` on an
  uninitialized or used-up counter handed out zero or repeated nonces
  (with AES-GCM: nonce reuse); `AES.Encrypt_Blocks` left a partial block
  unencrypted; encryption and decryption into a buffer of a wrong length
  left bytes as they were; `Constant_Time.Equal` of arrays of different
  lengths compared only as far as the first argument went. Now every
  such call raises `Program_Error` or is refused (see "Fixed").

### Added

- `make dudect`: measured timing on the CPU that runs it, with the method
  of dudect (Welch's t-test between fixed and random secret inputs, with
  cropping) for the comparison, AES, AES-GCM (encryption and tag check),
  AES-GCM-SIV, AES-SIV, AES-CMAC and its key derivation, AES-KW
  unwrapping and CTR_DRBG. Two canaries must be seen and a control must
  not. In CI for every variant on x86-64 and ARM64.
- Comparison with BSI TR-02102-1, version 2026-01, with the deviations
  (docs/tr-02102-1.md, #79).
- OSCAL component definition for Grundschutz++: what ACL 2.0 contributes
  to 35 requirements, and what remains the application's part
  (docs/oscal.md).
- AES-KW and AES-KWP (NIST SP 800-38F, RFC 3394, RFC 5649) in
  `Adacrypt.AES.KW`: key wrap for PKCS #11, KMIP, CMS, JOSE, HSMs and
  cloud key services. Unwrapping rejects wrapped keys of impossible
  lengths like forgeries and returns only zeros on failure (proved).
  Tested with the RFC vectors, Project Wycheproof, NIST ACVP and a
  reference implementation; fuzz target `fuzz_kw`.
- The inverse AES cipher, private (`AES.Inverse`), for AES-KW only.
- `Self_Test.Known_Answers` tests AES-KW and AES-KWP; new outcome
  `KW_Failed`.
- Mutation testing of the library: calls and assignments deleted,
  conditions negated, operators and shifts swapped, masks changed, and
  the test suite must notice; reviewed survivors and a backlog that may
  only shrink
  (docs/mutation.md, weekly and on every pull request). It found two gaps
  in the tests (#85).
- Documentation checked against the code (`tools/check_docs.py`): the
  tables of exceptions, coverage exemptions, units and test vectors,
  scenario variables, paths and links, and how every precondition is
  refused without assertions (docs/consistency.md).
- Package diagram generated from `src/` (docs/architecture/packages.pdf),
  checked in CI.

### Changed

- **Interface:** seeding from the platform source moved from
  `Random.Entropy` to the new package `Random.Seeding`: write
  `Random.Seeding.Initialize (R)` and `Random.Seeding.Initialize (Ctx,
  Key)` instead of `Random.Entropy.Initialize`. `Random.Entropy` is now
  the source alone (`Get_Random`) and depends on none of the packages it
  seeds.
- **Interface:** the renaming `Adacrypt.AES_SIV` is gone; AES-SIV is
  `Adacrypt.AES_CMAC.SIV` (one name, as AES key wrap is `AES.KW`).
- The private package `Nonces` is now `Random_Nonces`, beside the public
  `Nonce_Counters`.
- Counter mode is implemented once, in the private package `AES_CTR`,
  for AES-GCM, AES-GCM-SIV, AES-SIV, CTR_DRBG and fast key erasure
  (before: five copies with their own counter formats). No change of
  interface or output; the static worst-case stack bound on Cortex-M
  drops from 11 080 to 11 008 bytes.

### Fixed

- A fault detected by `ADACRYPT_FAULT=detect` stops an operation with an
  exception in the middle, past the clearing at its end: its stack frames
  kept round keys, GHASH and CMAC states and derived keys (external
  source audit, finding F6). The stop now clears the stack below the
  check before it raises (the static stack bound on Cortex-M grows from
  11 008 to 11 672 bytes). **A program that handles this `Program_Error`
  must call `Adacrypt.Memory.Scrub_Stack` first in its handler**: only
  there can the frames above the check and the copies the unwinder makes
  be cleared, also with `ADACRYPT_STRUB=all`. A test checks every
  injection point of nine operations.
- The health tests of `Random.Entropy` run continuously over all
  requests (SP 800-90B), and each request draws 16 bytes more, never
  handed out, that must differ from those of the request before: a
  source that gave the same bytes on every call passed the tests before
  (external source audit, finding F2). A failure now stays until the
  program starts again. `Get_Random` and `Random.Seeding` keep one state
  for the program: calls from several tasks must not overlap. Their
  SPARK contracts name `Entropy.Source` as `In_Out`.
- With fault detection (`ADACRYPT_FAULT=detect`, the default of
  `high_integrity`), `Wipe` of a key schedule, of `CTR_DRBG`, of the
  fast-key-erasure generators and of a nonce counter checks that it
  cleared the object and stops on a fault: a skipped store could leave a
  generator seeded with a zero key or a counter that hands out used
  nonces (external source audit, finding F5).
- `AES_GCM.Files.File_Decrypt` cleared the tag it computed only on
  success: after a failed authentication it stayed in memory, where it
  would let someone who can read that memory repair the forged file. Now
  cleared on every exit, and the stack is scrubbed on every failure
  (external source audit, finding F3).
- Calls that break a precondition are now refused also in builds
  without assertions (`release`), as docs/build-options.md promised:
  `Nonce_Counters.Next` (uninitialized or used-up counter: zero or
  repeated nonces), `CTR_DRBG.Generate` (requests over 2^19 bits),
  `AES_CMAC.KDF` (output over 2^29 - 1 bytes), encryption and decryption
  into output buffers of a wrong length (AES-GCM, explicit nonce,
  AES-GCM-SIV, AES-SIV: bytes were left as they were),
  `AES.Encrypt_Blocks` with a partial block (left unencrypted) and
  `Constant_Time.Equal` of arrays of different lengths. They raise
  `Program_Error` or return a refusal; `tools/preconditions.txt` lists
  how for every public subprogram (external source audit, F4, F7, F8).
- Documentation: the table of exceptions the core raises
  (docs/high-integrity.md) lacked most of them, among them the reachable
  `Program_Error` of AES-GCM on a context copied by fork and of fault
  detection; it is now complete and checked against the code in CI, as
  are the coverage exemptions, the units of the README and the test
  vectors (docs/consistency.md).

## [2.0.0-alpha.2] - 2026-12-25

Second pre-release: no change of the interface; what changed is around
the code. Release 2.0.0-alpha.1 receives no more security updates.

### Security

- Coordinated vulnerability disclosure in SECURITY.md: acknowledgement
  within 30 days, disclosure at the latest 90 days after a report; every
  fixed vulnerability gets a GitHub security advisory.

### Fixed

- GNAT 14 (14.1, 14.2) crashed compiling the library in dev builds, and
  the tests did not build with it, although GNAT 14 is the stated minimum;
  now worked around, and CI tests with GNAT 14.1 (#68).

### Added

- Coverage-guided fuzzing with AFL++ of AES-GCM, AES-GCM-SIV, AES-SIV,
  AES-CMAC, the file format and the persistent counter, in CI and weekly
  (docs/fuzzing.md, #70).
- `acl-check.sh`: checks a release (checksums, SBOM, provenance, signed
  tag, reproduction) in one go, without a GitHub account (#67).
- Releases carry their signed build provenance as a file
  (`adacrypt-X.Y.Z.intoto.jsonl`) (#69).
- OpenSSF Best Practices badge (passing), OSPS Baseline levels 1 and 2,
  OpenSSF Scorecard; the answers with their evidence in
  `.bestpractices.json`, checked in CI (docs/openssf.md). GOVERNANCE.md,
  DCO check of every pull request.
- Dependency review and CodeQL on every pull request; policy for findings
  of automated analysis (docs/analysis-policy.md); attack surface in
  docs/design.md; secrets policy in GOVERNANCE.md.

## [2.0.0-alpha.1] - 2026-12-25

The first pre-release. Not audited; the API will change.

### Added

- AES-128/192/256, bitsliced and constant-time; variants `portable`, `32`,
  `64` and `aesni` (docs/choosing-a-variant.md).
- AES-GCM with nonces chosen by the library (counter, random, or stored
  counter that survives restarts), explicit-nonce interface, file
  encryption of any size (segmented, STREAM).
- AES-GCM-SIV (RFC 8452) and AES-SIV (RFC 5297), resistant to nonce
  misuse.
- AES-CMAC (messages, streams, files; truncated tags only by name) and the
  KDF of NIST SP 800-108r1 in counter mode, with and without K(0).
- Random numbers: `Random.Entropy` (getrandom with SP 800-90B health
  tests), CTR_DRBG (SP 800-90A), fast-key-erasure generators.
- Self-tests of every primitive (`Self_Test.Run`).

### Security

- Constant time checked in the compiled code (Valgrind; QEMU for
  Cortex-M) for every variant and optimization level.
- SPARK proofs: absence of runtime errors and functional contracts.
- Secrets wiped, and the stack and registers cleared after every public
  operation; optional stack scrubbing by the compiler (`ADACRYPT_STRUB`).
- Fork detection for generators and encryption contexts.
- Detection of fault injection (`ADACRYPT_FAULT=detect`), default in the
  profile `high_integrity`; hardened tag comparison everywhere.
- Hardened build (stack canaries, stack-clash protection, CET, PAC/BTI).
- Release process: signed tags, reproducible archive, SBOM after BSI
  TR-03183-2, checksums, signed build provenance.

[Unreleased]: https://github.com/cforler/libadacrypt/compare/v2.0.0-alpha.4...HEAD
[2.0.0-alpha.4]: https://github.com/cforler/libadacrypt/compare/v2.0.0-alpha.3...v2.0.0-alpha.4
[2.0.0-alpha.3]: https://github.com/cforler/libadacrypt/compare/v2.0.0-alpha.2...v2.0.0-alpha.3
[2.0.0-alpha.2]: https://github.com/cforler/libadacrypt/compare/v2.0.0-alpha.1...v2.0.0-alpha.2
[2.0.0-alpha.1]: https://github.com/cforler/libadacrypt/releases/tag/v2.0.0-alpha.1
