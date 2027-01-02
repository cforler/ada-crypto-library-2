# Security checklist

Ways a cryptographic library can fail, beyond a wrong algorithm, and
how libadacrypt guards against each. Every change is reviewed against this
list (see [CONTRIBUTING](../CONTRIBUTING.md#requirements-for-a-change)),
and the list grows with every new kind of mistake we find.

It is also meant for anyone writing such a library: most items apply to
any language. The [findings](#findings) at the end show that the list is
not theoretical: each of them was in this code base, and each was caught
by one of the checks below.

**How to use it in a pull request:** go through the sections that the
change touches and name the items in the pull request description,
with how each was checked ("C3: ct-check clean on all variants",
"Z2: Test_Wipe_Stack covers the new context"). An item no automated
check covers needs a reviewer's eye; those are marked **review**.

Legend, column "Guard":
**auto** checked by `make` targets in CI;
**proof** proved by SPARK;
**design** made impossible or unlikely by the API;
**review** needs a person.

<!-- toc -->
**Contents**

- [C: Constant time](#c-constant-time)
- [Z: Secrets in memory](#z-secrets-in-memory)
- [M: Misuse of the API](#m-misuse-of-the-api)
- [R: Randomness](#r-randomness)
- [A: Arithmetic and bounds](#a-arithmetic-and-bounds)
- [F: Formats and files](#f-formats-and-files)
- [B: Build, platform, variants](#b-build-platform-variants)
- [P: Physical attacks](#p-physical-attacks)
- [T: Tests that can fail](#t-tests-that-can-fail)
- [Findings](#findings)

<!-- /toc -->

## C: Constant time

Timing that depends on secrets (keys, messages, generator states,
tags under verification) can reveal them, also over a network.

| ID | Question | Guard |
|----|----------|-------|
| C1 | No branch depends on a secret (`if`, `case`, loop bounds, short-circuit `and then`/`or else`, early `return`/`exit`). | auto: `make ct-check` (x86-64), `make ct-arm` (Cortex-M) |
| C2 | No memory address depends on a secret: no table lookups (S-boxes!), no secret array indices. | auto: `make ct-check` (x86-64), `make ct-arm` (Cortex-M) |
| C3 | The compiler did not add branches: validity checks (`-gnatVa`) branch on `Boolean` parameters and results, range checks on secret values (every narrowing conversion: write `Byte'Mod (X)`, never `Byte (X and 16#FF#)`), short circuits (`and then`) with a secret operand. Use byte masks (`Constant_Time.Equal_Mask`, `Apply_Mask`) in the data path. | auto: `make ct-check`, `make opt-check`; `tools/check_docs.py` (narrowing: no `Byte (X and 16#FF#)` in `src/`) |
| C4 | No instruction whose time depends on its operands: division and `mod` on secrets, multiplication on CPUs without constant-time multipliers (Cortex-M3, some older x86), floating point. | review; variants document their CPUs; auto on Cortex-M: `make ct-arm` (division; long multiplication reported for Cortex-M3); measured on the CPUs of CI (x86-64, ARM64): `make dudect` |
| C5 | Comparisons of secrets (tags, MACs, keys) take the same time wherever they differ: never `=` on arrays. | design (`Verify`, `Constant_Time.Equal`); review |
| C6 | Only lengths, nonces, ciphertexts and the final yes/no of a check are public. Anything else that ends up in a branch or index is a secret. | review |
| C7 | The checks still hold at other optimization levels and with link-time optimization. | auto: `make opt-check` (`-O0`, `-O1`, `-O3`, `-flto`) |

Not covered: speculative execution (Spectre). Physical attacks are in
section P. Say so in the documentation, not nothing.

## Z: Secrets in memory

A secret that outlives its use can leak through a later memory bug, a
core dump, swap or a debugger.

| ID | Question | Guard |
|----|----------|-------|
| Z1 | Every type that holds a secret has a `Wipe` (mode `out`), and `Wipe` clears every field, also fields added later. | auto: `Test_Wipe`; `tools/check_docs.py` fails for a type with a `Wipe` that it does not check |
| Z2 | The zeros survive optimization: every `Wipe` ends with `pragma Inspection_Point`. Without it, dead-store elimination removes the erasure (shown with `-flto`). | auto: `Test_Wipe_Stack`, at every level and with `-flto` (`make opt-check`) |
| Z3 | No copy of a secret is left in the library's own stack frames: local variables holding key material are cleared before return, or better, the work is done in a worker that is never inlined and the public operation calls `Memory.Scrub_Stack` after it (the compiler may keep copies of a local in spill slots that clearing the variable does not reach, #120); no function returns a secret by value into a temporary (use an `out` parameter; this includes `Unchecked_Conversion` instances); no by-copy parameters of secret arrays. | auto: `Test_Wipe_Stack` (stored form only), also at `-O0`; review |
| Z4 | Secrets in other forms (key words, bitsliced planes, cipher intermediates) are cleared too: every public operation that handles secrets ends with `Memory.Scrub_Stack`, and is covered by `Test_Stack_Scrub`, which recognizes every form by comparing the stack after runs with two keys. | auto: `Test_Stack_Scrub`, at every level and on ARM64 |
| Z5 | Registers and spilled temporaries are cleared: `Memory.Scrub_Stack` clears the call-used registers on return (`zero_call_used_regs`); `ADACRYPT_STRUB=all` makes the compiler clear every frame and register of the library. | auto: `Test_Stack_Scrub` (registers saved by later calls); `STRUB=all` in CI |
| Z6 | No secret on the secondary stack or the heap (functions returning unconstrained arrays, string concatenation, allocators). | auto: `make high-integrity` (`No_Secondary_Stack`, `No_Allocators` in the core); review for `src/full` |
| Z7 | Exceptions do not carry secrets in their message, and an exception does not skip a `Wipe` that must happen: every handler that re-raises clears the secret locals of its frame (states, buffers). After an exception of fault detection, nothing is left once the handler has called `Memory.Scrub_Stack` (documented as the handler's duty). | auto: `Test_Stack_Scrub` after a fault at every injection point (`make fault-check`); review |
| Z8 | Output buffers of failed operations hold no partial result: zeros on failure (decryption, generators). | proof (postconditions) |
| Z9 | Copies the operating system makes are kept out: swap, core dumps, hibernation (`mlock`, `MADV_DONTDUMP` for memory holding keys). | open: documented as not covered |

## M: Misuse of the API

Most real-world breaks of sound algorithms are misuse. Principle 2:
hard to misuse.

| ID | Question | Guard |
|----|----------|-------|
| M1 | A nonce never repeats under one key: the context chooses it; only `Explicit_Nonce` lets the caller, documented as such. | design |
| M2 | Counters do not start again after a restart with the same key: documented; `Nonce_Counters.Persistent` for long-lived keys, crash-safe (two slots, a torn write falls back to the other), and an empty store starts a counter only with `New_Key`. The contract on the application's storage (durable before success) is documented. | design; tests with a simulated flash memory; review of docs |
| M3 | Every limit is enforced, not just documented: random nonces per key (2^32), counter exhaustion, DRBG reseed interval, maximum message length. | proof; tests at the limit |
| M4 | Misuse is stopped also with assertions disabled (release): preconditions are not checked there, so the body repeats every check whose violation would weaken security (nonce reuse, tag length, uninitialized context) and raises or fails. | auto: tests in `release` mode; review |
| M5 | Truncated tags have a minimum length, and a tag of a wrong length (also empty) is never valid. | auto: misuse tests |
| M6 | Unverified data is never released: decryption returns the message only after the tag is checked; files are written under a temporary name and renamed only after every segment is verified. | proof; design |
| M7 | Keys of the wrong size are rejected by the compiler (distinct key types); a key cannot be copied by accident (limited types for schedules and contexts). | design |
| M8 | The common case is safe by default: a default that is insecure (short tag, explicit nonce, no entropy) needs an explicit choice. | review |
| M9 | Results the caller must check (`Success`, `Valid`, `Result`) cannot be ignored silently where that matters: in SPARK, unused `out` values are reported; documentation shows the check. | review |
| M10 | A repeated nonce does not break confidentiality and authenticity (nonce-misuse resistance, AES-GCM-SIV, AES-SIV), for systems where counters can go wrong (restarts, restored states); and one mode needs no polynomial MAC (AES-SIV: CMAC only). | auto: `AES_GCM_SIV` (RFC 8452), `AES_CMAC.SIV` (RFC 5297); `Test_AES_GCM_SIV`, `Test_AES_SIV` (Wycheproof with the RFC vectors, independent implementation, repeated nonce) |

## R: Randomness

| ID | Question | Guard |
|----|----------|-------|
| R1 | Failure of the entropy source is reported (`Success` or `Random_Error`), never replaced by weaker randomness; output on failure is zeros. | proof; tests (no entropy build) |
| R2 | Generators are seeded from a real entropy source with enough bytes (32), and their state is never stored or restored. | design; review of docs |
| R3 | A copied process (`fork`) repeats neither generator output nor nonces: every object with state records the process generation (`Adacrypt.Fork`) and refuses in a copy. Copies of a virtual machine (snapshots) are not detected; `Random.Entropy` keeps no state and is safe from them (documented). | auto: `Test_Fork` (forks for real); snapshots: open, documented |
| R4 | Backtracking resistance: old output cannot be computed from the current state (fast key erasure, key update after every CTR_DRBG request). | design; tests |
| R5 | No modulo bias when random bytes are mapped to a range. | review |
| R6 | An entropy source that delivers bad data, rather than failing outright, is detected: health tests on its output (SP 800-90B repetition count and adaptive proportion tests), above all for hardware sources on embedded targets. Constant time; only the result is public. | auto: `Test_Self_Test` (cutoffs, reference implementation on weak sources), `make ct-check` |

## A: Arithmetic and bounds

| ID | Question | Guard |
|----|----------|-------|
| A1 | No overflow, out-of-range index or division by zero. | proof (absence of runtime errors) |
| A2 | Wrap-around that is intended is explicit (modular types, masks), and values that must stay within a width are masked (for example a byte kept in a 32-bit word). | auto: test vectors; review |
| A3 | Length calculations (message + overhead, segment counts, block counts) cannot wrap, also near `Natural'Last`. | proof; tests at the limit |
| A4 | In-place and overlapping parameters (`Encrypt_Block (X, X)`) are either supported or excluded: SPARK reports aliasing. | proof |
| A5 | Buffer handling of incremental APIs: empty pieces, pieces of every length, the last block (CMAC holds it back), calls in the wrong order. | auto: incremental tests 0 .. 70 bytes × piece sizes 1 .. 20; misuse tests |
| A6 | Stack use is bounded and known: no recursion, no indirect calls, no frame of variable size, and the worst case of every public operation on Cortex-M is computed from the compiler's call graph, stays below a limit and is documented, so integrators can size task stacks (a stack overflow on a light runtime goes unnoticed). | auto: `make stack-check` |
| A7 | Every exception the core can raise is documented, with whether a correct caller can reach it (integrators design the safe state around it), and the documentation is checked against every `raise` in the code; so are the coverage exemptions. | auto: `tools/check_docs.py` (docs/consistency.md) |

## F: Formats and files

| ID | Question | Guard |
|----|----------|-------|
| F1 | Everything that is interpreted is authenticated: headers, segment numbers, the "last segment" flag, versions. | design; review |
| F2 | Truncation, reordering, duplication and splicing of segments from other files are detected. | auto: file tests |
| F3 | Errors do not reveal more than intended: distinguishing "invalid format" from "authentication failed" is fine only for data that is public anyway (the header); no message-dependent error detail. | review |
| F4 | Time of check to time of use: a file is not verified and then used from disk again; partial output is never left under the final name. | design (temporary file + rename); documented for users |
| F5 | Domain separation: one key for one purpose; different uses of one primitive cannot be confused (associated data includes the context). Separate keys are derived from one master key with `AES_CMAC.KDF` (SP 800-108r1, counter mode; Label and Context part of the derivation, output length too). | design; review; auto: `Test_KDF_CMAC` (NIST ACVP, independent implementation) |
| F6 | A ciphertext can be decrypted under one key only (key commitment): AES-GCM is not committing, which allows partitioning-oracle attacks where the key is one of many (passwords). | open: documented as a limitation of AES-GCM |
| F7 | Temporary and output files cannot be taken over: the temporary file is created new (`O_CREAT \| O_EXCL`, no symbolic link followed), with mode 0600 whatever the umask, under a name that cannot be guessed; an output that is a symbolic link is replaced, not written through. | auto: tests (directory at the former predictable name, 0600 under umask 000, symbolic link as output) |

## B: Build, platform, variants

| ID | Question | Guard |
|----|----------|-------|
| B1 | Every variant is built, tested, coverage-checked and constant-time checked; variants that are not proved (`aesni`) say so. | auto: CI matrix |
| B2 | Code that assumes a byte order, word size or CPU feature states it, and fails safely elsewhere (`aesni` assumes little-endian x86-64 and stops with an illegal instruction on CPUs without AES-NI). | review |
| B3 | The light runtime and the high-integrity profile still build: no new dependency on the full runtime in the core. | auto: `make embedded`, `make high-integrity` |
| B4 | `release` builds (assertions off) are tested as much as `dev` builds. | auto |
| B5 | No C dependencies; new dependencies, tools and CI actions are justified. CI actions of other repositories are pinned to full commit hashes, with the version in a comment (`uses: owner/repo@<sha> # v1.2.3`): a tag or branch can be moved to other code, which would then run in CI and could report false results. Dependabot updates the hashes. The tools are fixed too (Alire, GNAT, gprbuild, GNATprove, GNATcoverage, the runner image): a new compiler can change constant time, stack use or hardening of the binary, so it comes as a reviewed change; the library states the oldest GNAT it needs (`alire.toml`), and CI tests with that GNAT too, since a promise nobody tests does not hold. | auto: CI step "Actions pinned to commit hashes", job "Oldest supported GNAT"; review of new dependencies |
| B6 | The compiled library is hardened against attacks on the program that uses it: stack canaries, stack-clash probes, control-flow integrity (x86-64: CET, `-fcf-protection=full`; ARM64: PAC/BTI, `-mbranch-protection=standard`). Every object carries the control-flow marks (a program is protected only if all its objects are). | auto: `make hardening-check` on x86-64 and ARM64 |
| B7 | Wrong results from damaged code or faulty hardware are detected before keys are used: known-answer self-tests of every primitive at start (`Self_Test.Run`, called by the application). | auto: `Test_Self_Test`; review: each expected value changed in turn must make it fail |
| B8 | A build without any settings is the one users should get: `release` (optimized, warnings do not stop the build); the library's own builds (Makefile, CI) use `dev`, where warnings are errors. Settings chosen by the build machine (Alire's `ADACRYPT_HARDENING`) say how to set them when cross-compiling. | review |
| B9 | The profile `high_integrity` switches on every protective build option by default; each can be switched off on its own, and docs/build-options.md states how and what each costs (time, stack, code, measured with `tools/measure_options.sh`). A new protective option gets its row there and its default in `high_integrity`. | auto: `make high-integrity` (checks the `-strub` library); review: build-options.md |
| B10 | Releases can be checked by their users: made from a signed, annotated tag on `main` only, with a section in CHANGELOG.md as release notes, created by `make release-tag` with the name taken from `alire.toml`; a reproducible source archive without executable files; an SBOM after BSI TR-03183-2 (CycloneDX 1.6); checksums; build provenance attested by GitHub at SLSA Build Level 3 (signed in a job of its own that runs no build step, `release-attest.yml`; the job that builds may not sign, the job that publishes checks the provenance first); releases never deleted or replaced. Which versions receive security updates is stated (SECURITY.md). | auto: `make release-check` in CI (SBOM schema and fields, damaged copies rejected, archive equals the tag, refusals of `release_tag.sh`), checks of the release workflow, `tools/test_acl_check.sh` in CI (`acl-check.sh` passes the release, rejects a damaged archive); docs/releases.md |
| B11 | The security practices of the repository are rated by OpenSSF Scorecard (weekly, on every push to `main`, on changes of the branch rules); a lower score is looked at, and checks Scorecard cannot see (Ada fuzzing and proofs, one maintainer) are explained in docs/openssf.md. The answers of the Best Practices badge live in `.bestpractices.json`, each with linked evidence, checked in CI. | auto: workflow `scorecard.yml`, step "OpenSSF answers checked"; review of the results |
| B12 | Findings of automated analysis block the change that brings them: dependency review (known vulnerabilities, malware) and CodeQL (workflows, Python tools) besides GNATprove and the compiler; thresholds and exceptions in docs/analysis-policy.md. | auto: CI jobs "Dependency review", "CodeQL" |

## P: Physical attacks

On embedded devices an attacker may hold the device: measure its power
consumption or electromagnetic emanation, or inject faults (voltage or
clock glitches, laser) to skip an instruction.

| ID | Question | Guard |
|----|----------|-------|
| P1 | A single skipped or flipped instruction cannot turn a failed check into a pass (tag verification, length checks), and a faulty computation releases no faulty output: redundant checks, results encoded with distance (not one bit), checks repeated before release. | auto: `ADACRYPT_FAULT=detect` (default in `high_integrity`), `make fault-check` (simulated faults at every injection point, CI); tag comparisons hardened in every configuration; open: tests on target hardware (real glitches) |
| P2 | Power and electromagnetic analysis (DPA, CPA): masking of the cipher. | out of scope: depends on the hardware; documented |

## T: Tests that can fail

A check that cannot fail proves nothing.

| ID | Question | Guard |
|----|----------|-------|
| T1 | Every new primitive has test vectors from its standard and from Project Wycheproof (edge cases: empty input, all key sizes, wrong tags). | review |
| T2 | Checks that scan for a problem have a canary that must be found first (ct-check, stack test). | design |
| T3 | New tests are shown to fail on a deliberately broken implementation (mutation) before they are trusted; every survivor of the mutation run is killed by a test or reviewed with a reason. | review; auto: workflow "Mutation testing (weekly)" (docs/mutation.md) |
| T4 | No uncovered statement, decision or MC/DC condition outside justified exemptions. | auto: `make coverage` |
| T5 | Every check in CI blocks a merge when it fails: the job the branch ruleset requires collects the result of every other job, and CI itself fails if a job is missing from it. | auto: CI step "Every job is collected by the required job" |
| T6 | Code that takes input from outside (ciphertexts, tags, file formats, stored state) has a fuzz target with checks beyond "does not crash" (round trips, agreement of interfaces, rejection of every flipped bit), seeded from the test vectors; the fuzzer has a canary it must find first. | auto: CI job "Fuzzing (AFL++)", one minute per target per change, 30 minutes weekly |

## Findings

Every problem of this kind found in libadacrypt, with the item it falls
under and the check that caught it. Add new findings here, and a new
item above if none fits.

| Item | Finding | Caught by | Fixed in |
|------|---------|-----------|----------|
| A2 | The 32-bit key expansion let the round constant grow beyond a byte; AES-128 gave wrong round keys. | FIPS 197 test vectors | before merge (#26) |
| C3 | GNAT's validity checks (`-gnatVa`) compiled the `Boolean` parameter of the tag comparison into a branch: the result of a comparison of secrets decided control flow inside the library. | `make ct-check` (Valgrind) | #28 (`Equal_Mask`, `Apply_Mask`) |
| C1 | CMAC subkey derivation (SP 800-38B) is usually written with `if MSB = 1 then xor R`: a branch on a key-dependent bit. | review, before writing it | #32 (mask) |
| M4, M5 | `Verify_Truncated` with an empty tag returned `True` when preconditions were not checked (release): a forger needed no tag at all. | review of the release behavior; misuse tests added | #34 |
| Z3 | Key expansion left the last round key on the stack, in the temporary for a function result (`Broadcast`; in `aesni` an unchecked conversion). For AES-128 the last round key reveals the key. | `Test_Wipe_Stack` | #37 |
| Z2 | `pragma Inspection_Point` is required: with `-flto` and without it, GCC removes the erasure of an AES-CMAC context. | `Test_Wipe_Stack` with `-flto` | #37 (confirmed, guarded) |
| T2 | The stack test itself first passed for the wrong reasons: the frame under test lay outside the scanned area, a tail call released the padding, and the test's own registers carried secrets onto the stack. | the canaries | #37 |
| C3 | At `-O0`, GNAT kept the range checks of narrowing conversions (`Byte (X and 16#FF#)`) in AES, GHASH, CTR_DRBG and the tag comparison: branches on secrets. At `-O1`, the `Boolean` result of the internal tag check was tested with a branch (validity checks); at `-O0`, so was the `and then` in `Verify_Truncated`. | `make opt-check` (ct-check at `-O0`, `-O1`) | #39 (`'Mod`, byte mask) |
| Z3 | At `-O0`, the `aesni` cipher left round keys on the stack: each was converted into a vector by an `Unchecked_Conversion` function, and the `xor` went through halves. | `make opt-check` (stack test at `-O0`) | #39 (overlay, `pxor` intrinsic) |
| M4 | `CTR_DRBG.Initialize` and `Reseed` checked the length of the entropy only in their preconditions: in release builds, a generator seeded with no entropy at all was initialized and gave predictable output. | audit against this checklist | #41 |
| Z7 | `AES_GCM.Files` left the GHASH state (with the hash key H, which allows forging tags) on the stack when an I/O error ended encryption or decryption; `AES_CMAC.Files` likewise the chaining value and buffer. | audit against this checklist | #41 |
| Z2 | `AES_CMAC` cleared the state of a message by assignment only; callers keep it in a local that is not read again, so the clearing could be removed when inlined. | audit against this checklist | #41 |
| R3 | The checklist said that copied generators (`fork`, snapshots) were documented as a limitation; they were not. | audit against this checklist | #41 |
| Z4, Z5 | Every operation left 50 to 290 bytes on the stack that depend on the key, in forms the stored-form scan cannot recognize: intermediate values, key words, registers saved by later calls. | `Test_Stack_Scrub` (differential) | #42 (`Memory.Scrub_Stack`, optional `ADACRYPT_STRUB=all`) |
| Z7 | `AES_CMAC.Files.File_Verify` left the expected tag of the file (a valid tag for possibly forged content) on the stack. | review while adding scrubbing | #42 |
| T2 | `Test_Stack_Scrub` first reported differences that came from the test itself: return addresses of two call sites, a loop counter and pointers in callee-saved registers (on ARM64), and differing public results. Now both runs differ in the key only. | CI on ARM64 (failures that x86-64 did not show) | #42 |
| B5 | CI actions were referenced by movable tags and, for `alire-project/setup-alire@v6`, by a branch, which follows every new commit. | review (question about B5) | #44 |
| R3, M1 | After `fork`, not only generators but also AES-GCM encryption contexts (counter and random nonces) were copied: parent and child would have encrypted with the same nonces under the same key. Now refused in the child. | question about R3 | #47 |
| B6 | The library was compiled without the hardening distributions apply (stack canaries, stack-clash probes, CET or PAC/BTI); programs using it could not enable control-flow integrity fully. | comparison with BoringSSL and similar libraries | #48 |
| R6 | `Random.Entropy` passed on whatever the platform source delivered: a stuck or degraded source (above all a hardware generator) went unnoticed and produced predictable keys. | comparison with BoringSSL and similar libraries | #49 |
| B7 | Nothing checked at start that the primitives compute correctly: damaged code or a faulty AES unit would have produced wrong keys or accepted forged tags unnoticed. | comparison with BoringSSL and similar libraries | #49 |
| B8 | `dev` was the default: users who built the library without settings got warnings as errors (a newer GNAT could break their build) and `-O1`. | external review | #51 |
| B6 | Alire chooses `ADACRYPT_HARDENING` by the building machine; cross-compiling for Linux on another architecture needs it set explicitly (otherwise the compiler stops). Documented. | external review | #51 |
| M10 | Only AES-GCM was available: one repeated nonce (a counter after a restart, a restored state) broke confidentiality and authenticity. | comparison with BoringSSL and similar libraries | #52 |
| F5 | No key derivation: applications that needed several keys either reused one key for several purposes or wrote their own derivation. | comparison with BoringSSL and similar libraries | #50 |
| P1 | No measures against fault injection: one faulty AES block reveals the key (DFA), one skipped comparison accepts a forged tag, a skipped increment repeats a nonce. | comparison with BoringSSL and similar libraries | #54 |
| P1 | Found by the fault campaign: a fault that stopped a decryption left the decryption of a forged ciphertext in `Message`; a stopped `Encrypt_Blocks` cleared only the faulty piece. | `make fault-check` | #54 |
| M2 | `Nonce_Counters.Persistent` kept one state: a write torn by a power loss made the device unusable, and an erased or replaced store looked like a first start, so the counter started again at `Initial` and repeated nonces. The example wrote without fsync. Now two slots with sequence numbers, `New_Key`/`No_State`, the storage contract documented, the example writes durably. | audit | #55 |
| A6 | `ADACRYPT_STACK_SCRUB=on`, the default in `high_integrity` and so on light runtimes, needs 8 KiB below the caller; with small task stacks it could overflow unnoticed, and the docs gave only an estimate measured on x86-64. Now a static worst case per operation on Cortex-M, checked in CI and documented. | audit | #56 |
| A6 | The docs claimed that no local object depends on the size of a parameter; two did (`AES.Expand_Key_Checked`: the key copy; `Nonce_Counters.Next`: the old value). Now fixed-size buffers. | `make stack-check` | #56 |
| T5 | The high-integrity profile, coverage and (inside the required job) the light runtime were not collected by the required job: a failure there did not block a merge. The CI comment named coverage as required, which it was not. | audit | #57 |
| M1 | The examples showed `Fixed` nonces first: a second context with the same key and fixed field (another sender, a restart) repeats every nonce, and random nonces needed a seed from the caller. Now the default is `Random.Seeding.Initialize (Ctx, Key)` (one line, seed from the platform's source), and the hazard of `Fixed` is stated where it is offered. | audit | #58 |
| F7 | The file interfaces wrote to `Output & ".part"` with `Create`: a predictable name, truncating an existing file and following a symbolic link planted there (another user of the directory could redirect or read the decrypted plaintext), permissions from the umask (often world-readable), and two operations on the same output collided. Now `mkstemps`: new file, 0600, random name. | audit | #59 |
| B5 | No oldest GNAT was stated (the library needs GNAT 14: `Exceptional_Cases`, `Always_Terminates`, `-fstrub`, none of which GNAT 13 knows), and CI took whatever versions of the tools and runner were newest, so a new compiler could change the binary unreviewed. Now `gnat = ">=14"` and every tool version fixed in CI. | audit | #60 |
| C1 | The constant-time check ran only on x86-64 (Valgrind); the binary for microcontrollers, a main target of the profile `high_integrity`, was not checked. Now `make ct-arm`: two runs per operation with different secrets in QEMU (Cortex-M3), same instructions, addresses and division operands required. Found nothing in the library; a mutation (a branch on a secret bit in GHASH) is reported. | audit | #61 |
| F5 | The KDF offered no protection against key control (a party who knows the master key and chooses the Context steers the output of CMAC). Now `Derive_With_K0`, the mitigation of SP 800-108r1-upd1, 4.1, with vectors from an independent computation. | audit | #62 |
| B7 | `Self_Test.Known_Answers` had no known-answer test of the KDF. Now `KDF_Failed`. | audit | #62 |
| M3 | The limit of 2**32 random nonces is per key (SP 800-38D 8.3), but the context counts only its own; the documentation said "per key" as if the library enforced it. Now stated where it applies. | audit | #62 |
| M10 | Every misuse-resistant mode relied on a polynomial MAC (POLYVAL); with AES-GCM, GHASH's key H leaks after one repeated nonce and allows forgeries. Now AES-SIV (RFC 5297): CMAC and counter mode only, nonce-based and deterministic (key wrapping). | review (maintainer) | #63 |
| B10 | There was no release at all, so users could not check what they use: no tag, no checksums, no SBOM, no provenance, and no statement which versions receive security updates (Grundschutz++ "Entwicklung": SBOM, period for updates, integrity check, documented approval). Now a release workflow, docs/releases.md and a support policy. | review against Grundschutz++ | #64 |
| B10 | The first release tag was typed by hand and pushed before the version in `alire.toml` was set; the workflow refused it (nothing published). Now `make release-tag` derives the tag from `alire.toml` and makes the workflow's checks before tagging (docs/lessons-learned.md L-1). | release workflow | #66 |
| B5 | `gnat = ">=14"` was stated but never tested: GNAT 14 (14.1 and 14.2) crashed compiling the library in dev builds (postcondition of `Fault.Inject` with `-gnata -gnatVa`), and the tests did not build (new warnings). Found while building the fuzz targets with Ubuntu's GNAT 14. Now worked around, and CI tests with GNAT 14.1 (docs/lessons-learned.md L-3). | fuzzing setup | #68 |
| T2 | The first fuzz targets could never report a crash: the GNAT runtime catches `SIGABRT` and ends the program with exit status 1, which AFL++ does not count. `Fuzz_Support.Crash` now restores the default action first. | the fuzzing canary | before merge (#70) |
| C1 | In AES-KWP unwrapping, the run-time checks of `Length := Key_Data'Length - Pad` (overflow, range) branched on the secret padding length and the check result before the result was known. Now multiplied by the mask, with the checks GNATprove proves suppressed. | `make ct-check` (Valgrind) | before merge (#83) |
| C2 | With `-flto` the compiler folded the secret length (MLI) of AES-KWP into the address of the padding bytes it read. Now the last semiblock is copied first. | `make ct-check OPT=lto` | before merge (#83) |
| Z8 | AES-KW wrapping and unwrapping cleared their output only at the end; with `ADACRYPT_FAULT=detect` a detected fault stopped them halfway, with partly wrapped key data or partly unwrapped (unverified) data in the caller's buffer. Now the block functions report a fault as a mask (`Encrypt_Block_Masked`, `Inverse.Decrypt_Block`), the output is cleared, then the operation stops. | `make fault-check` ("detected, but output released") | before merge (#83) |
| Z3 | AES-KWP unwrapping left a compiler temporary of the (secret) length field in its frame, which `Scrub_Stack` does not clear; AES-KW wrapping left its last check value. Now the checks run in a procedure of their own (`KWP_Check`, never inlined), and the values are cleared. | `Test_Stack_Scrub` (dev build) | before merge (#83) |
| T3 | The fault campaign counted a detected fault that only turned into a rejection (output cleared, unwrap failed, no stop) as contained: deleting the stop after a detected fault in AES-KW (`Stop_On_Fault`) passed every test. The campaign now bounds the contained faults of each operation to the injection points of its final tag comparison. | mutation testing (docs/mutation.md) | #85 |
| T3 | `Test_Stack_Scrub` ran AES-KW's operations in one sequence; the last overwrote what an earlier one left, so deleting `Scrub_Stack` from `Wrap` or `Unwrap` passed every test. Each public operation now also runs last in a check of its own. | mutation testing (docs/mutation.md) | #85 |
| A7 | The exceptions table of docs/high-integrity.md claimed to list "exactly" the places the core raises, but missed AES-CMAC, the CMAC KDF, AES-SIV, AES-GCM-SIV, the input checks of CTR_DRBG, the reachable fork check of AES-GCM, `Random.Seeding` and the `Program_Error` of fault detection; the exemptions table missed four units. Both are now checked against the code. | consistency review | #86 |
| Z3 | `AES_GCM.Files.File_Decrypt` left the tag it computed (`Expected`) in its frame when the file's tag did not match, and called no `Scrub_Stack` on that path; after a changed ciphertext, `Expected` is the valid tag of the changed file, with which it could be repaired. Now cleared on every exit; `Test_Wipe_Stack` scans for it after a forged file. | external source audit (F3) | #88 |
| M4 | `Nonce_Counters.Next` and `Nonce_Counters.Persistent.Next` relied on their precondition: without assertions an uninitialized counter delivered the zero nonce, a used-up one wrapped around to a nonce it had given before. The bodies now refuse (`Program_Error`); tests in the release build show it. | external source audit (F4) | #89 |
| M3 | `CTR_DRBG.Generate` did not repeat its limits: without assertions a request over 2^19 bits (SP 800-90A) or too long additional input was served. Now refused in the body. | external source audit (F7) | #89 |
| M3 | `AES_CMAC.KDF.Derive` and `Derive_With_K0` did not repeat the output length limit: without assertions an output of 2^29 bytes encoded its bit length modulo 2^32. Now refused in the body. | external source audit (F8) | #89 |
| M4 | docs/build-options.md promised defensive checks behind every precondition; a test of every length relation in a release build (`Test_Preconditions`) found encryption into a too long buffer (AES-GCM, Explicit_Nonce, AES-GCM-SIV, AES-SIV) and decryption of a valid message into one (AES-GCM, Explicit_Nonce) accepted, the extra bytes left as they were, `AES.Encrypt_Blocks` leaving a partial last block unencrypted, and `Constant_Time.Equal` comparing only as far as the shorter array. All refused now; `tools/preconditions.txt` records for every public subprogram with a precondition how it is refused and which test shows it, checked in CI. | external source audit (F4, F7, F8: the general case) | #89 |
| P1 | The typed `Wipe` operations relied on single stores: a skipped `Initialized := False` left `CTR_DRBG` and the fast-key-erasure generator seeded with a zero key (predictable output) and a nonce counter usable from zero (repeated nonces); `AES.Wipe` did not check that the round keys were gone. With fault detection they now invalidate first, check the clearing and stop on a fault; four new fault campaigns. | external source audit (F5) | #91 |
| R6 | The health tests started afresh with every request: a run across two requests was not counted, the proportion test never ran on the short seeding requests, and a source that gave the same 48 bytes on every call passed both (each value occurs too rarely in a window), so generators could be seeded alike. The tests now run continuously over all requests, the bytes drawn after each request must differ from those after the one before, and a failure stays. | external source audit (F2) | #92 |
| Z7 | A fault detected by `ADACRYPT_FAULT=detect` stopped an operation with `Program_Error` past the clearing at its end and past `Scrub_Stack`: round keys, GHASH and CMAC states and derived keys stayed in its frames, in each of nine operations tested; `ADACRYPT_STRUB=all` left copies the unwinder makes of registers (ARM64). Now the stop scrubs the stack below the check before it raises, and a handler must call `Memory.Scrub_Stack` (docs/high-integrity.md); `Test_Stack_Scrub` compares the stack after a fault at every injection point, with and without strub, with a canary. | external source audit (F6) | #94 |
| Z3 | `AES_CMAC.SecOC.Authenticate` computes the full CMAC tag in its own frame and truncates it. Clearing that tag looked redundant next to `Memory.Scrub_Stack` and was removed during development; but `Scrub_Stack` clears only the stack below the frame that calls it, so the untransmitted tag bits stayed behind. The clearing is back, with a comment saying why. | `Test_Stack_Scrub` with the operation last (added because a mutant of the `Scrub_Stack` call survived) | before merge (#99) |
| A6, Z5 | The first `Argon2.Derive` needed 16 096 bytes of stack (8 448 without scrubbing): more than `STACK_LIMIT` (12 288) and more than the 8 KiB `Scrub_Stack` clears, so its deepest frames would have kept data derived from the password. `tools/stack_bound.py` reported it and failed, but `make stack-check` passed: the Makefile piped its output through `tee`, and the shell returned `tee`'s status. Recipes now run with `pipefail` (`check_docs` reports pipes without it); Argon2 keeps one block per frame (3 112 bytes). | review of the `make stack-check` output | before merge (#104), L-15 |
| A1, Z3 | `restrictions.adc` had `Restriction_Warnings (No_Tasking)`; GNAT 16 then compiles a block with tasks without waiting for them at its end. The first `Argon2.Parallel` thus returned while its tasks still filled the memory on a stack frame that was gone, and took the tag of unfinished memory. `No_Tasking` is now checked by `check_docs` (`check_tasking`) instead. | `Test_Argon2_Parallel` (the vectors) | before merge (#105), L-16 |
| Z5 | `Argon2.Initialize` with a secret K did not end with `Memory.Scrub_Stack`, as every operation that sets up a secret should (registers). | review | #105 |
| Z3 | The first functions `SHA2.SHA256` etc. returned the digest through the caller's frame: `Test_Stack_Scrub` found 160 (SHA-256) and 128 bytes of the digest left there, below what the library's `Scrub_Stack` clears, also with extended return. Every function now has a procedure of the same name with an `out` parameter, which the stack test uses; the spec says to use the procedures for digests of secrets. | `Test_Stack_Scrub` | before merge (#108) |
| A6 | `tools/stack_bound.py` took the renaming `private package E renames ...` in the private part of `Adacrypt.SHA2` for a private unit and left all of `SHA2` out of the public operations; the stack row of `SHA2.SHA256` would have gone unchecked. A private unit is now only `private package` at the start of a line (as in `package_diagram.py`). | `check_docs` (stack row of an unknown operation) | before merge (#108) |
| B7 | With `-flto`, GCC 16.1 removed the computation of `SHA2.SHA512` and the result of `SHA2.SHA256` in the self-test: its mod/ref analysis took the call inside `Tag_Compare.Mask` (by then a call of a clone of `Constant_Time.Equal_Mask` without a summary) for one that reads only global memory, so dead store elimination removed the stores to the local digests passed to it (L-18). All vectors still passed; only the self-test saw it. The library is now compiled with `-fno-ipa-modref`; reported as [GCC PR 130243](https://gcc.gnu.org/bugzilla/show_bug.cgi?id=130243). | `Self_Test` in the job "Optimization levels" (`make opt-check`) | before merge (#108) |
| C3 | The first `HMAC.Verify_SHA256` and `HMAC.Verify` passed on the `Boolean` returned by the engine's comparison: GNAT's validity checks (`-gnatVa`) compiled it into a branch on the result of a comparison of secrets inside the library, as in #28. The engine now returns a `Byte` mask and the public function compares it with `16#FF#` (no branch). | `make ct-check` (Valgrind) | before merge (#116) |
| Z3 | `HMAC_Engine.Set_Key` left the key (`K0`) and the key xor the pad in its own frame; only the `Scrub_Stack` of `Initialize` cleared them, which a build with `ADACRYPT_STACK_SCRUB=off` does not run. `Set_Key` now wipes both before it returns. | mutation report (`Scrub_Stack` in `Initialize` deleted survived); `Test_Stack_Scrub` with `Initialize` alone | before merge (#116) |
| T2 | `Test_Stack_Scrub` checked `HMAC.Initialize` only followed by `Generate` and `Verify`, whose frames overwrote what `Initialize` left: a missing erasure there could not fail the test. `Initialize` is now checked alone. | mutation report | before merge (#116) |
| T3 | `test_hmac` reused the variable of the tag between the function, the procedure, `Generate` and `Finish`: a procedure that wrote nothing passed with the tag the call before it left. The tag is now set to its complement before each call. | mutation report (seven deleted calls survived) | before merge (#116) |
| Z1 | `Test_Wipe` had no check for the contexts of SHA-2 (#108), BLAKE2b, HMAC and AES-CMAC-SIV, nor for `AES.Key_128` and `Key_192`: "add every new type" was a reminder that nothing enforced. All are checked now (all passed), and `tools/check_docs.py` fails for a type with a `Wipe` that `Test_Wipe` does not check (L-23). | mutation report (`Wipe (Ctx.Work)` in `HMAC_Engine.Wipe` deleted survived) | #116 |
| Z3 | The first `Adacrypt.From_Hex` left the high nibble of the last byte in its own frame: `Memory.Scrub_Stack` clears the frames below the caller, not the caller's own. Clearing its locals (with `pragma Inspection_Point`) was not enough: GNAT 14.1 kept the nibble in a spill slot. Every conversion now works in a `No_Inline` worker below the public procedure, which then scrubs. | `Test_Stack_Scrub` ("Scrub: From_Hex of a key in hex"), before the commit, and again in CI job "Oldest supported GNAT" | #120 |
| T3 | The first test of `Text.To_String` compared with the text the call before it had produced: with the call inside deleted, the function returned its uninitialized result, which on the secondary stack still held that text. A call with other contents now follows. | mutation report (`Adacrypt.To_String (Bytes, S)` in `Text.To_String` deleted survived) | #120 |
| C3 | The first `Adacrypt.Digit` converted a digit with `Character'Val (Natural (C and 16#FF#))`: at `-O0` GNAT kept the range check, a branch on a digit of a key, which C3 forbade. The conversion is `Byte'Mod` now, and check_docs rejects the pattern in `src/` (L-28). | CI "Optimization levels" and "ARM64" (ct-check) | #120 |
| Z3 | At `-O3`, `Decode` was inlined into `Is_Hex` and left characters of a key in its frame, which `Scrub_Stack` does not clear. Fixed by the `No_Inline` workers (above). | `make opt-check` (Test_Stack_Scrub at `-O3`) | #120 |
| C3 | With the workers, `Is_Hex` first took the `Boolean` result of its worker: at `-O0` the validity check (`-gnatVa`) tested it with a branch before the result was public. The worker returns a `U32` now. | `make opt-check` (ct-check at `-O0`) | #120 |
