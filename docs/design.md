# Design and security assessment

What libadacrypt consists of, who acts on it and how, and what is most
likely to go wrong. The details are in the documents linked from each
section; the security checklist ([security-checklist.md](security-checklist.md))
records how every risk is guarded and what has been found.

<!-- toc -->
**Contents**

- [The library in one picture](#the-library-in-one-picture)
- [Actors and actions](#actors-and-actions)
  - [Main flows](#main-flows)
- [External interfaces](#external-interfaces)
- [Attack surface](#attack-surface)
- [Threat model and security assessment](#threat-model-and-security-assessment)

<!-- /toc -->

## The library in one picture

libadacrypt is a library: it has no process, network connection, daemon or
configuration of its own. An application calls it; it calls back only
what the application or the platform supplies.

```
 application ──calls──▶ public packages (README, "Status")
                         │  AES_GCM, AES_GCM_SIV, AES_CMAC.SIV, AES.KW, AES_CMAC,
                         │  AES_CMAC.KDF, AES_CMAC.SecOC, SHA2, HMAC, PBKDF2, BLAKE2b, Argon2(.Parallel), Random.*, Nonce_Counters.*,
                         │  Self_Test, Memory
                         ▼
                        core (proved with SPARK): AES_Core, AES_CTR, GF128, Argon2.Engine, SHA2_Engine, HMAC_Engine, PBKDF2_Engine,
                         │  Random_Nonces, Constant_Time, Fault, Memory.Scrub_Stack
                         ▼
 platform ◀──calls──── Random.Entropy (getrandom), Fork (fork detection),
                        File_IO (files, profile full only),
                        storage callbacks of Nonce_Counters.Persistent
```

Every package, with its public types, operations and dependencies, is in
the package diagram ([architecture.md](architecture.md)), generated from
the sources and checked in CI.

Two profiles (docs/high-integrity.md): `full` for ordinary applications
(adds file encryption), `high_integrity` for certified projects and light
runtimes (no file I/O, every protective option on). Four architecture
variants choose the bodies for a kind of CPU
([choosing-a-variant.md](choosing-a-variant.md)).

## Actors and actions

| Actor | Actions | Trust |
|---|---|---|
| **Application** (the program that uses the library) | creates keys or gets them from its own store; sets up contexts; encrypts, decrypts, generates and verifies tags, derives keys, draws random numbers; supplies the storage of persistent counters; calls `Self_Test.Run` at start; wipes contexts | trusted: it holds the keys. The library guards against its *mistakes* (misuse-resistant interfaces, checklist M) |
| **Operating system / platform** | delivers entropy (`getrandom`), runs `fork`, stores files, provides the C library | trusted for entropy and memory; its failures are detected where possible (health tests, fork detection, `Read_Failure`) |
| **Storage of persistent counters** (application callbacks: flash, EEPROM, files) | reads and writes two slots | trusted to report failures; damaged, torn or erased contents are detected and never lead to a repeated nonce (docs/high-integrity.md, README) |
| **Remote attacker** | sends or alters ciphertexts, tags, associated data, nonces, encrypted files; measures response times | untrusted: every input from outside is checked before any plaintext is released |
| **Local or physical attacker** (device in the attacker's hands) | measures timing and power, injects faults (glitches), reads memory after use | partly in scope: constant time, fault detection, zeroization; power analysis is not (below) |
| **Maintainer, CI, release workflow** | review and merge changes, build, test, prove, release (GOVERNANCE.md, docs/releases.md) | trusted; protected by rulesets, pinned tools, signed tags and provenance |
| **User downloading a release** | checks and uses the archive (`acl-check.sh`) | — |

### Main flows

1. **Encrypt (AES-GCM)**: the application sets up a context with a key
   and a nonce source (random, counter, persistent counter); `Encrypt`
   takes the next nonce from the source, which refuses before a nonce
   could repeat, and returns nonce, ciphertext and tag in one array.
2. **Decrypt**: `Decrypt` checks the tag in constant time before it
   releases anything; on failure the output is all zeros (proved).
3. **Persistent counter**: before the first nonce of a block, the state
   at the end of the block is written to slot A or B; after a restart the
   newest valid slot is continued, so a crash only skips nonces.
4. **Random numbers**: `Random.Entropy` reads `getrandom` and applies the
   SP 800-90B health tests to every request; generators seed from it.
5. **Files**: file encryption writes to a private temporary file and
   renames it only after success; decryption releases the output only
   after every segment verified.
6. **Release**: signed tag on `main` → workflow builds archive, SBOM and
   checksums, attests provenance, publishes (docs/releases.md).

## External interfaces

The public packages listed in the README ("Status"), each documented in
its specification (`src/*.ads`): what it does, its contracts, what is
proved. The interfaces to the platform are `Random.Entropy` (Linux:
`getrandom`; elsewhere a body supplied by the user), fork detection
(a page marked `MADV_WIPEONFORK`, process IDs as fallback before Linux 4.14), `mkstemps` and Ada streams
for files (profile `full`), and the generic formals of
`Nonce_Counters.Persistent` for storage. The build interface is
`adacrypt.gpr` with its scenario variables
([build-options.md](build-options.md)).

## Attack surface

Where data from outside enters the library, and the code paths an
attacker reaches through it. Every entry point validates before it acts,
and every critical path is proved free of runtime errors, tested against
vectors, fuzzed and checked for constant time.

| Entry point | Data from outside | Critical path | Protection |
|---|---|---|---|
| `Decrypt` of AES-GCM, AES-GCM-SIV, AES-SIV, `Explicit_Nonce` | ciphertext, tag, nonce, associated data | GHASH/POLYVAL/S2V, tag comparison, release of plaintext | tag checked in constant time before any output; zeros on failure (proved); lengths checked by contracts; fuzzed (`fuzz_aead`) |
| `AES_CCM.Decrypt` | ciphertext, tag, nonce, associated data | counter mode, CBC-MAC, tag comparison, release of plaintext | tag compared in constant time; the plaintext masked to zeros on failure (proved), with fault detection checked before it is written; a ciphertext too long for the nonce fails like a forgery; fuzzed (`fuzz_ccm`) |
| `Unwrap`, `Unwrap_Padded` of AES-KW/KWP | wrapped key of any length | inverse cipher, integrity check value, length and padding of KWP | every check combined without a branch, zeros and `Length` 0 on failure (proved); impossible lengths rejected like forgeries; fuzzed (`fuzz_kw`) |
| `AES_CMAC.Verify`, `Finish_Verify`, truncated variants | message, tag | CMAC, tag comparison | constant-time comparison; truncation only by named lengths; fuzzed (`fuzz_cmac`) |
| `AES_CMAC.SecOC.Verify_Secured`, `Verify` | Secured I-PDU of any length and contents (header, truncated freshness value, authenticator at bit positions), authenticator | length header, bit unpacking, CMAC, comparison | malformed PDUs (header states more or less than there is, too short for the tail) rejected before any MAC; bit positions proved in range; authenticator compared in constant time; fuzzed (`fuzz_secoc`) |
| `SHA2.SHA256` .. `SHA512_256`, `Update`, `Finish` | message of any contents and length, in pieces of any size | padding, length counter | the count of bytes checked against the limit of the algorithm before it is added (`Program_Error`, context erased); every index into the buffer proved in range; fuzzed (`fuzz_sha2`) |
| `SHA2.Files.SHA256` .. `SHA512_256` | file contents of any length, file names | read loop to the end of the file | as `BLAKE2b.Files` |
| `HMAC.Files.SHA256` .. `SHA512_256`, `Verify_SHA256` .. `Verify_SHA512_256`, `Generate`, `Verify` | file contents of any length, file names, tags of any length | read loop to the end of the file, comparison | as `BLAKE2b.Files`; tag lengths outside 16 .. the digest give `False`; the key (a copy of the context's) erased also when the file system fails |
| `BLAKE2b.Verify` | message and tag of any contents; key and tag length | keyed BLAKE2b, comparison | lengths outside 1 .. 64 (key) and 16 .. 64 (tag) give `False`; tag compared in constant time (`Tag_Compare`); fuzzed (`fuzz_blake2b`) |
| `BLAKE2b.Files.File_Hash`, `File_Verify` | file contents of any length, file names | read loop to the end of the file | no length of the file computed with; buffers and context erased also when the file system fails; tags compared in constant time |
| `Argon2.Verify`, `Argon2.Derive` | password, salt, associated data and stored tag of any contents; their lengths; the parameters | H0 (BLAKE2b), the memory (reference indices computed from block contents), the comparison | parameters checked by `Initialize` (`Valid`, the size of the context); every index into the memory proved in range for all contents; salt and tag lengths outside the minimum give `False` (`Verify`) or `Program_Error` (`Derive`); tag compared in constant time; the memory erased after every call (proved). Not fuzzed: the contents only enter BLAKE2b, whose input handling `fuzz_blake2b` covers |
| `Argon2.Parallel.Verify`, `Derive` | as `Argon2`; the number of tasks | the proved steps of `Argon2`, in tasks that meet after each slice | as `Argon2`; at most one task per lane; a task that fails or cannot be created lets the others go (no task waits forever), and the memory is erased before the exception propagates |
| `AES_GCM.Files.File_Decrypt`, `AES_CMAC.Files.File_Verify` | file contents, file names | header parsing, segment loop, temporary files | every header field authenticated; output only after full verification; private temporary files; fuzzed (`fuzz_gcm_file`) |
| `Nonce_Counters.Persistent.Start` | the two stored slots (from flash, EEPROM, files) | state decoding, choice of the newest slot | checksums, sequence numbers, `Damaged_State` and `No_State` instead of a restart at the initial value; fuzzed with torn writes (`fuzz_persistent`) |
| `Random.Entropy` | bytes from the kernel | health tests, seeding of generators | SP 800-90B repetition and proportion tests, continuous over all requests, and a comparison of bytes drawn after each request; failure is reported, never ignored, and stays |
| Timing and power of the device | measurements | AES rounds, GHASH, comparisons, key expansion | bitsliced constant-time code checked in the binary; power analysis out of scope |
| Faults on the device | glitches | AES, key expansion, counters, tag checks | `ADACRYPT_FAULT=detect` |
| Build and release | the repository, CI, release files | everything users get | rulesets, pinned tools, review, signed tags, SBOM, provenance (GOVERNANCE.md, docs/releases.md) |

Keys and secrets enter only from the application, which is trusted; the
library does not parse key formats yet (planned for 2.0.0: DER/PEM, with
the same treatment as above).

## Threat model and security assessment

The most likely and most damaging problems for a library of this kind,
what guards against them, and what remains. Reassessed with every release
and every new primitive; checklist items in brackets.

| Threat | Impact | Guard | Remains |
|---|---|---|---|
| **Nonce reuse** in AES-GCM (repeated nonce under one key) | authentication key H recovered, forgeries; plaintext XOR leaks | the library chooses nonces; counters refuse before wrapping; persistent counters survive crashes; fork detection; per-key limit of random nonces; AES-GCM-SIV and AES-SIV for settings where reuse cannot be excluded [M, R] | restored VM snapshots and saved states repeat nonces (SECURITY.md) |
| **Timing side channels** | key recovery from response times | bitsliced constant-time AES, no secret-dependent branches, accesses or divisions; checked in the compiled code for every variant and optimization level, on x86-64, ARM64 and Cortex-M [C] | CPUs or compilers outside the tested ones; power and EM analysis are not addressed |
| **Use of unauthenticated data** | forged plaintext processed by the application | decryption releases nothing before the tag is verified, zeros on failure (proved); file output only after full verification [M] | the application ignoring the result |
| **Weak or failing randomness** | predictable keys and nonces | `getrandom`, SP 800-90B health tests, CTR_DRBG per SP 800-90A, fork detection, self-tests [R] | a compromised kernel |
| **Secrets left in memory** | keys read after use (core dumps, cold boot, other code) | `Wipe` of every type with secrets, stack and registers cleared after every operation; compiler-guaranteed with `ADACRYPT_STRUB` [Z] | copies by the operating system (swap) |
| **Fault injection** on devices in the attacker's hands | wrong output reveals keys (DFA), skipped checks | `ADACRYPT_FAULT=detect`: double computation, checked key expansion and counters, hardened tag comparison [P] | faults that strike both computations alike; not tested on real hardware |
| **Memory-safety and arithmetic errors** | crashes, buffer overflows | SPARK proofs of absence of runtime errors; Ada runtime checks; fuzzing; static stack bounds [A, F] | the parts not in SPARK (file I/O, Linux bodies) rely on tests and fuzzing |
| **Malformed input** (ciphertexts, files, stored states) | crashes, wrong acceptance | strict formats, every field authenticated; fuzzing with oracles (docs/fuzzing.md) [F, T6] | — |
| **Supply chain** (tampered dependency, CI, or release) | malicious code in what users get | no runtime dependencies; pinned actions and tools; rulesets; signed tags; reproducible archive; SBOM; signed provenance; Scorecard [B5, B10, B11] | trust in GitHub, Alire and Sigstore |
| **Misuse of the API** | insecure applications despite a correct library | distinct key types, nonces chosen by the library, truncated tags only by name, no silent failure, getting-started guide of common mistakes [M] | protocol design is the application's responsibility |

Out of scope: power and electromagnetic analysis, the security of the
application's key storage, protocol design (key exchange, replay
protection), and attacks on the operating system.
