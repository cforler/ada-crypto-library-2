# Design and security assessment

What ACL 2.0 consists of, who acts on it and how, and what is most
likely to go wrong. The details are in the documents linked from each
section; the security checklist ([security-checklist.md](security-checklist.md))
records how every risk is guarded and what has been found.

## The library in one picture

ACL 2.0 is a library: it has no process, network connection, daemon or
configuration of its own. An application calls it; it calls back only
what the application or the platform supplies.

```
 application ──calls──▶ public packages (README, "Status")
                         │  AES_GCM, AES_GCM_SIV, AES_SIV, AES_CMAC,
                         │  AES_CMAC.KDF, Random.*, Nonce_Counters.*,
                         │  Self_Test, Memory
                         ▼
                        core (proved with SPARK): AES_Core, GF128, Nonces,
                         │  Constant_Time, Fault, Memory.Scrub_Stack
                         ▼
 platform ◀──calls──── Random.Entropy (getrandom), Fork (fork detection),
                        File_IO (files, profile full only),
                        storage callbacks of Nonce_Counters.Persistent
```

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

## Security assessment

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
