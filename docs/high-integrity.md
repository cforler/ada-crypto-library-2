# High-integrity use

The libadacrypt is meant to be usable in safety- and
security-critical systems: automotive (ISO 26262, ISO/SAE 21434,
UNECE R155/R156) and avionics (DO-178C with its supplements DO-333 on
formal methods and DO-332 on object-oriented technology, DO-326A/ED-202A
on airworthiness security).

A library is not certified on its own; systems are. What the library can
do is make the certification of a system easier, by restricting itself to
what high-integrity coding standards allow and by providing evidence:
proofs, tests, coverage. This document describes what is in place and what
is not (yet).

<!-- toc -->
**Contents**

- [Two profiles](#two-profiles)
- [Restrictions of the core](#restrictions-of-the-core)
- [Stack use](#stack-use)
- [Exceptions](#exceptions)
- [Platform code](#platform-code)
- [Constant time in the compiled code](#constant-time-in-the-compiled-code)
  - [On ARM Cortex-M](#on-arm-cortex-m)
  - [Measured timing (dudect)](#measured-timing-dudect)
- [Hardening of the compiled code](#hardening-of-the-compiled-code)
- [Self-tests and entropy health tests](#self-tests-and-entropy-health-tests)
- [Fault injection](#fault-injection)
- [Fork detection and SPARK contracts](#fork-detection-and-spark-contracts)
- [Zeroization](#zeroization)
  - [Traces in the library's own stack frames](#traces-in-the-librarys-own-stack-frames)
  - [Stack scrubbing by the compiler](#stack-scrubbing-by-the-compiler)
- [Coverage](#coverage)
- [Not provided (yet)](#not-provided-yet)

<!-- /toc -->

## Two profiles

The scenario variable `ADACRYPT_PROFILE` selects the profile:

| Profile          | Sources             | For                                          |
|------------------|---------------------|----------------------------------------------|
| `high_integrity` | `src/`              | certified projects and light runtimes        |
| `full` (default) | `src/`, `src/full/` | ordinary applications: adds file encryption  |

The core in `src/` never depends on `src/full/`; packages in `src/full/`
may use the core.

The profile `high_integrity` also switches on every protective build
option by default: stack scrubbing by the library
(`ADACRYPT_STACK_SCRUB=on`) and by the compiler (`ADACRYPT_STRUB=all`),
the detection of fault injection (`ADACRYPT_FAULT=detect`), and the
hardening of the compiled code. Each can be switched off on its
own where a target cannot afford it; [Build options](build-options.md)
shows how and what each costs in time, stack and code, measured. Record
the reason for every option you switch off: it belongs in the safety
case.

## Restrictions of the core

`make high-integrity` builds the core against `high_integrity.adc`; in dev
mode every violation is a compile error, and CI runs it on every change.

| Restriction                                       | Why                                              |
|---------------------------------------------------|--------------------------------------------------|
| `No_Allocators`, `No_Implicit_Heap_Allocations`, `No_Unchecked_Deallocation` | no heap |
| `No_Secondary_Stack`                              | stack use known at compile time                  |
| `No_Recursion`                                    | bounded stack                                    |
| `No_Exception_Handlers`                           | see "Exceptions" below                           |
| `No_Dispatch`, `No_Access_Subprograms`            | static call graph (DO-332, coding standards)     |
| `No_Implicit_Dynamic_Code`                        | no trampolines or other code built at run time   |
| `No_Unchecked_Access`, `No_Unchecked_Conversion`  | no unchecked features                            |
| `No_Finalization`, `No_Tasking`                   | light runtimes; no hidden control flow           |
| `No_Floating_Point`, `No_Fixed_Point`             | not needed; avoids rounding questions            |
| `No_IO`                                           | no file or console I/O in the core               |
| `No_Obsolescent_Features`                         | current language only                            |

`No_Dynamic_Sized_Objects` is not used: it rejects unconstrained array
parameters, on which the interface is built. No local object of the core
depends on the size of a parameter, so stack use is static;
`make stack-check` checks this in the compiled code (see "Stack use").

Restrictions are checked as warnings (`Restriction_Warnings`) so that they
bind only the library's own units, not the applications that use it.

## Stack use

On a light runtime a stack overflow is usually not detected: the
operation writes below the stack into whatever lies there. Every task
that calls the library must therefore have room for the deepest call of
the library on top of its own use.

`make stack-check` computes that bound for every public operation,
statically: GCC writes the call graph with the size of every frame
(`-fcallgraph-info=su`), and `tools/stack_bound.py` adds up the frames
along the deepest chain. The bound is sound for the library because it
has no recursion, no indirect calls and no frame of variable size; the
script fails if it finds one, or a bound above `STACK_LIMIT` (12 KiB).
Functions of the runtime (`memcpy`, `memset`, the strub helpers of
libgcc, the last-chance handler) carry no frame size in the graph; each
is counted with 256 bytes. CI runs it on every change.

ARM Cortex-M4, light runtime, variant `32`, profile `high_integrity`,
release build (bytes; GCC 16):

| Operation | Defaults (`STACK_SCRUB=on`, `STRUB=all`, `FAULT=detect`) | `ADACRYPT_STACK_SCRUB=off` |
|---|---|---|
| `Self_Test.Run` | 11 672 | 3 816 |
| `Argon2.Derive` | 10 720 | 3 096 |
| `Argon2.Verify` | 10 712 | 3 088 |
| `Random.CTR_DRBG.Get_Random` | 10 616 | 2 760 |
| `AES_GCM_SIV.Decrypt` | 10 184 | 2 328 |
| `AES_GCM_SIV.Encrypt` | 10 032 | 2 176 |
| `AES_GCM.Encrypt` | 9 832 | 1 936 |
| `AES_CCM.Decrypt` | 9 576 | 1 680 |
| `AES_CCM.Encrypt` | 9 392 | 1 496 |
| `AES_GCM.Decrypt` | 9 440 | 1 544 |
| `AES_GCM.Initialize` | 9 248 | 1 392 |
| `AES_CMAC.SecOC.Verify_Secured` | 9 104 | 1 128 |
| `AES_CMAC.SecOC.Secure` | 9 096 | 1 120 |
| `AES_CMAC.KDF.Derive` | 9 024 | 1 048 |
| `BLAKE2b.Verify` | 8 928 | 1 104 |
| `BLAKE2b.Hash` | 8 776 | 1 024 |
| `SHA2.SHA256` | 8 848 | 1 024 |
| `AES_CMAC.Generate` | 8 776 | 800 |
| `AES.KW.Unwrap_Padded` | 8 664 | 952 |

The 8 KiB of `Scrub_Stack` dominate. They are counted where the
operation calls it, at the end; an operation that calls another public
operation (CTR_DRBG sets up an AES key) scrubs at that depth too, and
with fault detection the stop after a detected fault scrubs at the depth
of the check, before it raises (`Adacrypt.Fault`, audit F6). So some
bounds are above 8 KiB plus the operation's own depth. On a
target whose task stacks cannot spare these bounds, build with
`ADACRYPT_STACK_SCRUB=off`: `ADACRYPT_STRUB=all` then still clears every
frame of the library. `make stack-check` prints the full list; run
`tools/stack_bound.py --verbose` for the deepest chain of each operation.
The figures hold for this target and compiler; for another, run the
script on its own build (any GCC target writes the same call graph).

## Exceptions

The core never handles exceptions. It raises them in exactly these places
(CI checks the table against every `raise` in the core,
`tools/check_docs.py`):

<!-- exceptions -->
| Where | Exception | Reachable? |
|---|---|---|
| `Adacrypt.To_Bytes`, `Adacrypt.To_String`, `Adacrypt.To_Hex` and `Adacrypt.From_Hex` with lengths outside the preconditions | `Program_Error` | no, for callers that satisfy the precondition |
| `AES_GCM.Encrypt` and `AES_GCM.Generic_Context.Encrypt` without `Can_Encrypt`, or with lengths outside the preconditions | `Program_Error` | no, for callers that satisfy the precondition |
| `AES_GCM.Encrypt` and `AES_GCM.Generic_Context.Encrypt` on a context copied by fork | `Program_Error` | yes: a context set up before `fork` and used in the child (only with `ADACRYPT_RANDOM=linux`); set up a new one in the child |
| `Random_Nonces.Next` (private) on a source copied by fork | `Program_Error` | no: `AES_GCM` refuses such a context before it asks for a nonce |
| `AES_GCM.Decrypt` and `AES_GCM.Explicit_Nonce` on an uninitialized context, or with lengths outside the preconditions | `Program_Error` | no, for callers that satisfy the precondition |
| `AES_GCM_SIV`, `AES_CCM` and `AES_CMAC.SIV` (encryption and decryption) on an uninitialized context, or with lengths outside the preconditions | `Program_Error` | no, for callers that satisfy the precondition |
| `AES_CMAC`: `Generate` and `Start` on an uninitialized context, `Update` and the `Finish` operations without a started message | `Program_Error` | no, for callers that satisfy the precondition |
| `AES_CMAC.KDF` (every derivation) on an uninitialized context, or with an output length outside the precondition | `Program_Error` | no, for callers that satisfy the precondition |
| `AES_CMAC.SecOC`: `Authenticate`, `Verify`, `Secure` and `Verify_Secured` on an uninitialized context, or with lengths outside the precondition (`Verify` returns `False` for an authenticator of a wrong length) | `Program_Error` | no, for callers that satisfy the precondition |
| `SHA2_Engine` (the private engine of SHA2, which passes the calls on): `Update` or `Finish` without `Start`, `Update` that would make the message longer than the limit (2 EiB for SHA-256; erases the context) | `Program_Error` | no, for callers that satisfy the precondition (and messages below the limit) |
| `HMAC_Engine` (the private engine of HMAC, which passes the calls on): `Generate` or `Start` without a key, `Update`, `Finish` or `Finish_Verify` without `Start` (ends the message), `Update` beyond the limit of the hash, `Finish_Verify` of a tag outside 16 .. the digest (the `Verify` functions return `False` instead) | `Program_Error` | no, for callers that satisfy the precondition |
| `BLAKE2b`: `Update` or `Finish` without `Start`, `Finish` into a digest of another length (erases the context), `Hash` or `Start` with a key or digest length outside the precondition (`Verify` returns `False` instead) | `Program_Error` | no, for callers that satisfy the precondition |
| `PBKDF2`: `Initialize` with fewer than 1000 iterations; `Derive` on an uninitialized context, or with a salt or key shorter than 16 bytes (zeroes the key first); `Verify` on an uninitialized context (`Verify` returns `False` for a short salt or a stored key outside 16 .. 64 bytes) | `Program_Error` | no, for callers that satisfy the precondition |
| `Argon2`: `Initialize` with parameters that are not `Valid` or do not fit the context, or a secret of a length outside 1 .. 64; `Derive` on an uninitialized context, or with a salt or key shorter than 16 bytes (zeroes the key first); `Verify` on an uninitialized context (`Verify` returns `False` for a short salt or a stored tag outside 16 .. 64 bytes) | `Program_Error` | no, for callers that satisfy the precondition |
| `AES.Encrypt_Blocks` on data that is not a whole number of blocks | `Program_Error` | no, for callers that satisfy the precondition |
| `Nonce_Counters.Next` and `Nonce_Counters.Persistent.Next` without `Can_Next` (not set up, or used up), or into a nonce of a wrong length | `Program_Error` | no, for callers that satisfy the precondition |
| `AES.KW` on an uninitialized context, or with lengths outside the preconditions (key data, output buffers) | `Program_Error` | no, for callers that satisfy the precondition (a wrapped key of a wrong length fails with `Success` False) |
| `Random.CTR_DRBG.Initialize`, `Reseed` and `Generate` with lengths outside the preconditions | `Program_Error` | no, for callers that satisfy the precondition |
| `Fault.Check` and `Fault.Check_Equal` (private), called by every operation that checks for faults | `Program_Error` | yes, with `ADACRYPT_FAULT=detect` (the default of `high_integrity`): a fault was detected; outputs are cleared first, and a handler must call `Memory.Scrub_Stack` ([Fault injection](#fault-injection)) |
| `Get_Random (X)` of every random source (`Random.Entropy`, `Random.CTR_DRBG`, `Random.Fast_Key_Erasure.Generic_RNG`), and `Initialize` without `Success` of `Random.Seeding` | `Random_Error` | yes: no entropy, source failed its health tests, or generator not seeded |
| `Nonce_Counters.Persistent.Next` | `Nonce_Storage_Error` | yes: the application's `Write_State` failed |
<!-- /exceptions -->

The `Program_Error` checks marked "no" are defensive: against nonce
reuse and use of an uninitialized key when assertions are disabled. For SPARK callers, GNATprove
proves the preconditions and therefore that these statements are never
executed; they cannot be covered by tests and are justified by that proof
(DO-333 allows formal analysis in place of testing).

`Random_Error` signals that no randomness is available, and
`Nonce_Storage_Error` that the state of a nonce counter cannot be stored:
states in which a cryptographic system must not continue. Every `Get_Random (X)` has a twin
`Get_Random (X, Success)` for callers that handle this themselves.

With `pragma Restrictions (No_Exception_Propagation)` in the application,
as is usual on light runtimes, every raise calls the last-chance handler,
which puts the system into its safe state.

## Platform code

`Adacrypt.Random.Entropy.Platform` is the only unit whose body the
application may supply. On embedded targets it reads the hardware random
number generator (one procedure, `Fill`); its quality is the
responsibility of the application. The Linux body is not in SPARK.

`Adacrypt.Arch` and the body of `Adacrypt.GF128` come in architecture
variants (`src/arch/`, `ADACRYPT_ARCH`), all in SPARK and all proved and
tested in CI. Constant time depends on the CPU: the variants `64` and
`32` multiply integers in GHASH and are constant-time only where the
CPU's 64 x 64 -> 64 or 32 x 32 -> 32 bit multiplication is (see the
table in the README). Choosing the variant for the target CPU is part of
the integration; when in doubt, `portable` needs nothing from the CPU
beyond shifts and logic operations.

## Constant time in the compiled code

The source avoids branches, table lookups and memory addresses that
depend on secrets. Whether the compiler keeps it that way is checked by
`make ct-check` (in CI for every variant on x86-64): the operations run
under Valgrind with keys, messages and generator states marked secret,
and Valgrind reports every branch and every memory access in the binary
whose condition or address depends on them (the method of ctgrind and
SUPERCOP's TIMECOP). A canary that branches on a secret on purpose must
be reported first, so the check cannot pass by not working.

Public by design: lengths, nonces, ciphertexts and the result of a tag
check (it is the answer the caller gets). The check found that GNAT's
validity checks (`-gnatVa`) compare a `Boolean` parameter with a branch;
the tag check therefore works with a byte mask (`Constant_Time.Equal_Mask`,
`Apply_Mask`) until the very end.

Not checked: Argon2id. From the second half of its first pass on it
chooses the blocks it reads by their contents, which depend on the
password (RFC 9106, 3.4): memory addresses that depend on a secret, by
design of the algorithm, not of the implementation. It needs no check to
report them, and they would hide every other report. Its parts are
checked where they are used elsewhere (BLAKE2b, the tag comparison of
`Verify`); [docs/argon2.md](argon2.md#side-channels) says what this
means for its use. For the same reason it is not in `make dudect` and
`make ct-arm`.

The check runs at every optimization level (`-O0` to `-O3`) and with
link-time optimization (`make opt-check`, in CI): code that is constant
time at one level need not be at another. At `-O0`, GNAT keeps the range
check of every narrowing conversion (`Byte (X and 16#FF#)`), which
compares the secret value and branches; `-O2` removes it as redundant.
Narrowing conversions therefore use the attribute `'Mod`
(`Byte'Mod (X)`), which cannot fail and has no check. Likewise, `and then`
on a secret operand and `Boolean` results of internal functions (tested
by validity checks) become branches at low levels.

### On ARM Cortex-M

Valgrind does not run on microcontrollers. `make ct-arm` checks the
binary built for them instead (light runtime, profile `high_integrity`,
release build, variants `32` and `portable`, with the defaults of the
profile and with every protective option off; in CI). The program
`tests/ct_arm` runs every operation twice, with two different sets of
secrets and the same public values, in QEMU (machine `lm3s6965evb`, a
Cortex-M3), which logs every executed instruction with the registers
before it. `tools/ct_trace.py` then requires, for each operation:

- the same instructions in the same order: no branch on a secret;
- the same address in every load and store (the registers that form it
  have the same values), and the same flags for a conditional load or
  store in an IT block: no table lookup by a secret;
- the same operands of `UDIV` and `SDIV`, whose time depends on them on
  Cortex-M3 and M4;
- and it reports long multiplications (`UMULL`, `SMULL`, `UMLAL`,
  `SMLAL`) with secret operands, which take 1 cycle on Cortex-M4 but 3 to
  5 on Cortex-M3 (`--m3` makes them an error). The variants `32` and
  `portable` use none.

Two canaries, a branch and a table lookup by a secret, must be found in
every run. Checked by mutation: a branch on a secret bit added to the
GHASH multiplication is reported, with the instruction and function.

This compares two runs, it does not mark data as secret like Valgrind:
a dependence that the two sets of secrets happen not to show (a branch
taken for one value in 256) can go unseen. The inputs differ in every
byte, and the x86-64 check with Valgrind covers the same source. The
traces run on a Cortex-M3 model with code for the Cortex-M3; code for
the Cortex-M4 differs only in instructions the M3 lacks (DSP, floating
point), which the library does not use.

Not covered: instructions whose time depends on their operands on other
CPUs, such as multiplication on some older x86 (see the architecture
variants).

### Measured timing (dudect)

Valgrind and the traces look at the code. `make dudect` looks at the
hardware: it measures how long each operation takes on the CPU that
runs it and asks whether the time depends on the secret inputs, with
the method of dudect (Reparaz, Balasch, Verbauwhede, DATE 2017). Each
measurement takes the inputs of one of two classes at random, fixed
(zero, or a forgery one bit off) or random, and Welch's t-test compares
the times of the classes, on all measurements and below each of 32
percentiles (cropping removes interrupts and cache misses). |t| above 10
counts as a dependence. A run whose result contradicts the expectation
(a dependence where none is expected, or a canary not seen) is repeated
twice, and two of the three runs decide: on a shared CI machine a single
run once went to |t| 12.47 for code that stayed below 2.7 in every other
run (L-31), while a dependence this check can see shows in every run.
In CI it runs for every variant on x86-64 and ARM64, with 200 000
measurements per operation (`DUDECT_N`); `tests/dudect/dudect_main.adb`
lists the operations: the comparison, AES block and key expansion,
AES-GCM and AES-CCM encryption and tag check, AES-GCM-SIV, AES-SIV,
AES-CMAC and the key derivation, the check of a SecOC authenticator,
keyed BLAKE2b and its tag check, AES-KW unwrapping, CTR_DRBG.

It checks itself both ways. Two canaries, a comparison that stops at the
first difference, alone and after an AES block (a few cycles in about a
thousand), must exceed the threshold; a control with both classes
random must stay below it. Before each timed call, the inputs are
written alike in both classes (no branch, the same instructions) and
the operation runs once untimed: a first version, which prepared the
classes differently, measured that difference in `Constant_Time.Equal`
(|t| up to 27, in a call of about 70 cycles).

This is evidence, not proof: it sees a dependence only on the CPU it
runs on (the runners of CI, a virtual machine), only for the inputs of
the two classes, and only if it is large enough for the number of
measurements. It is the one check that would see an instruction whose
time depends on its operands (checklist C4); for a product, run it on
the target CPU: `make dudect ARCH=... DUDECT_N=...` (the second argument
of `dudect_main` selects operations by name).

## Hardening of the compiled code

`ADACRYPT_HARDENING` adds stack canaries, stack-clash probes and
control-flow integrity (CET on x86-64, PAC/BTI on ARM64) to the library
(see the README). `make hardening-check` checks every object of the
library for the control-flow marks and for stack canaries; CI runs it on
x86-64 and ARM64. On x86-64 the mark is the GNU property note for IBT and
SHSTK. On ARM64, GCC 15 and later record BTI and PAC as AArch64 build
attributes, which readelf does not show for object files (the linker turns
them into the note of the program); there the check accepts the note or
landing pads (`bti`, `paciasp`) in the code of every object. The canaries compare a random value that is not secret,
so the constant-time check is unaffected (CI checks both together). On
certified targets, the switches may be part of the qualified compiler
configuration; set `ADACRYPT_HARDENING=none` if they are not, and nothing
else changes. Light and embedded runtimes (`ADACRYPT_RANDOM=none`) get
none of them.

## Self-tests and entropy health tests

`Adacrypt.Self_Test` provides the start-up tests that ISO/IEC 19790 and
FIPS 140-3 require of a cryptographic module and that safety cases
commonly ask for (detection of random hardware faults before use):

- `Known_Answers`: AES-128/192/256 (FIPS 197, appendix C), AES-GCM
  encryption and decryption plus rejection of a changed tag (GCM
  specification, test case 2), AES-GCM-SIV with AES-128 and AES-256 plus
  rejection of a changed tag (RFC 8452, appendix C.1 and C.2), AES-CMAC
  with a correct and a changed tag
  (RFC 4493, example 2), CTR_DRBG with reseed and additional input (NIST
  ACVP, test case 151), the fast-key-erasure generator (first 32 bytes
  for seed 00..1F, from `tools/ref_fast_key_erasure.py`). No entropy is
  needed, so it runs on bare metal before the hardware generator is set
  up.
- `Entropy_Source`: 1024 bytes from `Random.Entropy` must pass the
  SP 800-90B health tests (start-up test, two windows of the adaptive
  proportion test).

The library does not run them by itself (its packages are `Pure` or
`Preelaborate`, without elaboration code); the application calls
`Self_Test.Run` once at start and stops on any result but `Passed`. The
failure paths are reached only with faulty code or hardware; they are
exempted from coverage, and their effect was checked by changing each
expected value in turn (every change makes `Known_Answers` fail).

`Adacrypt.Random.Health` implements the repetition count test (cutoff 6)
and the adaptive proportion test (window 512, cutoff 20) of SP 800-90B,
section 4.4, for a claimed entropy of 8 bits per byte and a false alarm
probability of 2**(-40) per test, far below the 2**(-20) the standard
allows. A source with 4 bits per byte fails 99.6 % of the windows of the
proportion test. `Random.Entropy` applies them continuously, from one
request to the next (`Random.Health.Checked_Fill`): a run or a window
carries over, so short seeding requests are tested like a long stream.
After every request it draws 16 more bytes, never handed out, and fails
if they equal those after the request before: a source that gives the
same bytes on every call passes both tests (each value occurs too rarely
in a window) but not this. Drawn bytes also start every window and end
every request, so the state keeps no byte that was handed out. On
failure the output is zeroed and the request fails, and so does every
later request until the program starts again. The state is one for the
whole program: calls of `Get_Random` must not overlap (several tasks
serialise them themselves). Limits:
- They detect a source that breaks down, not a source that is weak by
  design or manipulated: a source with low entropy that looks uniform
  passes. The claimed entropy must come from the source's own
  documentation or a validation of it.
- With `ADACRYPT_RANDOM=none`, the platform code of the device is tested
  the same way; a raw noise source must be conditioned before (for
  example by its hardware, or by feeding it to `CTR_DRBG`).

The tests run in constant time (masks instead of branches); only the
result is public (`make ct-check` checks this). The tests compare them
with a plain implementation of the standard on inputs from weak sources.

## Fault injection

An attacker who holds the device can inject faults: a glitch of the
supply voltage or the clock, an electromagnetic pulse or a laser shot
makes the processor skip an instruction or corrupts a value. Two goals
matter for this library:

- a faulty result that reveals the key: one AES ciphertext with a byte
  fault in round 8 or 9 is enough to recover the key with differential
  fault analysis (Piret and Quisquater, 2003);
- a check that is turned into a pass: a forged tag accepted, or a
  nonce counter that does not count, which breaks AES-GCM.

`ADACRYPT_FAULT=detect` (the default of the profile `high_integrity`)
adds these countermeasures:

| What | How | Reaction |
|---|---|---|
| AES (every block) | computed twice, compared in constant time | output cleared, stop |
| AES key expansion | done twice, compared through the encryption of a fixed block | schedule cleared (without a branch), stop |
| Decryption (AES-GCM, AES-GCM-SIV) | the tag is checked before the message is written; the message is written masked (zeros for a forgery, no branch on the tag); AES-GCM-SIV checks the tag of what it wrote once more | no forged plaintext in `Message`, even if the operation stops |
| Nonce counters | the increment computed a second way (with carries) | counter exhausted, stop |
| `Memory.Wipe` | checks that the buffer is zero | cleared again, stop |

Always on, in every configuration: tag comparisons (AES-GCM,
AES-GCM-SIV, AES-CMAC, the files) compare twice, in opposite order, and
combine the results so that both must match (`Adacrypt.Tag_Compare`): a
fault in one of them can make a valid tag fail, never a forged one
pass.

"Stop" means `Program_Error` (on light runtimes: the last-chance
handler, which normally resets the device). Outputs are cleared before:
no byte of a stopped operation is faulty. Do not catch this exception
to go on: a device under attack should stop or reset.

What the stopped operation held on its stack (round keys, the GHASH or
CMAC state, derived keys) it did not clear: the exception leaves it in
the middle (external source audit, F6). Before it raises, the stop
clears the stack below the check (`Memory.Scrub_Stack`): the frames of
the computations that have returned. The frames above the check are
still in use, and the unwinder of the runtime copies registers into its
own frames while the exception propagates (on ARM64 such a copy held a
word of the AES state, also with `ADACRYPT_STRUB=all`). Once the
exception has reached a handler, all of these are below it. So:

- **A handler for this `Program_Error` must call
  `Adacrypt.Memory.Scrub_Stack` first** (with `ADACRYPT_STACK_SCRUB=on`,
  the default). `Test_Stack_Scrub` checks at every injection point of
  nine operations that nothing is left then, with and without strub,
  and that without both something is (a canary).
- **On a light runtime** the exception does not propagate: the
  last-chance handler runs on top of the frames of the operation, which
  are still there. If someone could read the RAM after the reset, the
  last-chance handler should clear the stack (or all RAM) before it
  resets the device.

In the model of
SPARK, faults do not exist; the proofs hold for every run that is not
attacked, and `Adacrypt.Fault.Enabled` is a function so that one proof
covers both configurations.

**Cost.** Operations built on AES run at a third to a half of their
speed: on x86-64, AES-GCM of 1 MiB 36 → 22 MB/s (`portable`) and
449 → 187 MB/s (`aesni`), AES-CMAC of 16 bytes 31 → 16 MB/s,
AES-GCM-SIV decryption 36 → 9 MB/s (it reads the message twice more);
`Self_Test.Run` 0.14 → 0.32 ms. The code grows by about 8 %. Together
with `ADACRYPT_STRUB=all`, as in the profile `high_integrity`, the costs
multiply (AES-GCM of 64 bytes 22 → 8 MB/s). See
[Build options](build-options.md).

**Tested by simulation.** `ADACRYPT_FAULT=inject` (for the tests only)
adds injection points: after every computation a check verifies.
`make fault-check` runs every operation once per injection point with a
bit flipped there (`tests/src/test_fault.adb`) and requires that each
fault is detected (stop, no faulty output) or contained (correct result
or a safe failure, such as a valid tag rejected). CI runs it for every
variant; currently 15 operations with 2 to 23 points each, all caught.
The campaign found three weaknesses that are fixed: forged plaintext
left in `Message` when a fault stopped a decryption, and outputs
cleared only partly before a stop.

**Not covered.** Faults that strike both computations in the same way
(a permanent fault, or two synchronized glitches), faults in the code of
the application, and the instruction-level effects of a real glitch: the
simulation flips data at the points the checks protect, it does not
skip instructions. The hardware's own measures (brown-out and clock
monitors, active shields) remain the first line. `make ct-check`
exempts exactly one branch: the one in `Adacrypt.Fault.Check_Equal`
that stops on a mismatch (it reveals only whether a fault occurred;
`tests/ct/fault.supp`).

## Fork detection and SPARK contracts

Generators and AES-GCM encryption contexts record the generation of the
process (`Adacrypt.Fork`) when they are set up, and compare it when they
are used: copies made by `fork` refuse to work (see the README, "Fork").
The generation is state outside the program, written by the operating
system. SPARK must know about it, so it appears as `Fork.State` (an
abstract state with `External => Async_Writers`) in the contracts:

- `Initialize`, `Reseed`, `Get_Random`, `Generate` of every generator,
  `Random.Seeding.Initialize`, and `Initialize` and `Encrypt` of
  `AES_GCM.Encrypt_Context` and `Generic_Context` have
  `Global => (Input => Fork.State)` (with `Random.Entropy.Source` where
  that was there before). SPARK code that calls them and states its own
  `Global` contracts must list `Adacrypt.Fork.State` too.
- `AES_GCM.Encrypt` may raise `Program_Error` (`Exceptional_Cases`):
  that is how a copied context refuses. Generic_Context.Encrypt already
  allowed every exception of the nonce source.
- Units that depend on this state cannot be `Pure`: `AES_GCM` with its
  children, `Random.CTR_DRBG`, `Random.Fast_Key_Erasure.Generic_RNG` and
  its instances are `Preelaborate` now. They can no longer be used by
  units that are `Pure` themselves.

On targets without an operating system (`ADACRYPT_RANDOM=none`), the
generation never changes; the checks cost a call and a comparison.

`Test_Fork` forks for real and checks every kind of object in the child
and in a grandchild, and that the parent's objects go on working. With
detection disabled, it fails. The fallback for kernels without
`MADV_WIPEONFORK` (comparing process IDs) was checked once by disabling
`MADV_WIPEONFORK`; CI runners have newer kernels, so CI tests the page.

## Zeroization

Every `Wipe` ends with `pragma Inspection_Point` (Ada RM H.3.2), so the
zeros are stored even though the object is not read again. Two tests in
the suite check this for every object that holds a secret (keys, key
schedules, the AES-GCM and AES-CMAC contexts, the generators):

- `Test_Wipe` compares the memory of a wiped object, byte by byte, with
  that of an object that never held a secret. A field that `Wipe`
  forgets, also one added later, fails the test.
- `Test_Wipe_Stack` sets up and wipes an object in a procedure that then
  returns, and scans the stack below for pieces of the secrets. This
  catches erasures the optimizer removed as dead stores, and copies the
  library leaves in its own stack frames. A canary run without `Wipe`
  must find the secrets first, so the scan cannot pass by looking in the
  wrong place.

The stack test found that key expansion left the last round key in a
temporary (a function result); for AES-128 that reveals the key, since
the key schedule can be inverted. Round keys are now written directly
into the schedule. At `-O0` it found the same in the `aesni` cipher,
which converted every round key into a vector through a function (a
temporary on the stack); the instructions now read the round keys from
the schedule. It also confirmed that `Inspection_Point` is needed:
with link-time optimization (`-flto`) and without it, GCC removes the
erasure of an AES-CMAC context.

The coverage run skips the stack test: its instrumentation puts a call
into every statement, and to keep values across those calls the compiler
saves registers on the stack, round keys included (seen with `aesni` at
`-O1`). That binary is not the product; the stack test runs on the real
builds at every optimization level.

### Traces in the library's own stack frames

`Test_Wipe_Stack` only recognizes secrets in the form in which an object
stores them. `Test_Stack_Scrub` recognizes every form, by difference: it
runs each operation twice, with two different keys and on a cleared
stack, and compares the stack afterwards byte by byte. A byte that
differs depends on the key, whatever form it has: a key word, a
bitsliced plane, an intermediate state, a register saved by a later
call. Without countermeasures, every operation left 50 to 290 such
bytes.

Every public operation that handles secrets therefore ends with
`Adacrypt.Memory.Scrub_Stack`:

- It clears 8 KiB of stack below the caller's frame, where the frames of
  the operation's callees were. The deepest operation uses about 3.2 KiB
  (CTR_DRBG, variant `64`, `dev` build), so the area has a margin of more
  than two.
- When it returns, the compiler clears every call-used register (GCC
  attribute `zero_call_used_regs ("all")`). Callee-saved registers are
  restored to the caller's values by every function anyway.

The test is only meaningful if the two runs differ in the key and in
nothing else. Anything else that differs ends up on the stack too and
looks like a leak: a return address (two call sites for the two runs;
ARM64 saves return addresses inside the area), a loop counter or pointer
held in a callee-saved register (saved by the next prologue), a public
result such as a successful or failed tag check. So the run is chosen
by a variable in memory, both runs go through the same code and call
sites, all objects are allocated once, and both runs give the same
public results. On failure, the test reports where the differing bytes
are and the 8-byte word around them, which tells an address from data.

With it, `Test_Stack_Scrub` finds no key-dependent byte, in every
variant, at every optimization level and with `-flto`; without it (build
with `ADACRYPT_STACK_SCRUB=off`), every operation fails the test. The
test also covers verification (the expected tag is secret until the
comparison) and failed decryption.

Cost, measured with `make bench`: a fixed 50 to 100 ns per call. For
AES-GCM with `aesni`: 64-byte messages 15 % slower, 1 KiB 2 to 5 %,
1 MiB no difference; 16-byte keys from `Random.Default` about 40 %.

Limits:

- `AES.Encrypt_Block` and `AES.Encrypt_Blocks` do not scrub: they are
  called once per block, and scrubbing would make `aesni` many times
  slower. Code that uses them directly calls
  `Adacrypt.Memory.Scrub_Stack` when it is done.
- The frame of the public operation itself lies above the cleared area.
  The operations are thin: their frames hold parameters and pointers,
  and the test confirms that nothing key-dependent stays there.
- Clearing memory below the stack pointer is outside the Ada standard;
  `Test_Stack_Scrub` is what shows that it works with a given compiler
  and optimization level. It runs in CI on x86-64 and ARM64, at every
  level.
- On targets whose stacks cannot spare the bounds in "Stack use" (up to
  11.4 KiB on Cortex-M4), build with `ADACRYPT_STACK_SCRUB=off`; registers
  are still cleared.

### Stack scrubbing by the compiler

`ADACRYPT_STRUB=all` (or `make STRUB=all`) compiles the library with
`-fstrub=all -fzero-call-used-regs=all` (GCC 14 or later): every
function clears its own stack frame and its call-used registers when it
returns. This is guaranteed by the compiler rather than only checked by
the tests, and it covers `AES.Encrypt_Block` too. It costs 25 to 40 % of
throughput and almost triples the code (measurements in
[Build options](build-options.md)). It is the default in the profile
`high_integrity`. CI runs the tests and the
constant-time check with it. The cheaper strub mode for single
functions (`internal`) does not help here: it clears only the frame of
the marked function, not those of the functions it calls, where most
traces are.

Not covered by either: copies the operating system makes (swap, core
dumps, hibernation); lock or exclude such memory with the means of the
platform.

## Coverage

`make coverage` (or the CI job of the same name) measures statement,
decision and MC/DC coverage of the library by the test suite with
GNATcoverage and writes `coverage/report.txt` and annotated sources to
`coverage/sources/`.

The library has full statement, decision and MC/DC coverage, apart from
exempted regions, and `make coverage` fails on any violation outside them.
Two units are not measured: `Adacrypt.Fault`, whose body differs between
the configurations, and the body of `Adacrypt.Random.Entropy`, which the
instrumentation makes illegal SPARK (it adds variables that are missing
from `Refined_State`); that body only calls `Random.Health.Checked_Fill`,
which is measured, and raises `Random_Error` when the source fails.

The tests run twice, in `make test` and in the coverage measurement:

- **dev**: preconditions and assertions are checked;
- **release**: they are not, as in a typical deployment. Misuse (an
  uninitialized or exhausted context) is then stopped by the defensive
  checks in the bodies, which this run exercises. Tests of misuse accept
  `Program_Error` (release) or `Assertion_Error` (dev), nothing else.

Limits that take billions of operations to reach (the reseed interval of
CTR_DRBG, the 2**32 random nonces per context) are tested through test
children (`tests/src/adacrypt-*-testing.ads`) that set the internal
counter close to the limit.

Exempted regions are marked in the source with
`pragma Annotate (Xcov, Exempt_On, "<justification>")`; the report lists
each with its justification. Every exemption is code that tests cannot
reach:

<!-- exemptions -->
| Unit | Code | Why tests cannot reach it |
|---|---|---|
| `Random.Entropy.Platform` (Linux) | failure or interruption of `getrandom` | only without a kernel entropy pool, under a seccomp filter or with a signal during the call |
| `Random.Entropy` | `Random_Error` and the uninitialized generator when the platform source fails | follows from the line above |
| `Random.Seeding` | `Random_Error`, and the failure branches of `Initialize`, when the platform source fails | follows from the lines above |
| `Fork` (Linux) | the failure of `mmap` or `madvise`, and the fallback to the process ID | only on kernels before Linux 4.14, or when `mmap` fails |
| `Self_Test` | every result but `Passed` | only with faulty code or hardware; checked by changing each expected value in turn |
| `Self_Test` | the failure of the entropy source's health tests | only if the platform source breaks down |
| `AES_GCM` | the `No_Source` case of `Next_Nonce` | excluded by the precondition and by the check in `Encrypt` |
| `Random_Nonces` | `Program_Error` on a source copied by fork | `AES_GCM` refuses such a context before it asks for a nonce (`Test_Fork`) |
| `Nonce_Counters` | `First_Count > Length` in `Remaining` | never set by `Initialize` or `Decode`; kept because the type does not express it |
| `File_IO` | a short read | only if another process shortens the file while it is read |
| `File_IO` | the C library out of memory | only when `fdopen` cannot allocate its stream |
| `AES_GCM.Files` | associated data beyond the GCM limit | only in files of more than 64 GiB |
<!-- /exemptions -->

A new exemption needs the same: a justification in the pragma and a row
in this table (CI checks that every unit with an exemption has a row,
and every row a unit with an exemption, `tools/check_docs.py`).

## Not provided (yet)

- Requirements and their traceability to code, proofs and tests.
- A coding standard checked by a tool. GNATcheck is open source
  ([AdaCore/gnatcheck](https://github.com/AdaCore/gnatcheck)) but not
  packaged in Alire; building it needs Libadalang, Langkit and the LKQL
  libraries. Until a CI job builds it, the restrictions above, the GNAT
  style checks (`-gnatyg`) and SPARK cover part of a coding standard.
- Qualification of the tools (GNATprove, GNATcoverage, the compiler):
  qualification kits are available commercially from AdaCore and are a
  matter for the projects that need them.
