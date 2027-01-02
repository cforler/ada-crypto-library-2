# Build options

libadacrypt is configured when it is compiled, by scenario variables of
`adacrypt.gpr`. This guide shows how to set them, what each one protects
against, and what it costs in time and memory, measured. The defaults
are safe: change an option only for a reason this page names.

<!-- toc -->
**Contents**

- [The short version](#the-short-version)
- [Setting an option](#setting-an-option)
- [The options](#the-options)
  - [`ADACRYPT_PROFILE`](#adacrypt_profile)
  - [`ADACRYPT_STACK_SCRUB`](#adacrypt_stack_scrub)
  - [`ADACRYPT_STRUB`](#adacrypt_strub)
  - [`ADACRYPT_HARDENING`](#adacrypt_hardening)
  - [`ADACRYPT_FAULT`](#adacrypt_fault)
  - [`ADACRYPT_BUILD_MODE`](#adacrypt_build_mode)
  - [`ADACRYPT_ARCH` and `ADACRYPT_RANDOM`](#adacrypt_arch-and-adacrypt_random)
- [Measurements](#measurements)
  - [x86-64, variant `portable`](#x86-64-variant-portable)
  - [x86-64, variant `aesni`](#x86-64-variant-aesni)
  - [Cortex-M4 (variant `32`, light runtime, profile `high_integrity`)](#cortex-m4-variant-32-light-runtime-profile-high_integrity)
  - [Objects](#objects)
- [Recommendations](#recommendations)

<!-- /toc -->

## The short version

| Option                 | Values                                   | Default: profile `full` | Default: profile `high_integrity` | Protects against | Costs |
|------------------------|------------------------------------------|-------------------------|-----------------------------------|------------------|-------|
| `ADACRYPT_PROFILE`     | `full`, `high_integrity`                 | `full`                  | –                                 | (selects the defaults of this table, and the core only) | – |
| `ADACRYPT_STACK_SCRUB` | `on`, `off`                              | `on`                    | `on`                              | secrets left on the stack after an operation | about 8 KiB more stack; 50–100 ns per call |
| `ADACRYPT_STRUB`       | `off`, `all`                             | `off`                   | `all`                             | the same, guaranteed by the compiler for every frame | 25–40 % slower; code almost three times as large |
| `ADACRYPT_HARDENING`   | `x86_64`, `aarch64`, `generic`, `none`   | by architecture         | by architecture                   | attacks on the program's control flow (overflows, ROP) | code about 15 % larger; no measurable time |
| `ADACRYPT_FAULT`       | `off`, `detect` (`inject`: tests only)   | `off`                   | `detect`                          | fault injection on the device (glitches, laser): faulty ciphertexts that reveal the key, forged tags accepted | operations on AES at a third to a half of their speed; code about 8 % larger |
| `ADACRYPT_BUILD_MODE`  | `release`, `dev`                         | `release`               | `release`                         | – (`dev` is for work on the library) | `dev`: unoptimized, stops on warnings |
| `ADACRYPT_ARCH`        | `portable`, `32`, `64`, `aesni`          | `portable`              | `portable`                        | timing attacks on CPUs whose multiplier is not constant-time | see [Choosing a variant](choosing-a-variant.md) |
| `ADACRYPT_RANDOM`      | `linux`, `none`                          | `linux`                 | `linux`                           | – (`none`: your own entropy source, for bare metal) | – |

The profile `high_integrity` switches on every protective option. Each
one can still be switched off on its own, for example where a
microcontroller has too little stack or flash: set the variable, and
the profile keeps the others.

Not an option, always on: constant-time code, zeroization (`Wipe`),
the entropy health tests, fork detection (Linux), tag comparisons
hardened against single faults, and the defensive checks behind every
precondition: a call that breaks a precondition is refused also when
preconditions are not checked (`release`), by a check in the body, a
refusing result or Ada's run-time checks; `tools/preconditions.txt` says
which for every public subprogram, and CI checks the list against the
specs and the tests. `Self_Test.Run` is always available;
the application calls it at start.

Also always on: `-fno-ipa-modref`. GCC's mod/ref analysis between
subprograms miscompiled the library with link-time optimization (GCC 12,
13, 15 and 16: the self-test compared SHA-2 digests that were never
computed; [GCC PR 130243](https://gcc.gnu.org/bugzilla/show_bug.cgi?id=130243), L-18 in
[lessons learned](lessons-learned.md)). `make
gcc-modref-check` tells whether the installed GCC still has the bug. GCC stores the option with every
function of the library, so it holds when the application links with
`-flto`. If you compile the sources of the library in a project of your
own rather than through `adacrypt.gpr`, add the option there too.

## Setting an option

On the command line, for one build:

```sh
alr build -- -XADACRYPT_STRUB=off
gprbuild -P my_project.gpr -XADACRYPT_PROFILE=high_integrity
```

As an environment variable, for every build in that shell:

```sh
export ADACRYPT_STACK_SCRUB=off
```

In your crate, for good (`alire.toml` of the project that uses the
library):

```toml
[gpr-set-externals]
ADACRYPT_PROFILE = "high_integrity"
ADACRYPT_STACK_SCRUB = "off"      # this target has a 4 KiB stack
```

An explicit value always wins over the default of the profile. Write
down why you changed one: the comment is what a reviewer looks for.

## The options

### `ADACRYPT_PROFILE`

`full` (default) is the whole library, including file encryption
(`AES_GCM.Files`, `AES_CMAC.Files`). `high_integrity` is the core only,
checked against `high_integrity.adc` (no heap, no secondary stack, no
exception handlers, no I/O ...; see [High integrity](high-integrity.md)),
and with every protective option of this page on by default.

### `ADACRYPT_STACK_SCRUB`

Every public operation that handles secrets ends by clearing 8 KiB of
stack below it and the call-used registers (`Memory.Scrub_Stack`), so
that no intermediate values, key words or saved registers stay behind
for a later bug to leak.

- **Time:** a fixed 50–100 ns per call: noticeable only for short
  messages and fast variants (`aesni`: AES-CMAC of 16 bytes at half the
  speed), nothing at 1 KiB and more.
- **Memory:** the stack must have about 8 KiB to spare below the
  caller, on top of what the operation needs itself (1–4 KiB, see the
  measurements). The exact worst case of every public operation on
  Cortex-M comes from `make stack-check` ([High integrity: Stack
  use](high-integrity.md#stack-use)): up to 11.4 KiB with the defaults of
  `high_integrity`, up to 3.9 KiB without stack scrubbing. A stack
  overflow on a light runtime usually goes unnoticed, so compare these
  figures with the stack size of every task that calls the library.
- **Switch off** where the stack is smaller (many microcontroller
  tasks). With `ADACRYPT_STRUB=all` (the default in `high_integrity`),
  the compiler still clears every frame of the library, so little is
  lost.

### `ADACRYPT_STRUB`

The compiler (GCC 14 or later) makes every function of the library
clear its own stack frame when it returns, and every call-used register
(`-fstrub=all -fzero-call-used-regs=all`). Guaranteed by the compiler,
for every function, not only checked by the tests.

- **Time:** 25–40 % slower (the more, the shorter the messages).
- **Memory:** code almost three times as large (x86-64: 72 KB → 200 KB;
  Cortex-M4: 29 KB → 75 KB); stack about 100–250 bytes more.
- **Switch off** where flash is scarce, or with a compiler older than
  GCC 14. `ADACRYPT_STACK_SCRUB=on` then remains.

### `ADACRYPT_HARDENING`

Stack canaries, stack-clash probes and control-flow integrity (CET on
x86-64, PAC/BTI on ARM64), as distributions build their packages. They
protect the program that uses the library against attacks that redirect
its control flow; they take full effect only if the whole program is
built with them. Alire sets the value by the architecture of the
building machine; set it for the target when cross-compiling for Linux
(README, "Hardening"). Without an operating system
(`ADACRYPT_RANDOM=none`) nothing is added.

- **Time:** within measurement noise.
- **Memory:** code about 15 % larger (canaries and probes).
- **Switch off** (`none`) only for toolchains that do not support the
  flags.

### `ADACRYPT_FAULT`

Countermeasures against fault injection by an attacker who holds the
device: AES computed twice and compared, the key expansion checked,
tags checked before a message is decrypted, nonce counters and `Wipe`
checked. A mismatch clears the outputs and stops with `Program_Error`.
Details and limits: [High integrity](high-integrity.md#fault-injection).

- **Time:** operations on AES at a third to a half of their speed
  (AES-GCM-SIV decryption at a quarter: it reads the message twice
  more); `Self_Test.Run` about 2.3 times as long.
- **Memory:** code about 8 % larger; stack unchanged.
- **Switch off** where no attacker can reach the device physically
  (servers in a data centre), or where the hardware detects faults
  itself (some secure elements). Combined with `ADACRYPT_STRUB=all`, the
  costs multiply: see the profile `high_integrity` in the tables.
- **A program that handles the `Program_Error` of a detected fault must
  call `Adacrypt.Memory.Scrub_Stack` first thing in its handler.** The
  fault stops the operation in the middle, past the clearing at its end:
  its frames, and what the runtime's unwinder copied from registers into
  its own, still hold round keys, GHASH and CMAC states and derived keys.
  Once the exception has reached the handler, they are below it, where
  `Scrub_Stack` clears them; nothing in the library can (external source
  audit, F6; [High integrity](high-integrity.md#fault-injection)).
  `ADACRYPT_STRUB=all` does not replace this: it leaves the unwinder's
  copies.
- `inject` simulates faults for `make fault-check`; never use it in a
  product (it needs a hook from the test program).

### `ADACRYPT_BUILD_MODE`

`release` (default) is optimized (`-O2`) and does not stop on
warnings. `dev` is for work on the library: warnings are errors,
contracts and assertions are checked at runtime, `-O1`. Programs that
use the library build with `release`; the defensive checks behind the
preconditions are in both (`tools/preconditions.txt`).

### `ADACRYPT_ARCH` and `ADACRYPT_RANDOM`

The variant picks the bodies of AES and GHASH (speed against what the
CPU must guarantee); [Choosing a variant](choosing-a-variant.md)
explains it. `ADACRYPT_RANDOM=none` is for targets without an operating
system: you provide `Random.Entropy.Platform.Fill` for the hardware
generator (README, "Building").

## Measurements

Measured with `tools/measure_options.sh` (throughput from `make bench`,
release build; stack measured by filling the stack with a pattern and
finding the deepest byte an operation changed; code size of
`libadacrypt.a`, text segment). One machine (Intel Xeon, 2.3 GHz,
x86-64, GNAT 16, a shared virtual machine); each throughput is the best
of several runs, and differences of 10 % are noise. Run the script on
your own target to decide.

### x86-64, variant `portable`

Throughput and time:

| Build | GCM 64 B | GCM 1 MiB | CMAC 16 B | Self_Test.Run | Code (text) |
|---|---|---|---|---|---|
| full profile, defaults | 22 MB/s | 36 MB/s | 31 MB/s | 141 µs | 71 867 bytes |
| ADACRYPT_STACK_SCRUB=off | 23 MB/s | 38 MB/s | 35 MB/s | 132 µs | 71 758 bytes |
| ADACRYPT_STRUB=all | 15 MB/s | 27 MB/s | 20 MB/s | 230 µs | 200 341 bytes |
| ADACRYPT_HARDENING=none | 22 MB/s | 36 MB/s | 31 MB/s | 141 µs | 62 345 bytes |
| ADACRYPT_FAULT=detect | 13 MB/s | 22 MB/s | 16 MB/s | 320 µs | 77 332 bytes |
| high_integrity profile, defaults | 8 MB/s | 14 MB/s | 10 MB/s | 531 µs | 187 902 bytes |

Peak stack use in bytes (including the 8 KiB that `Scrub_Stack`
clears):

| Build | GCM Encrypt 1 KiB | GCM Decrypt 1 KiB | CMAC 1 KiB | CTR_DRBG 64 B | Self_Test.Run |
|---|---|---|---|---|---|
| full profile, defaults | 8 344 | 9 304 | 8 248 | 8 648 | 10 856 |
| ADACRYPT_STACK_SCRUB=off | 1 456 | 2 320 | 528 | 1 068 | 3 276 |
| ADACRYPT_STRUB=all | 8 456 | 9 384 | 8 280 | 8 792 | 11 128 |
| ADACRYPT_HARDENING=none | 8 312 | 9 288 | 8 232 | 8 600 | 10 808 |
| ADACRYPT_FAULT=detect | 8 344 | 9 304 | 8 248 | 8 648 | 10 856 |
| high_integrity profile, defaults | 8 456 | 9 384 | 8 280 | 8 792 | 11 128 |

(The decryption includes the 1 KiB message buffer of the caller.)

### x86-64, variant `aesni`

| Build | GCM 64 B | GCM 1 MiB | CMAC 16 B | Self_Test.Run | Code (text) |
|---|---|---|---|---|---|
| full profile, defaults | 241 MB/s | 449 MB/s | 189 MB/s | 29 µs | 71 730 bytes |
| ADACRYPT_STACK_SCRUB=off | 266 MB/s | 446 MB/s | 338 MB/s | 27 µs | 71 621 bytes |
| ADACRYPT_STRUB=all | 143 MB/s | 337 MB/s | 140 MB/s | 45 µs | 197 677 bytes |
| ADACRYPT_HARDENING=none | 242 MB/s | 414 MB/s | 175 MB/s | 29 µs | 62 066 bytes |
| ADACRYPT_FAULT=detect | 128 MB/s | 187 MB/s | 142 MB/s | 58 µs | 77 494 bytes |
| high_integrity profile, defaults | 70 MB/s | 160 MB/s | 96 MB/s | 85 µs | 185 752 bytes |

Stack: as with `portable`, up to 700 bytes less.

### Cortex-M4 (variant `32`, light runtime, profile `high_integrity`)

Code size of the library (text, release build, `embedded_check`):

| Build | Code (text) |
|---|---|
| high_integrity defaults (`STRUB=all`, `FAULT=detect`, `STACK_SCRUB=on`) | 78 388 bytes |
| `ADACRYPT_FAULT=off` | 75 216 bytes |
| `ADACRYPT_STRUB=off` | 30 944 bytes |
| `ADACRYPT_STRUB=off`, `ADACRYPT_FAULT=off` | 28 724 bytes |
| `ADACRYPT_STACK_SCRUB=off` | 78 360 bytes |

Throughput was not measured on hardware here; expect the same
proportions. Stack: computed statically by `make stack-check`, see
[High integrity: Stack use](high-integrity.md#stack-use) (worst case
11 672 bytes with the defaults, 3 816 bytes with
`ADACRYPT_STACK_SCRUB=off`).

### Objects

What a program keeps in memory, independent of the options above
(`make bench`, x86-64):

| Object | `portable`, `32` | `64` | `aesni` |
|---|---|---|---|
| `AES.Key_Schedule` | 484 bytes | 968 bytes | 256 bytes |
| `AES_GCM.Encrypt_Context` | 1 256 bytes | 2 224 bytes | 816 bytes |
| `AES_GCM.Decrypt_Context` | 488 bytes | 976 bytes | 272 bytes |
| `AES_CMAC.Context` | 556 bytes | 1 040 bytes | 336 bytes |
| `Random.CTR_DRBG.State` | 528 bytes | 1 008 bytes | 304 bytes |
| `Random.Default.Generator` | 728 bytes | 1 208 bytes | 496 bytes |

## Recommendations

| Situation | Settings |
|---|---|
| Servers, desktops (x86-64 with AES-NI) | profile `full`, `ADACRYPT_ARCH=aesni`, other defaults |
| Certified or safety-critical systems | profile `high_integrity` with its defaults; switch off only what the target cannot afford, and record why |
| Microcontroller with little stack | profile `high_integrity`, `ADACRYPT_STACK_SCRUB=off` (`STRUB=all` still clears every frame) |
| Microcontroller with little flash | profile `high_integrity`, `ADACRYPT_STRUB=off` (`STACK_SCRUB=on` remains; needs 8 KiB of stack) |
| Microcontroller too slow with every option | profile `high_integrity`; `ADACRYPT_STRUB=off` first (`STACK_SCRUB` remains), `ADACRYPT_FAULT=off` only if no one can reach the device physically |
| Short messages at high rates | as above; measure `ADACRYPT_STACK_SCRUB=off` and decide whether 8 KiB of cleared stack per call is worth it |
