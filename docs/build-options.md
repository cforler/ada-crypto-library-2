# Build options

ACL 2.0 is configured when it is compiled, by scenario variables of
`adacrypt.gpr`. This guide shows how to set them, what each one protects
against, and what it costs in time and memory, measured. The defaults
are safe: change an option only for a reason this page names.

## The short version

| Option                 | Values                                   | Default: profile `full` | Default: profile `high_integrity` | Protects against | Costs |
|------------------------|------------------------------------------|-------------------------|-----------------------------------|------------------|-------|
| `ADACRYPT_PROFILE`     | `full`, `high_integrity`                 | `full`                  | –                                 | (selects the defaults of this table, and the core only) | – |
| `ADACRYPT_STACK_SCRUB` | `on`, `off`                              | `on`                    | `on`                              | secrets left on the stack after an operation | about 8 KiB more stack; 50–100 ns per call |
| `ADACRYPT_STRUB`       | `off`, `all`                             | `off`                   | `all`                             | the same, guaranteed by the compiler for every frame | 25–40 % slower; code almost three times as large |
| `ADACRYPT_HARDENING`   | `x86_64`, `aarch64`, `generic`, `none`   | by architecture         | by architecture                   | attacks on the program's control flow (overflows, ROP) | code about 15 % larger; no measurable time |
| `ADACRYPT_BUILD_MODE`  | `release`, `dev`                         | `release`               | `release`                         | – (`dev` is for work on the library) | `dev`: unoptimized, stops on warnings |
| `ADACRYPT_ARCH`        | `portable`, `32`, `64`, `aesni`          | `portable`              | `portable`                        | timing attacks on CPUs whose multiplier is not constant-time | see [Choosing a variant](choosing-a-variant.md) |
| `ADACRYPT_RANDOM`      | `linux`, `none`                          | `linux`                 | `linux`                           | – (`none`: your own entropy source, for bare metal) | – |

The profile `high_integrity` switches on every protective option. Each
one can still be switched off on its own, for example where a
microcontroller has too little stack or flash: set the variable, and
the profile keeps the others.

Not an option, always on: constant-time code, zeroization (`Wipe`),
the entropy health tests, fork detection (Linux), and the defensive
checks behind every precondition. `Self_Test.Run` is always available;
the application calls it at start.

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
  caller, on top of what the operation needs itself (1–3 KiB, see the
  measurements).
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
- **Memory:** code almost three times as large (x86-64: 65 KB → 184 KB;
  Cortex-M4: 25 KB → 68 KB); stack about 100–250 bytes more.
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

### `ADACRYPT_BUILD_MODE`

`release` (default) is optimized (`-O2`) and does not stop on
warnings. `dev` is for work on the library: warnings are errors,
contracts and assertions are checked at runtime, `-O1`. Programs that
use the library build with `release`; the defensive checks behind the
preconditions are in both.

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
x86-64, GNAT 16); differences of 5 % are noise. Run the script on your
own target to decide.

### x86-64, variant `portable`

Throughput and time:

| Build | GCM 64 B | GCM 1 MiB | CMAC 16 B | Self_Test.Run | Code (text) |
|---|---|---|---|---|---|
| full profile, defaults | 22 MB/s | 36 MB/s | 31 MB/s | 123 µs | 65 351 bytes |
| ADACRYPT_STACK_SCRUB=off | 22 MB/s | 36 MB/s | 34 MB/s | 121 µs | 65 242 bytes |
| ADACRYPT_STRUB=all | 15 MB/s | 27 MB/s | 20 MB/s | 200 µs | 184 376 bytes |
| ADACRYPT_HARDENING=none | 22 MB/s | 36 MB/s | 31 MB/s | 122 µs | 56 602 bytes |
| high_integrity profile, defaults | 15 MB/s | 27 MB/s | 20 MB/s | 200 µs | 163 151 bytes |

Peak stack use in bytes (including the 8 KiB that `Scrub_Stack`
clears):

| Build | GCM Encrypt 1 KiB | GCM Decrypt 1 KiB | CMAC 1 KiB | CTR_DRBG 64 B | Self_Test.Run |
|---|---|---|---|---|---|
| full profile, defaults | 8 344 | 9 304 | 8 248 | 8 648 | 10 872 |
| ADACRYPT_STACK_SCRUB=off | 1 456 | 2 320 | 528 | 1 068 | 3 292 |
| ADACRYPT_STRUB=all | 8 456 | 9 384 | 8 280 | 8 792 | 11 128 |
| ADACRYPT_HARDENING=none | 8 312 | 9 288 | 8 232 | 8 600 | 10 824 |
| high_integrity profile, defaults | 8 456 | 9 384 | 8 280 | 8 792 | 11 128 |

(The decryption includes the 1 KiB message buffer of the caller.)

### x86-64, variant `aesni`

| Build | GCM 64 B | GCM 1 MiB | CMAC 16 B | Self_Test.Run | Code (text) |
|---|---|---|---|---|---|
| full profile, defaults | 244 MB/s | 458 MB/s | 168 MB/s | 24 µs | 65 077 bytes |
| ADACRYPT_STACK_SCRUB=off | 268 MB/s | 457 MB/s | 344 MB/s | 23 µs | 64 968 bytes |
| ADACRYPT_STRUB=all | 142 MB/s | 351 MB/s | 144 MB/s | 38 µs | 182 219 bytes |
| ADACRYPT_HARDENING=none | 227 MB/s | 452 MB/s | 170 MB/s | 25 µs | 56 191 bytes |
| high_integrity profile, defaults | 138 MB/s | 350 MB/s | 144 MB/s | 39 µs | 160 994 bytes |

Stack: as with `portable`, up to 300 bytes less.

### Cortex-M4 (variant `32`, light runtime, profile `high_integrity`)

Code size of the library (text, release build, `embedded_check`):

| Build | Code (text) |
|---|---|
| high_integrity defaults (`STRUB=all`, `STACK_SCRUB=on`) | 68 193 bytes |
| `ADACRYPT_STRUB=off` | 25 428 bytes |
| `ADACRYPT_STACK_SCRUB=off` | 68 165 bytes |

Throughput and stack were not measured on hardware here; expect the
same proportions. Mind the 8 KiB of `ADACRYPT_STACK_SCRUB=on` on
targets with small task stacks.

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
| Short messages at high rates | as above; measure `ADACRYPT_STACK_SCRUB=off` and decide whether 8 KiB of cleared stack per call is worth it |
