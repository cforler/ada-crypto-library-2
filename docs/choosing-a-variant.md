# Choosing a variant

libadacrypt comes in architecture variants (`ADACRYPT_ARCH`) that compute the
same results but differ in speed and in what they need from the CPU to
keep secrets out of the running time. This guide explains the trade-off,
so that you can pick the variant that fits your project. When in doubt,
keep the default, `portable`.

## What "constant time" protects against

An attacker who can measure how long an operation takes, or which memory
it touches, may learn secret data from those measurements: keys, the
GHASH key H (which lets them forge AES-GCM tags), or random numbers.
Constant-time code avoids this: its running time and its memory accesses
depend only on public values such as lengths, never on secrets.

How much this matters depends on who can measure:

| Attacker                                             | Can measure                            | Risk from timing leaks |
|------------------------------------------------------|----------------------------------------|------------------------|
| Remote, over a network                               | response times, with noise             | low to moderate        |
| Local, on the same machine (other process, VM, tenant) | caches and timing, very precisely    | high                   |
| Physical access to the device (embedded, smart card) | timing, power, electromagnetic emission | high                   |

Network noise makes remote attacks harder, not impossible: many
measurements average the noise away. Local and physical attackers are
the main reason for constant-time code.

What constant time does **not** cover: power and electromagnetic
analysis (an attacker with a probe on the device sees more than time),
fault injection, and leaks in your own code around the library. Fault
injection has countermeasures of its own (`ADACRYPT_FAULT=detect`, see
[High integrity](high-integrity.md#fault-injection)); power analysis
needs measures of the hardware.

## How libadacrypt keeps secrets out of the running time

- **AES** is bitsliced in `portable`, `32` and `64`: no tables, no
  memory addresses and no branches that depend on keys or data. `aesni`
  uses the AES instructions of the CPU instead, which Intel documents as
  running in constant time (see "The variant `aesni`" below).
- **GHASH** (the authentication of AES-GCM) multiplies in GF(2^128). This
  is where the variants differ: bit by bit with masks (`portable`), or
  with integer multiplications (`32`, `64`), which is much faster but
  constant-time only if the CPU's multiplier is.
- **Tags** are compared without early exit (`Constant_Time.Equal_Mask`).

Each property is checked:

| Check                                   | What it shows                                                | Where |
|-----------------------------------------|--------------------------------------------------------------|-------|
| Source review                           | no branch, index or table lookup on secrets in the source     | design |
| SPARK proof (`make prove`)              | no runtime errors; functional contracts of the comparisons    | CI, every variant |
| Valgrind (`make ct-check`)              | no branch or memory address on secrets **in the binary**      | CI, x86-64, every variant |
| QEMU traces (`make ct-arm`)             | the same, and no division on secrets, in the Cortex-M binary   | CI, Cortex-M3 model, `32` and `portable` |
| Timing (`make dudect`)                  | no measurable dependence of the time on secrets **on the CPU it runs on** | CI, x86-64 and ARM64, every variant; your target CPU: you |
| Variant choice (this guide)             | no instruction whose time depends on secrets on your CPU      | you |

The last row is the one the library cannot check for you: whether a
multiplication takes the same time for all operands is a property of
the CPU. Valgrind cannot see it, and it varies between CPUs of the same
architecture. `make dudect` measures it, but only on the CPU it runs on:
run it on yours ([High integrity](high-integrity.md#measured-timing-dudect)).

## The variants

| Variant              | GHASH needs                                          | Constant-time on                               | Not constant-time on |
|----------------------|------------------------------------------------------|------------------------------------------------|----------------------|
| `portable` (default) | shifts and logic only                                | any CPU                                        | none known           |
| `32`                 | 32 x 32 -> 32 bit multiplication in constant time    | Cortex-M3, M4, M7, M33; RISC-V RV32IM; most 32-bit CPUs | ARM7, ARM9, PowerPC 603/7xx/74xx |
| `64`                 | 64 x 64 -> 64 bit multiplication in constant time    | current x86-64 (Intel, AMD) and ARMv8 CPUs     | VIA Nano 2000; 32-bit CPUs, where it is emulated |
| `aesni`              | the AES-NI and PCLMULQDQ instructions               | x86-64 CPUs that have them (in hardware)       | runs only on CPUs that have them |

The lists of CPUs follow Thomas Pornin's measurements for BearSSL
([Constant-time multiplication](https://www.bearssl.org/ctmul.html)),
which also cover CPUs not named here. On the Cortex-M3 the long
multiplication (32 x 32 -> 64) finishes early for small operands; `32`
avoids it and uses only the short one, which is constant-time there.

Speed on an Intel Xeon at 2.3 GHz (GNAT 13, `make ARCH=... bench`; an
early version of the library, before GNAT 14 became the minimum. Newer
measurements with GNAT 16, for `portable` and `aesni` and every build
option: [Build options: Measurements](build-options.md#measurements)):

| Operation               | `portable` | `32`    | `64`    | `aesni`  |
|-------------------------|------------|---------|---------|----------|
| AES-128-GCM, 1 MiB      | 38 MB/s    | 42 MB/s | 74 MB/s | 455 MB/s |
| AES-128-GCM, 64 bytes   | 23 MB/s    | 26 MB/s | 36 MB/s | 271 MB/s |
| CTR_DRBG, 64 KiB        | 51 MB/s    | 49 MB/s | 80 MB/s | 661 MB/s |
| Random.Default, 64 KiB  | 35 MB/s    | 35 MB/s | 46 MB/s | 219 MB/s |

On x86-64 most of the gain of `64` comes from AES working on four blocks
at a time. On 32-bit microcontrollers GHASH is the larger share: there,
`32` needs about 1700 instead of about 3800 instructions per block of
AES-GCM authentication (Cortex-M4, counted in the compiled code, not
measured on hardware). Run `make bench` on your own hardware: numbers
from other machines are a rough guide only.

### The variant `aesni`: proved or fast

`aesni` uses the AES instructions of x86-64 CPUs (AESENC, AESENCLAST)
and carry-less multiplication (PCLMULQDQ). The CPU runs them in constant
time, independent of their operands, so `aesni` is at least as resistant
to timing attacks as the software variants, and six to ten times faster
than `64`.

The price is assurance of a different kind. The AES and GHASH bodies of
`aesni` call the instructions through compiler intrinsics, which SPARK
cannot analyse: these two bodies are tested (the same test suite,
including Wycheproof, and `make ct-check`), not proved. Everything else,
including the key schedule, the modes and the generators, is proved as
in the other variants. And it runs only on CPUs that have the
instructions; elsewhere it stops with an illegal instruction.

For most applications on x86-64 servers and desktops, `aesni` is the
best choice. For certification projects that require proof of absence
of runtime errors for all code, stay with a proved variant.

## Deciding

1. **Do you know exactly which CPUs the code will run on?**
   No (a library or tool that others build for their machines, unknown
   or mixed hardware): keep `portable`.
2. **Is every one of these CPUs on the "constant-time on" list of a
   faster variant, and on none of the "not constant-time" lists?**
   No, or not sure: keep `portable`.
3. **Does the speed matter?** If `portable` is fast enough for your
   load, the faster variant buys nothing but an assumption about the
   CPU. Keep `portable`.
4. Otherwise choose `aesni` for x86-64 CPUs with AES-NI (unless every
   line must be proved; then `64`), `64` for other 64-bit CPUs, `32` for
   32-bit CPUs.

In certification projects (DO-178C, ISO 26262), record the choice and
its reason: the target CPU, the variant, and the source that shows the
CPU's multiplier is constant-time (the vendor's documentation of
instruction timings, or a measurement).

## Setting the variant

With Alire, in your crate's `alire.toml`:

```toml
[gpr-set-externals]
ADACRYPT_ARCH = "64"
```

With GPRbuild directly: `gprbuild -XADACRYPT_ARCH=64 ...`. In this
repository, every `make` target takes `ARCH=portable|32|64|aesni`.

All variants pass the same tests, proofs and coverage requirements in
CI, and `make ct-check` runs for each of them on x86-64. Targets that
Valgrind does not run on, such as the Cortex-M, are built from the same
source with the same compiler back end, but their binaries are not
checked.
