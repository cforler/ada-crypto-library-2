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
- Zeroization (`Wipe`) cannot erase copies the compiler made on its own,
  for example in registers or spilled temporaries. The tests check that
  wiped objects and the library's stack frames hold no stored secrets
  (see docs/high-integrity.md, Zeroization).
- Generators (`Random.Default`, `CTR_DRBG`) do not notice that they were
  copied by `fork` or by restoring a snapshot of a virtual machine; both
  copies then produce the same output. Reseed after such an event (see
  `Adacrypt.Random`).

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub:
**Security → Report a vulnerability** in this repository
(GitHub private vulnerability reporting). Do not open a public issue.

Reports are handled on a best-effort basis by a volunteer maintainer.
There is no guaranteed response time.

## No warranty

This software is provided "AS IS", without warranties or conditions of any
kind, and without liability, to the extent permitted by applicable law.
See sections 7 and 8 of the Apache License, Version 2.0.
