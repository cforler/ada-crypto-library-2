# Ada 2012 for client projects: effort assessment

Status: option A is implemented (#122): client projects may use Ada 2012;
`make ada2012-check` keeps it so. Measured on 2027-01-01 with GNAT 16.1
(Alire toolchain `gnat_native`), on `main` with the text and hex
conversions of #120.

<!-- toc -->
**Contents**

- [The question](#the-question)
- [What a client compiler reads](#what-a-client-compiler-reads)
- [Measurements](#measurements)
  - [Specifications](#specifications)
  - [Generic bodies](#generic-bodies)
  - [Inlined bodies](#inlined-bodies)
  - [The rest of the library](#the-rest-of-the-library)
- [Options and effort](#options-and-effort)
  - [A: Ada 2012 clients (recommended)](#a-ada-2012-clients-recommended)
  - [B: the whole library in Ada 2012](#b-the-whole-library-in-ada-2012)
  - [C: keep Ada 2022](#c-keep-ada-2022)
- [What does not change](#what-does-not-change)
- [How the measurements were made](#how-the-measurements-were-made)

<!-- /toc -->

## The question

A client project must compile in Ada 2022 today
([getting-started.md](getting-started.md), section 1; L-27). A new Alire
crate compiles in Ada 2012, and so do many existing projects, coding
standards and qualified toolchains. How much work would it take for
libadacrypt to work with client projects in Ada 2012?

## What a client compiler reads

The library is built with its own switches (`-gnat2022`, `adacrypt.gpr`),
whatever the client uses. What the client's compiler reads with the
client's language version is:

1. every **specification** the client `with`s, directly or indirectly;
2. the **bodies of generics** the client instantiates: an instance is
   compiled as part of the client unit;
3. **bodies of inlined subprograms**, when the client uses front-end
   inlining of all bodies (`-gnatN`; the usual `-gnatn` and `-O2` do not
   parse them with the client's version, see below).

Everything else, the bulk of the library, is never seen by the client
compiler.

## Measurements

### Specifications

All 57 specifications of the profile `full` (portable variant) compiled
with `-gnat2012 -gnatc`:

- **the only Ada 2022 feature in them is the square-bracket aggregate**:
  17 aggregates on 17 lines in 14 files, all but one of the form
  `[others => 0]` (or nested `[others => [others => 0]]`) as default
  values of record components, and `No_Bytes := []` in `adacrypt.ads`;
- replaced by parentheses (and `[]` by `(1 .. 0 => 0)`), **all 57
  specifications compile in Ada 2012 without an error**. Nothing else
  surfaced: expression functions, aspects (`Pre`, `Post`, `Global`,
  `Depends`, `SPARK_Mode`), `'Old`, quantified expressions and the
  GNAT-defined aspects (`Exceptional_Cases`, `Always_Terminates`,
  `Subprogram_Variant`, `Relaxed_Initialization`) are all accepted in Ada
  2012 mode.

The bracket errors are syntax errors, which hide later semantic errors.
That is why the specifications were compiled a second time, with the
brackets replaced: the zero is after the replacement.

### Generic bodies

Clients instantiate four generics: `AES_GCM.Generic_Context`,
`Nonce_Counters.Persistent`, `Random.Fast_Key_Erasure.Generic_RNG` and
`Random.Health.Checked_Fill`. A test client that instantiates the first,
second and fourth and `with`s every public package (`-gnat2012`, at `-O0`
and at `-O2 -gnatn`) failed only in the body of
`Nonce_Counters.Persistent`: **brackets on 7 lines**. `Generic_RNG` has
brackets on 9 lines; the other two bodies have none. With those replaced
the test client compiles.

### Inlined bodies

With `-O2 -gnatn` (inlining across units by the back end) the client
compiled without errors: GNAT does not reject the library's bodies there.
With `-gnatN` (front-end inlining of every body) it also reads the bodies
with `pragma Inline`, and `adacrypt-fault.adb` failed (one bracket line).
`-gnatN` is rarely used (`-gnatn` is the usual switch); supporting it
would mean option B.

### The rest of the library

For reference, not needed for option A: the bodies hold 351 lines with
brackets in 37 files. With those replaced, the only Ada 2022 feature left
is the **iterated component association** (`[for I in ... => ...]`): 14 of
them, in `AES.KW`, `AES_GCM_SIV`, `Argon2.Engine`, `Random.CTR_DRBG` and 8
in `Self_Test`.

## Options and effort

### A: Ada 2012 clients (recommended)

The library keeps Ada 2022 inside and keeps building with `-gnat2022`;
what a client reads becomes Ada 2012.

Done in #122: the aggregates converted, `tools/check_ada2012.py` (`make
ada2012-check`, in `make checks`: all specifications of every variant
directory and the bodies of every generic, with `-gnat2012 -gnatc`),
`make first-program-check` without a language switch, getting-started
section 1 and CONTRIBUTING.md ("Language version"). One thing the
estimate missed: compiled in Ada 2022 with `-gnatwa`, GNAT warns about
every aggregate in parentheses (`-gnatwj`, "obsolescent syntax"), and
the library's projects treat warnings as errors. The 13 files concerned
switch that warning off with a `pragma Warnings` at the top; a client's
compiler does not report it for units it only reads.

| Step | Effort |
|---|---|
| Replace the 17 aggregates in the specifications, the 16 lines in the two generic bodies | mechanical, under an hour |
| A CI check that keeps it so (see below) | 1 to 2 hours |
| Run the client example of getting-started in Ada 2012 in `first-program-check`; drop the Ada 2022 step from section 1 and the troubleshooting line | under an hour |
| Prove, test, all checks; CHANGELOG, L-27 follow-up | as for any PR |

In total about half a day, one PR. Risk: low. `(others => 0)` and
`[others => 0]` mean the same, so proofs, constant-time and stack results
do not change (the build re-checks all of them anyway).

The CI check (for example `make ada2012-check`, part of `make checks`):
compile every specification of both profiles and the bodies of the public
generics with `-gnat2012 -gnatc`, in a scratch directory, and fail on any
error. That catches a new bracket, and any other Ada 2022 construct, in
what clients read, the moment it is written. check_docs could also reject
`[` outside comments in `*.ads`, but the compiler is the better judge.

Rules it adds for contributors: no Ada 2022 syntax in specifications and
generic bodies (aggregates in parentheses there, no iterated component
associations, no declare expressions, no delta aggregates, no `@`).
Brackets remain fine in all other bodies. The style rule of check_docs
(`Bytes_N` instead of `Byte_Array (0 .. N-1)`) is not affected.

### B: the whole library in Ada 2012

Only worth it for a client whose *compiler* must be an Ada 2012 one (an
old or qualified toolchain), or who builds with `-gnatN`:

- option A, plus the 351 bracket lines in the bodies (mechanical) and the
  14 iterated component associations rewritten as loops or helper
  functions (by hand; in `Self_Test` and `Argon2.Engine` they initialise
  constants, so each needs a look at proof and stack use);
- switch `adacrypt.gpr`, the test, fuzz, bench and proof projects to
  `-gnat2012`; re-run every check, including `make ct-arm` and `dudect`;
- about two days. And it does not make the library build on an old
  compiler by itself: the SPARK aspects `Exceptional_Cases` and
  `Always_Terminates` need a recent GNAT in any language mode. Which is
  the oldest GNAT that builds libadacrypt was not measured here.

Recommended only on a concrete request.

### C: keep Ada 2022

No work; the client keeps the one line in `alire.toml` (or
`-gnat2022`). The cost is the first impression: a new Alire project fails
with syntax errors in the library's specifications until the user finds
section 1 of getting-started.

## What does not change

- The library's own code, its proofs and its build switches (option A).
- The Ada version that clients may *use*: Ada 2022 clients work as before.
- Ada 2005 or Ada 95 clients stay out of reach in every option: the
  specifications rely on aspects and expression functions, which are Ada
  2012.

## How the measurements were made

In a scratch directory, with the sources of the profile `full` and the
variants `portable`, `bitsliced`, `linux`, scrubbing off and fault off
copied flat into one directory:

```sh
# 1. the specifications as they are
for f in *.ads; do gcc -c -gnatc -gnat2012 -gnatf -I. "$f"; done
# 2. brackets replaced, then the same again: no errors
sed -i 's/:= \[\];/:= (1 .. 0 => 0);/; s/\[/(/g; s/\]/)/g' *.ads
# 3. a client that with's every public package and instantiates
#    Generic_Context, Persistent and Checked_Fill, at -O0, -O2 -gnatn
#    and -O2 -gnatN
gcc -c -gnat2012 -O2 -gnatn -gnatf -I<sources> client.adb
# 4. all bodies, brackets replaced, to list what else is Ada 2022
for f in *.adb; do gcc -c -gnatc -gnat2012 -gnatf -I. "$f"; done
```

The `sed` line is a measurement aid, not the conversion: it would also
change brackets in comments and strings. The conversion itself goes
through each aggregate (none in the specifications is positional, so
parentheses suffice; a one-element positional aggregate would need a
named association).
