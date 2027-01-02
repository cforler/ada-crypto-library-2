# Architecture: packages and their dependencies

[`architecture/packages.pdf`](architecture/packages.pdf) shows every
unit of `src/` as one box: a package specification (`.ads`) together
with its body (`.adb`), all variants of `src/` in one box. It is
generated from the sources by `tools/package_diagram.py` and checked in
CI, so it always shows the code as it is.

## Reading the diagram

Each box has three compartments, like a UML class:

1. the stereotypes and the name of the unit;
2. the public types and exceptions (those before the private part);
3. the public subprograms.

A fourth row, "uses:", names the foundation units the box depends on.

| Stereotype | Meaning |
|---|---|
| «private» | private child unit: only the library itself can use it |
| «generic» | generic unit, instantiated by the user or the library |
| «instance» | instance of a generic unit of the library |
| «renaming» | another name for a unit |
| «variant a\|b» | the spec or body is chosen at build time from these source directories (docs/build-options.md) |
| «spec only» | a specification without body (types, constants) |

| Arrow | Meaning |
|---|---|
| solid black | `with` in the specification: the unit's interface depends on the target |
| dashed grey | `with` in the body only: an implementation detail |
| green, circle at the parent | child package of |
| purple dashed «bind» | generic instance of |
| orange dotted | renaming of |

Arrows point from the user to the used unit. So that the picture stays
readable, there are no arrows to the foundation units used almost
everywhere (`Memory`, `Memory.Scrub_Stack`, `Fault`, `Constant_Time`,
`Tag_Compare`) and to the root package `Adacrypt`; the row "uses:"
names them.

The groups (Foundation, Block cipher and field arithmetic, Key wrap,
MAC and KDF, AEAD, Nonces, Random, Profile full only, Power-on self test) are set in
`GROUPS` at the top of `tools/package_diagram.py`.

## Keeping it up to date

```sh
make diagram        # writes docs/architecture/packages.dot and .pdf (needs Graphviz)
```

The diagram changes only when a unit is added or removed, or when its
public types, public subprograms, `with` clauses or kind change; other
edits leave it as it is. CI (job "Changes", step "Package diagram up to
date") refuses a pull request whose diagram is out of date:

- `packages.dot` must be exactly what `tools/package_diagram.py`
  generates from `src/` now;
- the title line of `packages.pdf` names the SHA-256 of the `.dot` it was
  rendered from, and that must be the digest of the current `.dot`
  (read with `pdftotext`, so the check needs no Graphviz and does not
  depend on its version);
- a new unit must be placed in one of the groups, otherwise generation
  stops with its name.

`tools/test_package_diagram.sh` shows that the check refuses each of
these errors.

## Design decisions visible in the diagram

- **Concrete AES, no generic block cipher.** The first Ada Crypto Library
  (0.8.x, [cforler/Ada-Crypto-Library](https://github.com/cforler/Ada-Crypto-Library))
  composed modes and MACs
  as generics over a generic block cipher package
  (`Crypto.Symmetric.Blockcipher`, `Mode.CTR`, `MAC.CMAC`), with the key
  held in package-level state. libadacrypt uses AES only (the block cipher
  BSI TR-02102-1 recommends) and limited private context types, one per
  key, each with a `Wipe`. Platform variants are chosen by source
  directory at build time rather than by generic parameters, so every
  variant is proved and tested as the code that runs.
- **Engines are private.** `AES_GCM.Engine`, `AES_Core`, `AES_CTR`,
  `AES.Inverse`, `GF128`, `Tag_Compare`, `Fault`, `Arch` and `Random_Nonces` are
  private: users see only contexts with contracts, never the building
  blocks. The inverse cipher is a private child of `AES`, so that only
  `AES.KW` (a child of `AES` for that reason) can use it.
- **Platform access in few places.** Only `Fork`, `Random.Entropy.Platform`
  and (profile full) `File_IO` call the operating system; each has a
  variant without it.

## Open design questions

Found in a review of the diagram (December 2026), to be decided before or
with the primitives they concern:

- **AES decryption** (resolved with AES-KW/KWP). `AES` encrypts only,
  which is all that counter mode, GCM, GCM-SIV, CMAC and SIV need;
  AES-KW and AES-KWP unwrap with the inverse cipher. It is the private
  child `AES.Inverse` and works on the forward key schedule (the AES-NI
  body applies AESIMC to the round keys as it goes), so no second
  schedule is kept; the first Ada Crypto Library separated `Oneway_Blockcipher` from
  `Blockcipher` with the same aim.
- **Counter mode in five places** (resolved in #82). `AES_CMAC.SIV`,
  `AES_GCM_SIV`, `AES_GCM.Engine`, `Random.CTR_DRBG` and
  `Random.Fast_Key_Erasure.Generic_RNG` each built counter blocks and
  called `AES.Encrypt_Blocks`. The private package `AES_CTR` now does it
  once, for the three counter formats they use.
- **`Random.Entropy` depended on its consumers** (resolved). Its
  specification named `AES_GCM`, `Random.CTR_DRBG` and both
  fast-key-erasure generators to offer an `Initialize` for each, so every
  new consumer enlarged it. Now `Random.Entropy` is only the source
  (`Get_Random`); seeding generators and AES-GCM contexts from it is the
  layer `Random.Seeding` above both.
- **Names** (resolved). The private `Nonces` (random nonces, used only by
  `AES_GCM`) sat beside the public `Nonce_Counters`; it is now
  `Random_Nonces`. `AES_SIV` was a second name for `AES_CMAC.SIV`; the
  renaming is gone, and AES-SIV is `AES_CMAC.SIV`, as AES key wrap is
  `AES.KW`: a mode that uses the internals of its primitive is its child.
