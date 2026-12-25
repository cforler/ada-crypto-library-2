# Contributing

Thank you for your interest in the Ada Crypto Library 2.0.

## Licence of contributions

All contributions are accepted under the Apache License, Version 2.0, the
licence of this project.

Every commit must be signed off under the
[Developer Certificate of Origin 1.1](https://developercertificate.org/):

```
git commit -s
```

This adds a line `Signed-off-by: Your Name <your@email>` to the commit
message. By adding it you certify that you wrote the change, or otherwise
have the right to submit it under the project's licence. CI checks every
commit of a pull request (job "DCO sign-off", `tools/check_dco.sh`); to
sign off commits you already made: `git rebase --signoff main`.

## AI-generated contributions

Some commits are written by an AI assistant (Claude, by Anthropic) and
are committed under its own name. Such commits:

- carry no `Signed-off-by` line, because an AI cannot make the legal
  statement of the DCO;
- reach `main` only through a pull request that the maintainer has
  reviewed. By merging it, the maintainer takes on the responsibility that
  a DCO sign-off would otherwise express.

The DCO check exempts commits whose author is `Claude
<noreply@anthropic.com>`. That exemption rests on the review: the
maintainer merges only pull requests whose origin is known (GOVERNANCE.md).

If you use AI tools for your own contribution, say so in the pull request.
Your sign-off still applies: you certify that you have the right to submit
the result under the project's licence.

## Requirements for a change

- `make all` passes: build, tests and `gnatprove` without unproved checks.
- `make embedded` passes: the library still builds for a light runtime.
- New primitives come with test vectors from their standard (NIST, RFC,
  Project Wycheproof) and a note on what is proved.
- The high-integrity core (`src/`) passes `make high-integrity` (see
  `high_integrity.adc` and `docs/high-integrity.md`).
- `make coverage` passes: no statement, decision or MC/DC violation
  outside exempted regions; a new exemption needs a justification (see
  `docs/high-integrity.md`).
- No branches, memory accesses or divisions that depend on secret data.
- A public operation that handles secrets ends with
  `Memory.Scrub_Stack` (also before re-raising in an exception handler)
  and is added to `Test_Stack_Scrub`; every type that holds secrets has a
  `Wipe` and is added to `Test_Wipe` and `Test_Wipe_Stack`.
- A new object with state that must not repeat (a generator, a nonce
  source) records `Fork.Current` when it is set up, refuses in a copy
  made by fork, and is added to `Test_Fork`.
- A new CI action is pinned to a full commit hash with its version in a
  comment (`uses: owner/repo@<sha> # v1.2.3`); CI rejects anything else.
- The change is reviewed against the
  [security checklist](docs/security-checklist.md); the pull request
  names the items it touches and how each was checked. A new kind of
  mistake goes into the checklist, and a problem found into its
  findings.
- A change that users notice (new or changed interface, fixed bug,
  security fix, changed requirement) adds a line under "Unreleased" in
  CHANGELOG.md.
- Code, comments and documentation are in English.

## Design principles

Every interface is checked against these principles. Where two of them
conflict, the lower number wins.

1. **Security before convenience.** When the two collide, the safe
   interface wins.
2. **Hard to misuse.** The safe way is the short way; dangerous things
   need an explicit, visible path (as `AES_GCM.Explicit_Nonce` for
   nonces chosen by the caller).
3. **High integrity first.** The core (`src/`) needs no dispatching, no
   heap and no exception handlers; conveniences such as file encryption
   live in the profile `full`.
4. **One pattern per task.** The same thing has the same name and the
   same order of parameters in every package (see the conventions
   below).
5. **Terms of the standards** where a standard exists (NIST SP 800-38D,
   SP 800-90A), otherwise common Ada names, unless that breaks
   principle 4: every generator is set up with `Initialize`, although
   SP 800-90A says Instantiate.
6. **The common case in one line.** No detours for the usual use, such
   as a helper key to seed a generator.

## API conventions

Interfaces follow the same patterns everywhere, so that one package
explains the next.

Reporting failures:

- `Success : out Boolean` when the caller has only one way to react.
  `Decrypt` must use it: a status that tells why a tag does not match
  would help an attacker.
- A status type when the caller must react differently to different
  failures (`CTR_DRBG.Status`, `Files.File_Status`). Its first value is
  `Success`.
- An exception only for misuse that the preconditions exclude (defensive
  `Program_Error`) and when no randomness is available (`Random_Error`).
  See `docs/high-integrity.md`.

Order of parameters:

1. context or state
2. nonce, where it is an input
3. associated data
4. other inputs (data; when decrypting, also the tag)
5. outputs
6. success or status
7. parameters with default values

Names:

- `Initialize` sets up every object: contexts, counters and all random
  generators, CTR_DRBG included (SP 800-90A calls it Instantiate; one
  name for one concept is easier on developers). Generators also have
  `Reseed`; CTR_DRBG keeps the SP 800-90A name `Generate` next to
  `Get_Random`.
- `Wipe` always erases secrets; its parameter has mode `out`, so it
  works on objects in any state, initialized or not.
- "Message" and "Ciphertext" (C = E_K (M)), never "Plaintext".
- "Nonce", never "IV"; parameters named after their role
  (`Chosen_Nonce`, `Received_Nonce`).
- Paths are `Input_Path` and `Output_Path`.

## Releases

Releases are made by the maintainer from signed tags on `main`, created
with `make release-tag`; roles and access are described in
[GOVERNANCE.md](GOVERNANCE.md); the process and how users check a release are in
[docs/releases.md](docs/releases.md).
Changes to what a release contains (the paths in
`tools/release_archive.sh`) must keep the archive free of executable files
(`make release-check` fails otherwise).

## Learning from mistakes

When something goes wrong in our processes (a release, a review, CI, the
way we work), we do not only fix the instance: we change the process so
that the same kind of mistake cannot happen again, preferably by a check
that refuses it, and record it in
[docs/lessons-learned.md](docs/lessons-learned.md). Security findings in
the code go to the findings table of
[docs/security-checklist.md](docs/security-checklist.md) instead.
