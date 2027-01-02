# Contributing

Thank you for your interest in the libadacrypt.

<!-- toc -->
**Contents**

- [Licence of contributions](#licence-of-contributions)
- [AI-generated contributions](#ai-generated-contributions)
- [Requirements for a change](#requirements-for-a-change)
- [Tests: when and how they run](#tests-when-and-how-they-run)
- [Design principles](#design-principles)
- [API conventions](#api-conventions)
- [Releases](#releases)
- [Learning from mistakes](#learning-from-mistakes)

<!-- /toc -->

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

Some commits are written by AI agents at the maintainer's request and are
committed under the agent's own name: Claude (by Anthropic), and GitHub's
Copilot coding agent for background tasks the maintainer assigns to it.
Such commits:

- carry no `Signed-off-by` line, because an AI cannot make the legal
  statement of the DCO;
- reach `main` only through a pull request that the maintainer has
  reviewed. By merging it, the maintainer takes on the responsibility that
  a DCO sign-off would otherwise express.

The DCO check (`tools/check_dco.sh`, shown to work by
`tools/test_check_dco.sh`) exempts exactly these commit authors:

- `Claude <noreply@anthropic.com>`
- `copilot-swe-agent[bot] <198982749+Copilot@users.noreply.github.com>`

That exemption rests on the review: the maintainer merges only pull
requests whose origin is known (GOVERNANCE.md). A pull request of an AI
agent is treated like one from outside: reviewed against the security
checklist, its code run only in CI or a disposable environment. The
Copilot coding agent reads its instructions from
`.github/copilot-instructions.md` and gets its tools from
`.github/workflows/copilot-setup-steps.yml`.

If you use AI tools for your own contribution, say so in the pull request.
Your sign-off still applies: you certify that you have the right to submit
the result under the project's licence.

## Requirements for a change

- `make all` passes: build, tests and `gnatprove` without unproved checks.
- `make embedded` passes: the library still builds for a light runtime.
- New primitives come with test vectors from their standard (NIST, RFC,
  Project Wycheproof), a note on what is proved, and their row in the
  comparison with BSI TR-02102-1 (docs/tr-02102-1.md).
- Every major change (a new or changed interface, a new primitive or
  variant, a fixed bug) adds or updates tests in the automated suite
  (`tests/`): a fixed bug gets a test that fails without the fix, and
  code that takes input from outside gets a fuzz target or extends one
  (docs/fuzzing.md). New tests are shown to fail on a broken
  implementation before they are trusted (checklist T3). A survivor of
  mutation testing gets a test that kills it, or a line with its reason
  in `tools/mutation_survivors.txt` (docs/mutation.md).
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
- A CI job does the same on pull requests as on `main`; a step that runs
  only on `main` (an upload, a publication) says in a comment why the pull
  request cannot run it, since its failure would show only after the merge
  (docs/lessons-learned.md L-5).
- When the solution of a pull request changes during review, its title
  and description change with it before the merge: the squash merge makes
  the title the commit message on `main`, for good
  (docs/lessons-learned.md L-14).
- A new CI action is pinned to a full commit hash with its version in a
  comment (`uses: owner/repo@<sha> # v1.2.3`); CI rejects anything else.
- The change is reviewed against the
  [security checklist](docs/security-checklist.md); the pull request
  names the items it touches and how each was checked. A new kind of
  mistake goes into the checklist, and a problem found into its
  findings.
- The answers of the OpenSSF Best Practices badge (`.bestpractices.json`)
  link documents and headings as evidence; a change that moves or renames
  them, or changes a practice they describe, updates the answers and runs
  `tools/openssf_answers.py render` (CI checks it, docs/openssf.md).
- A change that adds or removes a unit, or changes its public types,
  public subprograms or `with` clauses, runs `make diagram` and commits
  `docs/architecture/` (CI checks it, docs/architecture.md); a new unit
  is placed in a group in `tools/package_diagram.py`.
- A fact the documentation repeats from the code (exceptions, coverage
  exemptions, units, build options, test vectors, stack bounds) is kept
  consistent by `tools/check_docs.py` (`render` writes the generated
  parts, `check` runs in CI); docs/consistency.md lists what is covered.
  A new statement in prose about a property of the code gets a check, or
  names the one that makes it true.
- A Markdown file of about three A4 pages or more (1500 words of prose)
  has a table of contents; after adding or renaming a heading, run
  `python3 tools/check_docs.py render`, which writes it (CI fails on one
  that is missing or out of date).
- Before a push: `make checks` (seconds: package diagram, documentation
  against the code, mutation lists, OpenSSF answers).
- A type whose `Wipe` makes it unusable (a flag such as `Initialized`)
  checks, with fault detection, that the flag and the secrets are
  cleared and stops otherwise, and gets a fault campaign in
  `tests/src/test_fault.adb` (as `CTR_DRBG.Wipe`).
- A new or changed precondition of a public subprogram gets a line in
  `tools/preconditions.txt`: how a build without assertions refuses a
  call that breaks it, and the test that shows it.
- A change that alters a practice the OSCAL component definition
  describes (docs/oscal.md) updates it in the same pull request.
- A change that users notice (new or changed interface, fixed bug,
  security fix, changed requirement) adds a line under "Unreleased" in
  CHANGELOG.md.
- Code, comments and documentation are in English.

## Tests: when and how they run

| When | What | How |
|---|---|---|
| Before you push | build, tests in dev and release builds, proofs | `make all` (and the other targets of the README, "Building", for what you changed) |
| Every pull request and every push to `main`, and by hand ("Run workflow" in the Actions tab, any branch) | everything below; the jobs of a run in parallel, but each job for one run at a time (the others wait in a queue), and a job that starts after another job of its run has failed stops at once (fail-fast); a new push to a pull request cancels the runs of its earlier commits. The required job "Build, test and prove (Linux)" collects all results, and a failure blocks the merge | `.github/workflows/ci.yml` |
| | builds (dev, release, no entropy source), examples | `make build`, `make examples` |
| | tests, constant time, hardening, fault campaign, measured timing, proofs, for every architecture variant, on x86-64 and ARM64 | `make test`, `ct-check`, `hardening-check`, `fault-check`, `dudect`, `prove` |
| | optimization levels, stack scrubbing, profile high_integrity | `make opt-check`, `STRUB=all ...` |
| | light runtime, stack bounds, constant time on Cortex-M (QEMU) | `make embedded`, `stack-check`, `ct-arm` |
| | coverage (statement, decision, MC/DC) | `make coverage` |
| | the oldest supported GNAT | job "Oldest supported GNAT" |
| | fuzzing, one minute per target | `make fuzz` |
| | release artefacts, `acl-check.sh` against the published release | `make release-check` |
| | DCO sign-off, dependency review, CodeQL | jobs of the same names |
| | (a pull request that changes only documentation skips the builds; a run by hand runs everything) | |
| Weekly | fuzzing, 30 minutes per target; OpenSSF Scorecard | `.github/workflows/fuzz.yml`, `scorecard.yml` |
| Before a release | `make release-tag` repeats the release checks locally | docs/releases.md |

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

Language version:

- The library is Ada 2022 and SPARK, but what a client's compiler reads
  must be Ada 2012: the specifications and the bodies of generics. There,
  aggregates take parentheses (`(others => 0)`, not `[others => 0]`; an
  empty array `(1 .. 0 => 0)`), and there are no iterated component
  associations, declare expressions, delta aggregates or `@`. GNAT in
  Ada 2022 calls aggregates in parentheses obsolescent (`-gnatwj`, part
  of `-gnatwa`), so such a file starts with `pragma Warnings (Off, "array
  aggregate using () is an obsolescent syntax*");` and a comment. Other
  bodies may use all of Ada 2022. `make ada2012-check` (in `make checks`)
  compiles what clients read with `-gnat2012`; see
  [docs/ada-2012-assessment.md](docs/ada-2012-assessment.md).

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
