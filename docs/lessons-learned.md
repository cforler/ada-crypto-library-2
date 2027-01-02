# Lessons learned

Mistakes in our own processes (release, review, CI, workflow) and what we
changed so that the same kind of mistake cannot happen again. Security
findings in the code are recorded in the findings table of
[security-checklist.md](security-checklist.md); this file is for the
processes around the code.

The rule: after a mistake, it is not enough to fix the instance. We ask
why the process allowed it and change the process, preferably so that a
tool refuses the mistake (a check, a script, a CI step) rather than a
sentence asking people to be careful. Blame is not the point; the entry
names what happened, not who.

Each entry: what happened, why the process allowed it, what changed, and
how we know the change works (a check that can fail).

<!-- toc -->
**Contents**

- [L-1: Release tag did not match the version in `alire.toml` (2026-12-25)](#l-1-release-tag-did-not-match-the-version-in-aliretoml-2026-12-25)
- [L-2: The instructions for checking a release could not be followed as written (2026-12-25)](#l-2-the-instructions-for-checking-a-release-could-not-be-followed-as-written-2026-12-25)
- [L-3: The oldest supported GNAT was stated, but never tested (2026-12-25)](#l-3-the-oldest-supported-gnat-was-stated-but-never-tested-2026-12-25)
- [L-4: A proposal URL too long for the server (2026-12-25)](#l-4-a-proposal-url-too-long-for-the-server-2026-12-25)
- [L-5: A CI job that behaved differently on main (2026-12-25)](#l-5-a-ci-job-that-behaved-differently-on-main-2026-12-25)
- [L-6: A script that only worked when called through python3 (2026-12-26)](#l-6-a-script-that-only-worked-when-called-through-python3-2026-12-26)
- [L-7: A table that said "exactly" and was not (2026-12-26)](#l-7-a-table-that-said-exactly-and-was-not-2026-12-26)
- [L-8: A compiled Python file in a commit (2026-12-26)](#l-8-a-compiled-python-file-in-a-commit-2026-12-26)
- [L-9: Mutants killed by the mutant before them (2026-12-26)](#l-9-mutants-killed-by-the-mutant-before-them-2026-12-26)
- [L-10: A promise in prose that the code did not keep (2026-12-26)](#l-10-a-promise-in-prose-that-the-code-did-not-keep-2026-12-26)
- [L-11: Tests that ran the previous mutant (2026-12-26)](#l-11-tests-that-ran-the-previous-mutant-2026-12-26)
- [L-12: The package diagram forgotten again (2026-12-26)](#l-12-the-package-diagram-forgotten-again-2026-12-26)
- [L-13: The previous mutant's failure, once more (2026-12-28)](#l-13-the-previous-mutants-failure-once-more-2026-12-28)
- [L-14: A commit on main named after a discarded solution (2026-12-28)](#l-14-a-commit-on-main-named-after-a-discarded-solution-2026-12-28)
- [L-15: A stack bound over the limit, and make stack-check passed (2026-12-30)](#l-15-a-stack-bound-over-the-limit-and-make-stack-check-passed-2026-12-30)
- [L-16: A warning that changed the code (2026-12-31)](#l-16-a-warning-that-changed-the-code-2026-12-31)
- [L-17: make bench did not compile on main (2026-12-31)](#l-17-make-bench-did-not-compile-on-main-2026-12-31)
- [L-18: GCC removed SHA-2 computations under link-time optimization (2026-12-31)](#l-18-gcc-removed-sha-2-computations-under-link-time-optimization-2026-12-31)
- [L-19: a fuzz target broken by an API change reached CI (2026-12-31)](#l-19-a-fuzz-target-broken-by-an-api-change-reached-ci-2026-12-31)
- [L-20: a stack-scrub check failed on one machine only (2026-12-31)](#l-20-a-stack-scrub-check-failed-on-one-machine-only-2026-12-31)
- [L-21: a fresh machine could not build the project (2026-12-31)](#l-21-a-fresh-machine-could-not-build-the-project-2026-12-31)
- [L-22: scripts without the executable bit reached CI again (2027-01-01)](#l-22-scripts-without-the-executable-bit-reached-ci-again-2027-01-01)
- [L-23: a rule of the checklist that nothing enforced (2027-01-01)](#l-23-a-rule-of-the-checklist-that-nothing-enforced-2027-01-01)
- [L-24: a benchmark that measured nothing (2027-01-01)](#l-24-a-benchmark-that-measured-nothing-2027-01-01)
- [L-25: a suppression the policy promised, but CI could not see (2027-01-01)](#l-25-a-suppression-the-policy-promised-but-ci-could-not-see-2027-01-01)
- [L-26: pushed without running the checks (2027-01-01)](#l-26-pushed-without-running-the-checks-2027-01-01)
- [L-27: a guide nobody had followed (2027-01-01)](#l-27-a-guide-nobody-had-followed-2027-01-01)
- [L-28: constant-time code checked at one optimization level only (2027-01-01)](#l-28-constant-time-code-checked-at-one-optimization-level-only-2027-01-01)
- [L-29: a stack test that depended on the runner (2027-01-01)](#l-29-a-stack-test-that-depended-on-the-runner-2027-01-01)
- [L-30: superseded pull-request runs held the runners (2027-01-02)](#l-30-superseded-pull-request-runs-held-the-runners-2027-01-02)
- [L-31: one timing outlier failed the required job (2027-01-02)](#l-31-one-timing-outlier-failed-the-required-job-2027-01-02)
- [L-32: mutation runs that could not tell anything (2027-01-02)](#l-32-mutation-runs-that-could-not-tell-anything-2027-01-02)
- [L-33: six pull requests shared twenty runners (2027-01-02)](#l-33-six-pull-requests-shared-twenty-runners-2027-01-02)
- [L-34: one queue for all jobs of the same matrix index (2027-01-02)](#l-34-one-queue-for-all-jobs-of-the-same-matrix-index-2027-01-02)

<!-- /toc -->

## L-1: Release tag did not match the version in `alire.toml` (2026-12-25)

**What happened.** The first release tag `v2.0.0-alpha.1` was pushed
while `alire.toml` on `main` still said `2.0.0-dev`. The release workflow
refused it as designed; nothing was published. The tag was deleted, the
version set in #65, and the tag created again; the release then succeeded.

**Why the process allowed it.** The tag name was typed by hand, and the
order "version pull request first, then tag" was only written in
docs/releases.md. Nothing checked it before the push; the only check was
in the release workflow, after the tag was public.

**What changed** (#66):
- `make release-tag` (`tools/release_tag.sh`) creates the tag; its name
  comes from `alire.toml`, so tag and version cannot differ. Before
  tagging it makes the checks of the release workflow locally: clean
  tree, HEAD equals `origin/main`, no `-dev` version, Semantic
  Versioning, no existing tag, `make release-check`.
- docs/releases.md: the steps use `make release-tag`; a release
  checklist; what to do when the workflow refuses a tag.
- The workflow's error message says how to recover.

**How we know it works.** `tools/test_release_tag.sh` (part of
`make release-check`, run in CI) checks that the script refuses a `-dev`
version and a version that is not Semantic Versioning, and creates no tag
then.

## L-2: The instructions for checking a release could not be followed as written (2026-12-25)

**What happened.** Following docs/releases.md to check the first release,
`gh attestation verify` was run without the file at hand: the
instructions did not say how to download the release files. The tag
check would also have failed: for SSH-signed tags `git tag -v` needs a
list of allowed signers, and `https://github.com/cforler.keys` does not
list SSH signing keys.

**Why the process allowed it.** The instructions were written, but
nobody had followed them step by step from an empty directory before
the release.

**What changed** (#67): docs/releases.md starts with downloading
(`gh release download`), checks the provenance with the expected
workflow and tag, explains what the attestation shows, and gives the
allowed-signers command with the SSH signing keys from the GitHub API.
The release checklist already asks to check one download as described;
that step is what found this. `acl-check.sh` now makes all checks in one
go, and CI runs it against the published release
(`tools/test_acl_check.sh`), so instructions and reality cannot drift
apart again unnoticed.

## L-3: The oldest supported GNAT was stated, but never tested (2026-12-25)

**What happened.** `alire.toml` says `gnat = ">=14"`, and the README
"GNAT 14 or later". Building the fuzz targets with Ubuntu's GNAT 14.2
showed that GNAT 14 crashed (an internal compiler error, "GNAT BUG
DETECTED") on the postcondition of `Fault.Inject` in dev builds
(`-gnata -gnatVa`); GNAT 14.1 from Alire does the same. Release builds,
the default for users, were not affected. The tests, the constant-time
harness and the benchmarks did not build either: GNAT 14 warns about
state that a later call overwrites on purpose, and warnings are errors
there.

**Why the process allowed it.** The minimum was derived from the
language features the library uses (#60), not from a build: CI tested
only the one fixed GNAT 16.1. A claim about a version that no check
runs is a guess.

**What changed** (#68):
- `Fault.Inject` turns validity checks off in its bodies (a procedure
  that does nothing, or corrupts on purpose in fault simulation); GNAT 14
  compiles it then.
- The test, constant-time and benchmark projects use `-gnatwM` (that
  warning is expected there).
- CI job "Oldest supported GNAT (14.1)": builds (dev, release, no
  entropy source), tests (dev, release), constant time, fault campaign,
  the profile high_integrity as built, examples. The required job
  collects it.
- Checklist B5: the stated oldest GNAT is tested in CI.

**How we know it works.** The new job fails on the code before this
change (compiler crash) and passes after it; locally with GNAT 14.1.3:
1397 tests passed (dev and release), ct-check and fault campaign passed.


## L-4: A proposal URL too long for the server (2026-12-25)

**What happened.** `tools/openssf_answers.py url passing` printed one URL
of about 17 000 characters for the 67 answers of the level "passing";
bestpractices.dev answered "URI Too Long". The six URLs of one section
each, made by hand, worked.

**Why the process allowed it.** The URLs for the baseline levels (about
6 000 characters) had worked, and nobody had tried the longest one before
handing it over. Nothing in the script knew of a limit.

**What changed** (#76): `url` splits a level into as many URLs as needed,
none longer than 8 000 characters, numbered as parts to open and save in
turn (proposals fill only empty fields, so the parts do not interfere).
`diff` compares the site with the file, so it is seen at once whether
everything arrived.

**How we know it works.** `url passing` now prints three URLs of at most
8 000 characters; `diff` listed the remaining differences on the site.

## L-5: A CI job that behaved differently on main (2026-12-25)

**What happened.** The CodeQL job (#74) uploaded its results to code
scanning only on pushes to `main`, never on pull requests. On `main` the
upload failed: the repository has CodeQL's default setup on, and GitHub
refuses results of a workflow beside it. The pull requests had been
green, so the failure appeared only after the merge, in the required job
of `main`.

**Why the process allowed it.** The job had a path (the upload) that
pull requests never took; CI on a pull request cannot test what only
happens on `main`.

**What changed** (#77): the job never uploads (the default setup fills
code scanning) and needs only read permissions; it does the same on pull
requests and on `main`. Rule for new jobs: no step that runs only on
`main` unless the pull request runs an equivalent, or the job says why
not (CONTRIBUTING.md).

**How we know it works.** The pull request runs exactly the steps `main`
will run; CI on `main` after the merge is green.

## L-6: A script that only worked when called through python3 (2026-12-26)

**What happened.** The new mutation workflow (#85) ran
`tools/mutation.py` directly; all eight shards failed at once with
"Permission denied". The file had been committed without the executable
bit. Locally the tool had always been started as `python3
tools/mutation.py`, which does not need the bit, so every local run
passed.

**Why the process allowed it.** Nothing checked the mode of a file in
git, and the local runs used a different way of starting the script
than the Makefile and the workflow. Fourteen other scripts in `tools/`
had a `#!` line without the bit; they were only ever called through
`python3`, so it had not mattered yet.

**What changed** (#85): every tracked script with a `#!` line is now
executable, and a CI step ("Scripts with a shebang are executable")
fails on one that is not.

**How we know it works.** Before the fix the same check listed the
fifteen scripts; afterwards none, and the mutation shards start.

## L-7: A table that said "exactly" and was not (2026-12-26)

**What happened.** A review of the documentation against the code (#86)
found the exceptions table of docs/high-integrity.md, which says the core
raises exceptions "in exactly these places", missing most of them:
AES-CMAC, the CMAC KDF, AES-SIV, AES-GCM-SIV, CTR_DRBG's input checks,
the fork check of AES-GCM (reachable) and the `Program_Error` of fault
detection. Integrators design their safe state around that table. The
same review found the coverage exemptions table missing four units, the
README's list of test vectors missing AES-CMAC and the KDF, public units
without a row in the status table, and a comment pointing to a document
that never existed. The external source audit found another case: a
statement in docs/build-options.md about the code that the code does not
keep.

**Why the process allowed it.** Each pull request that added a `raise`,
an exemption or a vector file was reviewed against the checklist, but
nothing tied a fact in a document to its source in the code: the second
place was updated when someone remembered it. Only the package diagram,
the OpenSSF answers and the OSCAL definition had generators or checks.

**What changed** (#86): `tools/check_docs.py` generates the table of
test vectors and checks the exceptions and exemptions tables (against
every `raise` and `Exempt_On`), the status table (against the specs), the
scenario variables (gpr, alire.toml, docs), the stack table (in `make
stack-check`), paths and links; CI runs it with a test that shows each
check refusing what it should find. docs/consistency.md lists what is
covered and what is not. CONTRIBUTING: a statement in prose about the
code gets a check or names the one that makes it true.

**How we know it works.** `tools/test_check_docs.sh` makes each kind of
difference in a copy of the repository and expects a refusal; the stack
check was shown to refuse a changed value in either document.

## L-8: A compiled Python file in a commit (2026-12-26)

**What happened.** #85 committed `tools/__pycache__/mutation.cpython-313.pyc`:
`git add -A` picked up the cache that Python writes next to an imported
script.

**What changed** (#86): `.gitignore` excludes `__pycache__/` and `*.pyc`;
the file is removed.

## L-9: Mutants killed by the mutant before them (2026-12-26)

**What happened.** A local mutation run on `AES_GCM.Files` reported seven
mutants of the backlog as killed, among them a deleted `Close` and a
deleted `Memory.Wipe`, all by the same failing test ("Files, 0 bytes ...
encrypt"). The cause was not the mutants: a mutant before them had
skipped the removal of a file in `tests/tmp`, and every later run of the
test suite found that file and failed. Kills of this kind make the test
suite look better than it is, which is the opposite of what mutation
testing is for; the first full run (#85) may contain some.

**Why the process allowed it.** The tool reset the sources between
mutants, but not the files the tests write; the tests create `tests/tmp`
if it is missing and assume it holds nothing from an earlier run.

**What changed** (#87): every run of the test suite by
`tools/mutation.py` starts without `tests/tmp`. A pull request that
changes the tool runs every mutant and may rebuild the backlog from that
run (the ratchet does not apply to it, docs/mutation.md); this one does,
so the backlog reflects real survivors. The same pull request makes the
id of a mutant independent of identical lines elsewhere in the file
(before, one more `Memory.Scrub_Stack;` renumbered every later one, and
their reviews were lost).

**How we know it works.** The same local run with the fix reports the
seven mutants as survivors again, as the CI run did.

## L-10: A promise in prose that the code did not keep (2026-12-26)

**What happened.** docs/build-options.md said that the defensive checks
behind every precondition are always on. The external source audit
found three public subprograms whose bodies did not repeat their
precondition (F4 `Nonce_Counters.Next`, F7 `CTR_DRBG.Generate`, F8 the
CMAC KDF). A test of every length relation in a release build, written
for the fix, found more: encryption into too long a buffer and
decryption of a valid message into one were accepted with the extra
bytes left as they were, `AES.Encrypt_Blocks` left a partial block
unencrypted, `Constant_Time.Equal` compared only as far as the shorter
array.

**Why the process allowed it.** The promise was a sentence. The checks
that existed had been added one by one, mostly for uninitialized
contexts; nothing listed the preconditions or asked, for each, what a
build without assertions does when a caller breaks it. The tests ran in
the release build, but only for the cases someone had thought of.

**What changed** (#89): `tools/preconditions.txt` records, for every
public subprogram with a precondition, how a release build refuses a
call that breaks it (a check in the body, a refusing result, Ada's
run-time checks, a callee, or why breaking it is harmless) and the test
that shows it. `tools/check_docs.py` fails when a public precondition has
no line, when a precondition changed since its line was reviewed (a
fingerprint), when a "checked" body has no raise with its name, or when
the named test does not exist. `Test_Preconditions` covers the length
relations. CONTRIBUTING: a new precondition gets a line.

**How we know it works.** The new tests fail on the old code in the
release build; `tools/test_check_docs.sh` shows each part of the check
refusing a missing line, a changed precondition, a missing raise and a
missing test.

## L-11: Tests that ran the previous mutant (2026-12-26)

**What happened.** In the mutation runs of #89 two mutants changed their
result from one run to the next. One, the deletion of `AES.Wipe (K2)` in
`AES_CMAC.SIV.Initialize`, was "killed" by a failed postcondition of
another procedure, the very failure of the mutant before it; removed
from the backlog on the strength of that kill, it survived the next run
and made the report fail. The other was a mutant of the second line of a
`pragma Loop_Invariant`, which the tool should not have made at all.

**Why the process allowed it.** The tool compiled each mutated file
anew, but left the decision to link to gprbuild, which compares
timestamps: an object and the executable written in the same moment
let the old executable pass for up to date, and the test suite ran the
previous mutant. The tool skipped pragmas by their first line only.

**What changed** (#90): before each build the tool deletes the test (and
ct-check) executable, so a new one is always linked; every line of a
pragma that runs over several lines is skipped. The pull request runs
every mutant again and rebuilds the backlog from that run.

**How we know it works.** The kill was traced to the mutant before it
(the same failure, in the same shard); the full run of #90 is the
check that results no longer depend on the order.

## L-12: The package diagram forgotten again (2026-12-26)

**What happened.** #91 added `with Adacrypt.Fault` to `CTR_DRBG` and the
fast-key-erasure generator; the package diagram was not regenerated, and
CI ("Package diagram up to date") failed. CONTRIBUTING asks for `make
diagram` when dependencies change, but the rule was not followed.

**Why the process allowed it.** The checks that need no build ran only
in CI, minutes after the push, one job among many; nothing made running
them locally a habit.

**What changed** (#91): `make checks` runs, in seconds, the checks of the
job "Changes" that need no build (package diagram, documentation against
the code, mutation lists, OpenSSF answers); CONTRIBUTING asks for it
before every push. The CI check stays the guarantee.

**How we know it works.** `make checks` reports the stale diagram on the
commit before the fix and passes after it.

## L-13: The previous mutant's failure, once more (2026-12-28)

**What happened.** After the fix of L-11, a mutation run of #92 again
counted a mutant (`77d30b3fef1a`, a deleted clearing in a branch no
test reaches) as killed with exactly the failure of the mutant before it
in the same shard; the next run had it survive. Run locally in the same
order, the pair behaved correctly, so the cause could not be pinned
down.

**Why the process allowed it.** L-11 removed one way of running a stale
executable (gprbuild skipping the link), but nothing checked the result:
that the executable the tests ran was in fact built from the mutant.

**What changed** (#93): after each build the tool compares the test
executable with the one built before; a mutant must change it. If it did
not, the tool compiles everything anew (and a mutant that still gives
the same executable compiles to the same code). `--ids` reruns chosen
mutants in a chosen order, to check a doubtful result.

**How we know it works.** The pair reruns correctly with the check; the
full run of #93 and the weekly runs show whether results still depend
on the order.

## L-14: A commit on main named after a discarded solution (2026-12-28)

**What happened.** #94 (audit F6) began as "Strub by default with fault
detection". CI on ARM64 showed that strub does not close the gap, and
the decision changed: the handler of the exception must call
`Memory.Scrub_Stack`, and the defaults of `ADACRYPT_STRUB` stay. The
description of the pull request was rewritten, its title was not. The
squash merge made the title the commit message: `main` now says
"Strub by default with fault detection (audit F6) (#94)" for a commit
that does the opposite. The CHANGELOG and the documents are right; the
history cannot be changed.

**Why the process allowed it.** Nothing asked whether the title still
fits when a pull request changes direction; only the description was in
view, and the title is the part that stays.

**What changed** (#95): a rule in CONTRIBUTING.md and a box in the pull
request template: title and description describe the change as it is
when merged. When the decision changes, the title is changed in the
same step as the description.

**How we know it works.** It is a rule, not a check: a title cannot be
compared with code. The box asks at every merge.

## L-15: A stack bound over the limit, and make stack-check passed (2026-12-30)

**What happened.** The first version of `Argon2.Derive` needed 16 096
bytes of stack (8 448 without scrubbing): three blocks of 1 KiB on the
stack at once in the address generator, two in `G`, one more each for
H0, H' and the last block. `tools/stack_bound.py` marked it "> limit"
(12 288) and exited with status 1, but `make stack-check` went on: the
recipe piped its output through `tee`, and a shell without `pipefail`
returns the status of the last command of a pipe, `tee`'s. Only the
next step (the stack table in the documents) failed, for another reason.
Had the documents been updated first, the target would have passed. It
would also have hidden a real gap: `Scrub_Stack` clears 8 KiB, less
than the operation used.

**Why the process allowed it.** The limit was checked by a program
whose status the Makefile threw away; no one reads the "> limit" mark
in a log that ends in success.

**What changed** (#104): the Makefile runs every recipe in bash with
`-o pipefail`, so any failing command in a pipe fails the target, and
`tools/check_docs.py` (`check_makefile_pipes`) reports a pipe in a
recipe if `pipefail` is ever removed. Argon2 now keeps one block on the
stack per frame (`G`, `Next_Addresses`, `First_Blocks` and `Final_Hash`
are not inlined and never on the stack together): 3 120 bytes without
scrubbing.

**How we know it works.** With `.SHELLFLAGS` set back to `-c`,
`check_docs` reports the three pipes of the Makefile; with the old
Argon2, `make stack-check` stops at the bound.

## L-16: A warning that changed the code (2026-12-31)

**What happened.** `restrictions.adc` had `pragma Restriction_Warnings
(No_Tasking)` for the library's units, meant to warn only. The first
`Argon2.Parallel` declared its worker tasks in a block of `Compute`
(warnings for this one unit switched off). The tests of the vectors
failed: the block did not wait for its tasks. The caller computed the
tag from a memory the workers had not yet filled and left `Compute`
while they went on working on its stack frame, which was gone (a
validity check on H0 found it). A program of ten lines shows it with
GNAT 16: under `Restriction_Warnings (No_Tasking)` the compiler leaves
out the waiting at the end of the block, as if the restriction held;
without it, the block waits. Of the restrictions in the file, only
`No_Tasking` changes the code.

**Why the process allowed it.** Nothing; the tests caught it on the
first run. But the file said that `Restriction_Warnings` "imposes
nothing", and that is not true for this one.

**What changed** (#105): `No_Tasking` is no longer in
`restrictions.adc` (it stays in `high_integrity.adc`, whose profile has
no `src/full`); the file says why. `tools/check_docs.py`
(`check_tasking`) reports a task or protected object in any unit other
than `Argon2.Parallel`, the check the restriction made.
`Test_Argon2_Parallel` compares every vector with 1, 2, 3 tasks and one
per CPU, so a block that does not wait fails at once.

**How we know it works.** With the pragma back, the vectors fail; a
task type added to another unit makes `check_docs` fail.

## L-17: make bench did not compile on main (2026-12-31)

**What happened.** In #105 a comment in `bench/src/bench_main.adb` was
changed after the last run of `make bench`; the new line was 112
characters long, and the style check (`-gnatyM`) made it a compile
error. The PR merged with every check green: CI never builds the
benchmark. Found while building everything for the `Bytes_N` change.

**Why the process allowed it.** The benchmark is run by hand only, and
nothing builds it after a change.

**What changed** (#106): a target `make bench-build` builds the
benchmark without running it, `make bench` uses it, and the CI job of
each architecture runs it.

**How we know it works.** With the long line back, `make bench-build`
fails.

## L-18: GCC removed SHA-2 computations under link-time optimization (2026-12-31)

**What happened.** In #108 the self-test began to fail in the CI job
"Optimization levels", only for `-flto`, on every architecture. The other
1685 tests passed, including every SHA-2 vector. In `Known_Answers` GCC
removed the copy of the SHA-256 result into `D_256` and the call of
`SHA2.SHA512`, so the digests compared were never computed.

The cause, found by reducing the case (after #108) to a program of about
100 lines without library code (`tools/gcc-modref/modref-lto.ada`):

- Unconstrained arrays are passed as a fat pointer, a record of two
  pointers passed by value.
- At the link step, `Tag_Compare.Mask` was simplified to a call of a
  clone of `Constant_Time.Equal_Mask` (made by constant propagation of
  the bounds). For that clone the mod/ref analysis had no summary, and it
  recorded the call as reading global memory only.
- The caller's local arrays, reachable only through the pointer in the
  record, thus counted as unread, and dead store elimination removed the
  stores to them. GCC's dump says so directly: "call to
  cmp__mask.constprop does not use ref: a", then "Deleted dead store: a =
  fill__get ()".
- Needed for the effect: the call of the empty `Fault.Inject` in `Mask`
  and a second caller of the self-test. Not needed: `Pure`, SPARK
  aspects, `Scrub_Stack`.
- With `-fno-ipa-modref` or `-fno-tree-dse` the code is correct, and so
  it is without link-time optimization. GCC 12.2, 13.2, 15.3, 16.1 and
  16.2 (Debian 16.2.0-9) miscompile the reproducer; 14.2 does not. The
  same structure in C is compiled correctly. Reported to GCC as
  [PR 130243](https://gcc.gnu.org/bugzilla/show_bug.cgi?id=130243).

The first explanation in #108 was wrong: it read an empty summary of
`SHA2_Engine.Hash` in a dump as the cause ("writes nothing through its
out parameter"). Such summaries turned out to be normal for the analysis
at that stage; only the reduction showed which call was misjudged.

**Why the process allowed it.** The fault itself: nothing was missing;
the self-test and the job that runs the tests at every optimization
level found it before the merge. The wrong explanation: it went into the
code and the docs as fact, from a dump read before the case was reduced.

**What changed** (#108): `adacrypt.gpr` compiles the library with
`-fno-ipa-modref`, with a comment saying why, and docs/build-options.md
says so for projects that compile the sources themselves. Then (#109):
the explanation is corrected everywhere; the reproducer is kept, and
`make gcc-modref-check` runs it with the installed GCC, so a later
version can show when the option may go. A cause of a compiler fault is
written down as a fact only once a reduced reproducer shows it, and as a
suspicion until then.

**How we know it works.** Without the option, `make test-release
OPT=lto` fails the self-test; with it in the library's switches alone
(not in those of the tests or the link step), all 1687 tests pass.

## L-19: a fuzz target broken by an API change reached CI (2026-12-31)

**What happened.** In #108 `fuzz/src/fuzz_sha2.adb` was adapted to the
new SHA-2 API but never compiled: it compared an `Unsigned_8` without
the operator visible. Only the CI job "Fuzzing (AFL++)" found it.

**Why the process allowed it.** `make fuzz` needs AFL++, so the fuzz
targets were compiled only in CI, the same gap L-17 closed for the
benchmark.

**What changed** (#108): `make fuzz-check` checks every fuzz target
with the plain compiler (`-gnatc`: semantics and style, no code), and
`make checks` runs it.

**How we know it works.** With the `use type` clause removed again,
`make fuzz-check` fails with the error CI reported.

## L-20: a stack-scrub check failed on one machine only (2026-12-31)

**What happened.** On a developer's machine (Debian, GNAT 16.1 from
Alire), `make test` failed "Scrub: BLAKE2b keyed digest of a directory
(Device_Error)": 37 bytes differed between the runs with the two keys.
CI and the cloud workspace passed; the workspace had shown the same
failure once before, in a build with link-time optimization. Every word
that differed was an address, about 26 KiB below the caller, and the
next check, which raises the same exception, passed. The check was the
first in `Test_Stack_Scrub` to raise an exception: the first raise
takes one-time work in GCC's unwinder, so the first run left other
addresses on the stack than the second. No key material was involved.

**Why the process allowed it.** The comparison assumes that the two runs
differ in the key alone. One-time work in the run time breaks that, and
whether it shows depends on the machine and the build, so CI did not
see it.

**What changed** (#110): `Test_Stack_Scrub` raises `Device_Error` once
(`Warm_Up_Exceptions`) before the checks of the directory, with a
comment saying why.

**How we know it works.** On the machine that failed, all 1687 tests pass
with the change.

## L-21: a fresh machine could not build the project (2026-12-31)

**What happened.** On a developer's Debian machine, `make` failed with
"can't find a native toolchain for language 'ada'". Four causes, one
after the other:

- Alire 1.2.1 from the distribution, whose community index ends before
  GNAT 16;
- after installing Alire 2.1.1, the index branch that the old version
  had configured;
- GNAT 13.2.1 selected as the toolchain;
- old dependency solutions in the crates (`tests/` and the others):
  "missing dependencies", "Solution contains more than one compiler?".

Each took a round of questions to find.

**Why the process allowed it.** The README named the versions CI uses,
but not how to set them up, nor what the messages of a wrong setup
mean. CI starts from a clean machine with `setup-alire`, so it never met
these states.

**What changed** (#112): docs/setup.md sets up a machine step by step,
with a table of the messages and their causes. `make setup-check`
(tools/check_setup.sh) checks Alire, its index, the toolchain and the
solutions of the crates, and prints the command that fixes each problem.
It reads the versions from ci.yml, so it cannot drift from CI. `make
build` and `make test-dev` run it when they fail, and CI runs it in the
job "Builds".

While writing the guide, a first draft was saved as
docs/getting-started.md, over the existing guide for users. `make checks`
found it (a link of docs/openssf.md to a heading that was gone), and the
file was restored before any commit. A new document is now checked for
an existing file of the same name before it is written.

**How we know it works.** With a stand-in for `alr` that replays the
outputs of that machine, the check reports each of the four states with
its fix, and it passes on a correct setup.

## L-22: scripts without the executable bit reached CI again (2027-01-01)

**What happened.** The HMAC pull request (#116) brought back three
vector scripts from an old branch (`tools/gen_rfc4231.py`,
`gen_wycheproof_hmac.py`, `ref_hmac.py`) without the executable bit.
The CI step from L-6 caught it, and three required jobs failed.

**Why the process allowed it.** The check existed only in ci.yml, not in
`make checks`, which every change runs locally before it is pushed. The
local run passed, so the gap showed only after the push.

**What changed** (#116): the check moved into `tools/check_exec.sh`.
`make checks` and CI both run this one script, so they cannot drift.

**How we know it works.** Run on the branch before the fix, it reported
exactly the three scripts; after `git update-index --chmod=+x` it passes.

## L-23: a rule of the checklist that nothing enforced (2027-01-01)

**What happened.** The mutation report of the HMAC pull request (#116)
showed that deleting `Wipe (Ctx.Work)` in `HMAC_Engine.Wipe` went
unnoticed. `Test_Wipe` checks the memory of an object after `Wipe`, but
it had no check for HMAC. It also had none for the contexts of SHA-2
(#108), BLAKE2b and AES-CMAC-SIV, nor for `AES.Key_128` and `Key_192`.
All of these wiped correctly once checked.

The same report found two further gaps in tests:

- `Test_Stack_Scrub` checked `Initialize` only together with later
  calls, which hid a key left on the stack (checklist finding Z3).
- `test_hmac` could not see a procedure that wrote no tag.

**Why the process allowed it.** Z1 says "add every new type" to
`Test_Wipe`, but only as a reminder in the checklist; no check fails
when a type is missing. The review of #108 and of the BLAKE2b pull
request went through Z1 and missed it.

**What changed** (#116): `tools/check_docs.py` (in `make checks` and
CI) lists every type of a public unit with a `Wipe` procedure. Each must
have a `Check_Wipe` instance in `Test_Wipe`, or an entry in
`WIPE_ELSEWHERE` that says where it is checked instead or why it holds no
secret. The checks missing so far are added.

For the stack test, an operation that leaves something for the caller's
`Scrub_Stack` to clear is now checked alone, not only followed by others
that overwrite the same frames. For tests of procedures with `out`
results, the variable is set to a wrong value before each call.

**How we know it works.** Run before the new checks in `Test_Wipe` were
added, the check reported exactly the three types still missing
(`AES.Key_128`, `Key_192`, `AES_CMAC.SIV.Context`). The mutants it
concerns (HMAC's `Wipe (Ctx.Work)` and the seven deleted calls of
`test_hmac`) are now killed.

## L-24: a benchmark that measured nothing (2027-01-01)

**What happened.** While adding PBKDF2 to the benchmark (#117), SHA-256
and SHA-512 showed "42 703 600 MB/s" for 1 MiB. The benchmark from the
SHA-2 pull request (#108) assigned the results of the functions
`SHA2.SHA256` and `SHA2.SHA512` to a variable that nothing read. `SHA2`
is `Pure`, so GCC removed the calls. No document had used the numbers.

**Why the process allowed it.** Nobody looked at the numbers: CI only
builds the benchmark (`make bench-build`), and nothing in it rejects an
impossible result.

**What changed** (#117): the digest in `Bench_SHA2` is `Volatile`, which
keeps every call. `Measure` now fails (exit status, and a line
"implausible") for a rate above 100 GB/s, which no operation reaches on
one core. Benchmarks of functions of `Pure` packages store the result in
a `Volatile` object.

**How we know it works.** The corrected benchmark shows SHA-256 at
237 MB/s, the speed of HMAC-SHA-256 over 1 MiB, as it should be. The old
result would have failed the new check.

## L-25: a suppression the policy promised, but CI could not see (2027-01-01)

**What happened.** CodeQL flagged `tools/gen_wycheproof_pbkdf2.py` (#117)
for writing "passwords" to a file: the public inputs of Wycheproof's test
vectors. `docs/analysis-policy.md` says a false positive is suppressed at
its place, with the reason. The `# codeql[...]` comment did nothing: the
step "No findings" skips results with `suppressions` in the SARIF, but
CodeQL fills that field only when its suppression query runs, and the
workflow did not run it.

**Why the process allowed it.** The rule and the step were written
together, but the way to suppress was never tried: no finding had needed
it before.

**What changed** (#117): the CodeQL job of CI runs
`codeql/python-queries:AlertSuppression.ql` besides `security-extended`
for the Python tools, so a `# codeql[rule]` comment on the line before a
finding suppresses it in the SARIF. The first suppression,
in `gen_wycheproof_pbkdf2.py`, has its reason next to it. GitHub's
default setup (Security > Code scanning) does not read these comments:
there the alert is dismissed with the same reason.

**How we know it works.** The CodeQL job of #117 passes with the
suppression in place, and failed without it.

## L-26: pushed without running the checks (2027-01-01)

**What happened.** In #117 a commit that added L-25 to this file was
pushed without `make checks`: its table of contents was out of date, and
the job "Changes" failed in CI. That meant another hour of CI, because
the mutation shards start again with every push.

**Why the process allowed it.** Running `make checks` before a push was a
habit, not a check. It was skipped for "only a document".

**What changed** (#117): `tools/git-hooks/pre-push` runs
`tools/check_docs.py check` before every push (a few seconds), once it is
enabled with `git config core.hooksPath tools/git-hooks` (docs/setup.md).
That catches the documents that disagree with the code; the rest of
`make checks` still runs in CI.

**How we know it works.** With the table of contents of this file out of
date, the hook refused the push; after `tools/check_docs.py render` it
let it pass.
## L-27: a guide nobody had followed (2027-01-01)

**What happened.** The maintainer found that section 2 of
docs/getting-started.md, "A first program", did not compile: its program
had "..." in place of code. Following the guide in an empty folder, as a
new user would, showed a second gap: a new Alire project compiles in Ada
2012, and the library's specifications need Ada 2022. Every new project
failed with "illegal character" in `adacrypt.ads`, and no document said
why.

**Why the process allowed it.** The examples in `examples/` are built
by the library's own project file, which compiles in Ada 2022. No check
followed the steps of the guide.

**What changed** (#119):
- The guide has a complete program, `examples/src/first.adb`, which
  `make examples` builds and runs; `tools/check_docs.py` keeps the code
  block in the guide and the file the same.
- The steps of the guide (a new Alire project, the library, the Ada 2022
  switch, build, run) are `tools/check_first_program.sh`
  (`make first-program-check`), which CI runs.
- Section 1 says that a project must compile in Ada 2022, with Alire and
  without.

**How we know it works.** Without the Ada 2022 switch the script fails
with the error a new user saw; with it, the program prints its message.
A changed line in the guide's code block fails `tools/check_docs.py`.

**Follow-up** (#122): the switch is no longer needed. What a client's
compiler reads is Ada 2012 now, kept so by `make ada2012-check`, and
`tools/check_first_program.sh` builds the first program in Alire's
default, Ada 2012 ([docs/ada-2012-assessment.md](ada-2012-assessment.md)).

## L-28: constant-time code checked at one optimization level only (2027-01-01)

**What happened.** #120 added hex conversions in constant time. Locally
they passed `make ct-check` and the stack test, at the default level.
In CI the jobs "Optimization levels" and "ARM64" failed: at `-O0`,
`Character'Val (Natural (C and 16#FF#))` kept its range check, a branch
on a digit of a key; at `-O3`, the helper `Decode` was inlined into
`Is_Hex` and left characters of a key in its frame, below which
`Scrub_Stack` clears. Checklist item C3 already said "write `Byte'Mod
(X)`, never `Byte (X and 16#FF#)`".

**Why the process allowed it.** C3 was a rule to remember; only the CI
job that compiles at every level could see a break of it, and the list
of checks run before a pull request had `make ct-check` at one level
only. `make opt-check` takes about 15 minutes, so it was left out.

**What changed** (#120):
- `tools/check_docs.py` (check `narrowing`, in `make checks` and the
  pre-push hook) rejects a narrowing conversion of a value masked with
  `16#FF#` in `src/`. The two such conversions of public values (KDF,
  SecOC) became `Byte'Mod` too, so the rule has no exceptions.
- Each conversion does its work in a `No_Inline` worker and scrubs
  after it, so its temporaries lie in frames that the scrub clears.
  Clearing the locals of the public procedure was not enough: the CI job
  "Oldest supported GNAT" (14.1) then found a nibble in a spill slot of
  `From_Hex`'s own frame. Checklist Z3 now names the worker pattern.
- docs/setup.md, section 4, shows how to run the tests with the oldest
  supported GNAT locally (a worktree with its own toolchain); that is how
  the spill slot was reproduced before the fix.
- Before a pull request that changes code in `src/` that handles
  secrets, `make opt-check` runs too (docs/setup.md, section 4).

**How we know it works.** The conversion as first written fails
`tools/check_docs.py`; `make opt-check` passes at `-O0`, `-O1`, `-O3` and
with `-flto`; `make test` and `make ct-check` pass with GNAT 14.1, where
they failed before the worker pattern.

## L-29: a stack test that depended on the runner (2027-01-01)

**What happened.** After the repository was renamed, the CI job "Oldest
supported GNAT" failed on `main` and on #123, in `Test_Stack_Scrub`,
"BLAKE2b keyed digest of a directory (Device_Error)": 72 to 74 bytes
about 26 KiB below the caller differed between the runs with the two
keys, all of them parts of stack addresses. No code had changed; the
workspace path had (`.../libadacrypt/libadacrypt`). GCC's unwinder
leaves such addresses on some runs of an exception and not on others.
The test already warmed up exceptions once (`Warm_Up_Exceptions`), which
had been enough until then. Locally, with GNAT 14 and the same path, the
test passed.

**Why the process allowed it.** The checks on exception paths compared
one run per key, so any data that differs from run to run, whatever the
key, counted as a secret. The comparison with several runs per key
(`Noisy`) existed, for file operations, but these checks did not use it.

**What changed** (#123): the four checks on exception paths (BLAKE2b and
HMAC files, `Device_Error`) use `Noisy => True`: three runs per key, and a
byte that differs between runs with the same key is noise, not a secret.
A secret is still found: with the same key it lies at the same place with
the same value in every run. The noise must stay below 256 bytes.

**How we know it works.** `make test` passes with GNAT 16 and with GNAT
14 under the runner's path; the CI job "Oldest supported GNAT" of #123.

<<<<<<< HEAD
<<<<<<< HEAD
## L-30: superseded pull-request runs held the runners (2027-01-02)

**What happened.** #124 changed the header line of every body in
`src/`, so each push started the mutation workflow over all bodies (eight
shards of up to five hours) and the full CI. I pushed eight small README
corrections in 15 minutes. Every push kept its runs: by the morning three
mutation runs were busy and eleven runs waited, and the CI of the last
commit had not started after eight hours. I cancelled the runs of the
superseded commits by hand.

**Why the process allowed it.** The workflows had no `concurrency`
setting, so GitHub ran every commit's runs to the end, even after a newer
commit made them pointless; with a limited number of runners, the newest
commit waits behind all of them. Several pushes in a row are normal while
a PR is discussed.

**What changed** (#125): `ci.yml` and `mutation.yml` have a concurrency
group per pull request with `cancel-in-progress`: a new push cancels the
runs of the commits before it. Runs on `main`, scheduled and manual runs
each get a group of their own (`github.run_id`), so none of them is ever
cancelled or dropped while it waits.

**How we know it works.** The first two pushes to #125 itself: the runs
of the first commit are cancelled when the second arrives.
=======
## L-31: one timing outlier failed the required job (2027-01-02)

**What happened.** On #125, which changes only two workflow files, the
job "Test, ct-check, prove (64)" failed in `make dudect`: HMAC-SHA-256
reached |t| 12.47 (threshold 10), a difference of 9 ticks in 18 500. The
same code gave 1.22 to 2.68 in every variant on the four commits of
`main` before it, and 1.09 to 2.62 in eight runs here, three of them
under full CPU load; `make ct-check` in the same job was clean. It ran
while eight mutation shards of the same pull request were busy.

**Why the process allowed it.** dudect decided on a single run, and its
header said that noise "stays far below" the threshold. On GitHub's
shared runners that is usually true, but not always; a single outlier
then fails the required job, and the only answer was to run it again
by hand, which teaches to ignore the check.

**What changed** (#131): a run whose result contradicts the expectation
(a dependence where none is expected, or a canary not seen) is repeated
twice, and two of the three runs decide; the output shows the repeated
values. A real dependence of the size the check can see exceeds the
threshold in every run (the canaries: |t| above 140 in each), and the
canaries still must be seen. The header of `dudect_main.adb` and
docs/high-integrity.md say so.

**How we know it works.** With the threshold lowered to 1.8 for a test
run (not committed), both outcomes appear: operations above it in only
one of three runs pass ("above the threshold in 1 of 3 runs"), those
above it in two or three fail; the canaries are seen. With the real
threshold, `make dudect` passes as before.
>>>>>>> 0f217a2 (dudect: repeat a run that contradicts the expectation, two of three decide (L-31))
=======
## L-32: mutation runs that could not tell anything (2027-01-02)

**What happened.** #125 changed one setting in `mutation.yml` and ran
every mutant, hours on eight runners. #127 (a dependency name in
`tests/alire.toml`) and #128 (the timing check in `tests/dudect/`) ran
the 183 mutants of the backlog. None of these runs could change a
result: the workflow change needed only proof that the run still
works, and no file outside the test suite can kill a backlog mutant.
They held the runners that the required jobs of the same pull requests
waited for (L-30, L-31).

**Why the process allowed it.** The triggers were set by directory
(`tests/`) and by "the tool or the workflow changed, so run everything",
without asking which change can alter which result.

**What changed** (#132): a pull request that changes the workflow or
`tools/mutation.py` runs a fixed sample, the mutants of
`src/adacrypt-tag_compare.adb` (one in the backlog, the others killed,
so every stage and the report run); the full run of such a change is
started by hand when it can change results (docs/mutation.md). The
backlog runs only when `tests/src/` changes. The weekly run still runs
every mutant.

**How we know it works.** #132 itself changes the workflow: its run
mutates only `adacrypt-tag_compare.adb` (5 mutants) and reports as
before.
>>>>>>> 470de4c (Mutation testing: a sample for workflow and tool changes, backlog only for tests/src/ (L-32))

## L-33: six pull requests shared twenty runners (2027-01-02)

**What happened.** On the morning of 2027-01-02 six pull requests were
open, and each update started its full CI, 40 jobs; with the weekly
mutation run they shared the about twenty runners of a public
repository. No run made progress: every pull request had 10 to 23 jobs
waiting, and a failed job (the dudect outlier of L-31) did not stop the
other jobs of its run. Each merge then made the others out of date, and
their next update started everything again.

**Why the process allowed it.** Every pull request ran its CI at once,
in parallel with all others, and a run always ran to the end. The
ruleset requires branches to be up to date, so runs of pull requests
that were not next to be merged were wasted. A merge queue would test
one merge after another, but GitHub offers it only to repositories of
organizations.

**What changed** (#132):
- The maintainer keeps one pull request open at a time; the next one is
  opened when the previous one is merged.
- Each heavy job of `ci.yml` (each matrix entry) is in a concurrency
  group of its own across all runs, with `queue: max`: it runs for one
  run at a time, the others wait first in, first out, so the pull
  request that came first finishes first. The group per pull request at
  the top (L-30) still cancels superseded runs.
- Fail-fast: the first step of each heavy job lists the jobs of its run
  (`actions: read`, read-only) and stops if one has failed. Jobs that
  are already running finish; those that start later do no work.
- The CI can be run by hand ("Run workflow"), in full.

**How we know it works.** The query of the fail-fast step, run by hand
against a finished run with a failure (53207166046), names the failed
jobs ("Oldest supported GNAT (14.1)", the required job), and against a
green run of `main` it names none. The queues show in the runs of #132
and the next pull requests: a job of a later run waits while the same
job of an earlier run is busy.

## L-34: one queue for all jobs of the same matrix index (2027-01-02)

**What happened.** #132 put each heavy job of `ci.yml` into a queue of
its own, `ci-job-${{ github.job }}-${{ strategy.job-index }}`. After the
merge, the CI of `main` and of #133 hardly moved: of the 27 jobs of
`main`'s run only four ran, 14 waited with no other run busy, and #133
waited entirely. `github.job` is set by the runner and exists only in a
job's steps; in the concurrency group it was empty. So every job with
matrix index 0 (all jobs without a matrix, and the first variant of
each matrix) shared one queue, and those with index 1, 2 and 3 three
more: the CI ran four jobs at a time.

**Why the process allowed it.** The expression is accepted by GitHub
and by actionlint, and the group is not shown anywhere in a run; #132's
own run looked normal because nothing else ran at the same time. The
pull request said that the queues could only be seen in real runs, but
nobody looked at how many jobs ran at once.

**What changed** (#134): the groups name the job's id literally
(`ci-job-builds-…`, `ci-job-variant-…`), and a step of the job
"Changes" rejects `github.job` in any concurrency group.

**How we know it works.** The step fails on the workflow of `main` as
#132 left it (ten groups with `github.job`) and passes on this one. In
the run of #134 the heavy jobs of one run run at the same time again.
