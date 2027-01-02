# Mutation testing

How good are the tests? Coverage says which code the tests execute, not
whether they would notice if that code were wrong. Mutation testing asks
the second question directly: it makes a small fault in the library (a
*mutant*), runs the tests, and checks that they fail. A mutant the tests
do not notice *survived*; it is either a gap in the tests or a change
that makes no difference (an *equivalent* mutant). Every survivor is
reviewed: a gap gets a test, an equivalent mutant gets a line with its
reason in `tools/mutation_survivors.txt`.

This is the systematic form of checklist item T3 ("new tests are shown
to fail on a deliberately broken implementation"), applied to the whole
library instead of one change at a time.

<!-- toc -->
**Contents**

- [Running it](#running-it)
- [What is mutated](#what-is-mutated)
- [Stages](#stages)
- [The backlog (a ratchet)](#the-backlog-a-ratchet)
- [Reviewing a survivor](#reviewing-a-survivor)
- [Findings](#findings)

<!-- /toc -->

## Running it

```
make mutation                                         # every mutant (hours)
make mutation MUTATION_ARGS='--files "src/adacrypt-aes-kw.adb"'
tools/mutation.py list --files "src/adacrypt-aes-kw.adb"   # the mutants, with ids
tools/mutation.py run --shard 3/8 --out results.jsonl      # one of 8 parts
tools/mutation.py run --rerun results.jsonl --out again.jsonl  # only the survivors again
tools/mutation.py report results.jsonl                # summary (Markdown)
tools/mutation.py check results.jsonl                 # fails on an unreviewed survivor
tools/mutation.py lint                                # reviewed survivors still valid?
tools/mutation.py affected src/adacrypt-aes.ads       # bodies whose mutants a change touches
```

`make mutation` writes `mutation-results.jsonl` (one JSON object per
mutant, appended; not under version control), prints the report and runs
the check. The tool works in a copy of the repository under `/tmp`
(tracked files plus uncommitted changes), so the working tree is never
touched and other work can go on meanwhile.

In CI the workflow `.github/workflows/mutation.yml` decides what to run:

| Event | Mutants | Time |
|-------|---------|------|
| weekly (Saturday night) or on demand | all | hours |
| a pull request that changes `tools/mutation.py` or the workflow | a fixed sample, the mutants of `src/adacrypt-tag_compare.adb` (one in the backlog, the others killed), plus those of changed bodies: shows that the run still works | minutes |
| a pull request that changes bodies or specs in `src/` | those of the affected bodies (`mutation.py affected`: a changed body, and the bodies of a changed spec in every variant) | minutes |
| a pull request that changes the test suite (`tests/src/`) | those in the backlog (did a new test kill some?), plus those of changed bodies | about half an hour |
| a pull request that changes only the survivor lists | none | seconds |

Every run first checks the list of reviewed survivors
(`mutation.py lint`): each entry has a reason and is still a mutant of
the current sources. A change of a line with a reviewed survivor makes
the entry stale, and the pull request that changed the line must remove
it (and review the new mutant if it survives). The mutants run in 8
parallel shards; the last job writes the report to the run's summary and
fails if a survivor is not reviewed.

The workflow is not part of the required job: a full run takes hours,
longer than a pull request should wait, and the run of a pull request
that changes `src/` is fast feedback, not a gate. A failing run is
triaged like a failing check: a test or a reviewed line, in a pull
request.

## What is mutated

All bodies in `src/` that one of the build configurations compiles
(the variant directories with their configuration: `aesni`, `64`, `32`,
fault `detect`; the `inject` variant is the test's own and is not
mutated). The reaction of the `detect` body to a fault (`Stop`, `Check`,
`Check_Equal`) runs only on a real fault, which no test causes: its
mutants survive and are reviewed, and `tools/check_docs.py` requires the
same text in the `inject` body, which the fault campaign tests. Mutants are made only on statement lines between `begin` and
`end`; contracts, pragmas (every line of one that runs over several),
declarations and comments are left alone
(SPARK proves the contracts, and a changed declaration rarely compiles).

| Operator | Change |
|----------|--------|
| ROR | a relational operator swapped with its opposite (`=` / `/=`, `<` / `>=`, `>` / `<=`) |
| AOR | `+` and `-` swapped, `*` becomes `+` |
| LOR | `and then` / `or else`, `and` / `or`, `xor` / `or` swapped |
| SHR | `Shift_Left` / `Shift_Right`, `Rotate_Left` / `Rotate_Right` swapped |
| MSK | the mask `16#FF#` becomes `16#7F#` |
| NEG | `if C then` becomes `if not (C) then` (also `elsif`) |
| SDL | a one-line call or assignment becomes `null` (a skipped zeroization, a missing `Scrub_Stack` or fault check) |

The operators are chosen for this library: SDL finds zeroization and
fault checks that no test notices, MSK and LOR the mask arithmetic of the
constant-time code. At the time of writing there are 2 270 mutants.

## Stages

A mutant is first built in the default configuration (development
build, assertions on) and the test suite runs; a failure, crash or
timeout (ten times the time of the unmutated run) kills it. A mutant that
does not compile is *stillborn* and not counted. A survivor of this
stage gets three more chances, each of which catches what the default
tests cannot see:

| Result | Stage | Catches |
|--------|-------|---------|
| `killed` | test suite, development build | wrong results, failed contracts |
| `killed-release` | test suite, release build (no assertions) | defensive checks that bodies repeat because preconditions are off |
| `killed-fault` | test suite with `ADACRYPT_FAULT=inject` (the fault campaign) | code that only runs with fault detection |
| `killed-ct` | `make ct-check` (Valgrind) | branches or indices on secret data |
| `survived` | – | to review |

The id of a mutant is a hash of its file, its context (the text of its
line, the subprogram it is in, and the nearest code lines before and
after it), the operator and the change; the same context twice is told
apart by its occurrence. It does not depend on the line number, so a
reviewed survivor stays reviewed when code elsewhere is added or
removed. A change of the line or of its neighbours makes a new mutant,
which is then reviewed again. (The first version used the line text and
its occurrence in the whole file: adding one more `Memory.Scrub_Stack;`
renumbered every later one, #87.)

Every run of the test suite starts without `tests/tmp`, where the tests
keep their files: a mutant that skips a `Close` or `Remove` would
otherwise leave a file behind that makes the next mutant's run fail, a
kill that mutant did not earn (seen in the first runs).

Before each build the test executable is deleted, so that gprbuild has
to link a new one: with an object and the old executable of the same
timestamp it could take the executable as up to date, and the tests ran
the previous mutant (docs/lessons-learned.md L-11). After the build, the
executable must differ from the one built before (the unmutated tree or
the previous mutant): a mutant changes the code. If it is the same,
everything is compiled anew (L-13).

`--ids ID,ID,...` runs just these mutants, in this order: to rerun a
mutant whose result looks doubtful, alone or after the one that ran
before it in CI.

Builds are incremental: only the mutated file is recompiled (forced, as
gprbuild's timestamps cannot be trusted when files change within a
second), so a mutant takes a few seconds; survivors take longer, as they
go through all stages.

## The backlog (a ratchet)

The first full run left 247 survivors unreviewed (288 after the fix of
the wrong kills, below). Reviewing them all
before the tool could be used would have held everything else up, so
they are recorded in `tools/mutation_backlog.txt` and worked off in
later pull requests. The backlog is a ratchet:

- a survivor in the backlog does not fail the check, but a survivor that
  is neither reviewed nor in the backlog does: new code must not add
  untested behaviour;
- the backlog may only shrink: a pull request that adds an id to it fails
  (`mutation.py ratchet` compares it with the base of the pull request).
  The one exception is a pull request that changes `tools/mutation.py`
  itself: a fixed bug of the tool can turn wrong kills into survivors,
  and such a pull request may rebuild the backlog from its own full run
  (`mutation.py backlog`), with the reason in its description. Its
  automatic run is only the sample; the full run is started by hand
  ("Run workflow" on the branch of the pull request, or `make mutation`)
  when the change can change results;
- an entry whose mutant a test now kills, or which is reviewed in
  `tools/mutation_survivors.txt`, must leave the backlog (`check` and
  `lint` fail otherwise);
- an entry whose line changed is stale (`lint` fails); if the new mutant
  survives, it is not in the backlog and must be reviewed.

The line numbers in the backlog are those of the first run, for
orientation; the id is what counts.

## Reviewing a survivor

1. Look at the mutant (`tools/mutation.py report` lists file, line,
   operator and the original line).
2. Decide whether a correct test could notice it. If yes, write that test
   (it must fail with the mutant, check this by hand or with
   `--rerun`), and the survivor is gone.
3. If not (the change makes no observable difference, or only for inputs
   too large to test), add a line to `tools/mutation_survivors.txt`:
   the id, a space, and why. A reason is required; the check refuses an
   id without one.
4. Remove the line from `tools/mutation_backlog.txt` if it is there.

## Findings

The first run, on AES-KW/KWP (`src/adacrypt-aes-kw.adb`, 140 mutants),
found two gaps in the tests, which are now closed:

- **The fault campaign accepted a silent rejection.** Deleting the stop
  after a detected fault (`Stop_On_Fault`, or the `Fault.Check_Equal` in
  it) survived: the output was still cleared and the unwrap reported
  failure, which the campaign counted as *contained*, a safe outcome.
  But a detected fault must stop the operation. The campaign
  (`tests/src/test_fault.adb`) now bounds the number of contained faults
  per operation to the injection points of the final tag comparison,
  where a rejection is the designed reaction; every other point must be
  detected.
- **A missing `Scrub_Stack` went unnoticed.** `Test_Stack_Scrub` ran
  all operations of AES-KW in one sequence, and the last one overwrote
  what an earlier one had left. Each public operation now also runs last
  in a check of its own.

Two survivors are reviewed as practically untestable (they differ only
for inputs of 16 MiB and 256 MiB).

The first full run (2 270 mutants, #85): 1 797 killed, 249 survived, 224
stillborn (mostly `or` in a chain of `xor`, which Ada does not accept
without parentheses), a score of 87.8 %. Some of those kills were wrong:
a mutant that left a file in `tests/tmp` made the next mutants fail
(docs/lessons-learned.md L-9). The full run after the fix (#87): 1 756
killed, 290 survived (2 of them reviewed), 224 stillborn, a score of
85.8 %; the backlog holds the other 288. Of the survivors, 122 delete a
zeroization (`Wipe`, `Scrub_Stack`): the same kind of gap as in AES-KW,
where a later operation hides what an earlier one left. Others are
release-build checks that coincide with findings of the external source
audit (defensive checks behind preconditions).
