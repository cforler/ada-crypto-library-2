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
| weekly (Saturday night), on demand, or a pull request that changes `tools/mutation.py` or the workflow | all | hours |
| a pull request that changes bodies or specs in `src/` | those of the affected bodies (`mutation.py affected`: a changed body, and the bodies of a changed spec in every variant) | minutes |
| a pull request that changes only `tools/mutation_survivors.txt` | none | seconds |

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
mutated). Mutants are made only on statement lines between `begin` and
`end`; contracts, pragmas, declarations and comments are left alone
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

The id of a mutant is a hash of its file, the text of its line, the
operator and the occurrence on the line; it does not depend on the line
number, so a reviewed survivor stays reviewed when other code moves. A
change of the line itself makes a new mutant, which is then reviewed
again.

Builds are incremental: only the mutated file is recompiled (forced, as
gprbuild's timestamps cannot be trusted when files change within a
second), so a mutant takes a few seconds; survivors take longer, as they
go through all stages.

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
for inputs of 16 MiB and 256 MiB). The full results come from the
weekly CI run.
