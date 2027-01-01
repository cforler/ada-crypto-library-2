# Keeping the documentation consistent

The documentation repeats facts from the code: which exceptions an
operation raises, how many test vectors there are, how much stack an
operation needs, which values a build option takes. When the code
changes, the second place a fact is written down is easily forgotten.
So where a fact can be derived from the repository, a script either
writes it or compares it, and CI fails on a difference. This page lists
what is covered, and what is not and why.

## Generated or checked

| Fact | Written down in | Source of truth | How |
|------|-----------------|-----------------|-----|
| test vectors per algorithm | README (table) | `tests/vectors/` | generated: `tools/check_docs.py render` |
| exceptions the core raises | docs/high-integrity.md (table) | every `raise` in the core | checked both ways: `tools/check_docs.py` |
| coverage exemptions | docs/high-integrity.md (table) | `pragma Annotate (Xcov, Exempt_On, ...)` in `src/` | checked both ways: `tools/check_docs.py` |
| units of the library | README (status table) | the specs in `src/` | every public unit has a row; "(private)" exactly for private units: `tools/check_docs.py` |
| scenario variables and their values | README, docs/build-options.md, alire.toml | `adacrypt.gpr` | checked: `tools/check_docs.py` |
| worst-case stack per operation | docs/high-integrity.md (table), docs/build-options.md | the call graph (`tools/stack_bound.py`) | checked in `make stack-check`: `tools/check_docs.py stack` |
| paths named in documents, workflows and comments | everywhere | the repository | must exist (build results excepted, by `.gitignore`): `tools/check_docs.py` |
| relative links and their anchors | every `.md` file | the repository | must exist (GitHub's anchors, repeated headings numbered): `tools/check_docs.py` |
| tables of contents | every `.md` file of about three A4 pages or more (1500 words of prose), and any with `<!-- toc -->` | its `##` and `###` headings | generated: `tools/check_docs.py render`; checked: a long file without one, or one out of date, fails |
| how a broken precondition is refused without assertions | docs/build-options.md (promise), `tools/preconditions.txt` (per subprogram) | the specs, the bodies, the tests | every public subprogram with a precondition has a line with the fingerprint of its precondition; "checked" needs a raise in the body; every kind but "harmless" a test that breaks the precondition (it runs in the release build too): `tools/check_docs.py` |
| units and dependencies | docs/architecture/packages.pdf | `src/` | generated and checked: `tools/package_diagram.py` (`make diagram`) |
| answers of the OpenSSF badge | docs/openssf.md | `.bestpractices.json` | generated and checked: `tools/openssf_answers.py` |
| version of the OSCAL component definition, its links | docs/oscal/acl2-component-definition.json | alire.toml, the repository | checked: `tools/check_oscal.py` |
| versions of Alire and the toolchain | `.github/workflows/mutation.yml` | `.github/workflows/ci.yml` | checked (CI step "Toolchain versions equal in every workflow") |
| the reaction to a detected fault (`Stop`, `Check`, `Check_Equal`) | `src/fault/detect/adacrypt-fault.adb` | `src/fault/inject/adacrypt-fault.adb`, which the fault campaign tests | the same text: `tools/check_docs.py` |
| types with a `Wipe` checked byte by byte | `tests/src/test_wipe.adb` (an instance of `Check_Wipe` per type) | the public specs in `src/` | every type of a public unit with a `Wipe` has one, or a reason in `WIPE_ELSEWHERE`: `tools/check_docs.py` |
| the first program of the guide | docs/getting-started.md (code block after `<!-- example: ... -->`) | `examples/src/first.adb` | the same, word for word: `tools/check_docs.py`; built and run by `make examples`; the steps around it (a new Alire project) run by `make first-program-check` (CI) |
| reviewed survivors of mutation testing | `tools/mutation_survivors.txt`, `tools/mutation_backlog.txt` | the sources | checked: `tools/mutation.py lint` |

`tools/check_docs.py check` runs in the job "Changes" of CI; its own test
(`tools/test_check_docs.sh`) shows that each check refuses the kind of
difference it is meant to find.

After a change: run `tools/check_docs.py render` if test vectors changed,
`make diagram` if units or their interfaces changed, and fix what
`tools/check_docs.py check` reports.

## Not checked, and why

- **Measurements** (throughput, code size, object sizes in
  docs/build-options.md and docs/choosing-a-variant.md): they belong to a
  machine and a compiler, and are labelled with both. They are measured
  again when the code they describe changes noticeably (`make bench`,
  `tools/measure_options.sh`).
- **Statements in prose** ("the core never handles exceptions"): a
  script cannot read them. Where
  such a statement is a property of the code, it gets a check of its own
  in the code's tests or in CI, and the prose names that check; a
  statement nothing checks is a candidate for removal. The exceptions
  table above is an example: the prose says "exactly these places", and
  the check makes it true; so is the promise of defensive checks behind
  every precondition, which `tools/preconditions.txt` makes checkable.
- **Counts that change with every test** (number of tests, of proved
  checks): the documents do not quote them, except in the history
  (CHANGELOG, lessons learned, pull requests), where they describe a
  moment and stay as they were.
- **CHANGELOG and docs/lessons-learned.md**: history, not a description
  of the present; they are not updated when the code changes later.
