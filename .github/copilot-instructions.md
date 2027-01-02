# Instructions for GitHub's Copilot coding agent

libadacrypt is a cryptographic library in Ada 2022 and SPARK. Mistakes
here can break the security of its users, so the rules of the project are
strict. Read [CONTRIBUTING.md](../CONTRIBUTING.md) ("Requirements for a
change") and [docs/security-checklist.md](../docs/security-checklist.md)
before you change anything; this file only summarises what is most often
missed.

## Scope

- Do the task you were given, nothing else. Do not reformat, rename or
  "improve" code or documentation outside it.
- Never change `src/` code that handles secrets unless the task says so.
  Never weaken a test, a check, a contract or a CI job to make something
  pass; if a check fails and you cannot fix the cause, stop and say so in
  the pull request.
- Do not touch the release process, the workflows, `SECURITY.md`,
  `GOVERNANCE.md` or the OpenSSF and OSCAL data unless the task is about
  them.

## Before every push

- `make checks` must pass (seconds). `make test` must pass for any change
  in `src/` or `tests/`. For changes in `src/`: `make prove` (no unproved
  checks) and `make ct-check`.
- After adding or renaming a heading in a long Markdown file:
  `python3 tools/check_docs.py render`.
- Code, comments, documentation, commit messages and the pull request are
  in English.

## Tests and mutants

- A new test must be shown to fail on a broken implementation before it
  is trusted (checklist T3): say in the pull request how you checked it.
- To kill mutants from `tools/mutation_backlog.txt`: run them with
  `tools/mutation.py run --ids ID,ID --out results.jsonl` and
  `tools/mutation.py report results.jsonl`; remove an id from the backlog
  only when it is killed. Never move an id to
  `tools/mutation_survivors.txt` (that needs a reviewed justification);
  leave survivors you cannot kill in the backlog and list them in the pull
  request.
- Tests follow the style of the existing ones in `tests/src/` (named
  checks through `Test_Support.Check`, vectors through
  `Test_Support.Vector_Hex`).

## Constant time and secrets

- No branch, array index, memory address or division may depend on secret
  data. Narrowing conversions of masked values use `Byte'Mod (X)`, never
  `Byte (X and 16#FF#)` (checklist C3).
- A public operation that handles secrets ends with `Memory.Scrub_Stack`
  and is covered by `Test_Stack_Scrub`; a type that holds secrets has a
  `Wipe` covered by `Test_Wipe`.

## The pull request

- Its description says what changed and why, lists the checklist items
  it touches (for example `T1`, `T3`) with how each was checked, and names
  the checks you ran.
- A change that users notice gets a line under "Unreleased" in
  `CHANGELOG.md`.
- Your commits carry no `Signed-off-by` line; the maintainer reviews and
  merges (CONTRIBUTING.md, "AI-generated contributions").
