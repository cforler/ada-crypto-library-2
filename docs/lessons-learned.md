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
