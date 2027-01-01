# Setting up a machine to build this repository

This guide sets up a Linux machine (x86_64 or aarch64) so that `make`
builds the library and runs its tests with the toolchain that CI uses.
It is for working on the library itself; for using the library in a
project of your own, see [Getting started](getting-started.md).
`make setup-check` checks every step below and prints the command that
fixes what it finds; `make build` and `make test-dev` run it themselves
when they fail.

The versions CI uses are fixed at the top of
[.github/workflows/ci.yml](../.github/workflows/ci.yml) (`ALR_VERSION`,
`TOOLCHAIN`); `make setup-check` reads them from there. At the time of
writing: Alire 2.1.1, GNAT 16.1.0, gprbuild 26.0.1.

## 1. Install Alire 2

The project is built with [Alire](https://alire.ada.dev), which also
downloads the compiler. You need Alire 2. The `alire` package of Debian
and Ubuntu is version 1.x: its community index ends before GNAT 16, so
it cannot install the toolchain (it fails with "Release within requested
versions not found: gnat_native=16.1.0").

Download the Linux archive of the version CI uses from the
[Alire releases](https://github.com/alire-project/alire/releases), unpack
it and put `alr` on your `PATH`, before any older `alr`:

```
mkdir -p ~/.local/opt/alire ~/.local/bin
cd ~/.local/opt/alire && unzip ~/Downloads/alr-2.1.1-*x86_64-linux*.zip
ln -sf ~/.local/opt/alire/bin/alr ~/.local/bin/alr
hash -r
alr version
```

`alr version` must show 2.1.1. If it shows the old version, `~/.local/bin`
comes after `/usr/bin` on your `PATH`: add `export
PATH=~/.local/bin:$PATH` to `~/.bashrc`, or remove the distribution's
`alire` package.

**Coming from Alire 1.x.** Alire 2 keeps the index settings of the old
version, which point to its frozen branch. In the output of `alr
version`, "index #1" must end in the same branch as "community index
branch" (for example `stable-1.4.0`). If it does not:

```
alr index --reset-community
alr index --update-all
```

If "index #1" still names the old branch, move the old index aside
(Alire creates it again): `mv ~/.config/alire/indexes
~/.config/alire/indexes.old`, then `alr index --update-all`.

## 2. Select the toolchain

In the checkout of the repository:

```
alr toolchain --select gnat_native=16.1.0 gprbuild=26.0.1
alr toolchain
```

Alire downloads GNAT and gprbuild to `~/.local/share/alire/` and uses them
only inside `alr build` and `alr exec`; a GCC of the system stays as it
is. `alr toolchain` must show both versions as "Default". GNAT 14 or
later builds the project, but the stack bounds and other checks of the
compiled code are those of the version CI uses.

## 3. Build

```
make
```

builds the library, runs the tests (with and without assertions) and the
proofs. `make build` and `make test` alone are quicker. The first run of
each crate (`tests/`, `embedded_check/`, `tests/ct_arm/`) downloads what
it needs (GNATprove, the ARM cross compiler).

**A checkout built before with another Alire or toolchain** keeps the old
dependency solution of each crate, in its folder `alire/`. That shows as
"missing dependencies" or "Solution contains more than one compiler?".
Solve again in every crate:

```
for d in . tests embedded_check tests/ct_arm; do (cd $d && alr update); done
```

If that does not help, move the crate's folder `alire/` aside; it holds
only build state, and Alire creates it again.

## 4. Check before pushing

```
git config core.hooksPath tools/git-hooks
```

enables a `pre-push` hook that runs `tools/check_docs.py check` (a few
seconds): a push whose documents disagree with the code (a table of
contents, a generated table, a link) is refused. `make checks` is the
full set, which CI runs.

A change to code in `src/` that handles secrets also needs `make
opt-check` (about 15 minutes) before the pull request: the
constant-time and stack checks at `-O0`, `-O1`, `-O3` and with `-flto`.
Each level has broken such code once: at `-O0` range checks become
branches, at `-O3` inlining moves temporaries into frames the stack
scrubbing does not reach (L-28). The ARM64 job of CI has no local
counterpart on x86-64.

The job "Oldest supported GNAT" builds with GNAT 14.1. To run its steps
locally without changing the toolchain of your clone, use a worktree:

```
git worktree add --detach ../acl-oldest HEAD
cd ../acl-oldest
alr -n toolchain --select --local gnat_native=14.1.3 gprbuild=26.0.1
alr -n update
(cd tests && alr -n toolchain --select --local gnat_native=14.1.3 gprbuild=26.0.1 && alr -n update)
make test ct-check fault-check
```

`alr exec -- gcc --version` in `tests/` must show 14.1; without
`alr update` the crate keeps the toolchain of its lock file.

## Other tools

Some targets need tools outside Alire; `make` names them when they are
missing:

| Target | Needs |
|---|---|
| `make ct-check` | Valgrind |
| `make ct-arm` | `qemu-system-arm` |
| `make fuzz` | AFL++ (`make fuzz-check` needs only the compiler) |
| `make coverage` | GNATcoverage |
| `make checks` | Python 3 |

## Messages and their causes

| Message | Cause | Fix |
|---|---|---|
| `Release within requested versions not found: gnat_native=16.1.0` | Alire 1.x, or Alire 2 with the index of 1.x | steps 1 and 2 |
| `can't find a native toolchain for language 'ada'`, `no compiler for language "Ada"` | no GNAT of Alire selected; gprbuild finds a GCC without Ada | step 2 |
| `Generating possibly incomplete environment because of missing dependencies` | the selected GNAT is older than 14, or an old dependency solution | steps 2 and 3 (`alr update`) |
| `Solution contains more than one compiler?` | an old dependency solution of a crate | step 3 (`alr update` in that crate) |
