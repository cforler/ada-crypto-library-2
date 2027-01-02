# Dependencies

How libadacrypt selects, obtains and tracks what it depends on. The short
version: the library itself depends on nothing but the Ada runtime and,
on Linux, the C library; everything else is a tool for building and
checking it, and every tool is fixed to a version.

## What the library needs at runtime

| Dependency | Why | Where it is recorded |
|---|---|---|
| GNAT runtime (libgnat, GNAT 14 or later) | the Ada runtime every Ada program has | `alire.toml` (`gnat = ">=14"`), SBOM |
| C library (glibc 2.25 or later), Linux only | `getrandom` for `Random.Entropy`, `mkstemps` for temporary files (profile `full`) | SBOM (optional component); not needed with `ADACRYPT_RANDOM=none` and the profile `high_integrity` |

No other library, and no C code of its own (checklist B5). The SBOM of
every release (docs/releases.md) lists these components.

## Tools for building and checking

| Tool | Obtained from | Fixed where |
|---|---|---|
| Alire | GitHub release, by `alire-project/setup-alire` | `ALR_VERSION` in `.github/workflows/ci.yml` (repeated in `mutation.yml`; CI checks they agree) |
| GNAT, gprbuild | Alire's community index | `TOOLCHAIN`, `OLDEST_TOOLCHAIN` in `ci.yml` (`TOOLCHAIN` repeated in `mutation.yml`; CI checks they agree) |
| GNATprove | Alire's community index | `tests/alire.toml` |
| GNATcoverage | Alire's community index | `GNATCOV` in `ci.yml` |
| GNAT for ARM (light runtime) | Alire's community index | `embedded_check/alire.toml` |
| GitHub Actions | GitHub | pinned to full commit hashes in every workflow (CI rejects anything else) |
| cyclonedx-python-lib (SBOM check), jsonschema (OSCAL check) | PyPI, `pip` | `tools/requirements.txt`: every package, the ones they need included, with exact version and hashes (`pip install --require-hashes`), generated from `tools/requirements.in` |
| AFL++ (fuzzing) | its Git repository | commit hash in `tools/fuzz.sh` |
| GNAT 14 with GCC plugin headers, gprbuild (fuzzing); Valgrind, QEMU | Ubuntu packages | the runner image, fixed to `ubuntu-24.04`; the package versions are those of the image |
| poppler-utils (`pdftotext`, package diagram check) | Ubuntu package | the runner image, fixed to `ubuntu-24.04` |
| Graphviz (`make diagram`, maintainers only; not used in CI) | the developer's system | the `.dot` it renders is checked, not the Graphviz version (docs/architecture.md) |
| Runner | GitHub-hosted | `runs-on: ubuntu-24.04` (and `ubuntu-24.04-arm`) |

## How dependencies are selected

A new dependency or tool needs a reason in its pull request (checklist
B5): it must be necessary, under a free licence, maintained, and
obtainable through a standard channel (Alire, PyPI, Ubuntu packages,
pinned GitHub Actions). The library itself takes no new runtime
dependency without a change of the design principles (CONTRIBUTING.md).

## How they are tracked and updated

- **GitHub Actions**: Dependabot proposes new versions monthly; each update
  is a pull request that passes CI like any other change.
- **Python packages**: Dependabot proposes new versions of
  `tools/requirements.txt` monthly. To change a direct requirement, edit
  `tools/requirements.in` and generate the file again with the command at
  its top (`uv pip compile`, for Python 3.12 of the runners and every
  other version).
- **Compiler and tools**: updated deliberately in a pull request of their
  own, since a new compiler can change constant time, stack use and
  hardening of the binary; the measured numbers in docs/ are updated with
  it (comment at the top of `ci.yml`).
- **Oldest supported GNAT**: tested in CI (job "Oldest supported GNAT").
- **Vulnerabilities**: Dependabot security updates are on; OpenSSF
  Scorecard checks for known vulnerabilities weekly (docs/openssf.md).
