# Policy for findings of automated analysis

What happens with the findings of software composition analysis (SCA:
known vulnerabilities and licences of dependencies) and of static
analysis (SAST: weaknesses in the project's own code). The rule for
both: a finding blocks the change that brings it, and is fixed before
the next release; an exception is declared, justified and recorded.

## Software composition analysis

**What is analysed.** The library has no runtime dependencies besides the
GNAT runtime and the C library (docs/dependencies.md); what can bring a
vulnerability are the tools of the build and CI: GitHub Actions, Python
packages, AFL++, the toolchain.

**Checks.**
- Every pull request: job "Dependency review" (GitHub's
  dependency-review-action) fails if the change adds or updates a
  dependency with a known vulnerability of any severity (low and up) or
  a malware advisory. The required CI job collects it, so the pull
  request cannot be merged.
- Dependabot security updates are on; Dependabot proposes version updates
  of the actions monthly.
- OpenSSF Scorecard checks the dependencies for known vulnerabilities
  (OSV) weekly.

**Thresholds for remediation.**

| Finding | Threshold |
|---|---|
| a vulnerability in a dependency of the library at runtime (GNAT runtime, C library) that affects libadacrypt | treated like a vulnerability of the library (SECURITY.md): disclosed and documented in the next release at the latest |
| a vulnerability of severity critical or high in a tool of build, CI or release | fixed (updated, replaced or removed) within 14 days, and before any release |
| medium or low | fixed within 90 days, and before the next release |
| a vulnerability that does not affect libadacrypt (the vulnerable function is not used) | declared non-exploitable: a VEX statement (OpenVEX, in the security advisory or `vex/`) and the suppression in the same pull request |
| a malware advisory | removed at once; any release built with it is examined and, if affected, disclosed |
| licence | the library itself takes no dependency under a licence other than the GNAT runtime exception or the C library's LGPL; tools must be under an OSI-approved licence; a tool under another licence is replaced before the next release |

**Before a release.** No open SCA finding above the thresholds; Dependabot
alerts are empty or every remaining one is declared non-exploitable.

## Static analysis

**What is analysed.**
- The Ada code: GNATprove (SPARK) proves absence of runtime errors and the
  functional contracts; the compiler checks with all warnings, validity
  checks and style checks, warnings as errors. Unproved checks, warnings
  and style violations fail CI (`make prove`, dev builds).
- The workflows and the Python tools: CodeQL with the extended security
  queries (job "CodeQL"); any finding fails the job.

All of these run on every pull request, and the required CI job collects
them: a finding blocks the merge.

**Thresholds for remediation.** Every finding is fixed before the change
is merged; there is no backlog. A finding that is a false positive or
not exploitable is suppressed at the place it occurs, with a
justification next to it (`pragma Annotate (GNATprove, ...)` with a
reason, `pragma Warnings (Off, "...")` with a comment, a CodeQL
suppression with a comment), and the pull request says so; the security
checklist (docs/security-checklist.md) records findings that were real.

**Before a release.** CI on the release commit is green: no unproved
check, no warning, no CodeQL finding.
