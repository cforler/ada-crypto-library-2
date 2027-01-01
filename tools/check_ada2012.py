#!/usr/bin/env python3
# Ada Crypto Library 2.0
# SPDX-License-Identifier: Apache-2.0
"""Checks that what a client project's compiler reads is Ada 2012.

The library itself is built in Ada 2022 (adacrypt.gpr). A client's
compiler, with the client's language version, reads the specifications
it with's and the bodies of the generics it instantiates (an instance is
compiled as part of the client unit). This check compiles exactly these
with -gnat2012 -gnatc, in one scratch directory per set of variant
directories, so that every spec of every variant (src/arch, src/aes,
src/random, src/scrub, src/fault, src/full) is compiled at least once.
Fails on any error. docs/ada-2012-assessment.md has the background.

Not covered: bodies of subprograms with pragma Inline, which a client
compiling with -gnatN (front-end inlining of all bodies) also reads.

Usage: tools/check_ada2012.py   (make ada2012-check, part of make checks)
"""

import glob
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

#  Each set is the list of variant directories of one configuration of
#  adacrypt.gpr (profile full); together they contain every variant.
SETS = [
    ["arch/portable", "aes/bitsliced", "random/linux", "scrub/off", "fault/off"],
    ["arch/64", "aes/bitsliced", "random/linux", "scrub/on", "fault/detect"],
    ["arch/32", "aes/bitsliced", "random/none", "scrub/off", "fault/inject"],
    ["arch/aesni", "aes/aesni", "random/linux", "scrub/off", "fault/off"],
]


def compiler():
    """The gcc of the Alire toolchain (the one the library builds with)."""
    out = subprocess.run(["alr", "-n", "exec", "--", "which", "gcc"], cwd=ROOT,
                         capture_output=True, text=True)
    path = out.stdout.strip().splitlines()[-1] if out.returncode == 0 and out.stdout.strip() else ""
    if not path:
        sys.exit("ada2012-check: no gcc from 'alr exec' (run 'make setup-check')")
    return path


def is_generic_spec(text):
    """True if the spec declares a generic unit (the unit itself or one
    inside it): its body is then compiled as part of a client."""
    code = "\n".join(line.split("--")[0] for line in text.splitlines())
    return re.search(r"^\s*generic\b", code, re.M) is not None


def main():
    gcc = compiler()
    used = set()
    errors = []
    for variant_set in SETS:
        dirs = ["src"] + ["src/" + d for d in variant_set] + ["src/full"]
        for d in variant_set:
            used.add("src/" + d)
        with tempfile.TemporaryDirectory() as work:
            units = {}
            for d in dirs:
                for path in glob.glob(os.path.join(ROOT, d, "*.ad[sb]")):
                    units[os.path.basename(path)] = path   # names never clash across dirs
            for name, path in units.items():
                shutil.copy(path, os.path.join(work, name))
            targets = []
            for name in sorted(units):
                if name.endswith(".ads"):
                    targets.append(name)
                    body = name[:-1] + "b"
                    with open(os.path.join(work, name)) as f:
                        if body in units and is_generic_spec(f.read()):
                            targets.append(body)
            for name in targets:
                r = subprocess.run([gcc, "-c", "-gnatc", "-gnat2012", "-gnatf", "-I.", name],
                                   cwd=work, capture_output=True, text=True)
                if r.returncode != 0:
                    rel = os.path.relpath(units[name], ROOT)
                    msgs = [l for l in r.stdout.splitlines() + r.stderr.splitlines()
                            if "error" in l]
                    errors.append("%s (%s): %s" % (rel, " ".join(variant_set),
                                                   "; ".join(msgs[:3]) or "failed"))
    all_variants = {os.path.relpath(p, ROOT) for p in glob.glob(os.path.join(ROOT, "src", "*", "*"))
                    if os.path.isdir(p)}
    missing = sorted(all_variants - used)
    for d in missing:
        errors.append("%s: a variant directory in no set of tools/check_ada2012.py" % d)
    for e in sorted(set(errors)):
        print("ada2012-check:", e)
    if errors:
        print("ada2012-check: what client projects read must be Ada 2012: aggregates in "
              "parentheses, no iterated component associations, declare expressions, delta "
              "aggregates or @ (docs/ada-2012-assessment.md)")
        return 1
    print("ada2012-check: specifications and generic bodies compile in Ada 2012 (%d sets)"
          % len(SETS))
    return 0


if __name__ == "__main__":
    sys.exit(main())
