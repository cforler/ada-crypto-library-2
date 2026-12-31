#!/usr/bin/env python3
# Ada Crypto Library 2.0
# SPDX-License-Identifier: Apache-2.0
"""Worst-case stack use of every public operation, computed statically.

Reads the call graphs that GCC writes with -fcallgraph-info=su (one .ci
file per unit: every function with the size of its stack frame, and every
call) and adds up the frames along the deepest call chain from each public
operation: each subprogram declared in the visible part of a spec in
--specs (overloads are reported together, with the largest bound).

The bound is sound for the library itself because ACL 2.0 has
  * no recursion (a cycle in the call graph is reported as an error),
  * no indirect calls (static binding only; one is reported as an error),
  * only frames of fixed size (a "dynamic" frame is reported as an error).
Functions outside the library (the runtime: memcpy, memset, the
last-chance handler, the strub helpers of libgcc) have no frame size in
the graph; each is counted with --external bytes (default 256) and listed,
so the assumption is visible.

Usage: stack_bound.py [--external N] [--limit N] [--without-scrub]
                      --specs SRC_DIR OBJ_DIR...
Exit status 1 if an error was found or a bound exceeds --limit.
"""

import argparse
import glob
import os
import re
import sys

NODE = re.compile(r'node: \{ title: "([^"]*)" label: "([^"]*)"')
EDGE = re.compile(r'edge: \{ sourcename: "([^"]*)" targetname: "([^"]*)"')
SIZE = re.compile(r'\\n(\d+) bytes \(([a-z,]+)\)')


def symbol(title):
    """The linker name of a node: "file.adb:name" or a bare name."""
    return title.rsplit(":", 1)[-1] if ".ad" in title else title


def ada_name(sym):
    """adacrypt__aes_gcm__encrypt__2.strub.0 -> Adacrypt.Aes_Gcm.Encrypt (2)"""
    if not sym.startswith(("adacrypt__", "_ada_adacrypt__")):
        return sym          # outside the library: the linker name
    sym = sym.replace("_ada_", "").split(".strub")[0]
    parts = sym.split("__")
    overload = ""
    if parts[-1].isdigit():
        overload = " (" + parts.pop() + ")"
    return ".".join(p.title() for p in parts) + overload


def public_names(src):
    """Linker names (without overload suffix) of the subprograms declared
    in the visible parts of the specs under src."""
    names, hidden = set(), []
    for f in glob.glob(os.path.join(src, "**", "*.ads"), recursive=True):
        text = re.sub(r"--[^\n]*", "", open(f).read())
        #  At the start of a line, not indented: "private package E renames"
        #  in the private part of a spec is not the unit.
        m = re.search(r"^private[ \t]+package\s+([\w.]+)", text, re.M | re.I)
        if m:                   # a private package: not callable by applications
            hidden.append(m.group(1).lower().replace(".", "__") + "__")
            continue
        m = re.search(r"^(?:generic\b.*?)?\bpackage\s+([\w.]+)\s+(?:with\b|is\b)",
                      text, re.S | re.M | re.I)
        if not m:
            m = re.search(r"^(?:procedure|function)\s+([\w.]+)", text, re.M | re.I)
            if m:
                names.add(m.group(1).lower().replace(".", "__"))
                names.add("_ada_" + m.group(1).lower().replace(".", "__"))
            continue
        pkg = m.group(1).lower().replace(".", "__")
        visible = re.split(r"^private\b", text[m.end():], maxsplit=1, flags=re.M | re.I)[0]
        for sub in re.findall(r"^\s*(?:overriding\s+)?(?:procedure|function)\s+(\w+)",
                              visible, re.M | re.I):
            names.add(pkg + "__" + sub.lower())
    #  Children of private packages are private too.
    return {n for n in names if not any(n.startswith(h) for h in hidden)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--external", type=int, default=256)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--without-scrub", action="store_true",
                    help="count Memory.Scrub_Stack as a call of no stack (what it must clear)")
    ap.add_argument("--specs", required=True, help="directory with the .ads files")
    ap.add_argument("--verbose", action="store_true", help="print the deepest chains")
    ap.add_argument("dirs", nargs="+")
    args = ap.parse_args()

    frame = {}       # symbol -> bytes, for functions of the library
    calls = {}       # symbol -> set of callee symbols
    errors = []
    for d in args.dirs:
        files = glob.glob(os.path.join(d, "*.ci"))
        if not files:
            errors.append(f"no .ci files in {d} (built with -fcallgraph-info=su?)")
        for f in files:
            text = open(f).read()
            for title, label in NODE.findall(text):
                m = SIZE.search(label)
                if m:
                    s = symbol(title)
                    frame[s] = int(m.group(1))
                    if m.group(2) != "static":
                        errors.append(f"frame of {ada_name(s)} is {m.group(2)}, not static")
            for src, dst in EDGE.findall(text):
                if dst == "__indirect_call":
                    errors.append(f"indirect call in {ada_name(symbol(src))}")
                    continue
                calls.setdefault(symbol(src), set()).add(symbol(dst))

    if args.without_scrub:
        for s in list(frame):
            if s.startswith("_ada_adacrypt__memory__scrub_stack"):
                frame[s] = 0
                calls.pop(s, None)

    externals = set()
    best = {}
    path = []

    def depth(s):
        if s in best:
            return best[s]
        if s not in frame:
            externals.add(s)
            return args.external, [s]
        if s in path:
            errors.append("recursion: " + " -> ".join(ada_name(x) for x in path + [s]))
            return 0, []
        path.append(s)
        deepest, chain = 0, []
        for c in sorted(calls.get(s, ())):
            d, ch = depth(c)
            if d > deepest:
                deepest, chain = d, ch
        path.pop()
        best[s] = (frame[s] + deepest, [s] + chain)
        return best[s]

    public = public_names(args.specs)
    entries = {}          # Ada name without overload -> (bound, chain, symbol)
    for s in frame:
        base = re.sub(r"__\d+$", "", s.split(".")[0])
        if base in public:
            d, chain = depth(s)
            if base not in entries or d > entries[base][0]:
                entries[base] = (d, chain, s)
    results = sorted(entries.items(), key=lambda x: (-x[1][0], x[0]))

    over = False
    print(f"{'bytes':>7}  public operation")
    for base, (d, chain, s) in results:
        mark = ""
        if args.limit and d > args.limit:
            mark, over = "  > limit", True
        print(f"{d:7}  {ada_name(base)}{mark}")
        if args.verbose:
            print("         " + " -> ".join(
                ada_name(c) + (f" [{frame[c]}]" if c in frame else f" [ext {args.external}]")
                for c in chain[1:]))
    if externals:
        print(f"\nOutside the library, counted with {args.external} bytes each: "
              + ", ".join(sorted(externals)))
    if results:
        print(f"\nWorst case: {results[0][1][0]} bytes ({ada_name(results[0][0])})")
    for e in sorted(set(errors)):
        print("ERROR: " + e, file=sys.stderr)
    return 1 if errors or over else 0


if __name__ == "__main__":
    sys.exit(main())
