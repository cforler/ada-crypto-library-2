#!/usr/bin/env python3
# Ada Crypto Library 2.0
# SPDX-License-Identifier: Apache-2.0
"""Mutation testing of the library (docs/mutation.md).

Makes small faults ("mutants") in the bodies of src/, one at a time, and
runs the test suite on each: a mutant the tests notice is killed, one
they do not notice survived. Survivors are either gaps in the tests or
changes that make no difference (equivalent mutants); every survivor is
reviewed and recorded in tools/mutation_survivors.txt with a reason.

The work happens in a copy of the repository (git ls-files plus the
uncommitted changes), so the working tree is never touched.

Operators (one mutant per occurrence, on statement lines of bodies; no
mutants in contracts, pragmas, declarations or comments):

  ROR   relational:   =  /=  <  <=  >  >=  swapped with their opposite
  AOR   arithmetic:   +  -  swapped, * becomes +
  LOR   logical:      and then / or else, and / or, xor / or swapped
  SHR   shifts:       Shift_Left / Shift_Right, Rotate_Left / Rotate_Right
  MSK   masks:        16#FF# becomes 16#7F#
  NEG   conditions:   if C then  becomes  if not (C) then  (elsif too)
  SDL   statements:   a one-line call or assignment becomes null

Results per mutant: killed (the tests fail, crash or time out), survived,
or stillborn (does not compile; not counted). A mutant the test suite
does not notice gets a second chance to be caught: the test suite in a
release build (killed-release: the checks that bodies repeat because
preconditions are off there), the fault campaign
(the tests with ADACRYPT_FAULT=inject; code that only runs with fault
detection is tested there) and the constant-time check (Valgrind, as
make ct-check): killed-fault and killed-ct.

  mutation.py list [--files GLOB ...]
  mutation.py run  [--files GLOB ...] [--shard I/N] [--limit N] [--out FILE]
  mutation.py report RESULTS.jsonl ...     (summary as Markdown)
  mutation.py check RESULTS.jsonl ...      (every survivor reviewed?)
  mutation.py lint                         (reviewed survivors still mutants, with reasons?)
  mutation.py backlog RESULTS.jsonl ...    (write the unreviewed survivors as the backlog)
  mutation.py ratchet OLD_BACKLOG          (the backlog only shrank?)
  mutation.py affected PATH ...            (the bodies whose mutants a change touches)

Run from the root of the repository; run needs the Alire toolchain
(alr) and, for the constant-time check, Valgrind.
"""

import argparse
import fnmatch
import glob
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

SURVIVORS = "tools/mutation_survivors.txt"
# Survivors not reviewed yet, from the first full run: a ratchet. They do
# not fail the check, but the file may only shrink (ratchet), and an
# entry that is killed or reviewed must leave it.
BACKLOG = "tools/mutation_backlog.txt"

# Which build configuration compiles a variant directory; files of other
# variants are not mutated (inject is the fault campaign's, off and none
# are empty or trivial).
VARIANTS = {
    "src/aes/bitsliced": [],
    "src/aes/aesni": ["-XADACRYPT_ARCH=aesni"],
    "src/arch/portable": [],
    "src/arch/64": ["-XADACRYPT_ARCH=64"],
    "src/arch/32": ["-XADACRYPT_ARCH=32"],
    "src/arch/aesni": ["-XADACRYPT_ARCH=aesni"],
    "src/fault/detect": ["-XADACRYPT_FAULT=detect"],
    "src/random/linux": [],
    "src/scrub/on": [],
    "src/full": [],
}

# Warnings and style are not errors for mutants: a mutant that only
# leaves a variable unused still runs.
RELAX = ["-cargs:Ada", "-gnatws", "-gnatyN"]

ROR = [(" /= ", " = "), (" = ", " /= "), (" <= ", " < "), (" < ", " <= "),
       (" >= ", " > "), (" > ", " >= ")]
AOR = [(" + ", " - "), (" - ", " + "), (" * ", " + ")]
LOR = [(" and then ", " or else "), (" or else ", " and then "),
       (" xor ", " or ")]
LOR_WORD = [(" and ", " or "), (" or ", " and ")]
SHR = [("Shift_Left", "Shift_Right"), ("Shift_Right", "Shift_Left"),
       ("Rotate_Left", "Rotate_Right"), ("Rotate_Right", "Rotate_Left")]
MSK = [("16#FF#", "16#7F#")]

CONTRACT_WORDS = re.compile(
    r"\b(Pre|Post|Global|Depends|Refined_\w+|Contract_Cases|Exceptional_Cases|"
    r"Always_Terminates|Loop_Invariant|Loop_Variant|Ghost|Inline|No_Inline|"
    r"Initializes|Abstract_State|Annotate|Assert|Assume)\b")


def code_part(line):
    """The line without its comment and string literals (for matching)."""
    out, in_str = [], False
    i = 0
    while i < len(line):
        c = line[i]
        if c == '"':
            in_str = not in_str
            out.append(" ")
        elif not in_str and line.startswith("--", i):
            break
        elif in_str:
            out.append(" ")
        elif c == "'" and i + 2 < len(line) and line[i + 2] == "'":
            out.append("   ")   # a character literal
            i += 3
            continue
        else:
            out.append(c)
        i += 1
    return "".join(out)


def statement_lines(lines):
    """Indexes of lines in statement parts (between begin and end), not
    in contracts, pragmas or declarations."""
    result = []
    depth = 0             # nesting of begin .. end
    in_aspect = False
    in_pragma = False     # in a pragma that continues on the next lines
    prev_end = True       # the previous code line ended a statement
    for i, raw in enumerate(lines):
        code = code_part(raw).rstrip()
        s = code.strip()
        if not s:
            continue
        low = s.lower()
        # A pragma over several lines (Loop_Invariant, Assert): contracts
        # and ghost code, not behaviour; every line of it is skipped.
        if in_pragma:
            in_pragma = not s.endswith(";")
            continue
        if low.startswith("pragma") and not s.endswith(";"):
            in_pragma = True
            continue
        if re.match(r"(procedure|function)\b", low) and depth == 0:
            in_aspect = low.endswith(" with") or " with " in low
        if in_aspect:
            if re.search(r"\bis\s*$", low) or s.endswith(";"):
                in_aspect = False
            continue
        if re.search(r"\bwith\s*$", low):
            in_aspect = True
            continue
        if low == "begin" or low.startswith("begin "):
            depth += 1
            prev_end = True
            continue
        if re.match(r"end\b", low) and not re.match(r"end (if|loop|case|record)\b", low):
            depth = max(0, depth - 1)
            prev_end = True
            continue
        if depth > 0 and not low.startswith("pragma") and not CONTRACT_WORDS.search(s):
            result.append((i, prev_end))
        prev_end = s.endswith(";") or re.search(r"\b(then|else|loop|begin|is|do)\s*$", low) is not None
    return result


def mutants_of(path, text):
    lines = text.split("\n")
    for i, starts_statement in statement_lines(lines):
        raw = lines[i]
        code = code_part(raw)
        ops = []
        for name, table in (("ROR", ROR), ("AOR", AOR), ("LOR", LOR), ("SHR", SHR),
                            ("MSK", MSK)):
            for old, new in table:
                for m in re.finditer(re.escape(old), code):
                    ops.append((name, m.start(), old, new))
        # "and" / "or" alone, not part of "and then" / "or else"
        for old, new in LOR_WORD:
            for m in re.finditer(re.escape(old), code):
                rest = code[m.end():]
                if old == " and " and rest.startswith("then"):
                    continue
                if old == " or " and rest.startswith("else"):
                    continue
                ops.append(("LOR", m.start(), old, new))
        for name, pos, old, new in ops:
            if name == "AOR" and old == " - " and re.search(r"[(,=]\s*$", code[:pos]):
                continue   # a unary minus
            mutated = raw[:pos] + new + raw[pos + len(old):]
            yield (i, name, f"{old.strip()} -> {new.strip()}", mutated)
        m = re.match(r"(\s*)(if|elsif)\s+(.*)\s+then\s*$", code)
        if m:
            cond = raw[raw.index(m.group(2)) + len(m.group(2)):raw.rindex("then")].strip()
            mutated = f"{m.group(1)}{m.group(2)} not ({cond}) then"
            yield (i, "NEG", "negated condition", mutated)
        s = code.strip()
        if (starts_statement and s.endswith(";") and code.count("(") == code.count(")")
                and not re.match(r"(return|raise|null|exit|goto|end|when|declare|for|while|"
                                 r"if|elsif|else|case|loop|begin|pragma)\b", s.lower())
                and not re.match(r"[\w., ]+:\s*(constant\b|aliased\b)?", s)):
            indent = raw[:len(raw) - len(raw.lstrip())]
            yield (i, "SDL", "statement deleted", f"{indent}null;  --  mutant: {s}")


def mutant_id(path, context, op, desc, occurrence):
    h = hashlib.sha256(f"{path}|{context}|{op}|{desc}|{occurrence}".encode())
    return h.hexdigest()[:12]


def significant(line):
    s = line.split("--")[0].strip()
    return s


def context_of(lines, i):
    """What identifies line i apart from its number: its text, the
    subprogram it is in, and the nearest code lines before and after it.
    Lines elsewhere can be added or removed without changing it; the same
    text twice in one subprogram between the same neighbours is told
    apart by its occurrence."""
    indent = len(lines[i]) - len(lines[i].lstrip())
    sub = ""
    for j in range(i - 1, -1, -1):
        m = re.match(r"^(\s*)(?:overriding\s+)?(?:procedure|function)\s+(\w+)", lines[j])
        if m and len(m.group(1)) < indent:
            sub = m.group(2)
            break
    prev = next((significant(lines[j]) for j in range(i - 1, -1, -1) if significant(lines[j])), "")
    nxt = next((significant(lines[j]) for j in range(i + 1, len(lines)) if significant(lines[j])), "")
    return f"{sub}|{prev}|{lines[i].strip()}|{nxt}"


def source_files(patterns):
    files = sorted(glob.glob("src/*.adb")) + sorted(
        f for d in VARIANTS for f in glob.glob(d + "/*.adb"))
    if patterns:
        files = [f for f in files if any(fnmatch.fnmatch(f, p) for p in patterns)]
    return files


def all_mutants(patterns):
    out = []
    for path in source_files(patterns):
        text = open(path, encoding="utf-8").read()
        lines = text.split("\n")
        seen = {}
        for i, op, desc, mutated in mutants_of(path, text):
            ctx = context_of(lines, i)
            key = (ctx, op, desc)
            seen[key] = seen.get(key, 0) + 1
            out.append({
                "id": mutant_id(path, ctx, op, desc, seen[key]),
                "file": path, "line": i + 1, "op": op, "desc": desc,
                "original": lines[i].strip(), "mutated": mutated.strip()})
    return out


def config_of(path):
    for d, flags in VARIANTS.items():
        if path.startswith(d + "/"):
            return flags
    return []


class Workspace:
    """A copy of the repository with its own object directories."""

    def write(self, path, text):
        """Writes a source file with a new modification time: gprbuild
        compares time stamps, and two writes within the same second (the
        mutant, then the original) would otherwise look unchanged."""
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        self.clock += 2
        os.utime(path, (self.clock, self.clock))

    def __init__(self):
        self.clock = int(time.time()) + 10
        self.dirty = {}
        self.last_exe = {}   # (mode, flags) -> digest of the last test executable
        self.root = tempfile.mkdtemp(prefix="acl-mutation-")
        files = subprocess.run(["git", "ls-files", "-z", "--cached", "--others",
                                "--exclude-standard"], check=True,
                               capture_output=True).stdout.split(b"\0")
        for f in files:
            if not f:
                continue
            src = f.decode()
            if not os.path.isfile(src):
                continue
            dst = os.path.join(self.root, src)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy2(src, dst)
        env = subprocess.run(["alr", "-n", "printenv"], cwd=os.path.join(self.root, "tests"),
                             check=True, capture_output=True, text=True).stdout
        self.env = dict(os.environ)
        for m in re.finditer(r'^export (\w+)="(.*)"$', env, re.M):
            self.env[m.group(1)] = m.group(2)
        self.timeouts = {}

    def changed(self, path):
        """path changed: every build configuration compiles it again,
        unconditionally, before its next build. Time stamps alone
        (gprbuild's test) do not reliably show a file that changed twice
        within a second."""
        for key in self.dirty:
            self.dirty[key].add(path)

    def gprbuild(self, project, mode, flags):
        key = (project, mode, tuple(flags))
        pending = self.dirty.setdefault(key, set())
        base = ["gprbuild", "-q", "-p", "-P", project, "-XADACRYPT_BUILD_MODE=" + mode] + flags
        tests = os.path.join(self.root, "tests")
        for f in sorted(pending):
            if subprocess.run(base + ["-f", "-u", os.path.basename(f)] + RELAX, cwd=tests,
                              env=self.env, capture_output=True).returncode:
                return False
        pending.clear()
        return subprocess.run(base + RELAX, cwd=tests, env=self.env,
                              capture_output=True).returncode == 0

    def build(self, flags, mode="dev"):
        # Without the old executable gprbuild must link a new one: when an
        # object and the executable carry the same timestamp it may decide
        # the executable is up to date, and the tests then run the previous
        # mutant (seen as kills with the previous mutant's failure, #90).
        exe = self.binary(flags, mode)
        self.unlink(exe)
        if not self.gprbuild("adacrypt_tests.gpr", mode, flags):
            return False
        # A mutant changes the code, so its executable must differ from the
        # one built before (the baseline or the previous mutant). If it
        # does not, an object was not rebuilt (seen in CI: a kill with the
        # previous mutant's failure, #93): everything is compiled anew. If
        # it is still the same, the mutant compiles to the same code.
        key = (mode, tuple(flags))
        digest = self.digest(exe)
        if digest == self.last_exe.get(key):
            self.unlink(exe)
            tests = os.path.join(self.root, "tests")
            if subprocess.run(["gprbuild", "-q", "-p", "-f", "-P", "adacrypt_tests.gpr",
                               "-XADACRYPT_BUILD_MODE=" + mode] + flags + RELAX,
                              cwd=tests, env=self.env, capture_output=True).returncode:
                return False
            digest = self.digest(exe)
        self.last_exe[key] = digest
        return True

    @staticmethod
    def digest(path):
        with open(path, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()

    @staticmethod
    def unlink(path):
        try:
            os.remove(path)
        except FileNotFoundError:
            pass

    def binary(self, flags, mode="dev"):
        arch = next((f.split("=")[1] for f in flags if "ADACRYPT_ARCH" in f), "portable")
        return os.path.join(self.root, "tests", "bin", arch, mode, "test_main")

    def test(self, flags, timeout, mode="dev"):
        self.detail = ""
        # The tests keep files in tests/tmp; a mutant that leaves one
        # behind (a skipped Close or Remove) must not make the next run
        # fail. Every run starts without them.
        shutil.rmtree(os.path.join(self.root, "tests", "tmp"), ignore_errors=True)
        try:
            r = subprocess.run([self.binary(flags, mode)], cwd=os.path.join(self.root, "tests"),
                               env=self.env, capture_output=True, text=True, timeout=timeout,
                               errors="replace")
        except subprocess.TimeoutExpired:
            return "timeout"
        if r.returncode == 0 and "Failed: 0" in r.stdout:
            return "pass"
        fails = [l for l in r.stdout.splitlines() if l.startswith("FAIL")]
        self.detail = (fails[0] if fails else (r.stderr.strip().splitlines() or ["crash"])[-1])[:200]
        return "fail"

    def ct_check(self, flags):
        """make ct-check on the mutant: "leak" if Valgrind reports secret-
        dependent behaviour, "pass" if not, "error" if it cannot judge."""
        tests = os.path.join(self.root, "tests")
        arch = next((f.split("=")[1] for f in flags if "ADACRYPT_ARCH" in f), "portable")
        main = os.path.join(tests, "ct", "bin", arch, "ct_main")
        self.unlink(main)   # see build
        if not self.gprbuild("ct/ct_check.gpr", "release", flags) or not os.path.exists(main):
            return "error"
        valgrind = ["valgrind", "-q", "--error-exitcode=1",
                    "--suppressions=" + os.path.join(tests, "ct", "fault.supp")]
        try:
            canary = subprocess.run(valgrind + [main, "canary"], cwd=self.root,
                                    env=self.env, capture_output=True, timeout=1800)
            if canary.returncode == 0:
                return "error"   # the harness does not see a known leak
            r = subprocess.run(valgrind + [main], cwd=self.root, env=self.env,
                               capture_output=True, timeout=1800)
        except subprocess.TimeoutExpired:
            return "error"
        return "pass" if r.returncode == 0 else "leak"

    def apply(self, m):
        """Writes mutant m into the copy."""
        path = os.path.join(self.root, m["file"])
        self.original = open(path, encoding="utf-8").read()
        lines = self.original.split("\n")
        old = lines[m["line"] - 1]
        lines[m["line"] - 1] = old[:len(old) - len(old.lstrip())] + m["mutated"]
        self.write(path, "\n".join(lines))
        self.changed(m["file"])

    def restore(self, m):
        self.write(os.path.join(self.root, m["file"]), self.original)
        self.changed(m["file"])

    def baseline(self, flags):
        key = tuple(flags)
        if key not in self.timeouts:
            if not self.build(flags):
                sys.exit(f"mutation: the unmutated tree does not build with {flags}")
            start = time.time()
            if self.test(flags, 600) != "pass":
                sys.exit(f"mutation: the tests fail without a mutant ({flags})")
            self.timeouts[key] = max(30.0, 10 * (time.time() - start))
        return self.timeouts[key]


def run(args):
    if args.backlog:
        # The mutants of the given files and those in the backlog.
        back = backlog()
        chosen = {m["id"] for m in all_mutants(args.files)} if args.files else set()
        mutants = [m for m in all_mutants(None) if m["id"] in back or m["id"] in chosen]
    else:
        mutants = all_mutants(args.files)
    if args.ids:
        order = {mid: k for k, mid in enumerate(args.ids.split(","))}
        mutants = sorted((m for m in all_mutants(None) if m["id"] in order),
                         key=lambda m: order[m["id"]])
    if args.rerun:
        again = {m["id"] for m in load(args.rerun) if m["result"] == "survived"}
        mutants = [m for m in mutants if m["id"] in again]
    if args.shard:
        i, n = (int(x) for x in args.shard.split("/"))
        mutants = [m for k, m in enumerate(mutants) if k % n == i - 1]
    if args.limit:
        mutants = mutants[:args.limit]
    ws = Workspace()
    # The fault campaign builds with ADACRYPT_FAULT=inject, whose test
    # binary has the same path as the default one: a copy of its own.
    fault_ws = []

    def fault_campaign(m, flags):
        """The test suite with ADACRYPT_FAULT=inject (the fault campaign of
        Test_Fault): "pass", "fail" or "error" (does not build)."""
        inject = [f for f in flags if "ADACRYPT_FAULT" not in f] + ["-XADACRYPT_FAULT=inject"]
        if not fault_ws:
            fault_ws.append(Workspace())
        fw = fault_ws[0]
        fw.baseline(inject)
        fw.apply(m)
        try:
            if not fw.build(inject):
                return "error"
            return fw.test(inject, 1800)
        finally:
            fw.restore(m)

    def release_tests(m, flags):
        """The test suite in a release build (no assertions: the checks
        that bodies repeat for it are tested here)."""
        if not ws.build(flags, "release"):
            return "error"
        return ws.test(flags, 600, "release")

    out = open(args.out, "a", encoding="utf-8") if args.out else sys.stdout
    try:
        for k, m in enumerate(mutants, 1):
            flags = config_of(m["file"])
            timeout = ws.baseline(flags)
            ws.apply(m)
            try:
                if not ws.build(flags):
                    m["result"] = "stillborn"
                else:
                    t = ws.test(flags, timeout)
                    if t != "pass":
                        m["result"] = "killed" if t == "fail" else "killed-timeout"
                        m["by"] = ws.detail
                    elif args.second and release_tests(m, flags) == "fail":
                        m["result"] = "killed-release"
                    elif args.second and fault_campaign(m, flags) == "fail":
                        m["result"] = "killed-fault"
                    elif args.second and ws.ct_check(flags) == "leak":
                        m["result"] = "killed-ct"
                    else:
                        m["result"] = "survived"
            finally:
                ws.restore(m)
            out.write(json.dumps(m) + "\n")
            out.flush()
            print(f"[{k}/{len(mutants)}] {m['result']:15} {m['file']}:{m['line']} "
                  f"{m['op']} {m['desc']}", file=sys.stderr)
    finally:
        for w in [ws] + fault_ws:
            shutil.rmtree(w.root, ignore_errors=True)


def load(paths):
    results = {}
    for p in paths:
        for line in open(p, encoding="utf-8"):
            if line.strip():
                m = json.loads(line)
                results[m["id"]] = m
    return list(results.values())


def reviewed():
    out = {}
    if os.path.exists(SURVIVORS):
        for line in open(SURVIVORS, encoding="utf-8"):
            line = line.strip()
            if line and not line.startswith("#"):
                mid, _, reason = line.partition(" ")
                if not reason.strip():
                    sys.exit(f"mutation: {SURVIVORS}: {mid} has no reason")
                out[mid] = reason.strip()
    return out


def report(paths):
    results = load(paths)
    rev, back = reviewed(), backlog()
    by_file = {}
    for m in results:
        by_file.setdefault(m["file"], []).append(m)
    total = {"killed": 0, "survived": 0, "stillborn": 0}
    print("| File | Mutants | Killed | Survived | Stillborn | Score |")
    print("|---|---:|---:|---:|---:|---:|")
    for f in sorted(by_file):
        ms = by_file[f]
        k = sum(1 for m in ms if m["result"].startswith("killed"))
        s = sum(1 for m in ms if m["result"] == "survived")
        sb = sum(1 for m in ms if m["result"] == "stillborn")
        total["killed"] += k
        total["survived"] += s
        total["stillborn"] += sb
        score = f"{100 * k / (k + s):.1f} %" if k + s else "-"
        print(f"| `{f}` | {len(ms)} | {k} | {s} | {sb} | {score} |")
    k, s = total["killed"], total["survived"]
    print(f"| **all** | {len(results)} | {k} | {s} | {total['stillborn']} | "
          f"{100 * k / (k + s):.1f} % |" if k + s else "")
    print()
    surv = sorted((m for m in results if m["result"] == "survived"),
                  key=lambda m: (m["file"], m["line"]))
    if surv:
        print("Survivors:\n")
        for m in surv:
            note = rev.get(m["id"]) or ("backlog" if m["id"] in back else "**not reviewed**")
            print(f"- `{m['id']}` `{m['file']}:{m['line']}` {m['op']} ({m['desc']}): "
                  f"`{m['original']}` → `{m['mutated']}` — {note}")


def backlog(path=BACKLOG, text=None):
    if text is None:
        if not os.path.exists(path):
            return set()
        text = open(path, encoding="utf-8").read()
    return {line.split()[0] for line in text.splitlines()
            if line.strip() and not line.startswith("#")}


def ratchet(old_path):
    """The backlog only shrinks: no id in it that the old one (from the
    base of a pull request) did not have."""
    old = backlog(old_path) if os.path.exists(old_path) else None
    if old is None:
        print("mutation: no old backlog, nothing to compare")
        return
    new = backlog() - old
    for mid in sorted(new):
        print(f"mutation: {BACKLOG}: {mid} added; the backlog may only shrink. "
              f"Kill the survivor with a test or review it in {SURVIVORS}", file=sys.stderr)
    if new:
        sys.exit(1)
    print(f"mutation: backlog {len(old)} -> {len(backlog())}")


def write_backlog(paths):
    """Write the unreviewed survivors of these results as the backlog
    (once, from the first full run)."""
    rev = reviewed()
    surv = sorted((m for m in load(paths) if m["result"] == "survived" and m["id"] not in rev),
                  key=lambda m: (m["file"], m["line"]))
    with open(BACKLOG, "w", encoding="utf-8") as f:
        f.write("# Survivors of mutation testing not reviewed yet (docs/mutation.md).\n"
                "# A ratchet: this file may only shrink. Kill a survivor with a test, or\n"
                f"# review it in {SURVIVORS}, and remove its line here.\n"
                "# Format: id file:line operator (change): original line\n")
        for m in surv:
            f.write(f"{m['id']} {m['file']}:{m['line']} {m['op']} ({m['desc']}): "
                    f"{m['original']}\n")
    print(f"mutation: {len(surv)} survivors in {BACKLOG}")


def lint():
    """Every reviewed survivor has a reason (reviewed() refuses one
    without) and is still a mutant of the current sources: a changed
    line makes a new mutant, which must be reviewed again."""
    ids = {m["id"] for m in all_mutants(None)}
    rev, back = reviewed(), backlog()
    bad = 0
    for name, entries in ((SURVIVORS, rev), (BACKLOG, back)):
        for mid in entries:
            if mid not in ids:
                print(f"mutation: {name}: {mid} is no longer a mutant (its line changed); "
                      "remove it, and review the new mutant if it survives", file=sys.stderr)
                bad += 1
    for mid in sorted(back & set(rev)):
        print(f"mutation: {mid} is reviewed, remove it from {BACKLOG}", file=sys.stderr)
        bad += 1
    if bad:
        sys.exit(1)
    print(f"mutation: {SURVIVORS} and {BACKLOG} are consistent with the sources")


def affected(paths):
    """The mutated bodies a change of these files can affect: a changed
    body itself, and the bodies (in every variant directory) of a changed
    spec. One per line, for "run --files"."""
    bodies = source_files(None)
    out = []
    for p in paths:
        if p.endswith(".adb"):
            out += [b for b in bodies if b == p]
        elif p.endswith(".ads") and p.startswith("src/"):
            name = os.path.basename(p)[:-4] + ".adb"
            out += [b for b in bodies if os.path.basename(b) == name]
    for b in sorted(set(out)):
        print(b)


def check(paths):
    rev, back = reviewed(), backlog()
    results = load(paths)
    gone = [m for m in results if m["id"] in back and m["result"].startswith("killed")]
    for m in gone:
        print(f"mutation: {m['id']} ({m['file']}:{m['line']}) is killed now; "
              f"remove it from {BACKLOG}", file=sys.stderr)
    if gone:
        sys.exit(f"mutation: {len(gone)} killed mutants still in {BACKLOG}")
    waiting = sum(1 for m in results if m["result"] == "survived" and m["id"] in back)
    if waiting:
        print(f"mutation: {waiting} survivors in the backlog ({BACKLOG}), still to review")
    open_ = [m for m in results if m["result"] == "survived"
             and m["id"] not in rev and m["id"] not in back]
    for m in open_:
        print(f"mutation: survivor not reviewed: {m['id']} {m['file']}:{m['line']} "
              f"{m['op']} ({m['desc']}): {m['original']}", file=sys.stderr)
    if open_:
        sys.exit(f"mutation: {len(open_)} survivors to review (add them to {SURVIVORS} "
                 "with a reason, or add a test that kills them)")
    print("mutation: no survivor outside the reviewed list and the backlog")


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    pl = sub.add_parser("list")
    pl.add_argument("--files", nargs="*")
    pr = sub.add_parser("run")
    pr.add_argument("--files", nargs="*")
    pr.add_argument("--shard")
    pr.add_argument("--limit", type=int)
    pr.add_argument("--out")
    pr.add_argument("--rerun", nargs="*", help="only the survivors of these results")
    pr.add_argument("--ids", help="only these mutants, comma-separated, in this order")
    pr.add_argument("--backlog", action="store_true",
                    help="also (without --files: only) the mutants in the backlog")
    pr.add_argument("--no-second", dest="second", action="store_false",
                    help="no fault campaign and constant-time check for survivors")
    sub.add_parser("lint")
    prt = sub.add_parser("ratchet")
    prt.add_argument("old")
    pb = sub.add_parser("backlog")
    pb.add_argument("results", nargs="+")
    pa = sub.add_parser("affected")
    pa.add_argument("paths", nargs="*")
    for name in ("report", "check"):
        q = sub.add_parser(name)
        q.add_argument("results", nargs="+")
    a = p.parse_args()
    if a.cmd == "list":
        ms = all_mutants(a.files)
        for m in ms:
            print(f"{m['id']} {m['file']}:{m['line']} {m['op']:3} {m['desc']:20} {m['mutated']}")
        print(f"{len(ms)} mutants", file=sys.stderr)
    elif a.cmd == "run":
        run(a)
    elif a.cmd == "ratchet":
        ratchet(a.old)
    elif a.cmd == "backlog":
        write_backlog(a.results)
    elif a.cmd == "lint":
        lint()
    elif a.cmd == "affected":
        affected(a.paths)
    elif a.cmd == "report":
        report(a.results)
    else:
        check(a.results)


if __name__ == "__main__":
    main()
