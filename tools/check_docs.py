#!/usr/bin/env python3
# Ada Crypto Library 2.0
# SPDX-License-Identifier: Apache-2.0
"""Facts that the documentation repeats from the code, checked against it.

People forget to update the second place a fact is written down. Where a
fact can be derived from the repository, this script either writes it
(render) or compares it (check); docs/consistency.md lists what is
covered and what is not.

  check              every check below; exit status 1 on a difference
  render             writes the generated blocks (between <!-- NAME -->
                     and <!-- /NAME -->), then run check
  stack SCRUB NOSCRUB
                     compares the stack table of docs/high-integrity.md,
                     and the worst cases quoted in docs/build-options.md,
                     with the output of tools/stack_bound.py with and
                     without stack scrubbing (make stack-check runs it)

Checks:
  vectors     README: the table of test vectors is the one generated from
              tests/vectors/ (one vector per line that is not a comment)
  exceptions  docs/high-integrity.md: every raise in the core (unit and
              exception) has a row in the exceptions table, and every row
              names a unit that raises one of its exceptions
  exemptions  docs/high-integrity.md: every unit with a coverage exemption
              (pragma Annotate (Xcov, Exempt_On, ...)) has a row in the
              exemptions table, and every row a unit with one
  units       README: every unit with a spec in src/ has a row in the
              status table, marked "(private)" exactly when it is private
              or a child of a private unit
  variables   the scenario variables and their values are the same in
              adacrypt.gpr, alire.toml, docs/build-options.md and README
  paths       every path into the repository named in a document, a
              workflow or a comment exists
  links       every relative Markdown link points to a file, and its
              anchor to a heading, that exist
  toc         every Markdown file of about three A4 pages or more
              (TOC_WORDS words of prose, code blocks not counted) has a
              table of contents between <!-- toc --> and <!-- /toc -->,
              and every such block lists the headings (## and ###) of its
              file with their GitHub anchors; render writes them, and
              puts a missing one before the first ## heading
  wipe        every type of a public unit with a Wipe procedure is
              checked by tests/src/test_wipe.adb (an instance of
              Check_Wipe), or is in WIPE_ELSEWHERE with the reason
              (checklist Z1, L-23)
  examples    a code block after "<!-- example: PATH -->" in a .md file
              is the file PATH, word for word (the first program of
              docs/getting-started.md, which make examples builds)
  narrowing   no Byte (X and 16#FF#) and the like in src/: at -O0 its
              range check is a branch on X (checklist C3); Byte'Mod (X)
  preconditions
              tools/preconditions.txt names every public subprogram with a
              precondition, with the fingerprint of its precondition, and
              how a release build refuses a call that breaks it; "checked"
              entries need a raise of Program_Error with the subprogram's
              name in the unit's body, and every entry but "harmless" a
              test whose name contains the quoted evidence
"""
import glob
import os
import re
import subprocess
import sys

ERRORS = []


def error(msg):
    ERRORS.append(msg)


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def tracked(*patterns):
    out = subprocess.run(["git", "ls-files", *patterns], capture_output=True,
                         text=True, check=True).stdout.split()
    return [p for p in out if os.path.exists(p)]


def block(text, name):
    m = re.search(r"<!-- %s -->\n(.*?)<!-- /%s -->" % (name, name), text, re.S)
    if not m:
        error("block <!-- %s --> missing" % name)
        return ""
    return m.group(1)


def replace_block(text, name, content):
    return re.sub(r"(<!-- %s -->\n).*?(<!-- /%s -->)" % (name, name),
                  lambda m: m.group(1) + content + m.group(2), text, flags=re.S)


def table_rows(text):
    """The cells of each data row of the Markdown tables in text."""
    rows = []
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("|") and not re.match(r"^\|[-|: ]+\|$", line):
            cells = re.split(r"(?<!\\)\|", line.strip("|"))
            rows.append([c.strip().replace("\\|", "|") for c in cells])
    return rows[1:] if rows else rows   # without the header


# ---------------------------------------------------------------- vectors

ALGORITHMS = {
    "aes_gcm": "AES-GCM", "aes_gcm_siv": "AES-GCM-SIV", "aes_siv": "AES-SIV",
    "aes_ccm": "AES-CCM",
    "aes_cmac": "AES-CMAC", "aes_cmac_secoc": "AES-CMAC for AUTOSAR SecOC",
    "aes_kw": "AES-KW", "aes_kwp": "AES-KWP",
    "argon2id": "Argon2id",
    "blake2b": "BLAKE2b",
    "sha2": "SHA-2",
    "hmac": "HMAC",
    "pbkdf2": "PBKDF2",
    "ctr_drbg": "CTR_DRBG", "fast_key_erasure": "Fast-key-erasure RNG",
    "kdf_cmac": "AES-CMAC KDF (SP 800-108r1)",
}


def vector_rows():
    rows = []
    for path in sorted(glob.glob("tests/vectors/*.txt")):
        text = read(path)
        n = sum(1 for line in text.splitlines()
                if line.strip() and not line.startswith("#"))
        name = os.path.basename(path)[:-4]
        header = " ".join(line for line in text.splitlines() if line.startswith("#"))
        gen = re.search(r"Generated by (tools/[\w.]+)", header)
        rfc = re.search(r"\bfrom (RFC \d+)", header)
        if rfc:
            source = rfc.group(1)
        elif "Wycheproof" in header:
            source = "Project Wycheproof"
        elif "CAVP" in header:
            source = "NIST CAVP (SHAVS)"
        elif "ACVP" in header:
            source = "NIST ACVP"
        elif "reference implementation of Argon2" in header:
            source = "the reference implementation of Argon2 (C, through argon2-cffi-bindings)"
        elif "BLAKE2 reference test vectors" in header:
            source = "the BLAKE2 reference test vectors"
        elif "hashlib" in header:
            source = "hashlib of the Python standard library (an independent implementation)"
        elif "(cryptography " in header:
            source = "the Python package cryptography (an independent implementation)"
        elif "cryptography" in header:
            source = "a reference implementation in Python, on the primitives of the package cryptography"
        else:
            source = "a reference implementation in Python"
        algo = None
        for key in sorted(ALGORITHMS, key=len, reverse=True):
            if name.startswith(key):
                algo = ALGORITHMS[key]
                break
        if algo is None:
            error("%s: no algorithm known for this file (ALGORITHMS in %s)" % (path, __file__))
            continue
        if name == "kdf_cmac_k0":
            algo += ", with K(0)"
        rows.append((algo, n, source, gen.group(1) if gen else "", path))
    return rows


def vectors_table():
    rows = vector_rows()
    out = ["| Algorithm | Vectors | Source | File |", "|---|---:|---|---|"]
    for algo, n, source, gen, path in rows:
        out.append("| %s | %d | %s | [`%s`](%s) |" % (algo, n, source, os.path.basename(path), path))
    out.append("| **all** | %d | | |" % sum(r[1] for r in rows))
    return "\n".join(out) + "\n"


def check_vectors():
    if block(read("README.md"), "vectors") != vectors_table():
        error("README.md: the table of test vectors is out of date; run tools/check_docs.py render")


# ------------------------------------------------------------- the core

def core_bodies():
    """The bodies of the core: everything in src/ but the profile full and
    the fault simulation of the tests."""
    out = []
    for path in sorted(glob.glob("src/**/*.adb", recursive=True)):
        if path.startswith("src/full/") or path.startswith("src/fault/inject/"):
            continue
        out.append(path)
    return out


def unit_of(text):
    """The unit a body belongs to, without "Adacrypt.": "AES_GCM", or
    "Adacrypt" for the root package."""
    m = re.search(r"^\s*(?:separate\s*\([\w.]+\)\s*)?(?:procedure|function|package)\s+body\s+"
                  r"Adacrypt(?:\.([\w.]+))?\b", text, re.M)
    if not m:
        return None
    return m.group(1) or "Adacrypt"


def strip_comments(text):
    return re.sub(r"--[^\n]*", "", text)


def unit_names(paths):
    names = {}
    for p in paths:
        u = unit_of(read(p))
        if u:
            names.setdefault(u, []).append(p)
    return names


def units_in(cell, known):
    """The units a table cell names: each `Name` or `Name.Something` in
    backticks, matched to the longest known unit name it starts with."""
    found = set()
    for tok in re.findall(r"`([A-Z][\w.]*)", cell):
        best = None
        for u in known:
            if tok.lower() == u.lower() or tok.lower().startswith(u.lower() + "."):
                if best is None or len(u) > len(best):
                    best = u
        if best:
            found.add(best)
    return found


def check_exceptions():
    raised = {}
    for p in core_bodies():
        text = read(p)
        unit = unit_of(text)
        for exc in re.findall(r"\braise\s+([\w.]+)", strip_comments(text)):
            raised.setdefault(unit, set()).add(exc.split(".")[-1])
    rows = table_rows(block(read("docs/high-integrity.md"), "exceptions"))
    covered = set()
    for row in rows:
        units = units_in(row[0], raised.keys() | unit_names(core_bodies()).keys())
        excs = set(re.findall(r"`(\w+_Error)`", row[1]))
        if not units:
            error("docs/high-integrity.md, exceptions: row names no unit of the core: %s" % row[0])
        for u in units:
            hit = excs & raised.get(u, set())
            if not hit:
                error("docs/high-integrity.md, exceptions: %s raises none of %s (row: %s)"
                      % (u, ", ".join(sorted(excs)), row[0]))
            covered |= {(u, e) for e in hit}
    for u, excs in sorted(raised.items()):
        for e in sorted(excs):
            if (u, e) not in covered:
                error("docs/high-integrity.md, exceptions: %s raises %s, but no row says so"
                      % (u if u == "Adacrypt" else "Adacrypt." + u, e))


def check_exemptions():
    exempt = set()
    paths = sorted(glob.glob("src/**/*.adb", recursive=True))
    for p in paths:
        text = read(p)
        if re.search(r"Xcov\s*,\s*Exempt_On", text):
            exempt.add(unit_of(text))
    rows = table_rows(block(read("docs/high-integrity.md"), "exemptions"))
    named = set()
    for row in rows:
        units = units_in(row[0], unit_names(paths).keys())
        if not units:
            error("docs/high-integrity.md, exemptions: row names no unit: %s" % row[0])
        for u in units:
            if u not in exempt:
                error("docs/high-integrity.md, exemptions: %s has no exemption (row: %s)" % (u, row[0]))
        named |= units
    for u in sorted(exempt - named):
        error("docs/high-integrity.md, exemptions: Adacrypt.%s has an exemption, but no row" % u)


# ---------------------------------------------------------------- units

def spec_units():
    """Every unit with a spec in src/: name -> private (itself or a parent)."""
    units = {}
    for p in glob.glob("src/**/*.ads", recursive=True):
        text = strip_comments(read(p))
        m = re.search(r"^\s*(private\s+)?(?:generic\b.*?)?(?:package|procedure|function)\s+"
                      r"(Adacrypt(?:\.[\w.]+)?)\b", text, re.M | re.S)
        if m:
            units[m.group(2)] = bool(m.group(1))
    out = {}
    for name, priv in units.items():
        parts = name.split(".")
        anc = [".".join(parts[:i]) for i in range(1, len(parts))]
        out[name] = priv or any(units.get(a, False) for a in anc)
    return out


def check_units():
    readme = read("README.md")
    m = re.search(r"^## Status\n(.*?)\n\n", readme, re.M | re.S)
    rows = table_rows(m.group(1)) if m else []
    if not rows:
        error("README.md: status table not found")
    listed = {}
    for row in rows:
        t = re.match(r"`([\w.]+)`(\s*\(private\))?", row[0])
        if t:
            listed[t.group(1).lower()] = (t.group(1), bool(t.group(2)))
    units = spec_units()
    for name, priv in sorted(units.items()):
        if name.lower() not in listed:
            # Private units are listed only where it helps (architecture.md
            # and its diagram show all of them).
            if not priv:
                error("README.md, status: %s has no row" % name)
        elif listed[name.lower()][1] != priv:
            error("README.md, status: %s is %s, the table says otherwise"
                  % (name, "private" if priv else "public"))
    for key, (name, _) in sorted(listed.items()):
        if key not in {u.lower() for u in units}:
            error("README.md, status: %s has no spec in src/" % name)


# ------------------------------------------------------------ variables

def check_variables():
    gpr = read("adacrypt.gpr")
    kinds = dict(re.findall(r"type\s+(\w+)\s+is\s+\(([^)]*)\)", gpr))
    from_gpr = {}
    for kind, var in re.findall(r":\s*(\w+)\s*:=\s*external\s*\(\"(ADACRYPT_\w+)\"", gpr):
        from_gpr[var] = set(re.findall(r'"([^"]+)"', kinds[kind]))
    toml = read("alire.toml")
    ext = re.search(r"^\[gpr-externals\]\n(.*?)\n\n", toml, re.M | re.S).group(1)
    from_toml = {v: set(re.findall(r'"([^"]+)"', vals))
                 for v, vals in re.findall(r"^(ADACRYPT_\w+)\s*=\s*\[(.*?)\]", ext, re.M)}
    if from_toml != from_gpr:
        error("alire.toml [gpr-externals] differs from adacrypt.gpr: %s / %s" % (from_toml, from_gpr))
    for doc, col in (("docs/build-options.md", 1), ("README.md", 1)):
        seen = {}
        for row in table_rows(read(doc)):
            m = re.match(r"^`(ADACRYPT_\w+)`$", row[0])
            if m and len(row) > col:
                seen[m.group(1)] = set(re.findall(r"`([\w]+)`", row[col]))
        for var, vals in from_gpr.items():
            if var not in seen:
                error("%s: no row for %s" % (doc, var))
            elif seen[var] != vals:
                error("%s: %s takes %s, adacrypt.gpr %s"
                      % (doc, var, sorted(seen[var]), sorted(vals)))
        for var in seen.keys() - from_gpr.keys():
            error("%s: %s is not a scenario variable of adacrypt.gpr" % (doc, var))


# ---------------------------------------------------------------- paths

# Paths that exist only during a test (tools/test_package_diagram.sh adds
# src/adacrypt-extra.ads). Paths of build results are recognised by
# .gitignore.
GENERATED = ("src/adacrypt-extra.ads",)
PATH = re.compile(r"(?<![\w/.$-])((?:docs|tools|tests|src|fuzz|examples|bench|proof|"
                  r"embedded_check|\.github)/[\w./-]*[\w])")


def check_paths():
    files = [f for f in tracked("*.md", "*.json", "*.yml", "*.toml", "Makefile", "*.py",
                                "*.sh", "*.ads", "*.adb", "*.gpr")
             if not f.startswith(("tests/vectors/", "tools/oscal/"))
             and f != "tools/test_check_docs.sh"]   # names missing paths on purpose
    missing = []
    for f in files:
        for i, line in enumerate(read(f).splitlines(), 1):
            for p in PATH.findall(line):
                if p.startswith(GENERATED) or "\\" in line[line.find(p):line.find(p) + len(p) + 1]:
                    continue
                if not os.path.exists(p) and not glob.glob(p + "*"):
                    missing.append((f, i, p))
    # Build results (ignored by git) need not exist; a path is asked for as
    # a file and as a directory.
    ask = [q for _, _, p in missing for q in (p, p + "/")]
    ignored = set(subprocess.run(["git", "check-ignore", "--no-index", "--stdin"],
                                 input="\n".join(ask), capture_output=True,
                                 text=True).stdout.split())
    for f, i, p in missing:
        if p not in ignored and p + "/" not in ignored:
            error("%s:%d: %s does not exist" % (f, i, p))


# ---------------------------------------------------------------- links

def anchors(path):
    # GitHub's anchors: one per heading outside code blocks, a repeated
    # one numbered (-1, -2, ...), and <a name> or <a id>.
    out = set()
    seen = {}
    fenced = False
    for line in read(path).splitlines():
        if FENCE.match(line):
            fenced = not fenced
            continue
        m = re.match(r"#+\s+(.*?)\s*#*\s*$", line)
        if m and not fenced:
            base = slug(m.group(1))
            n = seen.get(base, 0)
            seen[base] = n + 1
            out.add(base if n == 0 else "%s-%d" % (base, n))
        out |= set(re.findall(r'<a (?:name|id)="([^"]+)"', line))
    return out


def check_links():
    for f in tracked("*.md"):
        text = re.sub(r"```.*?```", "", read(f), flags=re.S)
        for target in re.findall(r"\]\(([^)\s]+)\)", text):
            if re.match(r"(https?|mailto):", target):
                continue
            path, _, anchor = target.partition("#")
            dest = os.path.normpath(os.path.join(os.path.dirname(f), path)) if path else f
            if not os.path.exists(dest):
                error("%s: link to %s, which does not exist" % (f, target))
            elif anchor and dest.endswith(".md") and anchor.lower() not in anchors(dest):
                error("%s: link to %s, no such heading" % (f, target))


# -------------------------------------------------------- tables of contents

# About three A4 pages of prose (some 500 words a page).
TOC_WORDS = 1500
FENCE = re.compile(r"^\s*(```|~~~)")


def prose_words(text):
    return len(re.sub(r"```.*?```", "", text, flags=re.S).split())


def toc_headings(text):
    """(level, title) of the ## and ### headings outside code blocks and
    outside the table of contents."""
    text = re.sub(r"^<!-- toc -->\n.*?^<!-- /toc -->", "", text, flags=re.S | re.M)
    fenced = False
    for line in text.splitlines():
        if FENCE.match(line):
            fenced = not fenced
            continue
        m = re.match(r"(#{2,3})\s+(.*?)\s*#*\s*$", line)
        if m and not fenced:
            yield len(m.group(1)), m.group(2)


def plain(title):
    # The text GitHub shows: links as their text, no HTML tags.
    title = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", title)
    return re.sub(r"<[^>]+>", "", title)


def slug(title):
    # GitHub's anchor of a heading, before numbering repeated ones.
    return re.sub(r"[^\w\- ]", "", plain(title).strip().lower()).replace(" ", "-")


def toc_of(text):
    seen = {}
    lines = []
    for level, title in toc_headings(text):
        base = slug(title)
        n = seen.get(base, 0)
        seen[base] = n + 1
        anchor = base if n == 0 else "%s-%d" % (base, n)
        # Brackets escaped: "## [1.0.0]" is a reference link, which a
        # link may not contain.
        text = plain(title).replace("[", "\\[").replace("]", "\\]")
        lines.append("%s- [%s](#%s)" % ("  " * (level - 2), text, anchor))
    return "**Contents**\n\n" + "\n".join(lines) + "\n\n"


def has_toc(text):
    # The marker alone on a line: a document may name it in its text.
    return re.search(r"^<!-- toc -->$", text, re.M) is not None


def needs_toc(text):
    return has_toc(text) or prose_words(text) >= TOC_WORDS


def with_toc(text):
    if has_toc(text):
        return replace_block(text, "toc", toc_of(text))
    lines = text.split("\n")
    fenced = False
    for i, line in enumerate(lines):
        if FENCE.match(line):
            fenced = not fenced
        elif not fenced and line.startswith("## "):
            block = "<!-- toc -->\n" + toc_of(text) + "<!-- /toc -->\n"
            return "\n".join(lines[:i]) + "\n" + block + "\n" + "\n".join(lines[i:])
    return text


def render_tocs():
    for f in tracked("*.md"):
        text = read(f)
        if needs_toc(text):
            new = with_toc(text)
            if new != text:
                with open(f, "w", encoding="utf-8") as out:
                    out.write(new)
                print("%s: table of contents written" % f)


def check_toc():
    for f in tracked("*.md"):
        text = read(f)
        if has_toc(text):
            if block(text, "toc") != toc_of(text):
                error("%s: the table of contents is out of date (tools/check_docs.py render)" % f)
        elif prose_words(text) >= TOC_WORDS:
            error("%s: %d words, about %d A4 pages, and no table of contents "
                  "(tools/check_docs.py render)" % (f, prose_words(text), prose_words(text) // 500))


# -------------------------------------------------------- preconditions

PRECONDITIONS = "tools/preconditions.txt"
KINDS = ("checked", "result", "callee", "language", "harmless")
ASPECTS = ("Post", "Global", "Depends", "Exceptional_Cases", "Always_Terminates",
           "Contract_Cases", "Annotate", "Inline", "Side_Effects", "Refined_Post")


def declarations(text):
    """(name, declaration) of every subprogram declared in a spec: up to the
    semicolon outside parentheses that ends it."""
    for m in re.finditer(r"^\s*(?:overriding\s+)?(?:procedure|function)\s+(\w+)\b", text, re.M):
        i, depth = m.end(), 0
        while i < len(text):
            c = text[i]
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
            elif c == ";" and depth == 0:
                break
            i += 1
        yield m.group(1), text[m.start():i]


def public_preconditions():
    """Unit.Subprogram (without "Adacrypt.") -> sorted list of the normalized
    preconditions of its overloads."""
    units = spec_units()
    out = {}
    for spec in glob.glob("src/**/*.ads", recursive=True):
        text = strip_comments(read(spec))
        m = re.search(r"^\s*(?:private\s+)?(?:generic\b.*?)?package\s+(Adacrypt[\w.]*)\s+(?:with|is)",
                      text, re.M | re.S)
        if not m or units.get(m.group(1), True):
            continue
        visible = re.split(r"^\s{0,3}private\s*$", text, maxsplit=1, flags=re.M)[0]
        for name, decl in declarations(visible):
            pre = re.search(r"\bPre\s*=>\s*(.*?)(?:,\s*(?:%s)\b|$)" % "|".join(ASPECTS), decl, re.S)
            if pre:
                unit = m.group(1)
                if unit.startswith("Adacrypt."):   # the root package keeps its name
                    unit = unit[len("Adacrypt."):]
                key = unit + "." + name
                out.setdefault(key, set()).add(" ".join(pre.group(1).split()))
    return {k: sorted(v) for k, v in out.items()}


def fingerprint(pres):
    import hashlib
    return hashlib.sha256("\n".join(pres).encode()).hexdigest()[:8]


def check_preconditions():
    pres = public_preconditions()
    entries = {}
    for i, line in enumerate(read(PRECONDITIONS).splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        m = re.match(r"^([\w.]+)\s+([0-9a-f]{8})\s+(\w+):\s*(\S.*)$", line)
        if not m or m.group(3) not in KINDS:
            error("%s:%d: not \"Unit.Subprogram fingerprint kind: evidence\" with a kind of %s"
                  % (PRECONDITIONS, i, ", ".join(KINDS)))
            continue
        entries[m.group(1)] = m.groups()[1:]
    tests = " ".join(re.findall(r'"([^"]*)"', " ".join(read(t) for t in glob.glob("tests/src/*.adb"))))
    raises = {}
    for b in glob.glob("src/**/*.adb", recursive=True):
        text = read(b)
        unit = unit_of(text)
        raises.setdefault(unit, set()).update(
            re.findall(r'raise\s+Program_Error\s+with\s*"([\w.]+):', text))
    for key, pre in sorted(pres.items()):
        if key not in entries:
            error("%s: %s has a precondition but no line; add: %s %s KIND: EVIDENCE   (%s)"
                  % (PRECONDITIONS, key, key, fingerprint(pre), " / ".join(pre)))
            continue
        fp, kind, evidence = entries[key]
        if fp != fingerprint(pre):
            error("%s: the precondition of %s changed (now %s): review the body, then update the "
                  "line   (%s)" % (PRECONDITIONS, key, fingerprint(pre), " / ".join(pre)))
        unit, _, name = key.rpartition(".")
        if kind == "checked" and not any(key.endswith(msg) and msg.endswith("." + name)
                                         for msg in raises.get(unit, ())):
            error("%s: %s is \"checked\", but its body raises no Program_Error with its name"
                  % (PRECONDITIONS, key))
        if kind != "harmless":
            frag = re.match(r'^"([^"]+)"', evidence)
            if not frag:
                error("%s: %s: the evidence of \"%s\" starts with a test name in quotes"
                      % (PRECONDITIONS, key, kind))
            elif frag.group(1) not in tests:
                error("%s: %s: no test name contains \"%s\"" % (PRECONDITIONS, key, frag.group(1)))
    for key in sorted(entries.keys() - pres.keys()):
        error("%s: %s has no precondition (or is not public): remove the line" % (PRECONDITIONS, key))


# ---------------------------------------------------------------- stack

def stack_bounds(path):
    return {m.group(2): int(m.group(1))
            for m in re.finditer(r"^\s*(\d+)\s+Adacrypt\.([\w.]+)\s*$", read(path), re.M)}


def check_stack(scrub_file, noscrub_file):
    scrub, noscrub = stack_bounds(scrub_file), stack_bounds(noscrub_file)
    m = re.search(r"^## Stack use\n(.*?)^## ", read("docs/high-integrity.md"), re.M | re.S)
    rows = table_rows(m.group(1)) if m else []
    if not rows:
        error("docs/high-integrity.md: stack table not found")
    lower = {k.lower(): k for k in scrub}
    for row in rows:
        op = re.match(r"`([\w.]+)`", row[0]).group(1)
        key = lower.get(op.lower())
        if key is None:
            error("docs/high-integrity.md, stack: %s is not an operation of the library" % op)
            continue
        for col, table in ((1, scrub), (2, noscrub)):
            doc = int(row[col].replace(" ", "").replace("\u00a0", ""))
            if doc != table[key]:
                error("docs/high-integrity.md, stack: %s %s: %d documented, %d computed"
                      % (op, "with scrub" if col == 1 else "without", doc, table[key]))
    worst = max(scrub.values()), max(noscrub.values())
    want = "%s bytes with the defaults, %s bytes" % tuple(
        "{:,}".format(w).replace(",", " ") for w in worst)
    text = re.sub(r"\s+", " ", read("docs/build-options.md"))
    if want not in text:
        error("docs/build-options.md: the worst case should read \"%s\"" % want)


# ---------------------------------------------------------------- fault bodies

# What the tests can reach of the reaction to a fault: the body of
# Adacrypt.Fault for ADACRYPT_FAULT = inject (the fault campaign); the
# body for detect, the one products use, runs it only on a real fault.
# Both must react alike, so their Stop, Check and Check_Equal must be the
# same text (mutation testing can kill mutants of the detect body only
# through this, docs/mutation.md).
FAULT_TWINS = ("src/fault/detect/adacrypt-fault.adb", "src/fault/inject/adacrypt-fault.adb")
FAULT_REACTION = ("Stop", "Check", "Check_Equal")


def fault_reaction(path):
    text = read(path)
    found = {}
    for name in FAULT_REACTION:
        m = re.search(r"^   procedure %s\b[^\n]*\bis\n.*?^   end %s;" % (name, name), text, re.M | re.S)
        found[name] = m.group(0) if m else None
    return found


def check_fault_twins():
    detect, inject = (fault_reaction(p) for p in FAULT_TWINS)
    for name in FAULT_REACTION:
        if detect[name] is None or inject[name] is None:
            error("%s or %s: procedure %s not found" % (FAULT_TWINS + (name,)))
        elif detect[name] != inject[name]:
            error("%s and %s: %s differs; the fault campaign tests only the second"
                  % (FAULT_TWINS + (name,)))


# The one unit that may have tasks and protected objects; restrictions.adc
# cannot say so (L-16).
TASKING_UNITS = ("src/full/adacrypt-argon2-parallel.adb", "src/full/adacrypt-argon2-parallel.ads")


def check_tasking():
    """No task or protected object outside TASKING_UNITS."""
    for path in sorted(glob.glob("src/**/*.ad[sb]", recursive=True)):
        if path in TASKING_UNITS:
            continue
        for n, line in enumerate(read(path).splitlines(), 1):
            code = line.split("--")[0]
            if re.search(r"^\s*(task|protected)\b", code, re.IGNORECASE):
                error("%s:%d: a task or protected object; only %s may have them "
                      "(restrictions.adc, L-16)" % (path, n, TASKING_UNITS[0]))


# Sizes with a subtype in the root package (Adacrypt.Bytes_N).
BYTES_SUBTYPES = {"3": "Bytes_4", "7": "Bytes_8", "15": "Bytes_16", "31": "Bytes_32", "63": "Bytes_64"}


def check_bytes_subtypes():
    """Fixed sizes that Adacrypt has a subtype for are written with it,
    not as Byte_Array (0 .. 15): one place for each size."""
    pattern = re.compile(r"\bByte_Array\s*\(\s*0\s*\.\.\s*(%s)\s*\)" % "|".join(BYTES_SUBTYPES))
    for top in ("src", "tests", "bench", "fuzz"):
        for path in sorted(glob.glob(top + "/**/*.ad[sb]", recursive=True)):
            if "/obj/" in path or path == "src/adacrypt.ads":
                continue
            for n, line in enumerate(read(path).splitlines(), 1):
                m = pattern.search(line.split("--")[0])
                if m:
                    error("%s:%d: Byte_Array (0 .. %s): write %s (src/adacrypt.ads)"
                          % (path, n, m.group(1), BYTES_SUBTYPES[m.group(1)]))


def check_narrowing():
    """No narrowing conversion of a masked value in the library: at -O0
    GNAT keeps its range check, a branch on the value, which is a branch
    on a secret when the value is one (checklist C3; #120, where
    Character'Val (Natural (C and 16#FF#)) failed ct-check at -O0).
    Write Byte'Mod (X) or convert from a type whose range fits."""
    pattern = re.compile(r"\b(?:Byte|Natural|Integer|Positive|Unsigned_8|Character'Val)\s*"
                         r"\([^()]*(?:\([^()]*\)[^()]*)*\band\s+16#[Ff][Ff]#")
    for path in sorted(glob.glob("src/**/*.adb", recursive=True)):
        for n, line in enumerate(read(path).splitlines(), 1):
            if pattern.search(line.split("--")[0]):
                error("%s:%d: a narrowing conversion of a value masked with 16#FF#: its range "
                      "check branches on the value at -O0; write Byte'Mod (...) (checklist C3)"
                      % (path, n))


def check_makefile_pipes():
    """A pipe in a recipe returns the status of its last command alone,
    unless the shell runs with pipefail (L-15)."""
    text = read("Makefile")
    if "-o pipefail" not in text:
        for n, line in enumerate(text.splitlines(), 1):
            if line.startswith("\t") and re.search(r"[^|]\|[^|]", line):
                error("Makefile:%d: a pipe in a recipe, but the shell runs without "
                      "pipefail (.SHELLFLAGS); its failures go unnoticed" % n)


# ----------------------------------------------------------------- wipe

# Types with a Wipe that tests/src/test_wipe.adb does not instantiate
# Check_Wipe for by their own name, and why that is enough.
WIPE_ELSEWHERE = {
    "Adacrypt.Memory.Byte_Array":
        "clears a plain array; test_base checks that it zeros every byte",
    "Adacrypt.Argon2.Context":
        "its memory is on the heap and large; test_argon2 checks Wipe with Memory_Is_Zero",
    "Adacrypt.Nonce_Counters.Persistent.Persistent_Counter":
        "holds no secret (a counter and a file name)",
    "Adacrypt.Nonce_Counters.Nonce_Counter":
        "checked as Counter_12, a subtype of it",
    "Adacrypt.Random.Fast_Key_Erasure.Generic_RNG.Generator":
        "generic; checked as its instances RNG_256.Generator and RNG_768.Generator",
    "Adacrypt.AES_GCM.Generic_Context.Context":
        "generic; checked as its instance Counter_GCM.Context",
}


def wipe_types():
    """(qualified type, path) of every type a public unit has a Wipe for."""
    private = spec_units()
    out = []
    for path in sorted(glob.glob("src/**/*.ads", recursive=True)):
        text = strip_comments(read(path))
        m = re.search(r"^\s*(private\s+)?(?:generic\b.*?)?(?:package|procedure|function)\s+"
                      r"(Adacrypt(?:\.[\w.]+)?)\b", text, re.M | re.S)
        if not m or private.get(m.group(2)):
            continue
        visible = re.split(r"^private\s*$", text, maxsplit=1, flags=re.M)[0]
        for w in re.finditer(r"procedure\s+Wipe\s*\(\s*\w+\s*:\s*(?:in\s+)?out\s+([\w.]+)",
                             visible):
            out.append((m.group(2) + "." + w.group(1), path))
    return out


def check_wipe_tests():
    test = read("tests/src/test_wipe.adb")
    checked = {"Adacrypt." + t for t in re.findall(r"new\s+Check_Wipe\s*\(\s*([\w.]+)", test)}
    for name, path in wipe_types():
        if name not in checked and name not in WIPE_ELSEWHERE:
            error("%s: %s has a Wipe, but tests/src/test_wipe.adb has no Check_Wipe "
                  "for it (checklist Z1)" % (path, name))
    for name in sorted(WIPE_ELSEWHERE):
        if name not in {n for n, _ in wipe_types()}:
            error("tools/check_docs.py, WIPE_ELSEWHERE: %s has no Wipe in a public spec" % name)


# -------------------------------------------------------------- examples

EXAMPLE = re.compile(r"^<!-- example: (\S+) -->\n```\w*\n(.*?)^```$", re.M | re.S)


def check_examples():
    for path in sorted(glob.glob("**/*.md", recursive=True)):
        if path.startswith(("alire/", "tests/alire/")) or "/alire/" in path:
            continue
        text = read(path)
        for m in EXAMPLE.finditer(text):
            source = m.group(1)
            if not os.path.isfile(source):
                error("%s: the example %s does not exist" % (path, source))
            elif read(source) != m.group(2):
                error("%s: the code block differs from %s (copy the file into it)" % (path, source))
        markers = len(re.findall(r"^<!-- example: ", text, re.M))
        if markers != len(EXAMPLE.findall(text)):
            error("%s: an example marker is not followed by a code block" % path)


# ---------------------------------------------------------------- main

CHECKS = [check_vectors, check_exceptions, check_exemptions, check_units,
          check_variables, check_paths, check_links, check_preconditions,
          check_fault_twins, check_makefile_pipes, check_tasking, check_bytes_subtypes,
          check_toc, check_wipe_tests, check_examples, check_narrowing]


def main(argv):
    cmd = argv[1] if len(argv) > 1 else "check"
    if cmd == "render":
        text = read("README.md")
        new = replace_block(text, "vectors", vectors_table())
        if new != text:
            with open("README.md", "w", encoding="utf-8") as f:
                f.write(new)
            print("README.md: test vectors written")
        render_tocs()
        cmd = "check"
    if cmd == "check":
        for c in CHECKS:
            c()
    elif cmd == "stack" and len(argv) == 4:
        check_stack(argv[2], argv[3])
    else:
        sys.exit(__doc__)
    for e in ERRORS:
        print("check_docs: " + e, file=sys.stderr)
    if ERRORS:
        sys.exit("check_docs: %d differences" % len(ERRORS))
    print("check_docs: consistent")


if __name__ == "__main__":
    main(sys.argv)
