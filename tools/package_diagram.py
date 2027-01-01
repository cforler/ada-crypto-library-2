#!/usr/bin/env python3
# Ada Crypto Library 2.0
# SPDX-License-Identifier: Apache-2.0
"""Package diagram of ACL 2.0 (docs/architecture.md).

One box per unit (an .ads with its .adb, all variants of src/ together):
its kind (private, generic, instance, renaming, variant bodies, spec
only), public types, public subprograms, and arrows for the with clauses
of spec and body, child packages, generic instances and renamings. The
diagram is written as Graphviz source (docs/architecture/packages.dot)
and rendered to PDF (docs/architecture/packages.pdf).

The PDF carries the SHA-256 of the source it was rendered from in its
title line, so that a check needs no Graphviz: the text of the PDF must
name the digest of the source the tool generates now.

  package_diagram.py dot     write packages.dot from src/
  package_diagram.py pdf     write packages.dot and render packages.pdf
                             (needs Graphviz's dot)
  package_diagram.py check   packages.dot is what src/ gives now, and the
                             PDF was rendered from it (needs pdftotext)

Run from the root of the repository.
"""

import glob
import hashlib
import html
import os
import re
import subprocess
import sys

DOT = "docs/architecture/packages.dot"
PDF = "docs/architecture/packages.pdf"

# Units used by almost everything: no arrows, a "uses:" row instead.
FOUNDATION = ["Memory", "Memory.Scrub_Stack", "Fault", "Constant_Time",
              "Tag_Compare"]

# Every unit belongs to exactly one group; a new unit must be added here
# (check refuses an unknown one, so that it is placed deliberately).
GROUPS = [
    ("Foundation (used almost everywhere)", "#f2f2f2",
     ["Adacrypt", "Constant_Time", "Tag_Compare", "Memory",
      "Memory.Scrub_Stack", "Fault", "Fork", "Arch"]),
    ("Block cipher and field arithmetic", "#e8f0fb",
     ["AES", "AES.Inverse", "AES_Core", "AES_Core.Rounds", "AES_CTR",
      "GF128"]),
    ("Key wrap", "#fdf3e6",
     ["AES.KW"]),
    ("MAC and KDF", "#eef3e2",
     ["AES_CMAC", "AES_CMAC.KDF", "AES_CMAC.SecOC"]),
    ("Hash and password hashing", "#e6f2f5",
     ["SHA2", "SHA2_Engine", "HMAC", "HMAC_Engine", "PBKDF2", "PBKDF2_Engine", "BLAKE2b", "Argon2", "Argon2.Engine"]),
    ("AEAD", "#fbeee6",
     ["AES_GCM", "AES_GCM.Engine", "AES_GCM.Explicit_Nonce",
      "AES_GCM.Generic_Context", "AES_GCM_SIV", "AES_CCM", "AES_CMAC.SIV"]),
    ("Nonces", "#f6eefb",
     ["Nonce_Counters", "Nonce_Counters.Persistent", "Random_Nonces"]),
    ("Random", "#e6f5ef",
     ["Random", "Random.CTR_DRBG", "Random.Fast_Key_Erasure",
      "Random.Fast_Key_Erasure.Generic_RNG",
      "Random.Fast_Key_Erasure.RNG_256", "Random.Fast_Key_Erasure.RNG_768",
      "Random.Default", "Random.Entropy", "Random.Entropy.Platform",
      "Random.Seeding", "Random.Health"]),
    ("Profile full only (SPARK_Mode Off except Text)", "#fff6dd",
     ["Text", "File_IO", "AES_CMAC.Files", "AES_GCM.Files", "BLAKE2b.Files", "SHA2.Files", "HMAC.Files", "Argon2.Parallel"]),
    ("Power-on self test", "#fbeaf0",
     ["Self_Test"]),
]


# The declaration of the unit itself, not of an instance or renaming
# declared inside it.
UNIT_DECL = r"^(?:private[ \t]+)?package[ \t]+Adacrypt\.[\w.]+\s+"


def strip_comments(text):
    return re.sub(r"--[^\n]*", "", text)


def unit_name(text):
    """Name of the library unit, as written (without Adacrypt.)."""
    m = re.search(r"^\s*(?:private\s+)?package\s+(?:body\s+)?([\w.]+)",
                  text, re.M)
    if not m:
        m = re.search(r"^\s*(?:procedure|function)\s+([\w.]+)", text, re.M)
    name = m.group(1)
    return "Adacrypt" if name == "Adacrypt" else name[len("Adacrypt."):]


def context_clause(text):
    """Units named in with clauses, each with True if "private with"."""
    head = re.split(r"^\s*(?:private\s+)?(?:package|generic|procedure|"
                    r"function|separate)\b", text, maxsplit=1,
                    flags=re.M)[0]
    out = []
    for m in re.finditer(r"^\s*(private\s+)?(?:limited\s+)?with\s+([^;]+);",
                         head, re.M):
        for w in m.group(2).split(","):
            out.append((w.strip(), bool(m.group(1))))
    return out


def visible_part(text):
    """The spec up to its private part."""
    body = re.split(r"^\s*(?:private\s+)?package\s", text, maxsplit=1,
                    flags=re.M)[-1]
    return re.split(r"^\s*private\s*$", body, maxsplit=1, flags=re.M)[0]


def scan(src="src"):
    units = {}
    files = sorted(glob.glob(os.path.join(src, "**", "*.ad[sb]"),
                             recursive=True))
    for path in files:
        text = strip_comments(open(path, encoding="utf-8").read())
        name = unit_name(text)
        u = units.setdefault(name, {
            "variants": set(), "spec": set(), "body": set(),
            "has_body": False, "generic": False, "instance_of": None,
            "renames": None, "private": False, "spark_off": False,
            "types": set(), "subprograms": set(), "exceptions": set()})
        directory = os.path.relpath(os.path.dirname(path), src)
        if directory != "." and directory != "full":
            u["variants"].add(os.path.basename(directory))
        withs = context_clause(text)
        if path.endswith(".ads"):
            u["spec"].update(withs)
            u["generic"] |= bool(re.search(r"^\s*generic\b", text, re.M))
            u["private"] |= bool(re.search(r"^private[ \t]+package\b",
                                           text, re.M))
            u["spark_off"] |= bool(re.search(r"SPARK_Mode\s*=>\s*Off",
                                             text))
            m = re.search(UNIT_DECL + r"is\s+new\s+([\w.]+)", text, re.M)
            if m:
                u["instance_of"] = m.group(1)
            m = re.search(UNIT_DECL + r"renames\s+([\w.]+)", text, re.M)
            if m:
                u["renames"] = m.group(1)
            vis = visible_part(text)
            u["types"].update(re.findall(r"^\s*(?:sub)?type\s+(\w+)",
                                         vis, re.M))
            u["subprograms"].update(re.findall(
                r"^\s*(?:overriding\s+)?(?:procedure|function)\s+(\w+)",
                vis, re.M))
            u["exceptions"].update(re.findall(r"^\s*(\w+)\s*:\s*exception",
                                              vis, re.M))
            if re.search(r"^\s*(?:procedure|function)\s+Adacrypt\.", text,
                         re.M):
                u["subprograms"] = {"(subprogram unit)"}
        else:
            u["body"].update(withs)
            u["has_body"] = True
    return units


def local(name):
    """Adacrypt.X.Y -> X.Y; other names unchanged."""
    if name == "Adacrypt":
        return name
    return name[len("Adacrypt."):] if name.startswith("Adacrypt.") else None


def esc(s):
    return html.escape(s, quote=True)


def stereotypes(u):
    st = []
    if u["private"]:
        st.append("private")
    if u["generic"]:
        st.append("generic")
    if u["instance_of"]:
        st.append("instance")
    if u["renames"] and not u["private"]:
        st.append("renaming")
    if u["variants"]:
        st.append("variant " + "|".join(sorted(u["variants"])))
    if not u["has_body"] and not u["instance_of"] and not u["renames"]:
        st.append("spec only")
    return st


def label(name, u):
    rows = []
    st = stereotypes(u)
    head = ""
    if st:
        head = ('<FONT POINT-SIZE="9">&#171;' + esc(", ".join(st))
                + "&#187;</FONT><BR/>")
    head += "<B>" + esc(name) + "</B>"
    rows.append('<TR><TD BALIGN="CENTER">' + head + "</TD></TR>")
    types = sorted(u["types"]) + [e + " : exception"
                                  for e in sorted(u["exceptions"])]
    subs = sorted(u["subprograms"])
    for items, prefix in ((types, ""), (subs, "+ ")):
        cell = "<BR/>".join(esc(prefix + x) for x in items) or " "
        rows.append('<TR><TD ALIGN="LEFT" BALIGN="LEFT"><FONT POINT-SIZE='
                    '"9">' + cell + "</FONT></TD></TR>")
    uses = sorted({local(w) for w, _ in u["spec"] | u["body"]}
                  & set(FOUNDATION) - {name})
    if uses:
        rows.append('<TR><TD ALIGN="LEFT" BALIGN="LEFT"><FONT POINT-SIZE='
                    '"8" COLOR="#777777">uses: ' + esc(", ".join(uses))
                    + "</FONT></TD></TR>")
    return ('<<TABLE BORDER="0" CELLBORDER="1" CELLSPACING="0" '
            'CELLPADDING="3" BGCOLOR="white">' + "".join(rows) + "</TABLE>>")


def node(name):
    return "u_" + name.replace(".", "_")


def generate(units):
    placed = [n for _, _, names in GROUPS for n in names]
    unknown = sorted(set(units) - set(placed))
    if unknown:
        sys.exit("package_diagram: units in no group of GROUPS "
                 "(tools/package_diagram.py): " + ", ".join(unknown))
    out = [
        "// Generated by tools/package_diagram.py from src/; do not edit.",
        "digraph acl2 {",
        '  graph [rankdir=TB, newrank=true, fontname="Helvetica", '
        "fontsize=12, nodesep=0.25, ranksep=0.7, labelloc=t, "
        'label="ACL 2.0 packages. One box = one .ads with its .adb; '
        'arrows point from the user to the used unit. Source DIGEST"];',
        '  node [shape=plain, fontname="Helvetica"];',
        '  edge [fontname="Helvetica", fontsize=8];',
    ]
    for i, (title, colour, names) in enumerate(GROUPS):
        present = [n for n in names if n in units]
        if not present:
            continue
        out.append(f'  subgraph cluster_{i} {{ label="{title}"; '
                   f'style="rounded,filled"; fillcolor="{colour}"; '
                   'color="#999999";')
        for n in present:
            out.append(f"    {node(n)} [label={label(n, units[n])}];")
        out.append("  }")
    for name in placed:
        if name not in units:
            continue
        u = units[name]
        done = set()
        target = local(u["instance_of"] or "")
        if target in units:
            out.append(f"  {node(name)} -> {node(target)} [style=dashed, "
                       'color="#7F77DD", label="&#171;bind&#187;"];')
            done.add(target)
        target = local(u["renames"] or "")
        if target in units and target not in done:
            out.append(f"  {node(name)} -> {node(target)} [style=dotted, "
                       'color="#D85A30", label="renames"];')
            done.add(target)
        for part, style in (("spec", 'color="#333333"'),
                            ("body", 'color="#aaaaaa", style=dashed')):
            for w, private in sorted(u[part]):
                target = local(w)
                if (target not in units or target in done
                        or target in (name, "Adacrypt")
                        or target in FOUNDATION):
                    continue
                done.add(target)
                extra = ', label="private"' if private else ""
                out.append(f"  {node(name)} -> {node(target)} "
                           f"[{style}{extra}];")
        parent = name.rsplit(".", 1)[0] if "." in name else None
        if parent in units:
            out.append(f"  {node(name)} -> {node(parent)} [arrowhead=odot, "
                       'color="#1D9E75", style=bold];')
    out.append(
        '  legend [shape=none, label=<<TABLE BORDER="1" CELLBORDER="0" '
        'CELLSPACING="2" BGCOLOR="white">'
        '<TR><TD COLSPAN="2"><B>Legend</B></TD></TR>'
        '<TR><TD ALIGN="LEFT">solid black</TD><TD ALIGN="LEFT">spec with'
        "</TD></TR>"
        '<TR><TD ALIGN="LEFT">dashed grey</TD><TD ALIGN="LEFT">body with'
        "</TD></TR>"
        '<TR><TD ALIGN="LEFT">green, circle</TD><TD ALIGN="LEFT">child '
        "package of</TD></TR>"
        '<TR><TD ALIGN="LEFT">purple dashed</TD><TD ALIGN="LEFT">generic '
        "instance of</TD></TR>"
        '<TR><TD ALIGN="LEFT">orange dotted</TD><TD ALIGN="LEFT">renaming '
        "of</TD></TR>"
        '<TR><TD COLSPAN="2" ALIGN="LEFT">No arrows to '
        + esc(", ".join(FOUNDATION)) +
        '<BR ALIGN="LEFT"/>and the root Adacrypt: see the rows '
        '"uses:".<BR ALIGN="LEFT"/>Compartments: public types, public '
        'subprograms.<BR ALIGN="LEFT"/></TD></TR></TABLE>>];')
    out.append("}")
    text = "\n".join(out) + "\n"
    digest = hashlib.sha256(text.encode()).hexdigest()[:16]
    return text.replace("Source DIGEST", "Source sha256:" + digest), digest


def pdf_digest(path):
    text = subprocess.run(["pdftotext", "-raw", path, "-"], check=True,
                          capture_output=True, text=True).stdout
    m = re.search(r"sha256:([0-9a-f]{16})", text)
    return m.group(1) if m else None


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ("dot", "pdf", "check"):
        sys.exit(__doc__)
    text, digest = generate(scan())
    if sys.argv[1] in ("dot", "pdf"):
        os.makedirs(os.path.dirname(DOT), exist_ok=True)
        with open(DOT, "w", encoding="utf-8") as f:
            f.write(text)
        if sys.argv[1] == "pdf":
            env = dict(os.environ, SOURCE_DATE_EPOCH="0")
            subprocess.run(["dot", "-Tpdf", DOT, "-o", PDF], check=True,
                           env=env)
        return
    errors = []
    if not os.path.exists(DOT) or open(DOT, encoding="utf-8").read() != text:
        errors.append(f"{DOT} differs from what src/ gives now")
    if not os.path.exists(PDF):
        errors.append(f"{PDF} is missing")
    elif pdf_digest(PDF) != digest:
        errors.append(f"{PDF} was not rendered from the current diagram "
                      f"(expected sha256:{digest}, found "
                      f"{pdf_digest(PDF)})")
    if errors:
        for e in errors:
            print("package_diagram: " + e, file=sys.stderr)
        sys.exit("package_diagram: run make diagram and commit "
                 "docs/architecture/")
    print(f"package diagram up to date (sha256:{digest})")


if __name__ == "__main__":
    main()
