#!/usr/bin/env python3
# Ada Crypto Library 2.0
# SPDX-License-Identifier: Apache-2.0
"""The answers of the OpenSSF Best Practices badge, kept in the repository.

.bestpractices.json at the top of the repository holds the answer (status
and justification) for every criterion of the levels "passing" and
"baseline-1" to "baseline-3". bestpractices.dev reads that file when a
level is edited and proposes its answers (docs/openssf.md). This script

  check    validates the file (every criterion answered, statuses
           allowed, every justification with evidence, every link to the
           repository pointing to a file and heading that exist) and
           checks that docs/openssf.md shows exactly these answers;
  render   writes the answer tables into docs/openssf.md (between the
           markers <!-- answers:LEVEL --> and <!-- /answers:LEVEL -->);
  url      prints the URL(s) that propose the answers of one level on
           bestpractices.dev (--force replaces answers already there);
           a level whose URL would be too long for browsers and the
           server is split into several, to be opened and saved in turn;
  diff     compares the answers on bestpractices.dev with the file (needs
           network access) and lists what differs.

Change an answer in .bestpractices.json, run "render", commit both; CI
runs "check".

The criteria (names, order, sections, where N/A is allowed) are those of
the badge application, ossf/best-practices-badge, criteria/criteria.yml and
criteria/baseline_criteria.yml at commit ad73dc7a3472.

Usage: tools/openssf_answers.py check | render | url LEVEL [--force] | diff
"""

import json
import os
import re
import sys
import urllib.request
from urllib.parse import urlencode

PROJECT = 18698
REPO = "https://github.com/cforler/ada-crypto-library-2"
ANSWERS = ".bestpractices.json"
DOC = "docs/openssf.md"
STATUSES = ("Met", "Unmet", "N/A")

# Level "passing": sections, criteria (name, category, N/A allowed).
PASSING = [
    ("Basics", [
        ("description_good", "MUST", False),
        ("interact", "MUST", False),
        ("contribution", "MUST", False),
        ("contribution_requirements", "SHOULD", False),
        ("floss_license", "MUST", False),
        ("floss_license_osi", "SUGGESTED", False),
        ("license_location", "MUST", False),
        ("documentation_basics", "MUST", True),
        ("documentation_interface", "MUST", True),
        ("sites_https", "MUST", False),
        ("discussion", "MUST", False),
        ("english", "SHOULD", False),
        ("maintained", "MUST", False),
    ]),
    ("Change Control", [
        ("repo_public", "MUST", False),
        ("repo_track", "MUST", False),
        ("repo_interim", "MUST", False),
        ("repo_distributed", "SUGGESTED", False),
        ("version_unique", "MUST", False),
        ("version_semver", "SUGGESTED", False),
        ("version_tags", "SUGGESTED", False),
        ("release_notes", "MUST", True),
        ("release_notes_vulns", "MUST", True),
    ]),
    ("Reporting", [
        ("report_process", "MUST", False),
        ("report_tracker", "SHOULD", False),
        ("report_responses", "MUST", False),
        ("enhancement_responses", "SHOULD", False),
        ("report_archive", "MUST", False),
        ("vulnerability_report_process", "MUST", False),
        ("vulnerability_report_private", "MUST", True),
        ("vulnerability_report_response", "MUST", True),
    ]),
    ("Quality", [
        ("build", "MUST", True),
        ("build_common_tools", "SUGGESTED", True),
        ("build_floss_tools", "SHOULD", True),
        ("test", "MUST", False),
        ("test_invocation", "SHOULD", False),
        ("test_most", "SUGGESTED", False),
        ("test_continuous_integration", "SUGGESTED", False),
        ("test_policy", "MUST", False),
        ("tests_are_added", "MUST", False),
        ("tests_documented_added", "SUGGESTED", False),
        ("warnings", "MUST", True),
        ("warnings_fixed", "MUST", True),
        ("warnings_strict", "SUGGESTED", True),
    ]),
    ("Security", [
        ("know_secure_design", "MUST", False),
        ("know_common_errors", "MUST", False),
        ("crypto_published", "MUST", True),
        ("crypto_call", "SHOULD", True),
        ("crypto_floss", "MUST", True),
        ("crypto_keylength", "MUST", True),
        ("crypto_working", "MUST", True),
        ("crypto_weaknesses", "SHOULD", True),
        ("crypto_pfs", "SHOULD", True),
        ("crypto_password_storage", "MUST", True),
        ("crypto_random", "MUST", True),
        ("delivery_mitm", "MUST", False),
        ("delivery_unsigned", "MUST", False),
        ("vulnerabilities_fixed_60_days", "MUST", False),
        ("vulnerabilities_critical_fixed", "SHOULD", False),
        ("no_leaked_credentials", "MUST", False),
    ]),
    ("Analysis", [
        ("static_analysis", "MUST", True),
        ("static_analysis_common_vulnerabilities", "SUGGESTED", True),
        ("static_analysis_fixed", "MUST", True),
        ("static_analysis_often", "SUGGESTED", True),
        ("dynamic_analysis", "SUGGESTED", False),
        ("dynamic_analysis_unsafe", "SUGGESTED", True),
        ("dynamic_analysis_enable_assertions", "SUGGESTED", False),
        ("dynamic_analysis_fixed", "MUST", True),
    ]),
]

BASELINE = {
    "baseline-1": [
        "osps_ac_01_01", "osps_ac_02_01", "osps_ac_03_01", "osps_ac_03_02", "osps_br_01_01",
        "osps_br_01_03", "osps_br_03_01", "osps_br_03_02", "osps_br_07_01", "osps_do_01_01",
        "osps_do_02_01", "osps_gv_02_01", "osps_gv_03_01", "osps_le_02_01", "osps_le_02_02",
        "osps_le_03_01", "osps_le_03_02", "osps_qa_01_01", "osps_qa_01_02", "osps_qa_02_01",
        "osps_qa_04_01", "osps_qa_05_01", "osps_qa_05_02", "osps_vm_02_01"],
    "baseline-2": [
        "osps_ac_04_01", "osps_br_02_01", "osps_br_04_01", "osps_br_05_01", "osps_br_06_01",
        "osps_do_06_01", "osps_do_07_01", "osps_gv_01_01", "osps_gv_01_02", "osps_gv_03_02",
        "osps_le_01_01", "osps_qa_03_01", "osps_qa_06_01", "osps_sa_01_01", "osps_sa_02_01",
        "osps_sa_03_01", "osps_vm_01_01", "osps_vm_03_01", "osps_vm_04_01"],
    "baseline-3": [
        "osps_ac_04_02", "osps_br_01_04", "osps_br_02_02", "osps_br_07_02", "osps_do_03_01",
        "osps_do_03_02", "osps_do_04_01", "osps_do_05_01", "osps_gv_04_01", "osps_qa_02_02",
        "osps_qa_04_02", "osps_qa_06_02", "osps_qa_06_03", "osps_qa_07_01", "osps_sa_03_02",
        "osps_vm_04_02", "osps_vm_05_01", "osps_vm_05_02", "osps_vm_05_03", "osps_vm_06_01",
        "osps_vm_06_02"],
}

LEVELS = ["passing"] + list(BASELINE)


def criteria(level):
    """The criteria of a level, in order: (name, N/A allowed)."""
    if level == "passing":
        return [(n, na) for _, crits in PASSING for n, _, na in crits]
    return [(n, True) for n in BASELINE[level]]   # every baseline criterion allows N/A


def display(name):
    """osps_ac_01_01 -> OSPS-AC-01.01; passing names unchanged."""
    m = re.fullmatch(r"osps_([a-z]{2})_(\d\d)_(\d\d)", name)
    return "OSPS-%s-%s.%s" % (m.group(1).upper(), m.group(2), m.group(3)) if m else name


def load():
    with open(ANSWERS, encoding="utf-8") as f:
        return json.load(f)


# --- check ------------------------------------------------------------------

def slug(heading):
    """The anchor GitHub gives a Markdown heading."""
    s = heading.strip().lower()
    s = re.sub(r"[^\w\- ]", "", s)
    return s.replace(" ", "-")


def anchors(path):
    found, seen, fence = set(), {}, False
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.startswith("```"):
                fence = not fence
                continue
            m = re.match(r"#{1,6} (.+?)\s*#*\s*$", line)
            if m and not fence:
                a = slug(m.group(1))
                n = seen.get(a, 0)
                seen[a] = n + 1
                found.add(a if n == 0 else "%s-%d" % (a, n))
    return found


LINK = re.compile(re.escape(REPO) + r"/(blob|tree)/main/([^\s#),]+)(?:#([\w-]+))?")


def check_links(text, where, errors):
    for kind, path, anchor in LINK.findall(text):
        path = path.rstrip(".")
        if not os.path.exists(path):
            errors.append("%s: link to missing file %s" % (where, path))
        elif kind == "tree" and not os.path.isdir(path):
            errors.append("%s: %s is not a directory" % (where, path))
        elif anchor and anchor not in anchors(path):
            errors.append("%s: no heading #%s in %s" % (where, anchor, path))


def validate(data):
    errors = []
    known = set()
    for level in LEVELS:
        for name, na_allowed in criteria(level):
            known.add(name)
            st = data.get(name + "_status")
            just = data.get(name + "_justification", "")
            where = "%s %s" % (level, display(name))
            if st not in STATUSES:
                errors.append("%s: status %r, not one of %s" % (where, st, ", ".join(STATUSES)))
            if st == "N/A" and not na_allowed:
                errors.append("%s: N/A is not allowed for this criterion" % where)
            if not just.strip():
                errors.append("%s: no justification" % where)
            elif "https://" not in just:
                errors.append("%s: the justification links no evidence" % where)
            check_links(just, where, errors)
    for key in data:
        name = re.sub(r"_(status|justification)$", "", key)
        if name not in known:
            errors.append("%s: not a criterion of these levels" % key)
    return errors


# --- render -----------------------------------------------------------------

def relative(text):
    """Links into the repository as relative Markdown links from docs/."""
    def rep(m):
        kind, path, anchor = m.group(1), m.group(2), m.group(3)
        trail = ""
        while path.endswith("."):
            path, trail = path[:-1], trail + "."
        label = path + ("#" + anchor if anchor else "")
        return "[%s](../%s%s)%s" % (label, path, "#" + anchor if anchor else "", trail)
    text = LINK.sub(rep, text)
    return text.replace("|", "\\|")


def table(data, level):
    rows = []
    if level == "passing":
        for section, crits in PASSING:
            rows.append("")
            rows.append("**%s**" % section)
            rows.append("")
            rows.append("| Criterion | Answer | Justification |")
            rows.append("|---|---|---|")
            for name, category, _ in crits:
                rows.append("| %s (%s) | %s | %s |" % (
                    name, category, data[name + "_status"],
                    relative(data[name + "_justification"])))
    else:
        rows.append("")
        rows.append("| Criterion | Answer | Justification |")
        rows.append("|---|---|---|")
        for name, _ in criteria(level):
            rows.append("| %s | %s | %s |" % (
                display(name), data[name + "_status"], relative(data[name + "_justification"])))
    rows.append("")
    return "\n".join(rows)


def rendered(data, doc):
    for level in LEVELS:
        start, end = "<!-- answers:%s -->" % level, "<!-- /answers:%s -->" % level
        if doc.count(start) != 1 or doc.count(end) != 1:
            raise SystemExit("%s: markers %s ... %s missing" % (DOC, start, end))
        head, rest = doc.split(start)
        _, tail = rest.split(end)
        doc = head + start + "\n<!-- generated by tools/openssf_answers.py from " \
            + ANSWERS + "; do not edit -->\n" + table(data, level) + end + tail
    return doc


# --- url --------------------------------------------------------------------

# The server refuses longer URLs ("URI Too Long" at about 16 000
# characters); 8 000 leaves room and suits every browser.
MAX_URL = 8000


def url(data, level, force):
    """Proposal URLs for a level: as few as fit into MAX_URL each."""
    base = "https://www.bestpractices.dev/en/projects/%d/%s/edit?" % (PROJECT, level)
    extra = [("overrides", "*")] if force else []
    urls, part = [], []
    for name, _ in criteria(level):
        pair = [(name + "_status", data[name + "_status"]),
                (name + "_justification", data[name + "_justification"])]
        if part and len(base + urlencode(part + pair + extra)) > MAX_URL:
            urls.append(base + urlencode(part + extra))
            part = []
        part += pair
    urls.append(base + urlencode(part + extra))
    return urls


def diff(data):
    """Differences between the answers on bestpractices.dev and the file."""
    with urllib.request.urlopen("https://www.bestpractices.dev/projects/%d.json" % PROJECT,
                                timeout=30) as r:
        site = json.load(r)
    lines = []
    for level in LEVELS:
        for name, _ in criteria(level):
            key = display(name)    # the site's JSON uses OSPS-AC-01.01
            st = site.get(key + "_status")
            just = (site.get(key + "_justification") or "").strip()
            if st != data[name + "_status"]:
                lines.append("%s %s: status %s on the site, %s in %s"
                             % (level, display(name), st, data[name + "_status"], ANSWERS))
            elif just != data[name + "_justification"]:
                lines.append("%s %s: justification differs" % (level, display(name)))
    return lines


def main(argv):
    if not argv or argv[0] not in ("check", "render", "url", "diff"):
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 64
    data = load()
    errors = validate(data)
    if errors:
        print("\n".join(ANSWERS + ": " + e for e in errors), file=sys.stderr)
        return 1
    with open(DOC, encoding="utf-8") as f:
        doc = f.read()
    if argv[0] == "check":
        if rendered(data, doc) != doc:
            print("%s does not show the answers of %s: run tools/openssf_answers.py render"
                  % (DOC, ANSWERS), file=sys.stderr)
            return 1
        print("%s: %d criteria answered, links checked; %s up to date"
              % (ANSWERS, sum(len(criteria(l)) for l in LEVELS), DOC))
    elif argv[0] == "diff":
        lines = diff(data)
        print("\n".join(lines) if lines else "bestpractices.dev shows the answers of " + ANSWERS)
        return 1 if lines else 0
    elif argv[0] == "render":
        with open(DOC, "w", encoding="utf-8") as f:
            f.write(rendered(data, doc))
    else:
        if len(argv) < 2 or argv[1] not in LEVELS:
            print("url LEVEL: one of " + ", ".join(LEVELS), file=sys.stderr)
            return 64
        urls = url(data, argv[1], "--force" in argv[2:])
        for i, u in enumerate(urls, 1):
            if len(urls) > 1:
                print("# part %d of %d: open, check, save" % (i, len(urls)))
            print(u)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
