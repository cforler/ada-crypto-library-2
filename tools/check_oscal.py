#!/usr/bin/env python3
# Ada Crypto Library 2.0
# SPDX-License-Identifier: Apache-2.0
"""Checks the OSCAL component definition of ACL 2.0 (docs/oscal.md).

  - valid against the OSCAL 1.1.2 component-definition schema
    (tools/oscal/, NIST's schema; Python's re lacks the Unicode classes
    of one pattern, which is translated);
  - its version is the version in alire.toml;
  - UUIDs unique, every "#uuid" link resolves to a back-matter resource;
  - every link into this repository points to a file that exists;
  - with --catalog FILE, or --fetch-catalog (downloads the catalog the
    definition names, at its fixed commit): every control-id exists in
    that Grundschutz++ catalog.

Usage: tools/check_oscal.py [--catalog FILE | --fetch-catalog]
"""

import json
import os
import re
import sys

import tempfile
import urllib.request

import jsonschema

DEFINITION = "docs/oscal/acl2-component-definition.json"
SCHEMA = "tools/oscal/oscal_component_schema-1.1.2.json"
REPO = "https://github.com/cforler/ada-crypto-library-2"


def schema():
    raw = open(SCHEMA, encoding="utf-8").read()
    # \p{L} and \p{N} (Unicode letters and digits) in Python's re syntax.
    raw = raw.replace(r"\\p{L}", r"[^\\W\\d_]").replace(r"\\p{N}", r"\\d")
    return json.loads(raw)


def uuids(node, found):
    if isinstance(node, dict):
        if "uuid" in node:
            found.append(node["uuid"])
        for v in node.values():
            uuids(v, found)
    elif isinstance(node, list):
        for v in node:
            uuids(v, found)
    return found


def hrefs(node, found):
    if isinstance(node, dict):
        for k, v in node.items():
            if k in ("href", "source") and isinstance(v, str):
                found.append(v)
            else:
                hrefs(v, found)
    elif isinstance(node, list):
        for v in node:
            hrefs(v, found)
    return found


def catalog_ids(path):
    ids = set()

    def walk(node):
        if isinstance(node, dict):
            for c in node.get("controls", []):
                ids.add(c["id"])
                walk(c)
            for g in node.get("groups", []):
                walk(g)
    walk(json.load(open(path, encoding="utf-8"))["catalog"])
    return ids


def main(argv):
    errors = []
    doc = json.load(open(DEFINITION, encoding="utf-8"))
    for e in jsonschema.Draft7Validator(schema()).iter_errors(doc):
        errors.append("schema: %s: %s" % (e.json_path, e.message[:200]))
    cd = doc["component-definition"]

    with open("alire.toml", encoding="utf-8") as f:
        version = re.search(r'^version = "(.*)"', f.read(), re.M).group(1)
    if cd["metadata"]["version"] != version:
        errors.append("metadata.version %s, alire.toml %s" % (cd["metadata"]["version"], version))
    for comp in cd["components"]:
        for p in comp.get("props", []):
            if p["name"] == "version" and p["value"] != version:
                errors.append("component %s: version %s, alire.toml %s"
                              % (comp["title"], p["value"], version))

    all_uuids = uuids(doc, [])
    dup = {u for u in all_uuids if all_uuids.count(u) > 1}
    if dup:
        errors.append("duplicate UUIDs: " + ", ".join(sorted(dup)))
    resources = {r["uuid"] for r in cd.get("back-matter", {}).get("resources", [])}
    for h in hrefs(doc, []):
        if h.startswith("#") and h[1:] not in resources:
            errors.append("link %s: no such back-matter resource" % h)
        m = re.match(re.escape(REPO) + r"/(?:blob|tree)/main/([^#]+)", h)
        if m and not os.path.exists(m.group(1)):
            errors.append("link to missing file %s" % m.group(1))

    reqs = [r for comp in cd["components"] for ci in comp["control-implementations"]
            for r in ci["implemented-requirements"]]
    catalog = None
    if "--catalog" in argv:
        catalog = argv[argv.index("--catalog") + 1]
    elif "--fetch-catalog" in argv:
        sources = {ci["source"] for comp in cd["components"]
                   for ci in comp["control-implementations"]}
        res = {r["uuid"]: r for r in cd["back-matter"]["resources"]}
        url = res[sources.pop()[1:]]["rlinks"][0]["href"]
        catalog = os.path.join(tempfile.mkdtemp(), "catalog.json")
        with urllib.request.urlopen(url, timeout=60) as r, open(catalog, "wb") as f:
            f.write(r.read())
    if catalog:
        known = catalog_ids(catalog)
        for r in reqs:
            if r["control-id"] not in known:
                errors.append("control-id %s not in the catalog" % r["control-id"])

    if errors:
        print("\n".join(DEFINITION + ": " + e for e in errors), file=sys.stderr)
        return 1
    print("%s: valid OSCAL 1.1.2, %d requirements%s, version %s, links checked"
          % (DEFINITION, len(reqs), " in the catalog" if catalog else "", version))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
