#!/usr/bin/env python3
# Ada Crypto Library 2.0
# SPDX-License-Identifier: Apache-2.0
"""Checks an SBOM from tools/sbom.py: valid CycloneDX 1.6 (strict JSON
schema, package cyclonedx-python-lib with the extra json-validation) and the fields BSI TR-03183-2 v2.1.0
requires (5.2.1, 5.2.2 for the primary component, 3.2.4 for the
identified ones), and that the hash matches the archive.

Usage: check_sbom.py SBOM ARCHIVE
"""
import hashlib
import json
import os
import sys

from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator


def fail(msg):
    sys.exit("check_sbom.py: " + msg)


def main():
    path, archive = sys.argv[1:3]
    text = open(path).read()
    errors = JsonStrictValidator(SchemaVersion.V1_6).validate_str(text)
    if errors:
        fail(f"not valid CycloneDX 1.6: {errors}")
    bom = json.loads(text)
    meta = bom["metadata"]
    if not (meta.get("manufacturer", {}).get("url") or meta.get("manufacturer", {}).get("contact")):
        fail("creator of the SBOM missing (5.2.1)")
    if not meta.get("timestamp", "").endswith("Z"):
        fail("timestamp missing or not UTC (5.2.1)")
    if not bom.get("serialNumber", "").startswith("urn:uuid:"):
        fail("SBOM-URI (serialNumber) missing (5.2.3)")

    p = meta["component"]
    props = {x["name"]: x["value"] for x in p.get("properties", [])}
    for key, allowed in (("bsi:component:executable", {"executable", "non-executable"}),
                         ("bsi:component:archive", {"archive", "no archive"}),
                         ("bsi:component:structured", {"structured", "unstructured"})):
        if props.get(key) not in allowed:
            fail(f"{key} missing or wrong (5.2.2)")
    if props.get("bsi:component:filename") != os.path.basename(archive):
        fail("filename does not match the archive (5.2.2)")
    for field in ("name", "version", "licenses", "manufacturer"):
        if not p.get(field):
            fail(f"primary component: {field} missing (5.2.2)")
    dist = [r for r in p.get("externalReferences", []) if r["type"] == "distribution"]
    sha = [h["content"] for r in dist for h in r.get("hashes", []) if h["alg"] == "SHA-512"]
    if sha != [hashlib.sha512(open(archive, "rb").read()).hexdigest()]:
        fail("SHA-512 of the deployable component missing or wrong (5.2.2)")
    if not any(r["type"] == "vcs" for r in p.get("externalReferences", [])):
        fail("source code URI missing (5.2.4)")

    refs = {c["bom-ref"]: c for c in bom.get("components", [])}
    for ref, c in refs.items():
        for field in ("name", "version", "manufacturer", "purl"):
            if not c.get(field):
                fail(f"identified component {ref}: {field} missing (3.2.4)")
    deps = {d["ref"]: d.get("dependsOn", []) for d in bom.get("dependencies", [])}
    if set(deps) != set(refs) | {p["bom-ref"]}:
        fail("every component needs an entry in the dependency graph")
    covered = {r for c in bom.get("compositions", []) for r in c.get("dependencies", [])}
    if covered != set(deps):
        fail("completeness of the dependencies not stated for every component (5.2.2)")
    print(f"{path}: valid CycloneDX 1.6, fields of BSI TR-03183-2 present, hash matches")


if __name__ == "__main__":
    main()
