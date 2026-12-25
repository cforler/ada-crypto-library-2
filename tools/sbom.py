#!/usr/bin/env python3
# Ada Crypto Library 2.0
# SPDX-License-Identifier: Apache-2.0
"""SBOM of a release archive, after BSI TR-03183-2 v2.1.0 (CycloneDX 1.6, JSON).

The delivery item is the release archive (tools/release_archive.sh): the
library as source code. It contains no executable file and no further
archive (checked here), so the primary component is the archive itself,
fully described (section 5.2.2). The library has no dependency inside the
scope of delivery; the first components outside it are identified
(section 3.2.4, section 5.1):

  * the GNAT Ada runtime library (libgnat), which every program that uses
    the library links: GNAT 14 or later, the oldest supported version;
  * the C library, only for the variants that use it: Linux getrandom(2)
    for ADACRYPT_RANDOM=linux (glibc 2.25 or later, or another C library
    that provides it) and mkstemps(3) for the file interfaces of the
    profile full.

Their own dependencies are outside the scope of delivery, so their
completeness is "unknown"; that of the primary component is "complete".

Usage: sbom.py ARCHIVE VERSION COMMIT URL_OF_THE_SBOM > adacrypt-VERSION.cdx.json
"""

import hashlib
import json
import os
import sys
import tarfile
import uuid
from datetime import datetime, timezone

REPO = "https://github.com/cforler/ada-crypto-library-2"
SCRIPT_KINDS = (".py", ".sh", ".pl", ".rb", ".bat", ".ps1", ".exe", ".so", ".dll", ".dylib")
ARCHIVE_KINDS = (".tar", ".gz", ".tgz", ".zip", ".7z", ".xz", ".bz2", ".jar")


def prop(name, value):
    return {"name": name, "value": value}


def check_contents(archive):
    """The archive holds neither executable files nor archives: otherwise
    each would have to be listed as a component of its own (section 3.2.1)."""
    bad = []
    with tarfile.open(archive) as tar:
        for m in tar.getmembers():
            if not m.isfile():
                continue
            name = m.name.lower()
            head = tar.extractfile(m).read(2)
            if m.mode & 0o111 or head == b"#!" or name.endswith(SCRIPT_KINDS + ARCHIVE_KINDS):
                bad.append(m.name)
    if bad:
        sys.exit("sbom.py: executable files or archives in the release archive: " + ", ".join(bad))


def main():
    archive, version, commit, sbom_url = sys.argv[1:5]
    check_contents(archive)
    data = open(archive, "rb").read()
    filename = os.path.basename(archive)
    tag = "v" + version
    primary = f"pkg:github/cforler/ada-crypto-library-2@{tag}"
    gnat = "pkg:generic/gnu/gnat-runtime@14"
    libc = "pkg:generic/gnu/glibc@2.25"

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        # The SBOM-URI (5.2.3): a UUID derived from where the SBOM is
        # published and from the commit, so the same release gets the same URI.
        "serialNumber": "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, sbom_url + "#" + commit)),
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {"components": [{
                "type": "application", "name": "tools/sbom.py", "version": version,
                "manufacturer": {"url": [REPO]}}]},
            # Creator of the SBOM (5.2.1): no email address, so the project's URL.
            "manufacturer": {"name": "Ada Crypto Library project", "url": [REPO]},
            "component": {
                "type": "library",
                "bom-ref": primary,
                "manufacturer": {"name": "Christian Forler", "url": [REPO]},
                "name": "adacrypt",
                "version": version,
                "description": "Ada Crypto Library 2.0: cryptographic primitives in SPARK/Ada "
                               "(source code release)",
                # Distribution licence (5.2.2); CycloneDX 1.6 allows one
                # expression. The original licence (5.2.4) is the same: the
                # creator distributes the component itself.
                "licenses": [{"expression": "Apache-2.0", "acknowledgement": "concluded"}],
                "purl": primary,
                "externalReferences": [
                    {"type": "distribution",
                     "url": f"{REPO}/releases/download/{tag}/{filename}",
                     "hashes": [{"alg": "SHA-512", "content": hashlib.sha512(data).hexdigest()}]},
                    {"type": "vcs", "url": f"{REPO}/tree/{commit}"},
                    {"type": "bom", "url": sbom_url},
                    {"type": "security-contact", "url": f"{REPO}/security/advisories/new"},
                ],
                "properties": [
                    prop("bsi:component:filename", filename),
                    prop("bsi:component:executable", "non-executable"),
                    prop("bsi:component:archive", "archive"),
                    prop("bsi:component:structured", "structured"),
                    prop("bsi:component:effectiveLicence", "Apache-2.0"),
                ],
            },
        },
        "components": [
            {
                "type": "library",
                "bom-ref": gnat,
                "manufacturer": {"name": "Free Software Foundation (GCC)", "url": ["https://gcc.gnu.org"]},
                "name": "GNAT runtime library (libgnat)",
                "version": "14",
                "description": "Ada runtime of GNAT, linked into every program that uses the "
                               "library; the version is the oldest supported (GNAT 14).",
                "purl": gnat,
                "scope": "required",
            },
            {
                "type": "library",
                "bom-ref": libc,
                "manufacturer": {"name": "GNU C Library project", "url": ["https://www.gnu.org/software/libc/"]},
                "name": "glibc",
                "version": "2.25",
                "description": "C library: getrandom(2) for ADACRYPT_RANDOM=linux (glibc 2.25 or "
                               "later, or another C library that provides it), mkstemps(3) for "
                               "the file interfaces of the profile full. Not used by the light "
                               "runtimes with ADACRYPT_RANDOM=none.",
                "purl": libc,
                "scope": "optional",
            },
        ],
        "dependencies": [
            {"ref": primary, "dependsOn": [gnat, libc]},
            {"ref": gnat, "dependsOn": []},
            {"ref": libc, "dependsOn": []},
        ],
        # Completeness of the dependencies (5.2.2).
        "compositions": [
            {"aggregate": "complete", "dependencies": [primary]},
            {"aggregate": "unknown", "dependencies": [gnat, libc]},
        ],
    }
    json.dump(sbom, sys.stdout, indent=2)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
