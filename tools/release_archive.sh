#!/bin/sh
# Ada Crypto Library 2.0
# SPDX-License-Identifier: Apache-2.0
#
# The release archive: the library as a crate (sources, project files,
# licence, documentation), without tests, tools and CI. Reproducible:
# git archive takes the commit time as the time of every file, and gzip -n
# stores no name and no time.
#
# Usage: tools/release_archive.sh REF VERSION OUTDIR
#   writes OUTDIR/adacrypt-VERSION.tar.gz from the commit or tag REF.

set -eu
ref=$1
version=$2
out=$3

# What a user of the library needs; keep in sync with docs/releases.md.
paths="src adacrypt.gpr restrictions.adc high_integrity.adc alire.toml
       LICENSE NOTICE README.md SECURITY.md CONTRIBUTING.md CHANGELOG.md GOVERNANCE.md docs"

# Only the paths the commit has: older releases had fewer (CHANGELOG.md
# and GOVERNANCE.md came after 2.0.0-alpha.1), and acl-check.sh rebuilds
# old releases with this script.
present=
for p in $paths; do
  if git cat-file -e "$ref:$p" 2>/dev/null; then
    present="$present $p"
  fi
done

mkdir -p "$out"
# shellcheck disable=SC2086
git archive --format=tar --prefix="adacrypt-$version/" "$ref" -- $present \
  | gzip -n -9 > "$out/adacrypt-$version.tar.gz"
echo "$out/adacrypt-$version.tar.gz"
