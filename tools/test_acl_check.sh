#!/bin/sh
# Ada Crypto Library 2.0
# SPDX-License-Identifier: Apache-2.0
#
# acl-check.sh can fail: it must pass the published release VERSION, and
# report FAIL (exit status 1) when the archive is damaged: one changed
# byte breaks the checksums, the SBOM hash and the provenance. Needs
# network access to GitHub and the GitHub CLI.
#
# Usage: tools/test_acl_check.sh VERSION

set -eu
version=$1
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

./acl-check.sh -k "$tmp/files" "$version" > "$tmp/good.txt" || {
  cat "$tmp/good.txt"; echo "acl-check.sh did not pass release $version"; exit 1; }
grep -q "Result: all checks passed" "$tmp/good.txt" || {
  cat "$tmp/good.txt"; echo "acl-check.sh skipped checks"; exit 1; }

archive=$tmp/files/adacrypt-$version.tar.gz
python3 -c 'import sys; p=sys.argv[1]; b=bytearray(open(p,"rb").read()); b[len(b)//2]^=1; open(p,"wb").write(b)' "$archive"
if ACL_CHECK_FILES=$tmp/files ./acl-check.sh "$version" > "$tmp/bad.txt"; then
  cat "$tmp/bad.txt"; echo "acl-check.sh accepted a damaged archive"; exit 1
fi
# The damaged archive has another SHA-256, so GitHub has no attestation
# for it at all.
for check in "checksums do not match" "SBOM does not match" "adacrypt-$version.tar.gz: no attestation found" "the archive differs"; do
  grep -q "$check" "$tmp/bad.txt" || { cat "$tmp/bad.txt"; echo "missing: $check"; exit 1; }
done
echo "acl-check.sh: passes $version, rejects a damaged archive"
