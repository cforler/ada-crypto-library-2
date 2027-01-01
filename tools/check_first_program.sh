#!/bin/sh
# Ada Crypto Library 2.0
# SPDX-License-Identifier: Apache-2.0
#
# Follows section 2 of docs/getting-started.md ("A first program") in an
# empty folder, as a new user would: alr init, alr with adacrypt --use
# (this checkout), the program examples/src/first.adb
# (which the document shows, checked by tools/check_docs.py), alr build,
# run. Fails if a step fails or the output differs. The steps here must
# stay those of the document (docs/lessons-learned.md L-27).
#
# Usage: tools/check_first_program.sh   (make first-program-check)

set -eu
repo=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cd "$work"
ln -s "$repo" ada-crypto-library-2
alr -n init --bin first > /dev/null 2>&1 || { echo "first-program-check: alr init failed"; exit 1; }
cd first
alr -n with adacrypt --use=../ada-crypto-library-2 > /dev/null
# No language switch: the crate keeps Alire's default (Ada 2012), and
# the library must work with it (tools/check_ada2012.py).
cp "$repo/examples/src/first.adb" ./src/first.adb
alr -n build > build.log 2>&1 || { cat build.log; exit 1; }
out=$(./bin/first)
if [ "$out" != "Decrypted: Hello, ACL 2.0!" ]; then
  echo "first-program-check: unexpected output: $out"
  exit 1
fi
echo "first-program-check: the steps of docs/getting-started.md build and run the first program"
