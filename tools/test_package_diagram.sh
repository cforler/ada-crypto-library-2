#!/bin/sh
# Ada Crypto Library 2.0
# SPDX-License-Identifier: Apache-2.0
#
# tools/package_diagram.py check can fail: in a copy of the repository it
# must pass as it is, and refuse a new unit that is in no group, a source
# change the diagram does not show yet, and a PDF rendered from another
# version of the diagram.

set -eu
root=$(pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

fresh() {
  rm -rf "$tmp/repo"
  mkdir "$tmp/repo"
  git ls-files -z | xargs -0 cp --parents -t "$tmp/repo"   # the working tree
}

# Runs the shell command $2 in the copy, then expects check to refuse with
# message $3.
expect_refusal() {
  fresh
  (cd "$tmp/repo" && sh -c "$2")
  if out=$(cd "$tmp/repo" && python3 -I "$root/tools/package_diagram.py" check 2>&1); then
    echo "check accepted: $1"; exit 1
  fi
  echo "$out" | grep -q "$3" || { echo "unexpected message for $1: $out"; exit 1; }
}

fresh
(cd "$tmp/repo" && python3 -I "$root/tools/package_diagram.py" check >/dev/null) \
  || { echo "check refused the repository as it is"; exit 1; }

expect_refusal "unit in no group" \
  "printf 'package Adacrypt.Extra is\nend Adacrypt.Extra;\n' > src/adacrypt-extra.ads" \
  "in no group"
expect_refusal "new with clause not in the diagram" \
  "sed -i '1i with Adacrypt.AES_CMAC;' src/adacrypt-random-health.adb" \
  "differs from what src/ gives now"
expect_refusal "new public subprogram not in the diagram" \
  "sed -i 's/^end Adacrypt.Memory;/   procedure Extra;\nend Adacrypt.Memory;/' src/adacrypt-memory.ads" \
  "differs from what src/ gives now"
expect_refusal "PDF of an older diagram" \
  "sed -i '1i with Adacrypt.AES_CMAC;' src/adacrypt-random-health.adb && python3 -I $root/tools/package_diagram.py dot" \
  "was not rendered from the current diagram"
expect_refusal "PDF missing" "rm docs/architecture/packages.pdf" "is missing"

echo "test_package_diagram: all refusals as expected"
