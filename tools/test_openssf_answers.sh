#!/bin/sh
# Ada Crypto Library 2.0
# SPDX-License-Identifier: Apache-2.0
#
# tools/openssf_answers.py check can fail: in a copy of the repository it
# must pass as it is, and refuse an invalid status, N/A where it is not
# allowed, a justification without evidence, a link to a missing heading,
# and a table in docs/openssf.md that differs from .bestpractices.json.

set -eu
root=$(pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

fresh() {
  rm -rf "$tmp/repo"
  mkdir "$tmp/repo"
  git ls-files -z | xargs -0 cp --parents -t "$tmp/repo"   # the working tree
}

# Applies the Python expression $2 to the answers, then expects a refusal
# with message $3.
expect_refusal() {
  fresh
  (cd "$tmp/repo" && python3 -I -c "
import json
d = json.load(open('.bestpractices.json'))
$2
json.dump(d, open('.bestpractices.json', 'w'), indent=2)")
  if out=$(cd "$tmp/repo" && python3 "$root/tools/openssf_answers.py" check 2>&1); then
    echo "check accepted: $1"; exit 1
  fi
  echo "$out" | grep -q "$3" || { echo "unexpected message for $1: $out"; exit 1; }
}

fresh
(cd "$tmp/repo" && python3 "$root/tools/openssf_answers.py" check >/dev/null) \
  || { echo "check refused the repository as it is"; exit 1; }

expect_refusal "invalid status" "d['test_status'] = 'Maybe'" "not one of"
expect_refusal "N/A not allowed" "d['test_status'] = 'N/A'" "N/A is not allowed"
expect_refusal "no evidence" "d['test_justification'] = 'Trust us.'" "links no evidence"
expect_refusal "missing heading" \
  "d['test_justification'] = 'https://github.com/cforler/ada-crypto-library-2/blob/main/README.md#no-such-heading'" \
  "no heading #no-such-heading"
expect_refusal "missing file" \
  "d['test_justification'] = 'https://github.com/cforler/ada-crypto-library-2/blob/main/docs/missing.md'" \
  "link to missing file"
expect_refusal "unknown key" "d['no_such_criterion_status'] = 'Met'" "not a criterion"
expect_refusal "stale table" \
  "d['test_justification'] = d['test_justification'].replace('Automated', 'Automatic')" \
  "does not show the answers"
echo "openssf_answers.py check: passes, and refuses seven kinds of errors"
