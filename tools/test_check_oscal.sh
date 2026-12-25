#!/bin/sh
# Ada Crypto Library 2.0
# SPDX-License-Identifier: Apache-2.0
#
# tools/check_oscal.py can fail: in a copy of the repository it must pass
# as it is, and refuse a control-id missing from the catalog, a link to a
# missing back-matter resource, a schema violation and a wrong version.
#
# Usage: tools/test_check_oscal.sh CATALOG

set -eu
root=$(pwd)
catalog=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

fresh() {
  rm -rf "$tmp/repo"
  mkdir "$tmp/repo"
  git ls-files -z | xargs -0 cp --parents -t "$tmp/repo"   # the working tree
}

expect_refusal() {
  fresh
  (cd "$tmp/repo" && python3 -I -c "
import json
p = 'docs/oscal/acl2-component-definition.json'
doc = json.load(open(p))
cd = doc['component-definition']
req = cd['components'][0]['control-implementations'][0]['implemented-requirements']
$2
json.dump(doc, open(p, 'w'), indent=2)")
  if out=$(cd "$tmp/repo" && python3 "$root/tools/check_oscal.py" --catalog "$catalog" 2>&1); then
    echo "check accepted: $1"; exit 1
  fi
  echo "$out" | grep -q "$3" || { echo "unexpected message for $1: $out"; exit 1; }
}

fresh
(cd "$tmp/repo" && python3 "$root/tools/check_oscal.py" --catalog "$catalog" >/dev/null) \
  || { echo "check refused the definition as it is"; exit 1; }

expect_refusal "unknown control" "req[0]['control-id'] = '_00000000-0000-0000-0000-000000000000'" \
  "not in the catalog"
expect_refusal "dangling link" "req[0]['links'][0]['href'] = '#00000000-0000-4000-8000-000000000000'" \
  "no such back-matter resource"
expect_refusal "schema violation" "del req[0]['description']" "schema"
expect_refusal "wrong version" "cd['metadata']['version'] = '0.0.0'" "alire.toml"
echo "check_oscal.py: passes, and refuses four kinds of errors"
