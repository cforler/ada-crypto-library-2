#!/bin/sh
# Ada Crypto Library 2.0
# SPDX-License-Identifier: Apache-2.0
#
# The checks of tools/release_tag.sh can fail: in a copy of the repository
# with a changed alire.toml, it must refuse a "-dev" version and a version
# that is not Semantic Versioning, before it creates any tag.

set -eu
root=$(pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git clone -q "$root" "$tmp/repo"
cd "$tmp/repo"

expect_refusal() {
  sed -i "s/^version = \".*\"/version = \"$1\"/" alire.toml
  git -c user.name=t -c user.email=t@t commit -qam "version $1"
  if out=$("$root/tools/release_tag.sh" 2>&1); then
    echo "release_tag.sh accepted version $1"; exit 1
  fi
  echo "$out" | grep -q "$2" || { echo "unexpected message for $1: $out"; exit 1; }
  [ -z "$(git tag -l "v$1")" ] || { echo "tag v$1 was created"; exit 1; }
}

expect_refusal 2.1.0-dev "set the release version in a pull request first"
expect_refusal 2.1 "not a Semantic Versioning version"
echo "release_tag.sh: refusals ok"
