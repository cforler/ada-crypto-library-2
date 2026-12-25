#!/bin/sh
# Ada Crypto Library 2.0
# SPDX-License-Identifier: Apache-2.0
#
# Creates the signed release tag. The tag name is taken from the version
# in alire.toml, never typed by hand: a tag that does not match alire.toml
# is refused by the release workflow (this happened with v2.0.0-alpha.1,
# see docs/lessons-learned.md L-1). Before tagging, it checks everything
# the release workflow checks, so that a refusal there does not happen:
#
#   - the working tree is clean and HEAD is the current origin/main;
#   - the version is a release version (no "-dev"), valid Semantic
#     Versioning, and has no tag yet;
#   - CHANGELOG.md has the section of this version;
#   - make release-check passes for HEAD;
#   - a signing key is configured.
#
# It does not push. The command to push is printed at the end.
#
# Usage: tools/release_tag.sh           (or: make release-tag)

set -eu

fail() { echo "release-tag: $*" >&2; exit 1; }

version=$(sed -n 's/^version = "\(.*\)"/\1/p' alire.toml)
tag="v$version"

[ -n "$version" ] || fail "no version found in alire.toml"
case "$version" in
  *-dev*) fail "alire.toml still says $version: set the release version in a pull request first (docs/releases.md, step 1)" ;;
esac
echo "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$' \
  || fail "$version is not a Semantic Versioning version (X.Y.Z or X.Y.Z-alpha.N)"

[ -z "$(git status --porcelain)" ] || fail "the working tree is not clean"
git fetch -q origin main --tags
[ "$(git rev-parse HEAD)" = "$(git rev-parse origin/main)" ] \
  || fail "HEAD is not origin/main: git switch main && git pull --ff-only"
if git rev-parse -q --verify "refs/tags/$tag" >/dev/null; then
  fail "$tag exists already: raise the version in alire.toml"
fi
[ -n "$(git config user.signingkey || true)" ] || [ "$(git config gpg.format || echo openpgp)" = openpgp ] \
  || fail "no signing key configured (git config user.signingkey)"

tools/changelog_section.sh "$version" >/dev/null \
  || fail "CHANGELOG.md needs the section of $version (docs/releases.md, step 1)"
make release-check >/dev/null || fail "make release-check failed; run it to see why"

git tag -s "$tag" -m "Release $version"
git tag -v "$tag" >/dev/null 2>&1 || echo "release-tag: note: git tag -v could not verify the signature locally (for SSH keys: gpg.ssh.allowedSignersFile); GitHub checks it."

echo "Created $tag on $(git rev-parse --short HEAD). Push it with:"
echo "  git push origin $tag"
