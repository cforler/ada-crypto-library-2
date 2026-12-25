#!/bin/sh
# Ada Crypto Library 2.0
# SPDX-License-Identifier: Apache-2.0
#
# Prints the section of VERSION from CHANGELOG.md (without its heading),
# for the release notes; fails if there is none or it is empty, so that no
# release goes out without a log of its changes (OSPS-BR-04.01).
#
# Usage: tools/changelog_section.sh VERSION

set -eu
version=$1
section=$(awk -v v="$version" '
  index($0, "## [" v "]") == 1 { inside = 1; next }
  inside && /^## \[/           { exit }
  inside && /^\[[^]]*\]: /     { exit }
  inside                       { print }
' CHANGELOG.md)
if [ -z "$(printf '%s' "$section" | tr -d '[:space:]')" ]; then
  echo "changelog: CHANGELOG.md has no section for $version (## [$version] - date)" >&2
  exit 1
fi
printf '%s\n' "$section"
