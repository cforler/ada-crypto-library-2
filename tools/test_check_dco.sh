#!/bin/sh
# libadacrypt
# SPDX-License-Identifier: Apache-2.0
#
# Shows that tools/check_dco.sh accepts what it should and refuses the
# rest: in a scratch repository, commits signed off by their author and
# commits of the two AI agents pass; a commit without sign-off, one
# signed off by someone else, and one that only looks like an AI agent
# (right name, other email) fail.
#
# Usage: tools/test_check_dco.sh   (CI, job "DCO sign-off")

set -eu
check=$(cd "$(dirname "$0")" && pwd)/check_dco.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
git init -q
git config user.name Base; git config user.email base@example.org
git commit -q --allow-empty -m base
base=$(git rev-parse HEAD)

commit() {   # name email message
  git -c user.name="$1" -c user.email="$2" commit -q --allow-empty -m "$3"
}

expect() {   # pass|fail description
  if sh "$check" "$base" HEAD > out.txt 2>&1; then got=pass; else got=fail; fi
  if [ "$got" != "$1" ]; then
    echo "FAIL  $2: expected $1, got $got"; cat out.txt; exit 1
  fi
  echo "ok    $2 ($1)"
  git reset -q --hard "$base"
}

commit Alice alice@example.org "$(printf 'change\n\nSigned-off-by: Alice <alice@example.org>')"
expect pass "signed off by the author"
commit Claude noreply@anthropic.com "change by Claude"
expect pass "Claude"
commit "copilot-swe-agent[bot]" 198982749+Copilot@users.noreply.github.com "change by Copilot"
expect pass "Copilot coding agent"
commit Alice alice@example.org "change without sign-off"
expect fail "no sign-off"
commit Alice alice@example.org "$(printf 'change\n\nSigned-off-by: Bob <bob@example.org>')"
expect fail "signed off by someone else"
commit Claude claude@example.org "looks like Claude"
expect fail "the name of an AI agent with another email"
commit "copilot-swe-agent[bot]" copilot@example.org "looks like Copilot"
expect fail "the Copilot name with another email"
echo "check_dco.sh: all cases as expected"
