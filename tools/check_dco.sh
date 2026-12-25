#!/bin/sh
# Ada Crypto Library 2.0
# SPDX-License-Identifier: Apache-2.0
#
# Checks that every commit in BASE..HEAD is signed off under the
# Developer Certificate of Origin by its author (CONTRIBUTING.md): a line
#
#   Signed-off-by: Name <email>
#
# with the author's email or name. Commits of the AI assistant (author
# Claude <noreply@anthropic.com>) carry no sign-off, because an AI cannot
# make the legal statement of the DCO; the maintainer takes it on by
# merging the pull request (CONTRIBUTING.md, "AI-generated contributions").
# Merge commits are skipped.
#
# Usage: tools/check_dco.sh BASE HEAD

set -eu
base=$1
head=$2

AI_NAME="Claude"
AI_EMAIL="noreply@anthropic.com"

failed=0
for c in $(git rev-list --no-merges "$base..$head"); do
  name=$(git log -1 --format=%an "$c")
  email=$(git log -1 --format=%ae "$c")
  subject=$(git log -1 --format=%s "$c")
  if [ "$name" = "$AI_NAME" ] && [ "$email" = "$AI_EMAIL" ]; then
    echo "ok    $c (AI assistant, no sign-off by policy) $subject"
    continue
  fi
  if git log -1 --format=%B "$c" | grep -E '^Signed-off-by: .+ <.+>$' \
     | grep -qF -e "<$email>" -e "Signed-off-by: $name <"; then
    echo "ok    $c $subject"
  else
    echo "FAIL  $c by $name <$email>: no Signed-off-by of its author: $subject"
    failed=1
  fi
done

if [ $failed -ne 0 ]; then
  echo
  echo "Sign off every commit (git commit -s; for existing commits:"
  echo "git rebase --signoff $base), see CONTRIBUTING.md."
  exit 1
fi
