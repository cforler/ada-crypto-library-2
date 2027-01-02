#!/bin/sh
# libadacrypt
# SPDX-License-Identifier: Apache-2.0
#
# Checks that every commit in BASE..HEAD is signed off under the
# Developer Certificate of Origin by its author (CONTRIBUTING.md): a line
#
#   Signed-off-by: Name <email>
#
# with the author's email or name. Commits of the AI agents (author
# Claude <noreply@anthropic.com>, or GitHub's Copilot coding agent,
# copilot-swe-agent[bot] <198982749+Copilot@users.noreply.github.com>)
# carry no sign-off, because an AI cannot make the legal statement of the
# DCO; the maintainer takes it on by merging the pull request
# (CONTRIBUTING.md, "AI-generated contributions").
# Merge commits are skipped.
#
# Usage: tools/check_dco.sh BASE HEAD

set -eu
base=$1
head=$2

# The AI agents, as "name <email>" of the commit author, exactly.
is_ai_agent() {
  case "$1 <$2>" in
    "Claude <noreply@anthropic.com>") return 0 ;;
    "copilot-swe-agent[bot] <198982749+Copilot@users.noreply.github.com>") return 0 ;;
  esac
  return 1
}

failed=0
for c in $(git rev-list --no-merges "$base..$head"); do
  name=$(git log -1 --format=%an "$c")
  email=$(git log -1 --format=%ae "$c")
  subject=$(git log -1 --format=%s "$c")
  if is_ai_agent "$name" "$email"; then
    echo "ok    $c (AI agent $name, no sign-off by policy) $subject"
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
