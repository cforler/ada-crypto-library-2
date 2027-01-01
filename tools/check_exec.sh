#!/bin/sh
# Ada Crypto Library 2.0
# SPDX-License-Identifier: Apache-2.0
#
# Checks that every file in git that starts with "#!" is executable in
# git (mode 100755). Such scripts are run directly (tools/<name>.py, from
# the Makefile and the workflows); run locally as "python3 tools/<name>.py"
# a missing bit goes unnoticed (docs/lessons-learned.md L-6, L-22).
# Run by "make checks" and by CI.
#
# Usage: tools/check_exec.sh

set -eu
bad=$(git ls-files -s | awk '$1 == "100644" {print $4}' \
      | while read -r f; do
          if head -c 2 "$f" | grep -q '^#!'; then echo "$f"; fi
        done)
if [ -n "$bad" ]; then
  echo "check_exec: not executable in git (git update-index --chmod=+x):"
  echo "$bad"
  exit 1
fi
echo "check_exec: every script with a #! line is executable"
