#!/bin/sh
# Ada Crypto Library 2.0
# SPDX-License-Identifier: Apache-2.0
#
# tools/check_docs.py check can fail: in a copy of the repository it must
# pass as it is, and refuse each kind of difference it is meant to find
# (docs/consistency.md).

set -eu
root=$(pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

fresh() {
  rm -rf "$tmp/repo"
  mkdir "$tmp/repo"
  git ls-files -z | xargs -0 cp --parents -t "$tmp/repo"   # the working tree
  (cd "$tmp/repo" && git init -q && git add -A)
}

# Runs the shell command $2 in the copy, then expects check to refuse with
# message $3.
expect_refusal() {
  fresh
  (cd "$tmp/repo" && sh -c "$2" && git add -A)
  if out=$(cd "$tmp/repo" && python3 -I "$root/tools/check_docs.py" check 2>&1); then
    echo "check accepted: $1"; exit 1
  fi
  echo "$out" | grep -q "$3" || { echo "unexpected message for $1: $out"; exit 1; }
}

fresh
(cd "$tmp/repo" && python3 -I "$root/tools/check_docs.py" check >/dev/null) \
  || { echo "check refused the repository as it is"; exit 1; }

expect_refusal "a new test vector" \
  "echo 'x' >> tests/vectors/aes_kw_acvp.txt" \
  "table of test vectors is out of date"
expect_refusal "a raise without a row" \
  "sed -i 's/raise Program_Error with \"AES_CMAC.Start: context not initialized\"/raise Constraint_Error/' src/adacrypt-aes_cmac.adb" \
  "AES_CMAC raises Constraint_Error, but no row"
expect_refusal "a row without a raise" \
  "sed -i 's/^| \`Nonce_Counters.Persistent.Next\` | \`Nonce_Storage_Error\`/| \`Nonce_Counters.Next\` | \`Nonce_Storage_Error\`/' docs/high-integrity.md" \
  "Nonce_Counters raises none of Nonce_Storage_Error"
expect_refusal "an exemption without a row" \
  "sed -i '/^| \`Random_Nonces\` | \`Program_Error\` on a source/d' docs/high-integrity.md" \
  "Random_Nonces has an exemption, but no row"
expect_refusal "a public unit without a row" \
  "sed -i '/^| \`Adacrypt.Random.Health\`/d' README.md" \
  "Adacrypt.Random.Health has no row"
expect_refusal "a private unit marked public" \
  "sed -i 's/^| \`Adacrypt.AES_CTR\` (private)/| \`Adacrypt.AES_CTR\`          /' README.md" \
  "AES_CTR is private"
expect_refusal "a scenario value missing from the docs" \
  "sed -i 's/type Random_Kind is (\"linux\", \"none\");/type Random_Kind is (\"linux\", \"none\", \"rtems\");/' adacrypt.gpr" \
  "ADACRYPT_RANDOM"
expect_refusal "a path that does not exist" \
  "echo 'See docs/no-such-file.md.' >> docs/design.md" \
  "docs/no-such-file.md does not exist"
expect_refusal "a link to a missing heading" \
  "echo '[x](build-options.md#no-such-heading)' >> docs/design.md" \
  "no such heading"
expect_refusal "a precondition without a line" \
  "sed -i '/^Constant_Time.Equal_Mask /d' tools/preconditions.txt" \
  "Constant_Time.Equal_Mask has a precondition but no line"
expect_refusal "a changed precondition" \
  "sed -i 's/Pre               => Data.Length mod 16 = 0,/Pre               => Data\x27Length mod 32 = 0,/' src/adacrypt-aes.ads" \
  "the precondition of AES.Encrypt_Blocks changed"
expect_refusal "a checked precondition without a raise" \
  "sed -i 's/\"Nonce_Counters.Next: counter cannot/\"Counter.Next: counter cannot/' src/adacrypt-nonce_counters.adb" \
  "Nonce_Counters.Next is \"checked\", but its body raises no Program_Error"
expect_refusal "evidence without a test" \
  "sed -i 's/\"AES: Encrypt_Blocks of 17 bytes is refused\"/\"AES: no such test\"/' tools/preconditions.txt" \
  "no test name contains"
expect_refusal "a fault reaction of detect unlike that of inject" \
  "sed -i 's/^      Memory.Scrub_Stack;$/      null;/' src/fault/detect/adacrypt-fault.adb" \
  "Stop differs; the fault campaign tests only the second"
echo "test_check_docs: every difference refused"
