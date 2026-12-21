#!/bin/sh
# Ada Crypto Library 2.0
# SPDX-License-Identifier: Apache-2.0
#
# Checks that the compiled library carries the hardening of adacrypt.gpr
# (ADACRYPT_HARDENING): every object is marked for control-flow integrity
# (x86-64: IBT and SHSTK; ARM64: BTI and PAC), and stack canaries are in.
# A program is protected only if all its objects are marked; this checks
# the library's share.
#
# Usage: tools/hardening_check.sh path/to/libadacrypt.a

set -eu

lib=$1
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp "$lib" "$work/lib.a"
(cd "$work" && ar x lib.a && rm lib.a)

case $(uname -m) in
  x86_64)  marker='x86 feature: IBT, SHSTK' ;;
  aarch64) marker='AArch64 feature: BTI, PAC' ;;
  *)       echo "hardening-check: no control-flow marking known for $(uname -m)"; marker='' ;;
esac

objects=0
unmarked=0
for o in "$work"/*.o; do
  objects=$((objects + 1))
  if [ -n "$marker" ] && ! readelf -n "$o" | grep -q "$marker"; then
    echo "not marked for control-flow integrity: $(basename "$o")"
    if [ "$unmarked" -eq 0 ]; then
      readelf -n "$o" | sed 's/^/    /'
    fi
    unmarked=$((unmarked + 1))
  fi
done

canaries=$(nm "$work"/*.o | grep -c ' U __stack_chk_fail' || true)

echo "hardening-check: $objects objects, $unmarked not marked (${marker:-none expected}), $canaries with stack canaries"
[ "$objects" -gt 0 ] && [ "$unmarked" -eq 0 ] && [ "$canaries" -gt 0 ]
