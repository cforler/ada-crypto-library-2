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

# x86-64: the object carries the GNU property note for IBT and SHSTK.
# ARM64: the note for BTI and PAC, or, with GCC 15 and later, which record
# this as AArch64 build attributes that readelf does not show for object
# files, the instructions themselves: every object with code has landing
# pads (bti, or paciasp/pacibsp, which act as one). Local functions that
# are only called directly have none, so this is checked per object.
arch=$(uname -m)
case $arch in
  x86_64)  marker='x86 feature: IBT, SHSTK' ;;
  aarch64) marker='AArch64 feature: BTI, PAC' ;;
  *)       echo "hardening-check: no control-flow marking known for $arch"; marker='' ;;
esac
objdump=${OBJDUMP:-objdump}

marked() {
  readelf -n "$1" | grep -q "$marker" && return 0
  [ "$arch" = aarch64 ] || return 1
  # No code: nothing to mark.
  "$objdump" -d "$1" | grep -q '^[0-9a-f]* <.*>:$' || return 0
  "$objdump" -d --no-show-raw-insn "$1" | grep -E -q '[[:space:]](bti|paciasp|pacibsp)([[:space:]]|$)'
}

objects=0
unmarked=0
for o in "$work"/*.o; do
  objects=$((objects + 1))
  if [ -n "$marker" ] && ! marked "$o"; then
    echo "not marked for control-flow integrity: $(basename "$o")"
    unmarked=$((unmarked + 1))
  fi
done

canaries=$(nm "$work"/*.o | grep -c ' U __stack_chk_fail' || true)

echo "hardening-check: $objects objects, $unmarked not marked (${marker:-none expected}), $canaries with stack canaries"
[ "$objects" -gt 0 ] && [ "$unmarked" -eq 0 ] && [ "$canaries" -gt 0 ]
