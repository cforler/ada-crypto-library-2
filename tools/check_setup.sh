#!/bin/bash
# Ada Crypto Library 2.0 -- checks that this machine can build the project
# SPDX-License-Identifier: Apache-2.0
#
# make setup-check runs it; make build and make test-dev run it when they
# fail. It checks what docs/setup.md sets up: Alire 2, its
# community index, the toolchain that CI uses (ALR_VERSION and TOOLCHAIN
# in .github/workflows/ci.yml, read from there) and the dependency
# solutions of the crates of this repository. Each problem is printed
# with the command that fixes it. Exit status: 0 if nothing must change.

cd "$(dirname "$0")/.." || exit 2
ALR=${ALR:-alr}
problems=0
warnings=0

problem() { problems=$((problems + 1)); printf 'PROBLEM: %s\n  fix: %s\n' "$1" "$2"; }
warning() { warnings=$((warnings + 1)); printf 'note: %s\n' "$1"; }

ci=.github/workflows/ci.yml
want_alr=$(sed -n 's/^  ALR_VERSION: "\(.*\)"/\1/p' "$ci")
want_toolchain=$(sed -n 's/^  TOOLCHAIN: "\(.*\)"/\1/p' "$ci")
want_gnat=$(printf '%s\n' $want_toolchain | sed -n 's/^gnat_native=//p')
want_gpr=$(printf '%s\n' $want_toolchain | sed -n 's/^gprbuild=//p')

# 1. Alire 2.
if ! command -v "$ALR" > /dev/null; then
   problem "Alire (alr) is not installed or not on PATH" \
      "install Alire $want_alr from https://github.com/alire-project/alire/releases (docs/setup.md)"
   exit 1
fi
version_out=$("$ALR" -n version 2> /dev/null)
have_alr=$(printf '%s\n' "$version_out" | sed -n 's/^alr version: *\([^ ]*\).*/\1/p')
case $have_alr in
   1.*|0.*|"")
      problem "Alire ${have_alr:-of unknown version} is too old: its community index ends before GNAT 16 (the alire package of Debian and Ubuntu is 1.x)" \
         "install Alire $want_alr from https://github.com/alire-project/alire/releases and put it before the old one on PATH (docs/setup.md)"
      exit 1 ;;
esac
[ "$have_alr" = "$want_alr" ] || warning "Alire $have_alr; CI uses $want_alr"

# 2. The community index: the branch that this Alire expects. A
#    configuration left by Alire 1.x keeps the old, frozen branch.
want_branch=$(printf '%s\n' "$version_out" | sed -n 's/^community index branch: *\([^ ]*\).*/\1/p')
have_branch=$(printf '%s\n' "$version_out" | sed -n 's/^index #[0-9]*: *(community) .*#\([^ ]*\).*/\1/p' | head -n 1)
if [ -n "$want_branch" ] && [ -n "$have_branch" ] && [ "$want_branch" != "$have_branch" ]; then
   problem "the community index is the branch $have_branch, but Alire $have_alr expects $want_branch (left by an older Alire)" \
      "alr index --reset-community && alr index --update-all"
fi

# 3. The toolchain.
toolchain_out=$("$ALR" -n toolchain 2> /dev/null)
have_gnat=$(printf '%s\n' "$toolchain_out" | awk '$1 == "gnat_native" && $3 == "Default" {print $2}')
have_gpr=$(printf '%s\n' "$toolchain_out" | awk '$1 == "gprbuild" && $3 == "Default" {print $2}')
select_cmd="alr toolchain --select $want_toolchain"
if [ -z "$have_gnat" ]; then
   problem "no GNAT of Alire is selected (a system GCC without Ada, or one that gprbuild cannot find, is used instead)" "$select_cmd"
elif [ "${have_gnat%%.*}" -lt 14 ] 2> /dev/null; then
   problem "GNAT $have_gnat is selected; the project needs GNAT 14 or later" "$select_cmd"
elif [ "$have_gnat" != "$want_gnat" ]; then
   warning "GNAT $have_gnat; CI uses $want_gnat (stack bounds and other checks of the compiled code may differ): $select_cmd"
fi
if [ -z "$have_gpr" ]; then
   problem "no gprbuild of Alire is selected" "$select_cmd"
elif [ "$have_gpr" != "$want_gpr" ]; then
   warning "gprbuild $have_gpr; CI uses $want_gpr: $select_cmd"
fi

# 4. The dependency solutions of the crates that were built before (a
#    folder alire/ exists): one left by an older Alire or toolchain is
#    incomplete, or holds two compilers.
for d in . tests embedded_check tests/ct_arm; do
   [ -d "$d/alire" ] || continue
   out=$("$ALR" -n -C "$d" exec -- true 2>&1)
   if printf '%s\n' "$out" | grep -q -e "missing dependencies" -e "more than one compiler"; then
      problem "the dependency solution of the crate in $d is outdated: $(printf '%s\n' "$out" | grep -m 1 -e "missing dependencies" -e "more than one compiler" | sed 's/^[a-z]*: //')" \
         "(cd $d && alr update)"
   fi
done

if [ $problems -eq 0 ]; then
   echo "setup-check: OK ($warnings notes)"
   exit 0
fi
echo "setup-check: $problems problems; see docs/setup.md"
exit 1
