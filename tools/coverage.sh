#!/bin/sh
# Measures statement, decision and MC/DC coverage of the library by the
# test suite with GNATcoverage (source instrumentation).
#
# Usage: tools/coverage.sh            (from the repository root)
# Needs gnatcov on PATH, for example from Alire: alr get gnatcov_bin.
# Results: coverage/report.txt (violations and summary) and
# coverage/sources/ (annotated sources: + covered, - not covered,
# ! partially covered).
#
# Builds into obj/coverage, so the ordinary build directories stay as
# they are.

set -eu

root=$(pwd)
build="$root/obj/coverage"
out="$root/coverage"
level=stmt+mcdc

mkdir -p "$build" "$out/traces" "$out/sources"
find "$out/traces" -name '*.srctrace' -type f -delete

cd tests
alr exec -- sh -eu -c '
  build=$1; out=$2; level=$3
  gnatcov setup --prefix="$build/rts" > /dev/null
  export GPR_PROJECT_PATH="$build/rts/share/gpr${GPR_PROJECT_PATH:+:$GPR_PROJECT_PATH}"
  tests=$(pwd)
  common="-P $tests/adacrypt_tests.gpr --relocate-build-tree --root-dir=$(dirname "$(pwd)")"
  cd "$build"
  gnatcov instrument $common --level=$level --projects=adacrypt --dump-trigger=atexit > /dev/null
  gprbuild -q $common --src-subdirs=gnatcov-instr --implicit-with=gnatcov_rts.gpr
  (cd "$tests" && GNATCOV_TRACE_FILE="$out/traces/" "$build/tests/bin/test_main" | tail -n 1)
  gnatcov coverage $common --projects=adacrypt --level=$level \
    --annotate=report -o "$out/report.txt" "$out"/traces/*.srctrace
  gnatcov coverage $common --projects=adacrypt --level=$level \
    --annotate=xcov --output-dir="$out/sources" "$out"/traces/*.srctrace
' sh "$build" "$out" "$level"

sed -n '/ANALYSIS SUMMARY/,$p' "$out/report.txt"
