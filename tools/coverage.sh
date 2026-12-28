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
# The tests run three times: with preconditions and assertions checked
# (dev) and without (release), so that the defensive checks in the
# bodies are covered too, and with fault simulation (dev, ADACRYPT_FAULT
# = inject), so that the checks against fault injection are covered. The
# runs are merged. Adacrypt.Fault itself, whose body differs between the
# configurations, is not measured, nor Adacrypt.Random.Entropy, which the
# instrumentation makes illegal SPARK (adacrypt.gpr, package Coverage).
#
# Builds into obj/coverage, so the ordinary build directories stay as
# they are.

set -eu

root=$(pwd)
build="$root/obj/coverage"
out="$root/coverage"
level=stmt+mcdc
arch=${ARCH:-portable}   # architecture variant, see adacrypt.gpr

mkdir -p "$build" "$out/traces" "$out/sources"
find "$out/traces" -name '*.srctrace' -type f -delete

cd tests
alr exec -- sh -eu -c '
  build=$1; out=$2; level=$3; arch=$4
  gnatcov setup --prefix="$build/rts" > /dev/null
  export GPR_PROJECT_PATH="$build/rts/share/gpr${GPR_PROJECT_PATH:+:$GPR_PROJECT_PATH}"
  tests=$(pwd)
  common="-P $tests/adacrypt_tests.gpr --relocate-build-tree --root-dir=$(dirname "$(pwd)")"
  common="$common -XADACRYPT_ARCH=$arch"
  # Strub off also with fault simulation (its default there is all): it
  # does not change which code runs, and it triples the code to
  # instrument.
  common="$common -XADACRYPT_STRUB=off"
  cd "$build"
  units="--projects=adacrypt"   # Adacrypt.Fault excluded in adacrypt.gpr
  for run in dev:off release:off dev:inject; do
    mode=${run%%:*}; fault=${run#*:}
    config="$common -XADACRYPT_BUILD_MODE=$mode -XADACRYPT_FAULT=$fault"
    gnatcov instrument $config --level=$level $units --dump-trigger=atexit > /dev/null
    gprbuild -q $config --src-subdirs=gnatcov-instr --implicit-with=gnatcov_rts.gpr
    printf "%-16s" "$mode, $fault:"
    status=0
    (cd "$tests" && ADACRYPT_COVERAGE=1 GNATCOV_TRACE_FILE="$out/traces/" "$build/tests/bin/$arch/$mode/test_main") \
      > "$out/tests-$mode-$fault.log" || status=$?
    tail -n 1 "$out/tests-$mode-$fault.log"
    if [ "$status" -ne 0 ]; then
      grep FAIL "$out/tests-$mode-$fault.log" >&2 || true
      exit 1
    fi
  done
  gnatcov coverage $common -XADACRYPT_FAULT=inject $units --level=$level \
    --annotate=report -o "$out/report.txt" "$out"/traces/*.srctrace
  gnatcov coverage $common -XADACRYPT_FAULT=inject $units --level=$level \
    --annotate=xcov --output-dir="$out/sources" "$out"/traces/*.srctrace
' sh "$build" "$out" "$level" "$arch"

sed -n '/ANALYSIS SUMMARY/,$p' "$out/report.txt"

# Fails on any violation that is not exempted with a justification.
if grep -Eq '^[0-9]+ non-exempted' "$out/report.txt"; then
  echo "coverage: violations found, see $out/report.txt" >&2
  exit 1
fi
