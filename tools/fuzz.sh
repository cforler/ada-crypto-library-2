#!/bin/sh
# Ada Crypto Library 2.0
# SPDX-License-Identifier: Apache-2.0
#
# Coverage-guided fuzzing with AFL++ (docs/fuzzing.md).
#
# AFL++ instruments GCC code through a GCC plugin, which works for Ada as
# for C. The plugin needs the plugin headers of the compiler; Alire's
# GNAT has none, so the targets are built with the GNAT 14 of Ubuntu
# (packages gnat-14 gcc-14-plugin-dev g++-14) and gprbuild. AFL++ itself
# is built from a fixed commit.
#
# Steps:
#   1. build AFL++ (once) and the fuzz targets, the library instrumented
#      too, in dev mode (contracts checked);
#   2. seeds from the test vectors, minimized with afl-cmin;
#   3. the canary: AFL++ must find the planted crash, or the setup is
#      broken and the script fails;
#   4. every target for FUZZ_TIME seconds; any crash or hang fails the
#      script and is copied to fuzz/findings/ for reproduction.
#
# Usage: tools/fuzz.sh [TARGET ...]        (default: all targets)
#   FUZZ_TIME  seconds per target (default 60)
#   AFL_DIR    an AFL++ build to use (default: fuzz/build/afl, built here)

set -eu

AFL_REPO=https://github.com/AFLplusplus/AFLplusplus
AFL_COMMIT=e5a8ba39ecf97d05e286fdd4e01da96554dbf64f   # v4.40c
GCC_VERSION=14
ALL_TARGETS="fuzz_aead fuzz_ccm fuzz_cmac fuzz_gcm_file fuzz_persistent fuzz_kw fuzz_secoc fuzz_blake2b fuzz_sha2 fuzz_hmac fuzz_pbkdf2"

root=$(pwd)
build=$root/fuzz/build
time=${FUZZ_TIME:-60}
targets=${*:-$ALL_TARGETS}

fail() { echo "fuzz: $*" >&2; exit 1; }

# Inputs can come from a manual run of the weekly workflow
# (workflow_dispatch): only a number of seconds and known targets.
case $time in
  ''|*[!0-9]*) fail "FUZZ_TIME must be a number of seconds, not '$time'" ;;
esac
for t in $targets; do
  case " $ALL_TARGETS " in
    *" $t "*) ;;
    *) fail "unknown target '$t' (targets: $ALL_TARGETS)" ;;
  esac
done

for tool in gcc-$GCC_VERSION g++-$GCC_VERSION gnatls-$GCC_VERSION gprbuild git make; do
  command -v "$tool" >/dev/null \
    || fail "$tool missing (Ubuntu: apt install gnat-$GCC_VERSION g++-$GCC_VERSION gcc-$GCC_VERSION-plugin-dev gprbuild)"
done
plugin_dir=$(gcc-$GCC_VERSION -print-file-name=plugin)
[ -f "$plugin_dir/include/plugin-version.h" ] \
  || fail "GCC plugin headers missing (apt install gcc-$GCC_VERSION-plugin-dev)"

# --- 1. Tool chain, AFL++, targets ----------------------------------------
# gprconfig finds a GNAT by its gnatls and the runtime relative to it
# (../lib/gcc/...): wrappers in tc/bin, tc/lib -> the system's lib.
tc=$build/tc
mkdir -p "$tc/bin"
[ -e "$tc/lib" ] || ln -s "$(cd "$plugin_dir/../../../.." && pwd)" "$tc/lib"
# Both names: gprbuild of AdaCore looks for gcc, the one of Debian and
# Ubuntu for gcc-14.
for t in gcc gnatbind gnatlink gnatls gnatmake; do
  for name in "$t" "$t-$GCC_VERSION"; do
    printf '#!/bin/sh\nexec /usr/bin/%s-%s "$@"\n' "$t" "$GCC_VERSION" > "$tc/bin/$name"
    chmod +x "$tc/bin/$name"
  done
done

afl=${AFL_DIR:-$build/afl}
if [ ! -x "$afl/afl-fuzz" ] || [ ! -f "$afl/afl-gcc-pass.so" ]; then
  [ -z "${AFL_DIR:-}" ] || fail "AFL_DIR=$AFL_DIR holds no AFL++ build"
  rm -rf "$afl"
  git clone -q "$AFL_REPO" "$afl"
  git -C "$afl" checkout -q "$AFL_COMMIT"
  (cd "$afl" \
   && make -s CC=gcc-$GCC_VERSION CXX=g++-$GCC_VERSION NO_PYTHON=1 NO_NYX=1 \
        afl-fuzz afl-showmap afl-cmin \
   && make -s -f GNUmakefile.gcc_plugin CC=gcc-$GCC_VERSION CXX=g++-$GCC_VERSION \
        ./afl-gcc-pass.so ./afl-compiler-rt.o) > "$build/afl-build.log" 2>&1 \
    || { tail -n 20 "$build/afl-build.log"; fail "building AFL++ failed"; }
fi

PATH=$tc/bin:$PATH gprbuild -q -p -P fuzz/adacrypt_fuzz.gpr -XADACRYPT_BUILD_MODE=dev \
  --relocate-build-tree="$build/obj" --root-dir=. \
  -cargs:Ada -fplugin="$afl/afl-gcc-pass.so" -largs "$afl/afl-compiler-rt.o"
bin=$build/obj/fuzz/bin

# --- 2. Seeds ---------------------------------------------------------------
rm -rf "$build/seeds" "$build/corpus" "$build/out"
python3 tools/fuzz_seeds.py tests/vectors "$build/seeds" >/dev/null
mkdir -p "$build/seeds/fuzz_gcm_file"
"$bin/fuzz_gcm_file" --seeds "$build/seeds/fuzz_gcm_file"

export AFL_PATH="$afl" AFL_NO_UI=1 AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 \
       AFL_QUIET=1

# Runs afl-fuzz on target $1 for $2 seconds in its own directory (the file
# target writes files to the current directory).
run() {
  mkdir -p "$build/out/$1/work"
  (cd "$build/out/$1/work" \
   && "$afl/afl-fuzz" -i "$build/corpus/$1" -o "$build/out/$1" -m none -t 2000 \
        -V "$2" -- "$bin/$1" @@ > "$build/out/$1/afl.log" 2>&1) || {
    tail -n 20 "$build/out/$1/afl.log"; fail "afl-fuzz failed on $1"; }
}

minimize() {
  mkdir -p "$build/corpus"
  (cd "$build" && "$afl/afl-cmin" -i "seeds/$1" -o "corpus/$1" -m none -t 2000 \
     -- "$bin/$1" @@ > "cmin-$1.log" 2>&1) \
    || { rm -rf "$build/corpus/$1"; cp -R "$build/seeds/$1" "$build/corpus/$1"; }
}

# --- 3. The canary ----------------------------------------------------------
minimize fuzz_canary
AFL_BENCH_UNTIL_CRASH=1 run fuzz_canary 300
ls "$build/out/fuzz_canary/default/crashes/"id:* >/dev/null 2>&1 \
  || fail "the canary was not found: the setup does not detect crashes"
echo "canary: found"

# --- 4. The targets ---------------------------------------------------------
found=0
for t in $targets; do
  minimize "$t"
  run "$t" "$time"
  stats=$build/out/$t/default/fuzzer_stats
  printf '%s: %s execs, %s paths, coverage %s\n' "$t" \
    "$(sed -n 's/^execs_done *: //p' "$stats")" \
    "$(sed -n 's/^corpus_count *: //p' "$stats")" \
    "$(sed -n 's/^bitmap_cvg *: //p' "$stats")"
  for kind in crashes hangs; do
    for f in "$build/out/$t/default/$kind/"id:*; do
      [ -e "$f" ] || continue
      mkdir -p "fuzz/findings/$t"
      cp "$f" "fuzz/findings/$t/$kind-$(basename "$f" | cut -d, -f1 | tr : -)"
      found=1
    done
  done
done

if [ $found -ne 0 ]; then
  echo "fuzz: findings in fuzz/findings/; reproduce with $bin/<target> <file>" >&2
  exit 1
fi
echo "fuzz: no crashes, no hangs"
