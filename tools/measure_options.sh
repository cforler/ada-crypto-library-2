#!/bin/sh
# Measures what the build options of adacrypt.gpr cost: throughput, time
# of the self-tests, peak stack use (make bench) and code size of the
# library, for one build configuration per line. Prints Markdown tables
# (used in docs/build-options.md).
#
# Usage: tools/measure_options.sh [ARCH]     (default: portable)
# Run from the top directory; takes a few minutes. Compare numbers of one
# machine only.
set -eu
arch=${1:-portable}
alr="alr -n"
out=$(mktemp -d)

# label|scenario variables|library directory (lib/<target>/<arch>-...)
configs="full profile, defaults||linux-full-release
ADACRYPT_STACK_SCRUB=off|-XADACRYPT_STACK_SCRUB=off|linux-full-release-noscrub
ADACRYPT_STRUB=all|-XADACRYPT_STRUB=all|linux-full-release-strub
ADACRYPT_HARDENING=none|-XADACRYPT_HARDENING=none|linux-full-release
ADACRYPT_FAULT=detect, ADACRYPT_STRUB=off|-XADACRYPT_FAULT=detect -XADACRYPT_STRUB=off|linux-full-release-detect
high_integrity profile, defaults|-XADACRYPT_PROFILE=high_integrity|linux-high_integrity-release-strub-detect"

n=0
echo "$configs" | while IFS='|' read -r label vars libdir; do
  n=$((n + 1))
  # shellcheck disable=SC2086
  (cd tests && $alr exec -- gprbuild -q -s -P ../bench/adacrypt_bench.gpr \
     -XADACRYPT_ARCH="$arch" -XADACRYPT_BUILD_MODE=release $vars) >&2
  bench/bin/"$arch"/bench_main > "$out/$n.txt"
  lib=$(ls -d lib/*/"$arch-$libdir")
  size -t "$lib"/libadacrypt.a | tail -1 | awk '{print $1}' > "$out/$n.size"
  echo "$label" > "$out/$n.label"
done

value() {  # file, line prefix: the number on that line
  grep "^$2" "$1" | head -1 | awk '{print $(NF-1)}'
}

count=$(echo "$configs" | wc -l)
printf '| Build | GCM 64 B | GCM 1 MiB | CMAC 16 B | Self_Test.Run | Code (text) |\n'
printf '|---|---|---|---|---|---|\n'
i=1
while [ $i -le "$count" ]; do
  f=$out/$i.txt
  printf '| %s | %s MB/s | %s MB/s | %s MB/s | %s µs | %s bytes |\n' "$(cat "$out/$i.label")" \
    "$(value "$f" 'AES-128-GCM Encrypt 64 B')" "$(value "$f" 'AES-128-GCM Encrypt 1 MiB')" \
    "$(value "$f" 'AES-128-CMAC Generate 16 B')" "$(value "$f" 'Self_Test.Run')" "$(cat "$out/$i.size")"
  i=$((i + 1))
done
echo
printf '| Build | GCM Encrypt 1 KiB | GCM Decrypt 1 KiB | CMAC 1 KiB | CTR_DRBG 64 B | Self_Test.Run |\n'
printf '|---|---|---|---|---|---|\n'
i=1
while [ $i -le "$count" ]; do
  f=$out/$i.txt
  printf '| %s | %s | %s | %s | %s | %s |\n' "$(cat "$out/$i.label")" \
    "$(value "$f" 'Stack AES-256-GCM Encrypt')" "$(value "$f" 'Stack AES-256-GCM Decrypt')" \
    "$(value "$f" 'Stack AES-256-CMAC')" "$(value "$f" 'Stack CTR_DRBG')" "$(value "$f" 'Stack Self_Test')"
  i=$((i + 1))
done
rm -r "$out"
