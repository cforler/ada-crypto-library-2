# Thin wrapper around Alire; every target is a single command.

ALR ?= alr -n

.PHONY: all build test test-dev test-release prove embedded high-integrity coverage bench clean

all: build test prove

build:
	$(ALR) build

# The tests run twice: with preconditions and assertions checked (dev)
# and without (release), so the defensive checks in the bodies are
# tested as well.
test: test-dev test-release

test-dev:
	cd tests && $(ALR) build -- -XADACRYPT_BUILD_MODE=dev && bin/dev/test_main

test-release:
	cd tests && $(ALR) build -- -XADACRYPT_BUILD_MODE=release && bin/release/test_main

prove:
	cd tests && $(ALR) exec -- gnatprove -P ../proof/adacrypt_proof.gpr -j0

embedded:
	cd embedded_check && $(ALR) build

high-integrity:
	$(ALR) build -- -XADACRYPT_PROFILE=high_integrity

coverage:
	tools/coverage.sh

# Throughput of the main operations, release build. Compare runs on the
# same machine only.
bench:
	cd tests && $(ALR) exec -- gprbuild -q -P ../bench/adacrypt_bench.gpr \
	  -XADACRYPT_BUILD_MODE=release && ../bench/bin/bench_main

clean:
	$(RM) -r obj lib coverage tests/obj tests/bin embedded_check/obj bench/obj bench/bin
