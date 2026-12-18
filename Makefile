# Thin wrapper around Alire; every target is a single command.

ALR ?= alr -n

# Architecture variant (ADACRYPT_ARCH, see adacrypt.gpr): portable | 32 | 64 | aesni
ARCH ?= portable
X := -XADACRYPT_ARCH=$(ARCH)

.PHONY: all build test test-dev test-release prove embedded high-integrity coverage bench ct-check clean

all: build test prove

build:
	$(ALR) build -- $(X)

# The tests run twice: with preconditions and assertions checked (dev)
# and without (release), so the defensive checks in the bodies are
# tested as well.
test: test-dev test-release

test-dev:
	cd tests && $(ALR) build -- $(X) -XADACRYPT_BUILD_MODE=dev && bin/$(ARCH)/dev/test_main

test-release:
	cd tests && $(ALR) build -- $(X) -XADACRYPT_BUILD_MODE=release \
	  && bin/$(ARCH)/release/test_main

prove:
	cd tests && $(ALR) exec -- gnatprove -P ../proof/adacrypt_proof.gpr $(X) -j0

embedded:
	cd embedded_check && $(ALR) build

high-integrity:
	$(ALR) build -- -XADACRYPT_PROFILE=high_integrity

coverage:
	ARCH=$(ARCH) tools/coverage.sh

# Constant time in the compiled code: runs the operations under Valgrind
# with the secrets marked undefined (tests/ct/). First a canary that
# branches on a secret on purpose, which Valgrind must report; then the
# library, which must produce no report.
ct-check:
	cd tests && $(ALR) exec -- gprbuild -q -P ct/ct_check.gpr $(X) -XADACRYPT_BUILD_MODE=release
	! valgrind -q --error-exitcode=1 tests/ct/bin/$(ARCH)/ct_main canary > /dev/null 2>&1
	valgrind -q --error-exitcode=1 tests/ct/bin/$(ARCH)/ct_main

# Throughput of the main operations, release build. Compare runs on the
# same machine only.
bench:
	cd tests && $(ALR) exec -- gprbuild -q -P ../bench/adacrypt_bench.gpr $(X) \
	  -XADACRYPT_BUILD_MODE=release && ../bench/bin/$(ARCH)/bench_main

clean:
	$(RM) -r obj lib coverage tests/obj tests/bin embedded_check/obj bench/obj bench/bin tests/ct/obj tests/ct/bin
