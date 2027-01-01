# Thin wrapper around Alire; every target is a single command.

ALR ?= alr -n

# Recipes run in bash with pipefail: a command that fails inside a pipe
# (such as stack_bound.py | tee) fails the recipe, not only the last
# command of the pipe (docs/lessons-learned.md, L-15).
SHELL := /bin/bash
.SHELLFLAGS := -o pipefail -c

# Architecture variant (ADACRYPT_ARCH, see adacrypt.gpr): portable | 32 | 64 | aesni
ARCH ?= portable
# Stack scrubbing by the compiler (ADACRYPT_STRUB in adacrypt.gpr): off or all.
STRUB ?= off
# Detection of fault injection (ADACRYPT_FAULT): off, detect, or inject
# (fault simulation, see make fault-check).
FAULT ?= off
X := -XADACRYPT_ARCH=$(ARCH) -XADACRYPT_STRUB=$(STRUB) -XADACRYPT_FAULT=$(FAULT)

# Optimization of test-release and ct-check, for the library and the test
# program alike: empty (the switches of adacrypt.gpr, -O2), a GCC switch
# such as -O0, -O1 or -O3, or "lto" for link-time optimization, under
# which the compiler may remove more code it considers dead (such as the
# zeros of a Wipe).
OPT ?=
ifeq ($(OPT),lto)
  OPT_SWITCHES := -O2 -flto=auto -ffat-lto-objects
else
  OPT_SWITCHES := $(OPT)
endif
# -s: recompile when the switches changed, so no level reuses objects of another.
O := -s $(if $(OPT_SWITCHES),-cargs $(OPT_SWITCHES) -largs $(OPT_SWITCHES))

.PHONY: all build setup-check first-program-check ada2012-check fault-check test test-dev test-release prove embedded stack-check ct-arm release-check release-tag fuzz fuzz-check gcc-modref-check high-integrity coverage bench bench-build ct-check dudect opt-check hardening-check examples diagram mutation checks clean

all: build test prove

# A failed build or test run shows what of the setup is wrong, if
# anything (tools/check_setup.sh, docs/setup.md).
build:
	$(ALR) build -- $(X) -XADACRYPT_BUILD_MODE=dev || { tools/check_setup.sh; exit 1; }

setup-check:
	tools/check_setup.sh

# The tests run twice: with preconditions and assertions checked (dev)
# and without (release), so the defensive checks in the bodies are
# tested as well. ADACRYPT_STRUB tells them whether a fault may leave
# secrets behind (the canary of tests/src/test_stack_scrub.adb).
test: test-dev test-release

test-dev:
	cd tests && { $(ALR) build -- $(X) -XADACRYPT_BUILD_MODE=dev || { ../tools/check_setup.sh; exit 1; }; } \
	  && ADACRYPT_STRUB=$(STRUB) bin/$(ARCH)/dev/test_main

test-release:
	cd tests && $(ALR) build -- $(X) -XADACRYPT_BUILD_MODE=release $(O) \
	  && ADACRYPT_STRUB=$(STRUB) bin/$(ARCH)/release/test_main

prove:
	cd tests && $(ALR) exec -- gnatprove -P ../proof/adacrypt_proof.gpr $(X) -j0

embedded:
	cd embedded_check && $(ALR) build

# Worst-case stack use of every public operation on ARM Cortex-M4 (light
# runtime, profile high_integrity with its defaults, release build),
# computed from the call graph GCC writes (tools/stack_bound.py). Fails
# on recursion, indirect calls, frames of variable size, a bound above
# STACK_LIMIT bytes, or a bound that docs/high-integrity.md states
# differently (tools/check_docs.py stack).
STACK_LIMIT ?= 12288
STACK_OBJ := obj/arm-eabi/32-none-high_integrity-release-strub-detect
stack-check:
	cd embedded_check && $(ALR) exec -- gprbuild -f -q -P embedded_check.gpr \
	  -XADACRYPT_BUILD_MODE=release -cargs:Ada -fcallgraph-info=su
	python3 tools/stack_bound.py --specs src --limit $(STACK_LIMIT) $(STACK_OBJ) \
	  | tee $(STACK_OBJ)/stack.txt
	python3 tools/stack_bound.py --specs src --without-scrub $(STACK_OBJ) \
	  > $(STACK_OBJ)/stack-noscrub.txt
	tail -1 $(STACK_OBJ)/stack-noscrub.txt
	python3 tools/check_docs.py stack $(STACK_OBJ)/stack.txt $(STACK_OBJ)/stack-noscrub.txt

# Fault-injection campaign: the library built with ADACRYPT_FAULT=inject,
# every operation run once per injection point with a bit flipped there
# (tests/src/test_fault.adb); all other tests run as well.
fault-check:
	$(MAKE) test FAULT=inject

# The core against high_integrity.adc; the profile must switch on stack
# scrubbing by the compiler and fault detection by default (the library
# -strub-detect).
high-integrity:
	$(ALR) build -- -XADACRYPT_PROFILE=high_integrity -XADACRYPT_BUILD_MODE=dev
	ls -d lib/*/portable-linux-high_integrity-dev-strub-detect > /dev/null

coverage:
	ARCH=$(ARCH) tools/coverage.sh

# Constant time in the compiled code: runs the operations under Valgrind
# with the secrets marked undefined (tests/ct/). First a canary that
# branches on a secret on purpose, which Valgrind must report; then the
# library, which must produce no report.
# With STRUB=all, the compiler clears the stack below the stack pointer
# when a function returns; Valgrind would report those writes as invalid
# (4096 bytes is the largest range it accepts, and enough here).
VALGRIND := valgrind -q --error-exitcode=1 --suppressions=tests/ct/fault.supp
ifeq ($(STRUB),all)
  VALGRIND += --ignore-range-below-sp=4096-1
endif

ct-check:
	cd tests && $(ALR) exec -- gprbuild -q -P ct/ct_check.gpr $(X) -XADACRYPT_BUILD_MODE=release $(O)
	! $(VALGRIND) tests/ct/bin/$(ARCH)/ct_main canary > /dev/null 2>&1
	$(VALGRIND) tests/ct/bin/$(ARCH)/ct_main

# Constant time on ARM Cortex-M, in the compiled binary: every operation
# runs twice in QEMU (Cortex-M3, lm3s6965evb) with different secrets, and
# tools/ct_trace.py requires the same instructions, load and store
# addresses and division operands in both runs (canaries must be found).
# Needs qemu-system-arm and a C compiler. CT_ARM_ARCHS: the variants for
# 32-bit targets; each also with every protective option switched off.
CT_ARM_ARCHS ?= 32 portable
CT_ARM_OFF   := -XADACRYPT_STRUB=off -XADACRYPT_FAULT=off -XADACRYPT_STACK_SCRUB=off
ct-arm:
	mkdir -p tests/ct_arm/bin
	cc -O2 -Wall -Wextra -o tests/ct_arm/bin/ct_compare tests/ct_arm/ct_compare.c
	set -e; for a in $(CT_ARM_ARCHS); do \
	  echo "== ADACRYPT_ARCH=$$a, profile high_integrity with its defaults"; \
	  (cd tests/ct_arm && $(ALR) build -- -XADACRYPT_ARCH=$$a); \
	  (cd tests/ct_arm && $(ALR) exec -- python3 ../../tools/ct_trace.py --compare bin/ct_compare \
	     bin/arm-eabi/$$a-none-high_integrity-release-strub-detect/ct_arm_main); \
	  echo "== ADACRYPT_ARCH=$$a, every protective option off"; \
	  (cd tests/ct_arm && $(ALR) build -- -XADACRYPT_ARCH=$$a $(CT_ARM_OFF)); \
	  (cd tests/ct_arm && $(ALR) exec -- python3 ../../tools/ct_trace.py --compare bin/ct_compare \
	     bin/arm-eabi/$$a-none-high_integrity-release-noscrub/ct_arm_main); \
	done

# The release artefacts for the current commit, as the release workflow
# builds them for a tag: archive, SBOM (BSI TR-03183-2, CycloneDX 1.6),
# checksums; the SBOM is checked, and two damaged copies must be rejected
# (the checks can fail). Needs Python with cyclonedx-python-lib[json-validation].
DIST    := dist
VERSION := $(shell sed -n 's/^version = "\(.*\)"/\1/p' alire.toml)
SBOM_URL = https://github.com/cforler/ada-crypto-library-2/releases/download/v$(VERSION)/adacrypt-$(VERSION).cdx.json
release-check:
	rm -rf $(DIST)
	tools/release_archive.sh HEAD $(VERSION) $(DIST)
	python3 tools/sbom.py $(DIST)/adacrypt-$(VERSION).tar.gz $(VERSION) $$(git rev-parse HEAD) \
	  $(SBOM_URL) > $(DIST)/adacrypt-$(VERSION).cdx.json
	python3 tools/check_sbom.py $(DIST)/adacrypt-$(VERSION).cdx.json $(DIST)/adacrypt-$(VERSION).tar.gz
	python3 -c 'import json,sys; b=json.load(open(sys.argv[1])); r=b["metadata"]["component"]["externalReferences"][0]; r["hashes"][0]["content"]="0"*128; json.dump(b,open(sys.argv[2],"w"))' \
	  $(DIST)/adacrypt-$(VERSION).cdx.json $(DIST)/damaged.json
	! python3 tools/check_sbom.py $(DIST)/damaged.json $(DIST)/adacrypt-$(VERSION).tar.gz 2>/dev/null
	python3 -c 'import json,sys; b=json.load(open(sys.argv[1])); c=b["metadata"]["component"]; c["properties"]=[p for p in c["properties"] if p["name"]!="bsi:component:executable"]; json.dump(b,open(sys.argv[2],"w"))' \
	  $(DIST)/adacrypt-$(VERSION).cdx.json $(DIST)/damaged.json
	! python3 tools/check_sbom.py $(DIST)/damaged.json $(DIST)/adacrypt-$(VERSION).tar.gz 2>/dev/null
	rm $(DIST)/damaged.json
	cd $(DIST) && sha256sum adacrypt-$(VERSION).* > SHA256SUMS && sha512sum adacrypt-$(VERSION).* > SHA512SUMS
	tar xzf $(DIST)/adacrypt-$(VERSION).tar.gz -C $(DIST)
	git archive --format=tar --prefix=ref/ HEAD -- src | tar x -C $(DIST)
	diff -r $(DIST)/ref/src $(DIST)/adacrypt-$(VERSION)/src
	rm -rf $(DIST)/ref $(DIST)/adacrypt-$(VERSION)
	tools/test_release_tag.sh

# Creates the signed release tag v<version in alire.toml> on main after
# the checks the release workflow makes (tools/release_tag.sh); the
# maintainer pushes it. Never type the tag by hand (docs/lessons-learned.md).
release-tag:
	tools/release_tag.sh

# The programs in examples/, built and run in examples/run/; each checks
# its own results and fails otherwise.
EXAMPLES := first gcm_message cmac_message gcm_file cmac_file persistent_counter derive_keys \
            key_wrap ccm_message secoc_pdu hashes hmac_file password_hash \
            gcm_siv_message siv_message pbkdf2_key

# The tests without assertions and the constant-time check at the other
# optimization levels and with link-time optimization (the default, -O2,
# is covered by test and ct-check). Code that is constant time or wiped at
# one level need not be at another: at -O0 GNAT keeps range checks that
# compare secrets; with -flto it removes more stores it considers dead.
OPT_LEVELS := -O0 -O1 -O3 lto

opt-check:
	for o in $(OPT_LEVELS); do \
	  echo "== OPT=$$o"; \
	  $(MAKE) --no-print-directory test-release ct-check OPT=$$o || exit 1; \
	done

# The hardening of the compiled library (ADACRYPT_HARDENING): control-flow
# integrity marks on every object and stack canaries.
hardening-check:
	@cd tests && $(ALR) printenv | grep ADACRYPT_HARDENING || echo 'ADACRYPT_HARDENING not set by Alire (default: generic)'
	cd tests && $(ALR) build -- $(X) -XADACRYPT_BUILD_MODE=release -s
	tools/hardening_check.sh lib/*/$(ARCH)-linux-full-release/libadacrypt.a

# The steps of docs/getting-started.md ("A first program") in an empty
# folder: a new Alire project with this checkout, built and run.
first-program-check:
	tools/check_first_program.sh

# What a client project's compiler reads (specifications, bodies of
# generics) compiled in Ada 2012; part of checks (docs/ada-2012-assessment.md).
ada2012-check:
	python3 tools/check_ada2012.py

examples:
	cd tests && $(ALR) exec -- gprbuild -q -P ../examples/adacrypt_examples.gpr $(X) -XADACRYPT_BUILD_MODE=dev
	mkdir -p examples/run
	cd examples/run && for e in $(EXAMPLES); do echo "== $$e"; ../bin/$(ARCH)/$$e || exit 1; done

# Throughput of the main operations, release build. Compare runs on the
# same machine only.
# Coverage-guided fuzzing with AFL++ (docs/fuzzing.md); FUZZ_TIME seconds
# per target (default 60). Needs Ubuntu's gnat-14, g++-14,
# gcc-14-plugin-dev and gprbuild.
fuzz:
	tools/fuzz.sh

# Runs the reproducer of the GCC bug that -fno-ipa-modref works around
# (L-18) with the installed GCC: "still miscompiles" means the option must
# stay. Not part of any other target.
gcc-modref-check:
	@d=$$(mktemp -d) && cp tools/gcc-modref/modref-lto.ada $$d/ && \
	  $(ALR) -C $(CURDIR)/tests exec -- sh -c 'cd '"$$d"' && gnatchop -q modref-lto.ada && \
	    gnatmake -q -f -O2 -flto=auto main.adb -largs -O2 -flto=auto && \
	    out=$$(./main | tr "\n" " ") && gcc --version | head -n 1 && \
	    if [ "$$out" = "PASS PASS " ]; then echo "gcc-modref-check: correct code"; \
	    else echo "gcc-modref-check: still miscompiles ($$out)"; fi'

# The fuzz targets checked by the plain compiler (semantics and style, no
# code, no AFL++), so that a change to an API cannot break them unseen
# (L-18); part of make checks.
fuzz-check:
	cd tests && $(ALR) exec -- gprbuild -q -c -f -P ../fuzz/adacrypt_fuzz.gpr \
	  -XADACRYPT_BUILD_MODE=dev -XADACRYPT_ARCH=portable -cargs:Ada -gnatc

# Timing on the CPU that runs it (dudect: Welch's t-test between fixed
# and random secret inputs, tests/dudect/dudect_main.adb). A canary must be
# seen. DUDECT_N measurements per operation.
DUDECT_N ?= 200000
dudect:
	cd tests && $(ALR) exec -- gprbuild -q -P dudect/dudect.gpr $(X) -XADACRYPT_BUILD_MODE=release $(O)
	tests/dudect/bin/$(ARCH)/dudect_main $(DUDECT_N)

bench: bench-build
	bench/bin/$(ARCH)/bench_main

# Builds the benchmark without running it (CI, so that a change to
# bench/ that does not compile is seen at once; L-17).
bench-build:
	cd tests && $(ALR) exec -- gprbuild -q -s -P ../bench/adacrypt_bench.gpr $(X) \
	  -XADACRYPT_BUILD_MODE=release

# The quick checks of the job "Changes" that need no build: package
# diagram, documentation against the code, mutation lists, OpenSSF
# answers. Seconds; run before every push (docs/lessons-learned.md L-12).
checks: fuzz-check ada2012-check
	sh tools/check_exec.sh
	python3 tools/package_diagram.py check
	python3 tools/check_docs.py check
	python3 tools/mutation.py lint
	python3 tools/openssf_answers.py check

# Mutation testing (docs/mutation.md): every mutant of src/ against the
# test suite; long (hours on two cores; CI runs it weekly in shards).
# MUTATION_ARGS: e.g. --files "src/adacrypt-aes-kw.adb".
MUTATION_ARGS ?=
mutation:
	tools/mutation.py run $(MUTATION_ARGS) --out mutation-results.jsonl
	tools/mutation.py report mutation-results.jsonl
	tools/mutation.py check mutation-results.jsonl

# The package diagram docs/architecture/packages.pdf (docs/architecture.md),
# from src/. Needs Graphviz; CI checks it is up to date.
diagram:
	tools/package_diagram.py pdf

clean:
	$(RM) -r obj lib coverage tests/obj tests/bin embedded_check/obj bench/obj bench/bin tests/ct/obj tests/ct/bin examples/obj examples/bin examples/run fuzz/build
