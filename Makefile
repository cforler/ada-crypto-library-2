# Thin wrapper around Alire; every target is a single command.

ALR ?= alr -n

.PHONY: all build test prove embedded high-integrity coverage clean

all: build test prove

build:
	$(ALR) build

test:
	cd tests && $(ALR) run

prove:
	cd tests && $(ALR) exec -- gnatprove -P ../proof/adacrypt_proof.gpr -j0

embedded:
	cd embedded_check && $(ALR) build

high-integrity:
	$(ALR) build -- -XADACRYPT_PROFILE=high_integrity

coverage:
	tools/coverage.sh

clean:
	$(RM) -r obj lib coverage tests/obj tests/bin embedded_check/obj
