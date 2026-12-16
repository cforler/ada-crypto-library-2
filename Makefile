# Thin wrapper around Alire; every target is a single command.

ALR ?= alr -n

.PHONY: all build test prove embedded clean

all: build test prove

build:
	$(ALR) build

test:
	cd tests && $(ALR) run

prove:
	cd tests && $(ALR) exec -- gnatprove -P ../adacrypt.gpr -j0

embedded:
	cd embedded_check && $(ALR) build

clean:
	$(RM) -r obj lib tests/obj tests/bin embedded_check/obj
