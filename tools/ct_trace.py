#!/usr/bin/env python3
# Ada Crypto Library 2.0
# SPDX-License-Identifier: Apache-2.0
"""Constant time on ARM Cortex-M, in the compiled binary (make ct-arm).

Runs tests/ct_arm (every operation twice, with two different sets of
secrets and the same public values) in QEMU (machine lm3s6965evb,
Cortex-M3), with every executed instruction and the registers before it
logged, and compares the two runs of each operation:

  * the same instructions in the same order: no branch depends on a
    secret (a conditional branch, a table branch, a conditional return);
  * the same address in every load and store: the registers that form
    the address have the same values (no table lookup by a secret); for a
    conditional load or store in an IT block also the same flags;
  * the same operands of UDIV and SDIV, whose time depends on them on
    Cortex-M3 and M4.

Long multiplications (UMULL, SMULL, UMLAL, SMLAL) take 1 cycle on
Cortex-M4 but 3 to 5 on Cortex-M3, depending on the operands; their
secret operands are reported as a note (--m3 makes them an error).

Operations 98 and 99 are deliberate leaks (canaries: a table lookup and
a branch by a secret): the check fails unless it finds both.

The log is compared by tests/ct_arm/ct_compare.c (in C: tens of millions
of instructions).

Usage: ct_trace.py [--m3] [--qemu qemu-system-arm] [--objdump arm-eabi-objdump]
                   [--compare tests/ct_arm/bin/ct_compare] ELF
"""

import argparse
import os
import re
import subprocess
import sys
import tempfile

COND = ("eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc",
        "hi", "ls", "ge", "lt", "gt", "le")
MEMORY = ("ldr", "str", "ldm", "stm", "push", "pop", "ldrex", "strex",
          "tbb", "tbh", "pld", "vldr", "vstr", "vpush", "vpop", "vldm", "vstm")
DIVIDE = ("udiv", "sdiv")
LONG_MUL = ("umull", "smull", "umlal", "smlal")
REG = {f"r{i}": i for i in range(13)}
REG.update({"sb": 9, "sl": 10, "fp": 11, "ip": 12, "sp": 13, "lr": 14, "pc": 15})
CANARIES = {98: "table lookup by a secret", 99: "branch on a secret"}
NAMES = {1: "AES", 2: "AES-GCM", 3: "AES-GCM explicit nonces", 4: "AES-GCM-SIV",
         5: "AES-CMAC, KDF", 6: "CTR_DRBG, fast-key-erasure generator",
         7: "Constant_Time, entropy health tests", 8: "AES-SIV", 9: "AES-KW, AES-KWP",
         10: "AES-CCM", 11: "AES-CMAC for AUTOSAR SecOC",
         12: "BLAKE2b", 13: "SHA-2", 14: "HMAC", 15: "PBKDF2",
         16: "text and hex conversions"}


def classify(mnemonic):
    """(kind, conditional) of an instruction: kind is memory, divide,
    long_mul or None."""
    m = mnemonic.split(".")[0]
    for kind, names in (("memory", MEMORY), ("divide", DIVIDE), ("long_mul", LONG_MUL)):
        for n in names:
            if m == n or (m.startswith(n) and len(m) > len(n)):
                rest = m[len(n):]
                cond = rest[-2:] in COND
                return kind, cond
    return None, False


def registers(text):
    return [REG[r] for r in re.findall(r"\b(r1[0-2]|r[0-9]|sb|sl|fp|ip|sp|lr|pc)\b", text)]


def disassemble(objdump, elf):
    """pc -> (text, function, kind, conditional, registers to compare)."""
    out = subprocess.run([objdump, "-d", "--no-show-raw-insn", elf],
                         capture_output=True, text=True, check=True).stdout
    table, function = {}, "?"
    for line in out.splitlines():
        m = re.match(r"^[0-9a-f]+ <(.+)>:$", line)
        if m:
            function = m.group(1)
            continue
        m = re.match(r"^\s+([0-9a-f]+):\s+(\S+)\s*(.*)$", line)
        if not m:
            continue
        pc, mnemonic, operands = int(m.group(1), 16), m.group(2), m.group(3).split(";")[0]
        kind, cond = classify(mnemonic)
        regs = []
        if kind == "memory":
            inside = re.findall(r"\[([^\]]*)\]", operands)
            if inside:
                regs = registers(" ".join(inside))
            elif mnemonic.startswith(("push", "pop", "vpush", "vpop")):
                regs = [13]
            else:                       # ldm/stm: the base register
                regs = registers(operands.split(",")[0])
        elif kind in ("divide", "long_mul"):
            ops = registers(operands)
            regs = ops[-2:]             # the two source operands
        table[pc] = (f"{mnemonic} {operands}".strip(), function, kind, cond, regs)
    return table


KIND = {"memory": 1, "divide": 2, "long_mul": 3}


def trace(qemu, compare_exe, elf, table, mark, m3):
    """Runs the program in QEMU and the log through ct_compare; returns
    its result lines."""
    with tempfile.TemporaryDirectory() as tmp:
        table_file = os.path.join(tmp, "table")
        with open(table_file, "w") as f:
            for pc, (_, _, kind, cond, regs) in table.items():
                if kind:
                    f.write(f"{pc:x} {KIND[kind]} {int(cond)} " + " ".join(map(str, regs[:4])) + "\n")
        fifo = os.path.join(tmp, "log")
        os.mkfifo(fifo)
        proc = subprocess.Popen(
            [qemu, "-M", "lm3s6965evb", "-nographic", "-semihosting", "-monitor", "none",
             "-accel", "tcg,one-insn-per-tb=on", "-d", "exec,nochain,cpu", "-D", fifo,
             "-kernel", elf],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        with open(fifo, "rb") as log:
            result = subprocess.run([compare_exe, table_file, hex(mark)] + (["m3"] if m3 else []),
                                    stdin=log, capture_output=True, text=True, timeout=3600)
        proc.wait()
        if proc.returncode != 0:
            sys.exit(f"QEMU ended with {proc.returncode}: {proc.stderr.read().decode()}")
        if result.returncode != 0:
            sys.exit("ct_compare failed: " + result.stderr)
        return result.stdout.splitlines()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--qemu", default="qemu-system-arm")
    ap.add_argument("--objdump", default="arm-eabi-objdump")
    ap.add_argument("--nm", default="arm-eabi-nm")
    ap.add_argument("--compare", default="tests/ct_arm/bin/ct_compare")
    ap.add_argument("--m3", action="store_true",
                    help="secret operands of long multiplications are errors (Cortex-M3)")
    ap.add_argument("elf")
    args = ap.parse_args()

    table = disassemble(args.objdump, args.elf)
    syms = subprocess.run([args.nm, args.elf], capture_output=True, text=True, check=True).stdout
    mark = [int(l.split()[0], 16) for l in syms.splitlines() if re.search(r"ct_arm_main__mark\b", l)]
    if len(mark) != 1:
        sys.exit("ct_trace: Mark not found in " + args.elf)
    lines = trace(args.qemu, args.compare, args.elf, table, mark[0] & ~1, args.m3)

    def where(pc):
        info = table.get(pc, ("?", "?"))
        return f"{pc:#x} {info[0]} ({info[1]})"

    failed, seen = False, set()
    for line in lines:
        f = line.split()
        op, status = int(f[1]), f[-1] if f[-1] == "RUNS" else f[4]
        seen.add(op)
        if status == "RUNS":
            print(f"FAILED  operation {op}: {f[2]} runs instead of 2")
            failed = True
            continue
        if status == "SAME":
            message = None
        elif status == "FLOW":
            message = (f"control flow differs after {f[5]} instructions: "
                       f"{where(int(f[6], 16))} / {where(int(f[7], 16))}")
        elif status == "VALUE":
            pc = int(f[6], 16)
            message = f"{table.get(pc, (0, 0, '?'))[2]} operands differ at {where(pc)}"
        else:
            message = f"lengths differ: {f[2]} / {f[3]} instructions"
        name = NAMES.get(op, f"operation {op}")
        if op in CANARIES:
            if message is None:
                print(f"FAILED  canary ({CANARIES[op]}) not found")
                failed = True
            else:
                print(f"ok      canary ({CANARIES[op]}) found: {message}")
        elif message is None:
            notes = int(f[5])
            note = (f"; {notes} long multiplications with secret operands (time differs on Cortex-M3 only)"
                    if notes else "")
            print(f"ok      {name}: {f[2]} instructions, same path and addresses{note}")
        else:
            print(f"FAILED  {name}: {message}")
            failed = True
    for op, what in CANARIES.items():
        if op not in seen:
            print(f"FAILED  canary ({what}) did not run")
            failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
