--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Multiplication in GF(2^128) as GHASH defines it (NIST SP 800-38D,
--  6.3): bit 0 of a block is the coefficient of x^0, taken from the most
--  significant bit of its first byte.
--
--  The body depends on the architecture variant (src/arch/): all bodies
--  compute the same function, in time independent of the operands on the
--  CPUs their variant is meant for.

with Interfaces;

private package Adacrypt.GF128
  with SPARK_Mode, Pure
is

   --  A block as two big-endian 64-bit halves: Hi = bytes 0 .. 7.
   type Element is record
      Hi : Interfaces.Unsigned_64;
      Lo : Interfaces.Unsigned_64;
   end record;

   Zero : constant Element := (Hi => 0, Lo => 0);

   function Multiply (X, Y : Element) return Element;

end Adacrypt.GF128;
