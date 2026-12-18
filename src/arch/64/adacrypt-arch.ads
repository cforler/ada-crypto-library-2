--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Architecture variant "64" (ADACRYPT_ARCH): CPUs with 64-bit registers
--  and a constant-time 64 x 64 -> 64 bit multiplication (x86-64, ARMv8).
--
--  AES works on 64-bit planes: four blocks at once. The body of GF128
--  multiplies with integer multiplications (see adacrypt-gf128.adb).

with Interfaces;

private package Adacrypt.Arch
  with SPARK_Mode, Pure
is

   subtype Lane_Word is Interfaces.Unsigned_64;

   --  Number of AES blocks in one bitsliced state.
   Lanes : constant := 4;

   --  A bitsliced AES state (see Adacrypt.AES_Core).
   type Planes is array (0 .. 7) of Lane_Word;

   --  A round key as the AES implementation keeps it: bitsliced, the same
   --  key in every lane.
   subtype Round_Key is Planes;

end Adacrypt.Arch;
