--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Architecture variant "32" (ADACRYPT_ARCH): CPUs with 32-bit registers
--  and a constant-time 32 x 32 -> 32 bit multiplication (Cortex-M3, M4,
--  M7, M33, RISC-V RV32IM, ...). Only the multiplication that keeps the
--  low 32 bits is used: on the Cortex-M3 it is constant-time, the long
--  multiplication (32 x 32 -> 64) is not.
--
--  AES works on 32-bit planes: two blocks at once. The body of GF128
--  multiplies with 32-bit integer multiplications.

with Interfaces;

private package Adacrypt.Arch
  with SPARK_Mode, Pure
is

   subtype Lane_Word is Interfaces.Unsigned_32;

   --  Number of AES blocks in one bitsliced state.
   Lanes : constant := 2;

   --  A bitsliced AES state (see Adacrypt.AES_Core).
   type Planes is array (0 .. 7) of Lane_Word;

   --  A round key as the AES implementation keeps it: bitsliced, the same
   --  key in every lane.
   subtype Round_Key is Planes;

end Adacrypt.Arch;
