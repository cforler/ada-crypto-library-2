--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Architecture variant "portable" (ADACRYPT_ARCH): constant time on any
--  CPU, also those whose multiplier takes more or less time depending on
--  the operands (ARM7, ARM9, older PowerPC).
--
--  AES works on 32-bit planes: two blocks at once. The body of GF128
--  multiplies bit by bit, without multiplication instructions.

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
