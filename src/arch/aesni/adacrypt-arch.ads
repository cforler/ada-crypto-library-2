--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Architecture variant "aesni" (ADACRYPT_ARCH): x86-64 CPUs with the AES
--  and PCLMULQDQ instructions (Intel since 2010, AMD since 2011). AES runs
--  on the AES instructions (src/aes/aesni/), GHASH on carry-less
--  multiplication; both are constant-time in hardware. These two bodies
--  use compiler intrinsics and are tested, not proved with SPARK.
--
--  Lanes and Planes serve the software S-box of the key schedule only.

with Interfaces;

private package Adacrypt.Arch
  with SPARK_Mode, Pure
is

   subtype Lane_Word is Interfaces.Unsigned_64;

   Lanes : constant := 4;

   type Planes is array (0 .. 7) of Lane_Word;

   --  A round key as the AES instructions take it: the 16 bytes of
   --  FIPS 197 in memory order, aligned for vector loads.
   type Round_Key is array (0 .. 1) of Interfaces.Unsigned_64
     with Alignment => 16;

end Adacrypt.Arch;
