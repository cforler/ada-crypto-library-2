--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  The bitsliced AES rounds and the conversions between blocks and the
--  bitsliced state (see Adacrypt.AES_Core for the layout). Part of the
--  software AES only (src/aes/bitsliced/); the variant "aesni" does not
--  build it.

package Adacrypt.AES_Core.Rounds
  with SPARK_Mode, Pure
is

   --  The same block in every lane (for round keys), given as two
   --  little-endian halves: bytes 0 .. 7 in Low, byte J in bits
   --  8 * J .. 8 * J + 7; bytes 8 .. 15 likewise in High. A procedure,
   --  so the round key is written straight into the schedule: a
   --  function result would leave a copy in a temporary on the stack.
   procedure Broadcast (Low, High : Interfaces.Unsigned_64; Q : out Planes);

   --  Block L of Input to lane L; lanes without a block are zero.
   function Load (Input : Byte_Array) return Planes
   with Pre => Input'Length mod 16 = 0 and then Input'Length in 16 .. 16 * Lanes;

   --  Lane L to block L of Output.
   procedure Store (Q : Planes; Output : out Byte_Array)
   with Pre => Output'Length mod 16 = 0 and then Output'Length in 16 .. 16 * Lanes;

   --  AES round functions on the bitsliced state.
   procedure Shift_Rows (Q : in out Planes);
   procedure Mix_Columns (Q : in out Planes);
   procedure Add_Round_Key (Q : in out Planes; Round_Key : Planes);

   --  The inverse round functions (FIPS 197, Section 5.3).
   procedure Inv_Shift_Rows (Q : in out Planes);
   procedure Inv_Mix_Columns (Q : in out Planes);

end Adacrypt.AES_Core.Rounds;
