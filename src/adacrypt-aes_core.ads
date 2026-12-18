--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Internal building blocks of the constant-time AES implementation.
--  This package is public only so that the tests can check it; it is not
--  part of the stable API and may change without notice.
--
--  Bitsliced representation: Lanes AES states are held in 8 planes of
--  16 * Lanes bits (Lanes depends on the architecture variant, see
--  Adacrypt.Arch). Lane L is bits 16 * L .. 16 * L + 15 of every plane
--  and holds one block: bit 16 * L + J of plane K is bit K of byte J of
--  that block, where J = 4 * column + row (the byte order of FIPS 197).
--  Every operation works on all lanes at once.
--
--  All operations use only XOR, AND, NOT, shifts and rotations by
--  constant amounts: no table lookups and no branches on data.

with Interfaces;
with Adacrypt.Arch;

private package Adacrypt.AES_Core
  with SPARK_Mode, Pure
is

   subtype Word is Arch.Lane_Word;

   Lanes : constant := Arch.Lanes;

   type Planes is array (0 .. 7) of Word;

   subtype Block is Byte_Array (0 .. 15);

   --  The same block in every lane (for round keys), given as two
   --  little-endian halves: bytes 0 .. 7 in Low, byte J in bits
   --  8 * J .. 8 * J + 7; bytes 8 .. 15 likewise in High.
   function Broadcast (Low, High : Interfaces.Unsigned_64) return Planes;

   --  Block L of Input to lane L; lanes without a block are zero.
   function Load (Input : Byte_Array) return Planes
   with Pre => Input'Length mod 16 = 0 and then Input'Length in 16 .. 16 * Lanes;

   --  Lane L to block L of Output.
   procedure Store (Q : Planes; Output : out Byte_Array)
   with Pre => Output'Length mod 16 = 0 and then Output'Length in 16 .. 16 * Lanes;

   --  AES round functions on the bitsliced state.
   procedure Sub_Bytes (Q : in out Planes);
   procedure Shift_Rows (Q : in out Planes);
   procedure Mix_Columns (Q : in out Planes);
   procedure Add_Round_Key (Q : in out Planes; Round_Key : Planes);

   --  The AES S-box applied to a single byte, computed with the same
   --  circuit as Sub_Bytes (used in tests).
   function S_Box (X : Byte) return Byte;

   --  SubWord of the key schedule (FIPS 197, Section 5.2): the S-box
   --  applied to the four bytes of a word at once, in a single pass of
   --  the circuit. Byte J of the word is bits 8 * J .. 8 * J + 7.
   function Sub_Word (Input : Interfaces.Unsigned_32) return Interfaces.Unsigned_32;

end Adacrypt.AES_Core;
