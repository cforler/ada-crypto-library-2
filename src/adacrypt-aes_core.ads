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
with Adacrypt.AES;
with Adacrypt.Arch;

private package Adacrypt.AES_Core
  with SPARK_Mode, Pure
is

   subtype Word is Arch.Lane_Word;

   Lanes : constant := Arch.Lanes;

   subtype Planes is Arch.Planes;

   subtype Block is AES.Block;

   procedure Sub_Bytes (Q : in out Planes);

   --  The inverse S-box on all bytes: InvS (y) = A' (S (A' (y))), where
   --  A' is the inverse of the affine map of the S-box, so the circuit
   --  of Sub_Bytes is reused (as in T. Pornin's BearSSL, aes_ct).
   procedure Inv_Sub_Bytes (Q : in out Planes);

   --  The expanded key of FIPS 197, Section 5.2, as 32-bit words: byte J
   --  of a word is bits 8 * J .. 8 * J + 7. Words 0 .. 4 * (Nr + 1) - 1
   --  are used, Nr = 10, 12 or 14 rounds.
   type Key_Words is array (0 .. 59) of Interfaces.Unsigned_32;

   procedure Expand_Words (Key : Byte_Array; W : out Key_Words)
   with Pre => Key'Length = 16 or else Key'Length = 24 or else Key'Length = 32;

   --  The AES S-box applied to a single byte, computed with the same
   --  circuit as Sub_Bytes (used in tests).
   function S_Box (X : Byte) return Byte;

   --  The inverse S-box applied to a single byte, with the circuit of
   --  Inv_Sub_Bytes (used in tests).
   function Inv_S_Box (X : Byte) return Byte;

   --  SubWord of the key schedule (FIPS 197, Section 5.2): the S-box
   --  applied to the four bytes of a word at once, in a single pass of
   --  the circuit. Byte J of the word is bits 8 * J .. 8 * J + 7.
   function Sub_Word (Input : Interfaces.Unsigned_32) return Interfaces.Unsigned_32;

private

   --  Transposes the 8x8 bit matrix held in X (bit K of byte J moves to
   --  bit J of byte K); its own inverse. Shared with the child Rounds.
   function Transpose_8x8 (X : Interfaces.Unsigned_64) return Interfaces.Unsigned_64;

end Adacrypt.AES_Core;
