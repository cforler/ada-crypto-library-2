--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Internal building blocks of the constant-time AES implementation.
--  This package is public only so that the tests can check it; it is not
--  part of the stable API and may change without notice.
--
--  Bitsliced representation: a 16-byte AES state is held in 8 planes of
--  16 bits. Bit J of plane K is bit K of state byte J, where
--  J = 4 * column + row (the byte order of FIPS 197).
--
--  All operations use only XOR, AND, NOT, shifts and rotations by
--  constant amounts: no table lookups and no branches on data.

with Interfaces;

private package Adacrypt.AES_Core
  with SPARK_Mode, Pure
is

   subtype Word is Interfaces.Unsigned_16;

   type Planes is array (0 .. 7) of Word;

   subtype Block is Byte_Array (0 .. 15);

   --  Converts between a state block and its bitsliced form.
   function To_Planes (Input : Block) return Planes;
   function From_Planes (Q : Planes) return Block;

   --  AES round functions on the bitsliced state.
   procedure Sub_Bytes (Q : in out Planes);
   procedure Shift_Rows (Q : in out Planes);
   procedure Mix_Columns (Q : in out Planes);
   procedure Add_Round_Key (Q : in out Planes; Round_Key : Planes);

   subtype Word_Bytes is Byte_Array (0 .. 3);

   --  The AES S-box applied to a single byte, computed with the same
   --  circuit as Sub_Bytes (used in tests).
   function S_Box (X : Byte) return Byte;

   --  SubWord of the key schedule (FIPS 197, Section 5.2): the S-box
   --  applied to four bytes at once, in a single pass of the circuit.
   function Sub_Word (Input : Word_Bytes) return Word_Bytes;

end Adacrypt.AES_Core;
