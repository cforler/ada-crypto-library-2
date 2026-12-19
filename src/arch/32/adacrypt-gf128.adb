--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Variant "32": carry-less multiplication built from 32 x 32 -> 32 bit
--  integer multiplications, after T. Pornin, BearSSL ghash_ctmul32.c
--  (MIT licence). Constant time where that multiplication is (Cortex-M3,
--  M4, M7 and most 32-bit CPUs); no long multiplication is used.
--
--  The integer trick yields the low 32 bits of a carry-less product. The
--  high 32 bits come from the same trick on the bit-reversed operands:
--  the product of reversed 32-bit operands is the reversed product,
--  shifted right by one bit. Karatsuba builds the 128 x 128 bit product
--  from 9 products of 32-bit words, 18 integer tricks in all; reduction
--  modulo the GHASH polynomial is the same as in the variant "64".

package body Adacrypt.GF128
  with SPARK_Mode
is

   use Interfaces;

   type Product is record
      Lo, Hi : Unsigned_64;
   end record;
   --  A carry-less product of two 64-bit values, 128 bits.

   function Carryless_Low (X, Y : Unsigned_32) return Unsigned_32;
   --  The low 32 bits of the carry-less product of X and Y.

   function Reverse_Bits (X : Unsigned_32) return Unsigned_32;

   function Carryless_32 (X, Y : Unsigned_32) return Unsigned_64;
   --  The full carry-less product of X and Y (63 bits).

   function Carryless_64 (X, Y : Unsigned_64) return Product;
   --  The full carry-less product of X and Y, by Karatsuba.

   -------------------
   -- Carryless_Low --
   -------------------

   --  Each operand is split into four parts that keep only every fourth
   --  bit. In an integer product of two such parts, bit K of the result
   --  is the sum of at most 8 one-bit terms; the sum fits in four bits,
   --  so it cannot carry into the next position that counts, four bits
   --  higher. Masking keeps exactly the carry-less result.

   function Carryless_Low (X, Y : Unsigned_32) return Unsigned_32 is
      M0 : constant Unsigned_32 := 16#1111_1111#;
      M1 : constant Unsigned_32 := 16#2222_2222#;
      M2 : constant Unsigned_32 := 16#4444_4444#;
      M3 : constant Unsigned_32 := 16#8888_8888#;

      X0 : constant Unsigned_32 := X and M0;
      X1 : constant Unsigned_32 := X and M1;
      X2 : constant Unsigned_32 := X and M2;
      X3 : constant Unsigned_32 := X and M3;
      Y0 : constant Unsigned_32 := Y and M0;
      Y1 : constant Unsigned_32 := Y and M1;
      Y2 : constant Unsigned_32 := Y and M2;
      Y3 : constant Unsigned_32 := Y and M3;

      Z0 : constant Unsigned_32 := (X0 * Y0) xor (X1 * Y3) xor (X2 * Y2) xor (X3 * Y1);
      Z1 : constant Unsigned_32 := (X0 * Y1) xor (X1 * Y0) xor (X2 * Y3) xor (X3 * Y2);
      Z2 : constant Unsigned_32 := (X0 * Y2) xor (X1 * Y1) xor (X2 * Y0) xor (X3 * Y3);
      Z3 : constant Unsigned_32 := (X0 * Y3) xor (X1 * Y2) xor (X2 * Y1) xor (X3 * Y0);
   begin
      return (Z0 and M0) or (Z1 and M1) or (Z2 and M2) or (Z3 and M3);
   end Carryless_Low;

   ------------------
   -- Reverse_Bits --
   ------------------

   function Reverse_Bits (X : Unsigned_32) return Unsigned_32 is
      Y : Unsigned_32 := X;
   begin
      Y := Shift_Right (Y and 16#AAAA_AAAA#, 1) or Shift_Left (Y and 16#5555_5555#, 1);
      Y := Shift_Right (Y and 16#CCCC_CCCC#, 2) or Shift_Left (Y and 16#3333_3333#, 2);
      Y := Shift_Right (Y and 16#F0F0_F0F0#, 4) or Shift_Left (Y and 16#0F0F_0F0F#, 4);
      Y := Shift_Right (Y and 16#FF00_FF00#, 8) or Shift_Left (Y and 16#00FF_00FF#, 8);
      return Rotate_Left (Y, 16);
   end Reverse_Bits;

   ------------------
   -- Carryless_32 --
   ------------------

   function Carryless_32 (X, Y : Unsigned_32) return Unsigned_64 is
      Low  : constant Unsigned_32 := Carryless_Low (X, Y);
      High : constant Unsigned_32 :=
        Shift_Right (Reverse_Bits (Carryless_Low (Reverse_Bits (X), Reverse_Bits (Y))), 1);
   begin
      return Shift_Left (Unsigned_64 (High), 32) or Unsigned_64 (Low);
   end Carryless_32;

   ------------------
   -- Carryless_64 --
   ------------------

   function Carryless_64 (X, Y : Unsigned_64) return Product is
      X0 : constant Unsigned_32 := Unsigned_32'Mod (X and 16#FFFF_FFFF#);
      X1 : constant Unsigned_32 := Unsigned_32'Mod (Shift_Right (X, 32));
      Y0 : constant Unsigned_32 := Unsigned_32'Mod (Y and 16#FFFF_FFFF#);
      Y1 : constant Unsigned_32 := Unsigned_32'Mod (Shift_Right (Y, 32));

      Q0 : constant Unsigned_64 := Carryless_32 (X0, Y0);
      Q1 : constant Unsigned_64 := Carryless_32 (X1, Y1);
      Q2 : constant Unsigned_64 := Carryless_32 (X0 xor X1, Y0 xor Y1) xor Q0 xor Q1;
   begin
      return (Lo => Q0 xor Shift_Left (Q2, 32), Hi => Q1 xor Shift_Right (Q2, 32));
   end Carryless_64;

   --------------
   -- Multiply --
   --------------

   function Multiply (X, Y : Element) return Element is
      P0 : constant Product := Carryless_64 (X.Lo, Y.Lo);
      P1 : constant Product := Carryless_64 (X.Hi, Y.Hi);
      P2 : constant Product := Carryless_64 (X.Lo xor X.Hi, Y.Lo xor Y.Hi);

      V0, V1, V2, V3 : Unsigned_64;
   begin
      --  The 256-bit carry-less product X * Y as four words V3 .. V0.
      V0 := P0.Lo;
      V1 := P0.Hi xor P2.Lo xor P0.Lo xor P1.Lo;
      V2 := P1.Lo xor P2.Hi xor P0.Hi xor P1.Hi;
      V3 := P1.Hi;

      --  GHASH's bit order: shift the product left by one bit.
      V3 := Shift_Left (V3, 1) or Shift_Right (V2, 63);
      V2 := Shift_Left (V2, 1) or Shift_Right (V1, 63);
      V1 := Shift_Left (V1, 1) or Shift_Right (V0, 63);
      V0 := Shift_Left (V0, 1);

      --  Reduction modulo x^128 + x^7 + x^2 + x + 1.
      V2 := V2 xor V0 xor Shift_Right (V0, 1) xor Shift_Right (V0, 2)
        xor Shift_Right (V0, 7);
      V1 := V1 xor Shift_Left (V0, 63) xor Shift_Left (V0, 62) xor Shift_Left (V0, 57);
      V3 := V3 xor V1 xor Shift_Right (V1, 1) xor Shift_Right (V1, 2)
        xor Shift_Right (V1, 7);
      V2 := V2 xor Shift_Left (V1, 63) xor Shift_Left (V1, 62) xor Shift_Left (V1, 57);

      return (Hi => V3, Lo => V2);
   end Multiply;

end Adacrypt.GF128;
