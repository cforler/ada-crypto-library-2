--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Variant "64": carry-less multiplication built from 64 x 64 -> 64 bit
--  integer multiplications, after T. Pornin, BearSSL ghash_ctmul64.c
--  (MIT licence). Constant time where the multiplier is (x86-64, ARMv8);
--  not on CPUs with an early-terminating multiplier.
--
--  The integer trick yields the low 64 bits of a carry-less product. The
--  high 64 bits come from the same trick on the bit-reversed operands:
--  the product of reversed 64-bit operands is the reversed product,
--  shifted right by one bit.

package body Adacrypt.GF128
  with SPARK_Mode
is

   use Interfaces;

   function Carryless_Low (X, Y : Unsigned_64) return Unsigned_64;
   --  The low 64 bits of the carry-less product of X and Y.

   function Reverse_Bits (X : Unsigned_64) return Unsigned_64;

   -------------------
   -- Carryless_Low --
   -------------------

   --  Each operand is split into four parts that keep only every fourth
   --  bit. In an integer product of two such parts, bit K of the result
   --  is the sum of at most 16 one-bit terms, and the next position that
   --  counts lies four bits higher. Fewer than 16 terms cannot carry that
   --  far; 16 terms occur only for K >= 60, where the carry leaves the
   --  word. Masking keeps exactly the carry-less result.

   function Carryless_Low (X, Y : Unsigned_64) return Unsigned_64 is
      M0 : constant Unsigned_64 := 16#1111_1111_1111_1111#;
      M1 : constant Unsigned_64 := 16#2222_2222_2222_2222#;
      M2 : constant Unsigned_64 := 16#4444_4444_4444_4444#;
      M3 : constant Unsigned_64 := 16#8888_8888_8888_8888#;

      X0 : constant Unsigned_64 := X and M0;
      X1 : constant Unsigned_64 := X and M1;
      X2 : constant Unsigned_64 := X and M2;
      X3 : constant Unsigned_64 := X and M3;
      Y0 : constant Unsigned_64 := Y and M0;
      Y1 : constant Unsigned_64 := Y and M1;
      Y2 : constant Unsigned_64 := Y and M2;
      Y3 : constant Unsigned_64 := Y and M3;

      Z0 : constant Unsigned_64 := (X0 * Y0) xor (X1 * Y3) xor (X2 * Y2) xor (X3 * Y1);
      Z1 : constant Unsigned_64 := (X0 * Y1) xor (X1 * Y0) xor (X2 * Y3) xor (X3 * Y2);
      Z2 : constant Unsigned_64 := (X0 * Y2) xor (X1 * Y1) xor (X2 * Y0) xor (X3 * Y3);
      Z3 : constant Unsigned_64 := (X0 * Y3) xor (X1 * Y2) xor (X2 * Y1) xor (X3 * Y0);
   begin
      return (Z0 and M0) or (Z1 and M1) or (Z2 and M2) or (Z3 and M3);
   end Carryless_Low;

   ------------------
   -- Reverse_Bits --
   ------------------

   function Reverse_Bits (X : Unsigned_64) return Unsigned_64 is
      Y : Unsigned_64 := X;
   begin
      Y := Shift_Right (Y and 16#AAAA_AAAA_AAAA_AAAA#, 1)
        or Shift_Left (Y and 16#5555_5555_5555_5555#, 1);
      Y := Shift_Right (Y and 16#CCCC_CCCC_CCCC_CCCC#, 2)
        or Shift_Left (Y and 16#3333_3333_3333_3333#, 2);
      Y := Shift_Right (Y and 16#F0F0_F0F0_F0F0_F0F0#, 4)
        or Shift_Left (Y and 16#0F0F_0F0F_0F0F_0F0F#, 4);
      Y := Shift_Right (Y and 16#FF00_FF00_FF00_FF00#, 8)
        or Shift_Left (Y and 16#00FF_00FF_00FF_00FF#, 8);
      Y := Shift_Right (Y and 16#FFFF_0000_FFFF_0000#, 16)
        or Shift_Left (Y and 16#0000_FFFF_0000_FFFF#, 16);
      return Rotate_Left (Y, 32);
   end Reverse_Bits;

   --------------
   -- Multiply --
   --------------

   function Multiply (X, Y : Element) return Element is
      --  Halves: index 0 = Lo, 1 = Hi, 2 = their sum (Karatsuba).
      X0  : constant Unsigned_64 := X.Lo;
      X1  : constant Unsigned_64 := X.Hi;
      X2  : constant Unsigned_64 := X0 xor X1;
      X0r : constant Unsigned_64 := Reverse_Bits (X0);
      X1r : constant Unsigned_64 := Reverse_Bits (X1);
      X2r : constant Unsigned_64 := X0r xor X1r;
      Y0  : constant Unsigned_64 := Y.Lo;
      Y1  : constant Unsigned_64 := Y.Hi;
      Y2  : constant Unsigned_64 := Y0 xor Y1;
      Y0r : constant Unsigned_64 := Reverse_Bits (Y0);
      Y1r : constant Unsigned_64 := Reverse_Bits (Y1);
      Y2r : constant Unsigned_64 := Y0r xor Y1r;

      Z0, Z1, Z2, Z0h, Z1h, Z2h : Unsigned_64;
      V0, V1, V2, V3            : Unsigned_64;
   begin
      --  The 256-bit product of the bit-reversed operands as four words
      --  V3 .. V0: low halves from Carryless_Low, high halves from the
      --  reversed operands.
      Z0  := Carryless_Low (X0, Y0);
      Z1  := Carryless_Low (X1, Y1);
      Z2  := Carryless_Low (X2, Y2);
      Z0h := Carryless_Low (X0r, Y0r);
      Z1h := Carryless_Low (X1r, Y1r);
      Z2h := Carryless_Low (X2r, Y2r);
      Z2  := Z2 xor Z0 xor Z1;
      Z2h := Z2h xor Z0h xor Z1h;
      Z0h := Shift_Right (Reverse_Bits (Z0h), 1);
      Z1h := Shift_Right (Reverse_Bits (Z1h), 1);
      Z2h := Shift_Right (Reverse_Bits (Z2h), 1);

      V0 := Z0;
      V1 := Z0h xor Z2;
      V2 := Z1 xor Z2h;
      V3 := Z1h;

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
