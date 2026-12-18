--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Variant "aesni": carry-less multiplication with PCLMULQDQ, constant
--  time in hardware. Karatsuba builds the 128 x 128 bit product from three
--  64 x 64 bit products; shift and reduction are those of the variants
--  "32" and "64". Not in SPARK: PCLMULQDQ is a compiler intrinsic.

with Ada.Unchecked_Conversion;

package body Adacrypt.GF128
  with SPARK_Mode => Off
is

   use Interfaces;

   type V2DI is array (1 .. 2) of Integer_64 with Alignment => 16;
   pragma Machine_Attribute (V2DI, "vector_type");
   pragma Machine_Attribute (V2DI, "may_alias");

   function PCLMULQDQ (X, Y : V2DI; Selector : Integer) return V2DI;
   pragma Import (Intrinsic, PCLMULQDQ, "__builtin_ia32_pclmulqdq128");

   type Product is record
      Lo, Hi : Unsigned_64;
   end record;
   --  A carry-less product of two 64-bit values, 128 bits.

   type Pair is array (1 .. 2) of Unsigned_64 with Alignment => 16;
   function To_V2DI is new Ada.Unchecked_Conversion (Pair, V2DI);
   function To_Pair is new Ada.Unchecked_Conversion (V2DI, Pair);

   function Carryless_64 (X, Y : Unsigned_64) return Product
     with Inline;

   ------------------
   -- Carryless_64 --
   ------------------

   function Carryless_64 (X, Y : Unsigned_64) return Product is
      Z : constant Pair := To_Pair (PCLMULQDQ (To_V2DI ([X, 0]), To_V2DI ([Y, 0]), 16#00#));
   begin
      return (Lo => Z (1), Hi => Z (2));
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
