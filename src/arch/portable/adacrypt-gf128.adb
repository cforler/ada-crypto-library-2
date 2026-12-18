--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  Variant "portable": bit by bit, with shifts and masks only.

package body Adacrypt.GF128
  with SPARK_Mode
is

   use Interfaces;

   --------------
   -- Multiply --
   --------------

   --  SP 800-38D, Algorithm 1, with the two conditional steps replaced by
   --  masks so that the running time does not depend on X or Y.

   function Multiply (X, Y : Element) return Element is
      R    : constant Unsigned_64 := 16#E100_0000_0000_0000#;
      Z    : Element := Zero;
      V    : Element := Y;
      Bit  : Unsigned_64;
      Mask : Unsigned_64;
   begin
      for I in 0 .. 127 loop
         --  Bit I of X, counted from the most significant bit of Hi.
         if I < 64 then
            Bit := Shift_Right (X.Hi, 63 - I) and 1;
         else
            Bit := Shift_Right (X.Lo, 127 - I) and 1;
         end if;

         Mask := 0 - Bit;
         Z := (Hi => Z.Hi xor (V.Hi and Mask), Lo => Z.Lo xor (V.Lo and Mask));

         Mask := 0 - (V.Lo and 1);
         V := (Hi => Shift_Right (V.Hi, 1) xor (R and Mask),
               Lo => Shift_Right (V.Lo, 1) or Shift_Left (V.Hi, 63));
      end loop;
      return Z;
   end Multiply;

end Adacrypt.GF128;
