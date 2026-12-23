--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

with Interfaces;
with Adacrypt.Constant_Time;
with Adacrypt.Fault;

package body Adacrypt.Tag_Compare
  with SPARK_Mode
is

   use Interfaces;

   function Mask (Expected, Received : Byte_Array) return Byte is
      First  : Byte_Array (0 .. 0) := [0 => Constant_Time.Equal_Mask (Expected, Received)];
      Second : constant Byte := Constant_Time.Equal_Mask (Received, Expected);
      Both   : Byte;
   begin
      --  Simulates a fault in the first comparison. No exception here on
      --  a disagreement: the caller still has a message to clear (it
      --  does, because the result is then 0).
      Fault.Inject (First);
      --  16#FF# only if both are 16#FF#, without branches: an 8-bit value
      --  plus one carries into bit 8 only for 16#FF#.
      Both := First (0) and Second;
      return Byte'Mod (0 - Shift_Right (Unsigned_32 (Both) + 1, 8));
   end Mask;

end Adacrypt.Tag_Compare;
