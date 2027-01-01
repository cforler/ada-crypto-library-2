--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

package body Adacrypt.Text
  with SPARK_Mode
is

   --  Functions with results of any length: the secondary stack, which
   --  the profile full has (restrictions.adc warns about it for the
   --  library as a whole).
   pragma Warnings (Off, "violation of restriction ""No_Secondary_Stack""");

   function To_Bytes (S : String) return Byte_Array is
   begin
      return Bytes : Byte_Array (0 .. S'Length - 1) do
         Adacrypt.To_Bytes (S, Bytes);
      end return;
   end To_Bytes;

   function To_String (Bytes : Byte_Array) return String is
   begin
      return S : String (1 .. Bytes'Length) do
         Adacrypt.To_String (Bytes, S);
      end return;
   end To_String;

   function To_Hex (Bytes : Byte_Array) return String is
   begin
      return S : String (1 .. 2 * Bytes'Length) do
         Adacrypt.To_Hex (Bytes, S);
      end return;
   end To_Hex;

   function From_Hex (S : String) return Byte_Array is
   begin
      --  Defensive check for builds without preconditions.
      if S'Length mod 2 /= 0 then
         raise Program_Error with "Text.From_Hex: odd length";
      end if;
      return Bytes : Byte_Array (0 .. S'Length / 2 - 1) do
         Adacrypt.From_Hex (S, Bytes);
      end return;
   end From_Hex;

end Adacrypt.Text;
