--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0

package body Adacrypt.Constant_Time
  with SPARK_Mode
is

   function Equal (Left, Right : Byte_Array) return Boolean is
      --  Accumulates the differences of all byte pairs. Every pair is
      --  visited, whatever the contents, so the loop has no early exit.
      Diff : Byte := 0;
   begin
      for I in Left'Range loop
         Diff := Diff or (Left (I) xor Right ((I - Left'First) + Right'First));

         pragma Loop_Invariant
           ((Diff = 0) =
              (for all J in Left'First .. I =>
                 Left (J) = Right ((J - Left'First) + Right'First)));
      end loop;

      return Diff = 0;
   end Equal;

end Adacrypt.Constant_Time;
